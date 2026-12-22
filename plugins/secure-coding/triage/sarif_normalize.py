#!/usr/bin/env python3
# /// script
# requires-python = ">=3.9"
# ///
"""Normalise scanner output into one SARIF 2.1.0 log, so one AI triage step can handle any scanner.

Inputs (any mix, repeat --input):
  * SARIF from any tool (semgrep --sarif, gitleaks --report-format sarif, ...): runs are copied as they are.
  * gitleaks JSON (the plugin's default, .security-audit/gitleaks-*.json).
  * SonarQube /api/issues/search and /api/hotspots/search JSON (.security-audit/sonarqube-*.json).

--audit-dir DIR picks up every file the plugin's audit leaves in DIR (default .security-audit) plus any *.sarif there.

Secrets are never copied: gitleaks findings keep only the rule, location and a fingerprint, and are marked
`properties.sensitiveRegion = true` so the triage step masks the flagged span before anything leaves the machine.
Standard library only.
"""
from __future__ import annotations

import argparse
import glob
import json
import os
import sys

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SONAR_LEVEL = {"BLOCKER": "error", "CRITICAL": "error", "MAJOR": "warning", "MINOR": "note", "INFO": "note"}
HOTSPOT_LEVEL = {"HIGH": "error", "MEDIUM": "warning", "LOW": "note"}


def _location(uri: str, start_line: int | None, end_line: int | None = None,
              start_col: int | None = None, end_col: int | None = None) -> dict:
    region: dict = {}
    if start_line:
        region["startLine"] = int(start_line)
        if end_line and int(end_line) >= int(start_line):
            region["endLine"] = int(end_line)
        if start_col:
            region["startColumn"] = int(start_col)
        if end_col:
            region["endColumn"] = int(end_col)
    loc = {"physicalLocation": {"artifactLocation": {"uri": uri}}}
    if region:
        loc["physicalLocation"]["region"] = region
    return loc


def _run(tool: str, rules: dict, results: list, version: str | None = None) -> dict:
    driver = {"name": tool, "rules": [{"id": rid, **meta} for rid, meta in sorted(rules.items())]}
    if version:
        driver["version"] = version
    return {"tool": {"driver": driver}, "results": results}


def from_gitleaks_json(data: list) -> dict:
    rules: dict = {}
    results = []
    for f in data or []:
        rid = f.get("RuleID") or "gitleaks"
        rules.setdefault(rid, {"shortDescription": {"text": f.get("Description") or rid},
                               "properties": {"tags": ["security", "secret", "CWE-798"]}})
        props = {"sensitiveRegion": True, "scanner": "gitleaks"}
        for k_src, k_dst in (("Commit", "commit"), ("Entropy", "entropy")):
            if f.get(k_src):
                props[k_dst] = f[k_src]
        res = {
            "ruleId": rid,
            "level": "error",
            "message": {"text": f"Possible hardcoded secret ({f.get('Description') or rid})."},
            "locations": [_location(f.get("File") or "", f.get("StartLine"), f.get("EndLine"),
                                    f.get("StartColumn"), f.get("EndColumn"))],
            "properties": props,
        }
        if f.get("Fingerprint"):
            res["partialFingerprints"] = {"gitleaks/v1": f["Fingerprint"]}
        results.append(res)
    return _run("gitleaks", rules, results)


def _sonar_path(component: str) -> str:
    return component.split(":", 1)[1] if ":" in component else component


def _sonar_lines(item: dict) -> tuple:
    tr = item.get("textRange") or {}
    return (tr.get("startLine") or item.get("line"), tr.get("endLine"),
            (tr["startOffset"] + 1) if "startOffset" in tr else None,
            (tr["endOffset"] + 1) if "endOffset" in tr else None)


def from_sonar_issues(data: dict) -> dict:
    rules: dict = {}
    results = []
    for i in data.get("issues") or []:
        rid = i.get("rule") or "sonarqube"
        tags = ["security"] if i.get("type") == "VULNERABILITY" else []
        rules.setdefault(rid, {"properties": {"tags": tags + list(i.get("tags") or [])}})
        sl, el, sc, ec = _sonar_lines(i)
        results.append({
            "ruleId": rid,
            "level": SONAR_LEVEL.get(i.get("severity") or "", "warning"),
            "message": {"text": i.get("message") or rid},
            "locations": [_location(_sonar_path(i.get("component") or ""), sl, el, sc, ec)],
            "properties": {"scanner": "sonarqube", "sonarType": i.get("type"), "sonarKey": i.get("key")},
        })
    return _run("SonarQube", rules, results)


def from_sonar_hotspots(data: dict) -> dict:
    rules: dict = {}
    results = []
    for h in data.get("hotspots") or []:
        rid = h.get("ruleKey") or "sonarqube-hotspot"
        rules.setdefault(rid, {"properties": {"tags": ["security", "hotspot",
                                                        h.get("securityCategory") or ""]}})
        sl, el, sc, ec = _sonar_lines(h)
        results.append({
            "ruleId": rid,
            "level": HOTSPOT_LEVEL.get(h.get("vulnerabilityProbability") or "", "warning"),
            "message": {"text": h.get("message") or rid},
            "locations": [_location(_sonar_path(h.get("component") or ""), sl, el, sc, ec)],
            "properties": {"scanner": "sonarqube", "sonarType": "SECURITY_HOTSPOT", "sonarKey": h.get("key")},
        })
    return _run("SonarQube", rules, results)


def _tag_sarif_runs(log: dict) -> list:
    runs = []
    for run in log.get("runs") or []:
        name = ((run.get("tool") or {}).get("driver") or {}).get("name", "")
        if name.lower() == "gitleaks":
            # gitleaks' own SARIF carries the secret in the snippet: drop snippets and flag the region.
            for res in run.get("results") or []:
                res.setdefault("properties", {})["sensitiveRegion"] = True
                for loc in res.get("locations") or []:
                    reg = (loc.get("physicalLocation") or {}).get("region") or {}
                    reg.pop("snippet", None)
                res.get("message", {}).pop("markdown", None)
                if "message" in res:
                    res["message"]["text"] = f"Possible hardcoded secret ({res.get('ruleId', 'gitleaks')})."
        runs.append(run)
    return runs


def convert(path: str) -> list:
    """Return the SARIF runs for one input file, detecting its format."""
    with open(path, encoding="utf-8") as fh:
        try:
            data = json.load(fh)
        except json.JSONDecodeError as e:
            raise ValueError(f"{path}: not JSON ({e})") from e
    if isinstance(data, dict) and "runs" in data and ("version" in data or "$schema" in data):
        return _tag_sarif_runs(data)
    if isinstance(data, list) and (not data or "RuleID" in data[0]):
        return [from_gitleaks_json(data)]
    if isinstance(data, dict) and "issues" in data:
        return [from_sonar_issues(data)]
    if isinstance(data, dict) and "hotspots" in data:
        return [from_sonar_hotspots(data)]
    raise ValueError(f"{path}: unrecognised format (expected SARIF, gitleaks JSON or SonarQube JSON)")


def audit_dir_inputs(d: str) -> list:
    pats = ["gitleaks-*.json", "sonarqube-issues.json", "sonarqube-hotspots.json", "*.sarif"]
    out = []
    for p in pats:
        out += sorted(glob.glob(os.path.join(d, p)))
    return [p for p in out if not p.endswith("findings.sarif") and not p.endswith("triaged.sarif")]


def normalize(paths: list) -> dict:
    runs = []
    for p in paths:
        runs += convert(p)
    return {"$schema": SARIF_SCHEMA, "version": "2.1.0", "runs": runs}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--input", "-i", action="append", default=[], help="scanner output file (repeatable)")
    ap.add_argument("--audit-dir", help="read the plugin's audit output directory, e.g. .security-audit")
    ap.add_argument("--output", "-o", default="-", help="SARIF file to write (default stdout)")
    a = ap.parse_args(argv)
    paths = list(a.input)
    if a.audit_dir:
        paths += audit_dir_inputs(a.audit_dir)
    if not paths:
        ap.error("no inputs: pass --input or --audit-dir")
    log = normalize(paths)
    text = json.dumps(log, indent=2)
    if a.output == "-":
        print(text)
    else:
        with open(a.output, "w", encoding="utf-8") as fh:
            fh.write(text + "\n")
    n = sum(len(r.get("results") or []) for r in log["runs"])
    print(f"{n} findings from {len(paths)} file(s) in {len(log['runs'])} run(s)", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
