#!/usr/bin/env python3
# /// script
# requires-python = ">=3.9"
# ///
"""Normalise scanner output into one SARIF 2.1.0 log, so one AI triage step can handle any scanner.

Inputs (any mix, repeat --input):
  * Semgrep JSON (the plugin's default, .security-audit/semgrep.json).
  * SARIF from any tool (semgrep --sarif, gitleaks --report-format sarif, ...): runs are copied as they are.
  * gitleaks JSON (the plugin's default, .security-audit/gitleaks-*.json).
  * SonarQube /api/issues/search and /api/hotspots/search JSON (.security-audit/sonarqube-*.json).

--audit-dir DIR picks up every file the plugin's audit leaves in DIR (default .security-audit) plus any *.sarif there. A semgrep.sarif is
skipped when the audit's own semgrep.json is present, so the same finding is not triaged (and paid for) twice.

Secrets are never copied: findings from gitleaks, and from Semgrep rules for hardcoded credentials, keep only the
rule and location (plus gitleaks' fingerprint), and are marked `properties.sensitiveRegion = true` so the triage step masks the flagged span before anything leaves the machine.
Standard library only.
"""
from __future__ import annotations

import argparse
import glob
import json
import os
import re
import sys

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SONAR_LEVEL = {"BLOCKER": "error", "CRITICAL": "error", "MAJOR": "warning", "MINOR": "note", "INFO": "note"}
HOTSPOT_LEVEL = {"HIGH": "error", "MEDIUM": "warning", "LOW": "note"}
SEMGREP_LEVEL = {"CRITICAL": "error", "ERROR": "error", "HIGH": "error", "WARNING": "warning", "MEDIUM": "warning"}
# Semgrep rules that match a credential: by CWE (hardcoded password, key or credentials) or by rule id.
SECRET_CWE = re.compile(r"CWE-(259|321|798)\b", re.I)
SECRET_RULE = re.compile(r"(^|\.)secrets?\.|hard-?_?coded.*(secret|passw|credential|token|key)", re.I)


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
    loc = {"physicalLocation": {"artifactLocation": {"uri": _slashes(uri)}}}
    if region:
        loc["physicalLocation"]["region"] = region
    return loc


def _run(tool: str, rules: dict, results: list, version: str | None = None) -> dict:
    driver = {"name": tool, "rules": [{"id": rid, **meta} for rid, meta in sorted(rules.items())]}
    if version:
        driver["version"] = version
    return {"tool": {"driver": driver}, "results": results}


def _slashes(path: str) -> str:
    """Windows scanners print folder\\file; SARIF, and the secret masking in ai_triage.py, use folder/file."""
    return path.replace("\\", "/") if os.name == "nt" else path


def _gitleaks_path(path: str) -> str:
    # The full audit scans a temporary copy that is gone by now: point at the real file instead.
    return _slashes(path).split("/.security-audit/snapshot/", 1)[-1]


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
            "locations": [_location(_gitleaks_path(f.get("File") or ""), f.get("StartLine"), f.get("EndLine"),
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


def _as_list(v) -> list:
    return v if isinstance(v, list) else [v] if v else []


def is_semgrep_json(data) -> bool:
    if not isinstance(data, dict) or not isinstance(data.get("results"), list):
        return False
    # Bandit's JSON also has "results" and "errors", so look for what only Semgrep writes.
    return "check_id" in data["results"][0] if data["results"] else "paths" in data


def from_semgrep_json(data: dict) -> dict:
    """Semgrep leaves findings with a nosemgrep comment out of its JSON, so they are not triaged again."""
    rules: dict = {}
    results = []
    for r in data["results"]:
        rid = r.get("check_id") or "semgrep"
        extra = r.get("extra") or {}
        meta = extra.get("metadata") or {}
        cwes = [str(c) for c in _as_list(meta.get("cwe"))]
        tags = cwes + [f"OWASP-{o}" for o in _as_list(meta.get("owasp"))] + _as_list(meta.get("category"))
        rules.setdefault(rid, {"properties": {"tags": tags}})
        props = {"scanner": "semgrep"}
        message = extra.get("message") or rid
        if SECRET_RULE.search(rid) or any(SECRET_CWE.search(c) for c in cwes):
            # Semgrep writes matched code into the message, which here can be the secret itself.
            props["sensitiveRegion"] = True
            message = f"Possible hardcoded secret ({rid})."
        start, end = r.get("start") or {}, r.get("end") or {}
        results.append({
            "ruleId": rid,
            "level": SEMGREP_LEVEL.get(extra.get("severity") or "", "note"),
            "message": {"text": message},
            "locations": [_location(r.get("path") or "", start.get("line"), end.get("line"),
                                    start.get("col"), end.get("col"))],
            "properties": props,
        })
    return _run("Semgrep", rules, results, data.get("version"))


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
    if is_semgrep_json(data):
        failed = [e for e in data.get("errors") or [] if isinstance(e, dict) and e.get("level") == "error"]
        if failed:
            print(f"warning: {path}: Semgrep reported {len(failed)} error(s), so its findings may be incomplete",
                  file=sys.stderr)
        return [from_semgrep_json(data)]
    if isinstance(data, dict) and "issues" in data:
        return [from_sonar_issues(data)]
    if isinstance(data, dict) and "hotspots" in data:
        return [from_sonar_hotspots(data)]
    raise ValueError(f"{path}: unrecognised format (expected SARIF, or gitleaks, Semgrep or SonarQube JSON)")


def audit_dir_inputs(d: str) -> list:
    pats = ["gitleaks-*.json", "semgrep.json", "sonarqube-issues.json", "sonarqube-hotspots.json", "*.sarif"]
    out = []
    for p in pats:
        out += sorted(glob.glob(os.path.join(d, p)))
    skip = {"findings.sarif", "triaged.sarif"}  # this tool's and ai_triage.py's own output
    names = {os.path.basename(p) for p in out}
    if {"semgrep.json", "semgrep.sarif"} <= names:
        skip.add("semgrep.sarif")
        print("note: semgrep.sarif skipped; using the audit's own semgrep.json", file=sys.stderr)
    return [p for p in out if os.path.basename(p) not in skip]


def normalize(paths: list) -> dict:
    runs = []
    for p in paths:
        runs += convert(p)
    return {"$schema": SARIF_SCHEMA, "version": "2.1.0", "runs": runs}


def main(argv=None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if os.name == "nt" and hasattr(stream, "reconfigure"):  # Windows pipes default to a legacy code page
            stream.reconfigure(encoding="utf-8", errors="replace")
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
