#!/usr/bin/env python3
# /// script
# requires-python = ">=3.9"
# dependencies = ["anthropic>=0.80"]
# ///
"""Score Semgrep, and Semgrep + AI triage, against the OWASP Benchmark for Java (v1.2, 2,740 labelled test cases).

  python3 eval.py --benchmark BenchmarkJava --sarif semgrep.sarif --out results            # baseline only, free
  uv run eval.py  --benchmark BenchmarkJava --sarif semgrep.sarif --out results \
                  --triage claude-cli --sample 300                                          # + AI triage

Method (see README.md in this folder):
  * A Semgrep finding is in scope when its rule's CWE matches the test case's category (OWASP scorecard rule).
    One finding per test case. Its label is the Benchmark's `real vulnerability` column.
  * Semgrep baseline: precision over all in-scope findings, recall over all real vulnerabilities in the Benchmark.
  * AI triage runs on a stratified random sample of in-scope findings. The code is blinded first: licence header
    blanked, class, package and URL names replaced, file renamed to a hash, so the model cannot look up the answer.
  * Triage keeps a finding unless it says false_positive at or above a confidence threshold. Reported per threshold:
    precision of kept findings, retention of real findings (triage recall), share of false positives removed, and
    end-to-end recall (Semgrep recall x retention). 95% Wilson intervals.
  * "uncertain" is counted on its own, not as right or wrong: how many findings went to a person, how many of those were
    real, and how often the verdicts the model did commit to were right.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import math
import os
import random
import re
import sys
from collections import Counter, defaultdict

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "plugins", "secure-coding", "triage"))
import ai_triage  # noqa: E402

TESTCODE = os.path.join("src", "main", "java", "org", "owasp", "benchmark", "testcode")
CATEGORY_CWE = {"pathtraver": 22, "cmdi": 78, "xss": 79, "sqli": 89, "ldapi": 90, "crypto": 327, "hash": 328,
                "weakrand": 330, "trustbound": 501, "securecookie": 614, "xpathi": 643}
CWE_ALIASES = {326: 327}  # Semgrep tags DES/3DES as CWE-326; the Benchmark files them under weak crypto (327)
TEST_RE = re.compile(r"(BenchmarkTest\d{5})")


# --------------------------------------------------------------------------- data

def load_expected(benchmark: str) -> dict:
    path = os.path.join(benchmark, "expectedresults-1.2.csv")
    out = {}
    with open(path, encoding="utf-8") as fh:
        for row in csv.reader(fh):
            if not row or row[0].startswith("#"):
                continue
            out[row[0].strip()] = {"category": row[1].strip(), "real": row[2].strip() == "true", "cwe": int(row[3])}
    return out


def rule_cwes(run: dict) -> dict:
    out = {}
    for r in run["tool"]["driver"].get("rules") or []:
        cwes = set()
        for t in (r.get("properties") or {}).get("tags") or []:
            m = re.match(r"CWE-(\d+)", str(t))
            if m:
                c = int(m.group(1))
                cwes.add(CWE_ALIASES.get(c, c))
        out[r["id"]] = cwes
    return out


def in_scope_findings(log: dict, expected: dict):
    """Return ({test: (run, index)}, Counter of why other findings were dropped)."""
    chosen, dropped = {}, Counter()
    for ri, run in enumerate(log["runs"]):
        cwes = rule_cwes(run)
        for i, res in enumerate(run.get("results") or []):
            uri = res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
            m = TEST_RE.search(uri)
            if not m or m.group(1) not in expected:
                dropped["not a test case file"] += 1
                continue
            t = m.group(1)
            if expected[t]["cwe"] not in cwes.get(res.get("ruleId"), set()):
                dropped["CWE does not match the test's category"] += 1
                continue
            if t in chosen:
                dropped["second finding on the same test case"] += 1
                continue
            chosen[t] = (ri, i)
    return chosen, dropped


# --------------------------------------------------------------------------- metrics

def wilson(k: int, n: int, z: float = 1.96):
    if n == 0:
        return (float("nan"), float("nan"))
    p = k / n
    d = 1 + z * z / n
    c = p + z * z / (2 * n)
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return (max(0.0, (c - h) / d), min(1.0, (c + h) / d))


def ratio(k: int, n: int) -> dict:
    lo, hi = wilson(k, n)
    return {"value": (k / n) if n else None, "k": k, "n": n, "ci95": [lo, hi] if n else None}


def baseline(expected: dict, chosen: dict) -> dict:
    real_total = sum(1 for e in expected.values() if e["real"])
    tp = sum(1 for t in chosen if expected[t]["real"])
    per = {}
    for cat in sorted(CATEGORY_CWE):
        tests = [t for t, e in expected.items() if e["category"] == cat]
        real = [t for t in tests if expected[t]["real"]]
        flagged = [t for t in tests if t in chosen]
        ftp = [t for t in flagged if expected[t]["real"]]
        fake = [t for t in tests if not expected[t]["real"]]
        per[cat] = {"tests": len(tests), "flagged": len(flagged), "precision": ratio(len(ftp), len(flagged)),
                    "recall": ratio(len(ftp), len(real)),
                    "false_positive_rate": ratio(len(flagged) - len(ftp), len(fake))}
    return {"in_scope_findings": len(chosen), "true_positives": tp, "real_vulnerabilities": real_total,
            "precision": ratio(tp, len(chosen)), "recall": ratio(tp, real_total), "per_category": per}


def stratified_sample(chosen: dict, expected: dict, n: int, seed: int) -> list:
    """Proportional stratified sample by (category, label), so sample precision estimates population precision."""
    strata = defaultdict(list)
    for t in sorted(chosen):
        strata[(expected[t]["category"], expected[t]["real"])].append(t)
    total = len(chosen)
    if n >= total:
        return sorted(chosen)
    rng = random.Random(seed)
    alloc = {k: n * len(v) / total for k, v in strata.items()}
    take = {k: int(a) for k, a in alloc.items()}
    for k in sorted(alloc, key=lambda k: alloc[k] - take[k], reverse=True)[: n - sum(take.values())]:
        take[k] += 1
    out = []
    for k, v in sorted(strata.items()):
        out += rng.sample(v, take[k])
    return sorted(out)


def triage_metrics(sample: list, expected: dict, verdicts: dict, semgrep_recall: float) -> dict:
    real = [t for t in sample if expected[t]["real"]]
    fake = [t for t in sample if not expected[t]["real"]]
    out = {"sample": len(sample), "sample_real": len(real), "sample_false": len(fake),
           "semgrep_precision_in_sample": ratio(len(real), len(sample)),
           "verdicts": dict(Counter(verdicts[t]["verdict"] for t in sample)),
           "errors": sum(1 for t in sample if verdicts[t].get("error")), "thresholds": {}}
    for thr in ai_triage.CONFIDENCE:
        kept = [t for t in sample if not ai_triage.dismisses(verdicts[t], thr)]
        kept_real = [t for t in kept if expected[t]["real"]]
        removed_fake = [t for t in fake if t not in kept]
        retention = ratio(len(kept_real), len(real))
        out["thresholds"][thr] = {
            "kept": len(kept),
            "precision": ratio(len(kept_real), len(kept)),
            "triage_recall": retention,
            "false_positives_removed": ratio(len(removed_fake), len(fake)),
            "real_findings_dismissed": len(real) - len(kept_real),
            "end_to_end_recall": (semgrep_recall * retention["value"]) if retention["value"] is not None else None,
        }
    # Uncertain on its own: it is neither a right nor a wrong verdict, it is work for a person.
    unsure = [t for t in sample if verdicts[t]["verdict"] == "uncertain"]
    said = {v: [t for t in sample if verdicts[t]["verdict"] == v] for v in ("true_positive", "false_positive")}
    right_tp = sum(1 for t in said["true_positive"] if expected[t]["real"])
    right_fp = sum(1 for t in said["false_positive"] if not expected[t]["real"])
    out["uncertain"] = {"share_of_sample": ratio(len(unsure), len(sample)),
                        "real": sum(1 for t in unsure if expected[t]["real"]),
                        "false": sum(1 for t in unsure if not expected[t]["real"]),
                        "names_what_it_needs": ratio(sum(1 for t in unsure if verdicts[t].get("needs")), len(unsure))}
    out["decided"] = {"count": len(sample) - len(unsure),
                      "accuracy": ratio(right_tp + right_fp, len(sample) - len(unsure)),
                      "true_positive_verdicts_right": ratio(right_tp, len(said["true_positive"])),
                      "false_positive_verdicts_right": ratio(right_fp, len(said["false_positive"]))}
    return out


# --------------------------------------------------------------------------- blinding

def blind_source(text: str) -> str:
    """Remove what identifies a Benchmark test case, keeping line numbers unchanged."""
    lines = text.split("\n")
    for i, ln in enumerate(lines):
        if ln.startswith("package "):
            break
        lines[i] = ""
    text = "\n".join(lines)
    text = re.sub(r'@WebServlet\(value\s*=\s*"[^"]*"\)', '@WebServlet(value = "/handler")', text)
    text = text.replace("org.owasp.benchmark.testcode", "com.example.web")
    text = text.replace("org.owasp.benchmark.helpers", "com.example.helpers")
    text = text.replace("org.owasp.benchmark", "com.example")
    text = TEST_RE.sub("RequestHandler", text)
    text = re.sub(r"(?i)benchmark", "app", text)
    return text


def blind_case_id(test: str, salt: str) -> str:
    return "case-" + hashlib.sha256((salt + test).encode()).hexdigest()[:10]


def build_blinded(log: dict, chosen: dict, sample: list, benchmark: str, work: str, salt: str):
    """Write blinded sources to work/blind and a SARIF of the sampled findings pointing at them."""
    bdir = os.path.join(work, "blind")
    os.makedirs(bdir, exist_ok=True)
    runs = {}
    keymap = {}
    for t in sample:
        ri, i = chosen[t]
        run = log["runs"][ri]
        if ri not in runs:
            runs[ri] = {"tool": {"driver": {"name": "Semgrep OSS", "rules": run["tool"]["driver"].get("rules", [])}},
                        "results": []}
        res = json.loads(json.dumps(run["results"][i]))
        cid = blind_case_id(t, salt)
        with open(os.path.join(benchmark, TESTCODE, t + ".java"), encoding="utf-8") as fh:
            src = blind_source(fh.read())
        with open(os.path.join(bdir, cid + ".java"), "w", encoding="utf-8") as fh:
            fh.write(src)
        loc = res["locations"][0]["physicalLocation"]
        loc["artifactLocation"]["uri"] = cid + ".java"
        loc.get("region", {}).pop("snippet", None)
        res["message"]["text"] = TEST_RE.sub("RequestHandler", res["message"]["text"])
        res.pop("fingerprints", None)
        runs[ri]["results"].append(res)
        keymap[t] = (ri, len(runs[ri]["results"]) - 1)
    order = sorted(runs)
    blog = {"version": "2.1.0", "runs": [runs[r] for r in order]}
    keymap = {t: (order.index(ri), idx) for t, (ri, idx) in keymap.items()}
    return blog, bdir, keymap


# --------------------------------------------------------------------------- report

def pct(r):
    if not r or r.get("value") is None:
        return "n/a"
    lo, hi = r["ci95"]
    return f"{100 * r['value']:.1f}% ({100 * lo:.0f}–{100 * hi:.0f})"


def report_md(meta: dict, base: dict, dropped: Counter, tri: dict | None) -> str:
    L = ["# Semgrep + AI triage on the OWASP Benchmark (Java v1.2)", "",
         f"Semgrep {meta.get('semgrep_version', '?')} with semgrep-rules `{meta.get('rules_commit', '?')[:12]}` "
         f"(Java rules), Benchmark `{meta.get('benchmark_commit', '?')[:12]}`. Run {meta['date']}.", "",
         "## Semgrep alone", "",
         f"{base['in_scope_findings']} in-scope findings (one per test case, rule CWE matches the test's category); "
         f"{base['real_vulnerabilities']} real vulnerabilities in the Benchmark.", "",
         f"- **Precision:** {pct(base['precision'])}",
         f"- **Recall:** {pct(base['recall'])}", "",
         "Findings left out of scope: " + ", ".join(f"{v} {k}" for k, v in dropped.most_common()) + ".", "",
         "| Category | Tests | Flagged | Precision | Recall | False positive rate |", "|---|---|---|---|---|---|"]
    for cat, c in base["per_category"].items():
        L.append(f"| {cat} | {c['tests']} | {c['flagged']} | {pct(c['precision'])} | {pct(c['recall'])} | "
                 f"{pct(c['false_positive_rate'])} |")
    if tri:
        dec, unc = tri["decided"], tri["uncertain"]
        L += ["", "## Semgrep + AI triage", "",
              f"Model `{meta['model']}` (effort {meta['effort']}, backend {meta['backend']}, prompt "
              f"{meta.get('prompt_version', 'v1')}), stratified sample of "
              f"{tri['sample']} in-scope findings ({tri['sample_real']} real, {tri['sample_false']} false), seed "
              f"{meta['seed']}, blinded code. Verdicts: "
              + ", ".join(f"{v} {k}" for k, v in sorted(tri["verdicts"].items()))
              + (f"; {tri['errors']} errors kept as uncertain" if tri["errors"] else "") + ".", "",
              f"Semgrep precision on this sample: {pct(tri['semgrep_precision_in_sample'])}.", "",
              "Uncertain findings are counted on their own, as work for a person:", "",
              "| | Findings | Right |", "|---|---|---|",
              f"| Decided: true_positive | {dec['true_positive_verdicts_right']['n']} | "
              f"{pct(dec['true_positive_verdicts_right'])} |",
              f"| Decided: false_positive | {dec['false_positive_verdicts_right']['n']} | "
              f"{pct(dec['false_positive_verdicts_right'])} |",
              f"| **All decided** | {dec['count']} | {pct(dec['accuracy'])} |",
              f"| **Uncertain, for human review** | {unc['share_of_sample']['k']} "
              f"({100 * unc['share_of_sample']['value']:.1f}% of the sample) | not scored: {unc['real']} real, "
              f"{unc['false']} false |", "",
              "A finding is dismissed only when the model says false_positive at or above the threshold. Uncertain "
              "findings are always kept, so they count in the precision below.", "",
              "| Dismiss at confidence ≥ | Precision after triage | Triage recall (real kept) | False positives removed | Real findings dismissed | End-to-end recall |",
              "|---|---|---|---|---|---|"]
        for thr, m in tri["thresholds"].items():
            e2e = "n/a" if m["end_to_end_recall"] is None else f"{100 * m['end_to_end_recall']:.1f}%"
            L.append(f"| {thr} | {pct(m['precision'])} | {pct(m['triage_recall'])} | {pct(m['false_positives_removed'])} | "
                     f"{m['real_findings_dismissed']} | {e2e} |")
    L += ["", "Brackets are 95% Wilson confidence intervals."]
    return "\n".join(L) + "\n"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--benchmark", required=True, help="checkout of OWASP-Benchmark/BenchmarkJava")
    ap.add_argument("--sarif", required=True, help="semgrep --sarif output over the Benchmark test code")
    ap.add_argument("--out", default="results", help="output folder")
    ap.add_argument("--meta", help="JSON with semgrep_version, rules_commit, benchmark_commit, date")
    ap.add_argument("--triage", choices=["api", "claude-cli"], help="also run AI triage with this backend")
    ap.add_argument("--model", default=ai_triage.DEFAULT_MODEL)
    ap.add_argument("--effort", default="medium", choices=["low", "medium", "high", "xhigh", "max"])
    ap.add_argument("--sample", type=int, default=300)
    ap.add_argument("--seed", type=int, default=20261221)
    ap.add_argument("--workers", type=int, default=4)
    a = ap.parse_args(argv)

    os.makedirs(a.out, exist_ok=True)
    meta = {}
    if a.meta:
        with open(a.meta, encoding="utf-8") as fh:
            meta = json.load(fh)
    meta.setdefault("date", "unknown")
    meta.update({"model": a.model, "effort": a.effort, "backend": a.triage, "seed": a.seed,
                 "prompt_version": ai_triage.PROMPT_VERSION})
    expected = load_expected(a.benchmark)
    with open(a.sarif, encoding="utf-8") as fh:
        log = json.load(fh)
    chosen, dropped = in_scope_findings(log, expected)
    base = baseline(expected, chosen)
    tri = None
    if a.triage:
        sample = stratified_sample(chosen, expected, a.sample, a.seed)
        blog, bdir, keymap = build_blinded(log, chosen, sample, a.benchmark, a.out, salt=str(a.seed))
        with open(os.path.join(a.out, "sample.sarif"), "w", encoding="utf-8") as fh:
            json.dump(blog, fh, indent=1)
        backend = ai_triage.make_backend(a.triage, a.model, a.effort)
        v = ai_triage.triage(blog, bdir, backend, a.model, a.workers, os.path.join(a.out, "cache.jsonl"))
        verdicts = {t: v[keymap[t]] for t in sample}
        tri = triage_metrics(sample, expected, verdicts, base["recall"]["value"])
        with open(os.path.join(a.out, "verdicts.jsonl"), "w", encoding="utf-8") as fh:
            for t in sample:
                fh.write(json.dumps({"test": t, "case": blind_case_id(t, str(a.seed)), **expected[t],
                                     **verdicts[t]}) + "\n")
    result = {"meta": meta, "semgrep": base, "dropped": dict(dropped), "triage": tri}
    with open(os.path.join(a.out, "results.json"), "w", encoding="utf-8") as fh:
        json.dump(result, fh, indent=2)
    md = report_md(meta, base, dropped, tri)
    with open(os.path.join(a.out, "results.md"), "w", encoding="utf-8") as fh:
        fh.write(md)
    print(md)
    return 0


if __name__ == "__main__":
    sys.exit(main())
