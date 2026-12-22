"""Offline tests for the SARIF normaliser, the AI triage plumbing and the eval scoring. Standard library only:
the model is replaced by a fake backend. Run: python3 -m unittest discover -s tests -p 'test_*.py'"""
import contextlib
import io
import json
import os
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "plugins", "secure-coding", "triage"))
sys.path.insert(0, os.path.join(ROOT, "evals", "semgrep-owasp-benchmark"))
import ai_triage  # noqa: E402
import eval as bench  # noqa: E402
import sarif_normalize as norm  # noqa: E402

# Built at run time so no realistic sample key is ever committed.
FAKE_KEY = "AKIA" + "Q" * 8 + "7" * 8


def write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)


def sg_result(rule, line, end, severity, message, cwe=None):
    return {"check_id": rule, "path": "app.py", "start": {"line": line, "col": 1}, "end": {"line": end, "col": 60},
            "extra": {"severity": severity, "message": message, "metadata": {"cwe": cwe} if cwe else {}}}


class NormalizeTests(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()

    def test_gitleaks_json_drops_secret_and_flags_region(self):
        p = os.path.join(self.d, "gitleaks-dir.json")
        write(p, json.dumps([{"RuleID": "aws-access-token", "Description": "AWS", "File": "app/cfg.py",
                              "StartLine": 3, "EndLine": 3, "StartColumn": 7, "EndColumn": 27,
                              "Secret": FAKE_KEY, "Match": "k = " + FAKE_KEY, "Fingerprint": "app/cfg.py:aws:3"}]))
        log = norm.normalize([p])
        text = json.dumps(log)
        self.assertNotIn(FAKE_KEY, text)
        res = log["runs"][0]["results"][0]
        self.assertTrue(res["properties"]["sensitiveRegion"])
        self.assertEqual(res["locations"][0]["physicalLocation"]["region"]["startLine"], 3)
        self.assertEqual(log["version"], "2.1.0")

    def test_gitleaks_sarif_snippet_removed(self):
        p = os.path.join(self.d, "gl.sarif")
        write(p, json.dumps({"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "gitleaks"}}, "results": [
            {"ruleId": "aws", "message": {"text": "found " + FAKE_KEY}, "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": "a.py"}, "region": {"startLine": 1, "snippet": {"text": FAKE_KEY}}}}]}]}]}))
        self.assertNotIn(FAKE_KEY, json.dumps(norm.normalize([p])))

    def test_sonar_issues_and_hotspots(self):
        i = os.path.join(self.d, "sonarqube-issues.json")
        h = os.path.join(self.d, "sonarqube-hotspots.json")
        write(i, json.dumps({"issues": [{"rule": "javasecurity:S3649", "severity": "CRITICAL", "type": "VULNERABILITY",
                                         "component": "proj:src/A.java", "line": 12, "message": "SQL injection",
                                         "textRange": {"startLine": 12, "endLine": 12, "startOffset": 4, "endOffset": 30}}]}))
        write(h, json.dumps({"hotspots": [{"ruleKey": "java:S2245", "vulnerabilityProbability": "MEDIUM",
                                           "component": "proj:src/B.java", "line": 5, "message": "PRNG"}]}))
        log = norm.normalize(norm.audit_dir_inputs(self.d))
        uris = [r["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] for r in log["runs"]]
        self.assertEqual(sorted(uris), ["src/A.java", "src/B.java"])
        levels = sorted(r["results"][0]["level"] for r in log["runs"])
        self.assertEqual(levels, ["error", "warning"])

    def semgrep(self, *results, **top):
        p = os.path.join(self.d, "semgrep.json")
        write(p, json.dumps({"version": "1.190.0", "results": list(results), "errors": [], "paths": {}, **top}))
        return p

    def test_semgrep_json_from_the_audit_is_triaged(self):
        self.semgrep(sg_result("a.b.shell-true", 2, 3, "ERROR", "shell=True", ["CWE-78: OS Command Injection"]),
                     sg_result("a.b.note", 5, 5, "INFO", "fyi"))
        log = norm.normalize(norm.audit_dir_inputs(self.d))
        found = list(ai_triage.iter_findings(log))
        self.assertEqual([(f.tool, f.rule_id, f.uri, f.start_line, f.end_line) for f in found],
                         [("Semgrep", "a.b.shell-true", "app.py", 2, 3), ("Semgrep", "a.b.note", "app.py", 5, 5)])
        self.assertIn("weakness: CWE-78: OS Command Injection", ai_triage.build_prompt(found[0], ""))
        self.assertEqual([r["level"] for r in log["runs"][0]["results"]], ["error", "note"])
        self.assertFalse(found[0].sensitive)

    def test_semgrep_secret_never_reaches_the_prompt(self):
        short = "hunter" + "2"
        for rid, cwe, secret in (("x.pw", "CWE-798: Use of Hard-coded Credentials", FAKE_KEY),
                                 ("generic.secrets.security.key", None, short)):
            with self.subTest(rid):
                write(os.path.join(self.d, "app.py"), f'password = "{secret}"\nprint("x")\nlogin({secret!r})\n')
                for end in (1, 2):  # one-line and multi-line spans
                    log = norm.normalize([self.semgrep(sg_result(rid, 1, end, "ERROR", "found " + secret, cwe))])
                    self.assertNotIn(secret, json.dumps(log))
                    f = next(ai_triage.iter_findings(log))
                    self.assertNotIn(secret, ai_triage.build_prompt(f, ai_triage.build_context(self.d, f)))

    def test_secret_is_masked_in_other_findings_of_the_file(self):
        write(os.path.join(self.d, "app.py"), f'run(x, shell=True)\nkey = "{FAKE_KEY}"\n')
        gl = os.path.join(self.d, "gitleaks-tree.json")
        write(gl, json.dumps([{"RuleID": "aws", "File": "/repo/.security-audit/snapshot/app.py", "StartLine": 2,
                               "EndLine": 2, "StartColumn": 8, "EndColumn": 8 + len(FAKE_KEY)}]))
        log = norm.normalize([gl, self.semgrep(sg_result("shell-true", 1, 1, "ERROR", "shell=True"))])
        fb = FakeBackend({"verdict": "uncertain", "confidence": "low", "rationale": "r"})
        ai_triage.triage(log, self.d, fb, "m", workers=1, progress=False)
        self.assertEqual(len(fb.prompts), 2)
        for prompt in fb.prompts:  # both prompts read the real file, and neither carries the key
            self.assertIn("run(x, shell=True)", prompt)
            self.assertNotIn(FAKE_KEY, prompt)

    def test_semgrep_sarif_export_is_not_counted_twice(self):
        self.semgrep(sg_result("r", 1, 1, "ERROR", "m"))
        write(os.path.join(self.d, "semgrep.sarif"), json.dumps({"version": "2.1.0", "runs": []}))
        write(os.path.join(self.d, "codeql.sarif"), json.dumps({"version": "2.1.0", "runs": []}))
        names = [os.path.basename(p) for p in norm.audit_dir_inputs(self.d)]
        self.assertEqual(names, ["semgrep.json", "codeql.sarif"])

    def test_semgrep_empty_or_failed_scan(self):
        self.assertEqual(norm.normalize([self.semgrep()])["runs"][0]["results"], [])
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            norm.normalize([self.semgrep(errors=[{"level": "error", "message": "bad config"}])])
        self.assertIn("may be incomplete", err.getvalue())

    def test_bandit_json_is_not_taken_for_semgrep(self):
        p = os.path.join(self.d, "bandit.json")
        for results in ([], [{"test_id": "B602", "filename": "app.py"}]):
            write(p, json.dumps({"errors": [], "metrics": {}, "results": results}))
            with self.assertRaises(ValueError):
                norm.normalize([p])

    def test_unknown_format_rejected(self):
        p = os.path.join(self.d, "x.json")
        write(p, json.dumps({"hello": 1}))
        with self.assertRaises(ValueError):
            norm.normalize([p])


class FakeBackend:
    def __init__(self, answer):
        self.answer, self.prompts = answer, []

    def __call__(self, prompt):
        self.prompts.append(prompt)
        return dict(self.answer)


def sarif_for(uri, line, rule="r1", sensitive=False, cols=None):
    reg = {"startLine": line}
    if cols:
        reg.update(startColumn=cols[0], endColumn=cols[1])
    res = {"ruleId": rule, "message": {"text": "msg"},
           "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}, "region": reg}}]}
    if sensitive:
        res["properties"] = {"sensitiveRegion": True}
    return {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "t", "rules": [
        {"id": rule, "properties": {"tags": ["CWE-89: SQLi"]}}]}}, "results": [res]}]}


class TriageTests(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()

    def test_secret_is_masked_before_sending(self):
        line = 'key = "' + FAKE_KEY + '"'
        write(os.path.join(self.d, "c.py"), "a = 1\n" + line + "\nprint('" + FAKE_KEY + "')\n")
        col = line.index(FAKE_KEY) + 1
        log = sarif_for("c.py", 2, sensitive=True, cols=(col, col + len(FAKE_KEY)))
        fb = FakeBackend({"verdict": "true_positive", "confidence": "high", "rationale": "real key"})
        ai_triage.triage(log, self.d, fb, "m", workers=1, progress=False)
        self.assertNotIn(FAKE_KEY, fb.prompts[0])
        self.assertIn("AKIA****", fb.prompts[0])

    def test_secret_masked_without_columns(self):
        write(os.path.join(self.d, "c.py"), 'key = "' + FAKE_KEY + '"\n')
        fb = FakeBackend({"verdict": "true_positive", "confidence": "high", "rationale": "x"})
        ai_triage.triage(sarif_for("c.py", 1, sensitive=True), self.d, fb, "m", workers=1, progress=False)
        self.assertNotIn(FAKE_KEY, fb.prompts[0])

    def test_prompt_marks_flagged_line_and_wraps_code(self):
        write(os.path.join(self.d, "a.java"), "class A {\n  run(sql);\n}\n")
        fb = FakeBackend({"verdict": "false_positive", "confidence": "high", "rationale": "constant"})
        ai_triage.triage(sarif_for("a.java", 2), self.d, fb, "m", workers=1, progress=False)
        p = fb.prompts[0]
        self.assertIn(">> 2 |   run(sql);", p)
        self.assertIn("<source_code_untrusted>", p)
        self.assertIn("CWE-89", p)

    def test_dismissal_is_under_review_suppression(self):
        write(os.path.join(self.d, "a.java"), "x\n")
        log = sarif_for("a.java", 1)
        v = {(0, 0): {"verdict": "false_positive", "confidence": "medium", "rationale": "dead branch"}}
        ai_triage.annotate(log, v, "m", "medium")
        res = log["runs"][0]["results"][0]
        self.assertEqual(res["suppressions"][0]["status"], "underReview")
        self.assertEqual(res["properties"]["aiTriage"]["verdict"], "false_positive")
        log2 = sarif_for("a.java", 1)
        ai_triage.annotate(log2, v, "m", "high")
        self.assertNotIn("suppressions", log2["runs"][0]["results"][0])

    def test_backend_error_keeps_finding(self):
        write(os.path.join(self.d, "a.java"), "x\n")

        def boom(_):
            raise RuntimeError("network down")
        v = ai_triage.triage(sarif_for("a.java", 1), self.d, boom, "m", workers=1, progress=False)
        self.assertEqual(v[(0, 0)]["verdict"], "uncertain")
        self.assertFalse(ai_triage.dismisses(v[(0, 0)], "low"))

    def test_cache_skips_second_call(self):
        write(os.path.join(self.d, "a.java"), "x\n")
        cache = os.path.join(self.d, "cache.jsonl")
        fb = FakeBackend({"verdict": "true_positive", "confidence": "low", "rationale": "x"})
        ai_triage.triage(sarif_for("a.java", 1), self.d, fb, "m", workers=1, cache_path=cache, progress=False)
        ai_triage.triage(sarif_for("a.java", 1), self.d, fb, "m", workers=1, cache_path=cache, progress=False)
        self.assertEqual(len(fb.prompts), 1)

    def test_invalid_model_output_rejected(self):
        with self.assertRaises(ValueError):
            ai_triage._validate({"verdict": "maybe", "confidence": "high", "rationale": ""})


class EvalTests(unittest.TestCase):
    def test_blinding_keeps_lines_and_hides_identity(self):
        src = ("/**\n * OWASP Benchmark v1.2\n */\npackage org.owasp.benchmark.testcode;\n"
               '@WebServlet(value = "/sqli-00/BenchmarkTest00008")\npublic class BenchmarkTest00008 {\n'
               '  String p = request.getHeader("BenchmarkTest00008");\n'
               "  org.owasp.benchmark.helpers.DatabaseHelper.run(p);\n}\n")
        out = bench.blind_source(src)
        self.assertEqual(out.count("\n"), src.count("\n"))
        self.assertNotIn("Benchmark", out)
        self.assertNotIn("benchmark", out)
        self.assertNotIn("sqli", out)
        self.assertIn("com.example.helpers.DatabaseHelper", out)

    def test_scoring(self):
        expected = {"T1": {"category": "sqli", "real": True, "cwe": 89},
                    "T2": {"category": "sqli", "real": False, "cwe": 89},
                    "T3": {"category": "sqli", "real": True, "cwe": 89},
                    "T4": {"category": "sqli", "real": False, "cwe": 89}}
        sample = ["T1", "T2", "T3", "T4"]
        verdicts = {"T1": {"verdict": "true_positive", "confidence": "high", "rationale": ""},
                    "T2": {"verdict": "false_positive", "confidence": "high", "rationale": ""},
                    "T3": {"verdict": "false_positive", "confidence": "low", "rationale": ""},
                    "T4": {"verdict": "uncertain", "confidence": "low", "rationale": ""}}
        m = bench.triage_metrics(sample, expected, verdicts, 0.9)
        med = m["thresholds"]["medium"]
        self.assertEqual(med["kept"], 3)                       # T1, T3 (low-confidence FP kept), T4 (uncertain)
        self.assertAlmostEqual(med["precision"]["value"], 2 / 3)
        self.assertEqual(med["triage_recall"]["value"], 1.0)
        self.assertEqual(med["false_positives_removed"]["value"], 0.5)
        low = m["thresholds"]["low"]
        self.assertEqual(low["real_findings_dismissed"], 1)    # T3 dismissed at the low threshold
        self.assertAlmostEqual(low["end_to_end_recall"], 0.45)

    def test_stratified_sample_is_proportional_and_stable(self):
        expected = {f"T{i}": {"category": "sqli" if i % 2 else "xss", "real": i % 3 == 0, "cwe": 89}
                    for i in range(100)}
        chosen = {t: (0, i) for i, t in enumerate(expected)}
        s1 = bench.stratified_sample(chosen, expected, 30, 1)
        self.assertEqual(len(s1), 30)
        self.assertEqual(s1, bench.stratified_sample(chosen, expected, 30, 1))

    def test_in_scope_matching(self):
        expected = {"BenchmarkTest00001": {"category": "sqli", "real": True, "cwe": 89}}
        log = {"runs": [{"tool": {"driver": {"rules": [
            {"id": "sqli", "properties": {"tags": ["CWE-89: x"]}},
            {"id": "xss", "properties": {"tags": ["CWE-79: x"]}}]}}, "results": [
            {"ruleId": "xss", "locations": [{"physicalLocation": {"artifactLocation": {"uri": "BenchmarkTest00001.java"}}}]},
            {"ruleId": "sqli", "locations": [{"physicalLocation": {"artifactLocation": {"uri": "BenchmarkTest00001.java"}}}]},
            {"ruleId": "sqli", "locations": [{"physicalLocation": {"artifactLocation": {"uri": "BenchmarkTest00001.java"}}}]}]}]}
        chosen, dropped = bench.in_scope_findings(log, expected)
        self.assertEqual(chosen, {"BenchmarkTest00001": (0, 1)})
        self.assertEqual(sum(dropped.values()), 2)


if __name__ == "__main__":
    unittest.main()
