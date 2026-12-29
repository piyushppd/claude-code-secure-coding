# Eval: does AI triage make Semgrep findings more precise, and what does it cost in recall?

Static analysis finds real bugs but buries them in false positives. The plugin's AI triage step
(`plugins/secure-coding/triage/ai_triage.py`) asks Claude to mark each finding true positive, false positive or
uncertain. This eval measures that step against ground truth instead of trusting it.

## Data

[OWASP Benchmark for Java v1.2](https://github.com/OWASP-Benchmark/BenchmarkJava): 2,740 servlet test cases in 11
weakness categories, each labelled as a real vulnerability or not (1,415 real, 1,325 deliberately safe). The safe cases
are built to fool pattern matchers: a tainted value replaced by a constant, a branch that can never run, a collection
operation that picks the safe element. That is exactly where a triage step should help.

Semgrep OSS runs with the community Java rules from `semgrep/semgrep-rules`, cloned at a pinned commit (no registry
download, `--metrics=off`).

## Method

1. **Match findings to labels.** A finding counts when its rule's CWE matches the test case's category (the OWASP
   scorecard rule; Semgrep's CWE-326 for DES is counted as the Benchmark's CWE-327). One finding per test case.
   Findings on other weaknesses are left out, because the Benchmark does not label them.
2. **Semgrep baseline.** Precision over all in-scope findings; recall over all 1,415 real vulnerabilities.
3. **Sample.** AI triage runs on a stratified random sample (by category and label, proportional, fixed seed), so the
   sample's precision estimates the full population's.
4. **Blind the code.** The licence header is blanked, class, package, URL and header names are replaced, and the file
   gets a hashed name, so the model cannot recognise the test case and recall its public answer. Line numbers stay
   the same.
5. **Triage.** The model sees the rule, its message and the numbered file, with flagged lines marked. It returns a
   verdict, a confidence (low, medium, high), a short rationale and, when uncertain, what it would need to see, through
   a JSON schema. Only the flagged file is sent (`--with-helpers` is not used: the Benchmark's helper comments say which
   methods are safe, which would give the answer away).
6. **Score.** A finding is dismissed only when the model says false positive at or above a confidence threshold;
   uncertain findings are kept. For each threshold: precision of kept findings, **triage recall** (share of real
   findings kept), share of false positives removed, real findings wrongly dismissed, and end-to-end recall
   (Semgrep recall × triage recall). All with 95% Wilson intervals.
7. **Count uncertain on its own.** It is neither a right nor a wrong verdict but work for a person, so the report gives
   the number of uncertain findings, how many of them were real, and the accuracy of the verdicts the model did commit
   to. A better prompt keeps decided accuracy high without sending everything to a person; read the two together.

Triage recall is the number to watch: a triage step that throws away real vulnerabilities to look precise is worse than
no triage.

## Results

### Semgrep alone (full Benchmark, 21 Dec 2026)

Semgrep 1.190.0, semgrep-rules `bcee624f`, Benchmark `86d670ff`. 1,800 in-scope findings.

| | Value (95% CI) |
|---|---|
| Precision | **69.3%** (67–71) |
| Recall | **88.2%** (86–90) |

The false positives are all in the data-flow categories: command injection 51.8% precision, LDAP 48.1%, XPath 51.9%,
path traversal 53.1%, SQL injection 59.8%, XSS 65.2%, trust boundary 70.5%. Weak crypto, weak hashing, weak random and
insecure cookies are 100% precise. Full table: [results/results.md](results/results.md).

### Semgrep + AI triage (300-finding sample, 29 Dec 2026)

Claude Opus 5.5, medium effort, `claude-cli` backend, stratified sample of 300 in-scope findings (208 real, 92 false),
seed 20261221, blinded code, prompt v2 (plugin v1.5.0). 0 errors; about 5 minutes with 8 workers.

| | Semgrep alone (sample) | After AI triage |
|---|---|---|
| Precision | 69.3% (64–74) | **98.1%** (95–99) |
| Real findings kept (triage recall) | 208 of 208 | **208 of 208** (100%, CI 98–100) |
| False positives removed | – | **88 of 92** (95.7%, CI 89–98) |
| End-to-end recall | 88.2% | 88.2% (estimated) |

| Counted separately | Findings | Right |
|---|---|---|
| Decided (true or false positive) | 276 | **276** (100%, CI 99–100) |
| Uncertain, for human review | **24** (8.0%, CI 5–12) | not scored: 20 real, 4 false |

| Ground truth \ verdict | true_positive | false_positive | uncertain |
|---|---|---|---|
| Real (208) | 188 | 0 | 20 |
| False (92) | 0 | 88 | 4 |

No decided verdict was wrong. The 24 uncertain findings are kept for a person. Most of them (20) are real, so uncertain does
not mean noise. Each names what it needs, and all of them depend on a helper class the model could
not see (`ThingFactory`, `SeparateClassRequest`), which is the one-file-context limit below. Every false-positive verdict
was high confidence, so all three dismissal thresholds give the same result. Every verdict and rationale:
[results/verdicts.jsonl](results/verdicts.jsonl).

**Compared with prompt v1** (21 Dec 2026, same 300 findings, model and settings). Since plugin v1.5.0 the prompt (v2) must
answer uncertain and name what is missing whenever the verdict depends on unseen code. The reason: in a live run on
`BenchmarkTest00051.java`, v1 marked line 60 real with high confidence, although the value comes from
`SeparateClassRequest.getTheValue()`, a helper it could not see that returns a fixed value.

| | Prompt v1 | Prompt v2 |
|---|---|---|
| Precision after triage | 98.1% | 98.1% |
| Real findings kept | 208 of 208 | 208 of 208 |
| False positives removed | 88 of 92 | 88 of 92 |
| Uncertain, for human review | 20 (6.7%) | **24** (8.0%) |

The only change is four real findings that moved from true positive to uncertain. v1 was right about them, but by assuming
what an unseen helper does.

**Read with care:** in 1 rationale (4 with prompt v1) the model said the code matches the OWASP Benchmark despite the
blinding, so recognition of the public test suite may have helped elsewhere without being
stated. Expect lower numbers on real repositories. Triage only filters what Semgrep reports, so it cannot raise recall.

## Reproduce

```bash
evals/semgrep-owasp-benchmark/run.sh                                  # Semgrep baseline, free, about 2 minutes
TRIAGE=claude-cli evals/semgrep-owasp-benchmark/run.sh                # + AI triage on 300 findings, Claude Code sign-in
TRIAGE=api SAMPLE=300 evals/semgrep-owasp-benchmark/run.sh            # + AI triage through the Anthropic API
```

Needs `git` and `uv`; the `claude-cli` backend also needs Claude Code signed in. Options: `SAMPLE` (default 300),
`MODEL` (default `claude-opus-5-5`), `EFFORT` (default `medium`), `WORKERS` (default 4). Verdicts are cached in
`results/cache.jsonl`, so an interrupted run resumes. 300 findings with Claude Opus 5.5 at medium effort is roughly
600k input and 600k output tokens (estimate; check `results/` and your usage after a first run with `SAMPLE=20`).

## Limits

- **One file of context.** Some Benchmark cases call helper classes whose behaviour decides the answer; the model only
  sees the test file and should say uncertain there. Real code needs more context than one file, so these numbers are
  a lower bound for a triage step that can read callees, and an upper bound for code with deeper call chains.
- **Synthetic code.** Benchmark cases are short, single-servlet and Java-only. They measure reasoning about data flow,
  not repository-scale triage.
- **Contamination.** The Benchmark is public. Blinding removes the names a model could look up, but cannot rule out
  that the code patterns themselves were seen in training; 1 of 300 rationales says so explicitly (4 with prompt v1).
- **Triage, not fixing.** This measures whether the verdicts are right, not whether Claude's fixes for the real findings
  are correct. A fix eval (patch, rescan, run tests) is the next step.
- **gitleaks and SonarQube** are not measured yet: there is no public labelled set for them. The same scorer can take
  any SARIF plus a labels file once we have labelled samples.

## Licences

The Benchmark (GPL-2.0) and semgrep-rules (Semgrep Rules License v1.0) are downloaded at run time and never committed.
Blinded copies and the sample SARIF are git-ignored.
