# Semgrep + AI triage on the OWASP Benchmark (Java v1.2)

Semgrep 1.190.0 with semgrep-rules `bcee624f7732` (Java rules), Benchmark `86d670ff5ef6`. Run 2026-12-21.

## Semgrep alone

1800 in-scope findings (one per test case, rule CWE matches the test's category); 1415 real vulnerabilities in the Benchmark.

- **Precision:** 69.3% (67–71)
- **Recall:** 88.2% (86–90)

Findings left out of scope: 458 second finding on the same test case, 307 CWE does not match the test's category.

| Category | Tests | Flagged | Precision | Recall | False positive rate |
|---|---|---|---|---|---|
| cmdi | 251 | 226 | 51.8% (45–58) | 92.9% (87–96) | 87.2% (80–92) |
| crypto | 246 | 130 | 100.0% (97–100) | 100.0% (97–100) | 0.0% (0–3) |
| hash | 236 | 89 | 100.0% (96–100) | 69.0% (61–76) | 0.0% (0–3) |
| ldapi | 59 | 54 | 48.1% (35–61) | 96.3% (82–99) | 87.5% (72–95) |
| pathtraver | 268 | 226 | 53.1% (47–59) | 90.2% (84–94) | 78.5% (71–85) |
| securecookie | 67 | 36 | 100.0% (90–100) | 100.0% (90–100) | 0.0% (0–11) |
| sqli | 504 | 423 | 59.8% (55–64) | 93.0% (89–95) | 73.3% (67–79) |
| trustbound | 126 | 61 | 70.5% (58–80) | 51.8% (41–62) | 41.9% (28–57) |
| weakrand | 493 | 218 | 100.0% (98–100) | 100.0% (98–100) | 0.0% (0–1) |
| xpathi | 35 | 27 | 51.9% (34–69) | 93.3% (70–99) | 65.0% (43–82) |
| xss | 455 | 310 | 65.2% (60–70) | 82.1% (77–86) | 51.7% (45–58) |

Brackets are 95% Wilson confidence intervals.
