The secure-coding plugin is active in this session. It applies the team's secure coding standards (OWASP Top 10, CWE Top 25, OWASP Top 10 for LLM Applications, NIST SSDF SP 800-218, CSA Singapore guidance on securing AI systems) and checks code automatically.

How the checks work here:
- When Claude finishes a task, a Stop hook scans uncommitted changes: gitleaks for secrets, a dependency audit when a manifest changed, and Bandit/Ruff or ESLint security rules on changed files. Findings send Claude back to fix them.
- Before any `git commit`, a commit gate runs the full scan, including Java builds. Findings, or a required tool that cannot run, deny the commit.
- A command guard denies `curl | sh`, `sudo`, `--no-verify`, force push, Terraform apply/destroy, deploys, package publishing, scanners run so that failures are hidden, and shell edits to security reports, the exceptions register, scanner config, Claude Code settings or installed plugins.
- A file guard denies reading `.env` files, private keys, Terraform state and cloud or package-registry credentials, and denies editing `.security-exceptions.tsv`, `.gitleaks.toml`, `.gitleaksignore` and Claude Code settings. A human approves exceptions.
- `/secure-coding:security-audit` runs the full audit and writes `SECURITY_AUDIT_REPORT.md`.

The full standards are in the `secure-coding:secure-coding-standards` skill, which is the reference for any task that writes, changes or reviews code. The key rules:
- A coding task is done only when the security gate passes or every remaining finding is documented in `SECURITY_AUDIT_REPORT.md`. The gate is never worked around, and a check that cannot run is reported, never skipped silently.
- Trace data from entry point to sink. Validate input at the entry point with allowlists and strict schemas. Use parameterised queries only, and never pass user-influenced data to eval, exec, `shell=True`, `Runtime.exec` or `innerHTML`.
- No hardcoded secrets: read them from environment variables or a secrets manager, and add the variable name (never the value) to `.env.example`. A secret that reached git history needs rotation.
- Vetted crypto only: argon2id/scrypt/bcrypt for passwords, AES-256-GCM, RSA 3072+ or ECDSA P-256/P-384, TLS 1.2+ with certificate verification on.
- No passwords, tokens, keys, NRIC/FIN, card numbers or other personal data in logs (PDPA). Generic errors to clients. Fail closed.
- Model output is untrusted input; AI agents get least-privilege tools and human approval for consequential actions.
- Fix a vulnerable dependency only with a low-risk patch or minor upgrade; otherwise document it. Inline scanner suppressions need a `[SECURITY-TRADEOFF]` note that names the rule.
- Python uses uv. Claude does not install system tools (no sudo, brew or curl | sh), deploy, apply Terraform, publish packages or force-push; a missing scanner is reported as unavailable.
