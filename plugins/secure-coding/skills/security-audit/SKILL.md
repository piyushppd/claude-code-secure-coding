---
name: security-audit
description: Runs the full developer-side security audit (gitleaks secret scan, dependency audit, SAST, Terraform checks), fixes what is safe to fix, and writes SECURITY_AUDIT_REPORT.md. Use before opening a pull request, after adding or upgrading dependencies, or when the user asks for a security scan, audit or report.
argument-hint: "[--history]"
allowed-tools: Bash("${CLAUDE_PLUGIN_ROOT}/scripts/security-audit.sh" *) Bash("${CLAUDE_PLUGIN_ROOT}/scripts/security-audit.sh") Read Grep Glob
---

# Security audit

Run the security gate over the whole repository, act on the results, and leave a concise
`SECURITY_AUDIT_REPORT.md` at the repository root.

## 1. Run the audit

```bash
"${CLAUDE_PLUGIN_ROOT}/scripts/security-audit.sh" --scope full $ARGUMENTS
```

Pass `--history` (as the argument) to also scan the full git history for secrets; do this once per repository and
whenever a secret is suspected to have been committed.

The script never installs anything. On macOS the scanners come from the developer's own install (for example Homebrew), not from Claude. It detects Python, Node.js and Java (Maven and Gradle) projects, including each
sub-project of a monorepo, and writes:
- `SECURITY_AUDIT_REPORT.md` (Summary, Tools Run, Findings, Final Status);
- raw tool output in `.security-audit/` (git-ignored) for details.

Exit code 0 = PASS, 1 = FAIL (findings), 2 = BLOCKED (a required tool is unavailable).

## 2. If BLOCKED

Tell the user which tool is unavailable and why (from the report's notes). Do not try to install it with sudo, brew,
apt or `curl | sh`. Project-local fixes that use the project's own toolchain are fine when the user agrees, for example
`uv pip install pip-audit bandit ruff` into the existing `.venv`, or adding `eslint` and `eslint-plugin-security` as
devDependencies with the config from the platform templates. Otherwise stop and report.

## 3. If FAIL: triage every finding

Read the report and the raw files in `.security-audit/`. For each finding decide **fix** or **document only** using
the policy in section 2 of the `secure-coding-standards` skill:

- **Fix** when the change is low-risk, local, deterministic and verifiable: patch or minor dependency upgrades in the
  manifest and lockfile, replacing a hardcoded secret with an environment variable (and adding the name to
  `.env.example`), or a code fix for a SAST finding that follows the secure coding standards.
- **Document only** when there is no patched version, the dependency is transitive, the fix is a major-version jump
  without proven compatibility, it may be a false positive, it needs an architectural decision, a secret needs
  rotation downstream, or it needs the PVR or compliance workflow.

Never suppress a finding to make the gate pass. Inline suppressions (`# nosec B…`, `# noqa: S…`, `eslint-disable-next-line security/…`)
are only for confirmed false positives and need a `[SECURITY-TRADEOFF]` comment. Do not edit `.gitleaksignore`,
`.gitleaks.toml` or `.security-exceptions.tsv`; a human reviewer approves exceptions.

## 4. Re-run and finalise the report

After fixing, run the script again so the report reflects the final state. Then edit `SECURITY_AUDIT_REPORT.md`
only to complete the **Recommended Fix** column of document-only findings with the decision and next action, for example:
`Document only: no patched version. Raise PVR with vendor; track in <ticket>. Do not ship to UAT/Prod until resolved.`
Keep the report's sections exactly as generated (Summary, Tools Run, Findings, Final Status). Keep it concise: no long
prose and no copy of the chat.

## 5. Report back in chat

- If the overall result is PASS, state **PASS** explicitly.
- Otherwise list, in a short table: what you fixed, what is documented and needs a human (rotation, PVR, architecture
  decision, exception approval), and what still blocks the commit.
- If a semantic issue needs deeper analysis (complex input-to-sink data flows), suggest running Semgrep where it is
  installed: `semgrep scan --config p/owasp-top-ten --error .` This is optional and not part of the gate.

Remember that this audit is the developer-side layer only. SonarQube, Trivy in CodeBuild, Dependabot, GitHub secret
scanning and VA/DAST still run in the pipeline.
