---
name: security-audit
description: Runs the full developer-side security audit (gitleaks secret scan, dependency audit, SAST, IaC checks), fixes what is safe to fix, and writes SECURITY_AUDIT_REPORT.md. Use before opening a pull request, after adding or upgrading dependencies, or when the user asks for a security scan, audit or report.
argument-hint: "[--history]"
allowed-tools: Read Grep Glob
---

# Security audit

Run the organisation's security gate over the whole repository, act on the results, and leave a concise
`SECURITY_AUDIT_REPORT.md` at the repository root.

**On Windows**, run this skill's commands with the Bash tool (Git Bash), not PowerShell. If `python3` is missing or opens the
Microsoft Store, use `python` instead.

## 1. Run the audit

```bash
"${CLAUDE_SKILL_DIR}/../../bin/security-audit.sh" --scope full $ARGUMENTS
```

Pass `--history` (as the argument) to also scan the full git history for secrets; do this once per repository and
whenever a secret is suspected to have been committed.

The script never installs anything. It detects Python, Node.js and Java (Maven and Gradle) projects, including each
sub-project of a monorepo. Trivy checks IaC (Terraform, Dockerfiles, Kubernetes/Helm, CloudFormation) and the
dependency lockfiles of other ecosystems (Go, Rust, .NET, Ruby, PHP, Dart, Swift, Elixir). It writes:
- `SECURITY_AUDIT_REPORT.md` (Summary, Tools Run, Findings, Final Status);
- `.security-audit/sbom.cdx.json`, a CycloneDX software bill of materials, when Trivy is installed and dependency versions are locked;
- raw tool output in `.security-audit/` (git-ignored) for details.

Exit code 0 = PASS, 1 = FAIL (findings), 2 = BLOCKED (a required tool is unavailable).

**Semgrep** (free Community Edition) runs on every language by default (rules from `SEMGREP_RULES`, default
`p/owasp-top-ten,p/default`, metrics off). ERROR and WARNING results fail; INFO results are listed. If it is missing or cannot
download its rules, the audit is BLOCKED. A developer can turn it off with `SECURE_CODING_SEMGREP=off`; never set that
yourself. The report then shows `Semgrep | OFF`, and `NOT RUN` for languages that nothing scanned: repeat both in chat.

**Optional SonarQube step.** When a SonarQube server answers at `SONAR_HOST_URL` (default `http://localhost:9000`) and
`SONAR_TOKEN` is set, the script also runs `sonar-scanner`, lists bugs, vulnerabilities and security hotspots, and counts
a failed quality gate as FAIL. Otherwise the report notes that SonarQube was skipped; that is not a failure. Do not start
the server, create tokens or install `sonar-scanner` yourself; tell the user how (see the README) if they ask for it.

## 2. If BLOCKED

Tell the user which tool is unavailable and why (from the report's notes). Do not try to install it with sudo, brew,
winget, apt or `curl | sh`. Project-local fixes that use the project's own toolchain are fine when the user agrees, for example
`uv pip install pip-audit bandit ruff` into the existing `.venv`, or adding `eslint` and `eslint-plugin-security` as
devDependencies with the config from the repository templates. Otherwise stop and report.

## 3. If FAIL: triage every finding

Read the report and the raw files in `.security-audit/`. For each finding decide **fix** or **document only** using
the policy in the secure coding standards (section 2, loaded at session start):

- **Fix** when the change is low-risk, local, deterministic and verifiable: patch or minor dependency upgrades in the
  manifest and lockfile, replacing a hardcoded secret with an environment variable (and adding the name to
  `.env.example`), or a code fix for a SAST finding that follows the secure coding standards.
- **Document only** when there is no patched version, the dependency is transitive, the fix is a major-version jump
  without proven compatibility, it may be a false positive, it needs an architectural decision, a secret needs
  rotation downstream, or it needs the PVR or compliance workflow.

Never suppress a finding to make the gate pass. Inline suppressions (`# nosec B…`, `# noqa: S…`, `eslint-disable-next-line security/…`, `# nosemgrep: …`)
are only for confirmed false positives and need a `[SECURITY-TRADEOFF]` comment. Add a `nosemgrep` only after the
developer agrees. Do not edit `.gitleaksignore`,
`.gitleaks.toml`, `.semgrepignore`, `.trivyignore` or `.security-exceptions.tsv`; a human reviewer approves exceptions.

### Optional: AI triage of the findings

Only when the user asks for AI triage (it sends code to Claude and costs tokens). First merge every scanner's output
into one SARIF file, then triage it:

```bash
python3 "${CLAUDE_SKILL_DIR}/../../triage/sarif_normalize.py" --audit-dir .security-audit -o .security-audit/findings.sarif
python3 "${CLAUDE_SKILL_DIR}/../../triage/ai_triage.py" .security-audit/findings.sarif --backend claude-cli \
  -o .security-audit/triaged.sarif --summary .security-audit/ai-triage.md --cache .security-audit/ai-triage-cache.jsonl
```

This covers the audit's gitleaks, Semgrep and SonarQube findings; do not run Semgrep again for it. SARIF files from
other tools are picked up when they are in `.security-audit/`.

When an Anthropic API key is set instead of a Claude Code sign-in, use `--backend api`. That backend needs a Python
that has the `anthropic` package: if it is missing, tell the user and do not install it yourself. Treat the triage as advice: an AI "false positive" is a suppression `underReview`,
never a reason to skip a fix or to edit the exceptions files, and it does not change PASS or FAIL. Use it to order
the work: fix the `true_positive` findings first (step 3), document each `false_positive` with the
triage rationale in the **Recommended Fix** column for a reviewer to accept, then re-run the audit (step 4) to confirm.

`uncertain` findings are for a person to decide. The verdict depends on code or settings the triage was not shown, and
`ai-triage.md` lists them under **Needs human review** with what is needed. Never treat one as a false positive, dismiss
it or leave it out. Open what it names, tell the user what you found, and put
`Needs human review: <what is needed, and what you found>` in **Recommended Fix**. A safe, local fix is still fine. If many are uncertain because of
helper code in the same repository, offer to run the triage again with `--with-helpers`, and say that it sends those
source files to Claude too; add the flag only when the user agrees.

## 4. Re-run and finalise the report

After fixing, run the script again so the report reflects the final state. Then edit `SECURITY_AUDIT_REPORT.md`
only to complete the **Recommended Fix** column of document-only findings with the decision and next action, for example:
`Document only: no patched version. Raise PVR with vendor; track in <ticket>. Do not ship to UAT/Prod until resolved.`
Do not change the **Found** and **Fix by** columns: the next run reads the Found dates from this report. The days per severity are the agency's
to set (`SECURE_CODING_FIX_DAYS`); if the notes say that defaults were used, tell the user.
Keep the report's sections exactly as generated (Summary, Tools Run, Findings, Final Status). Keep it concise: no long
prose and no copy of the chat.

## 5. Report back in chat

- If the overall result is PASS, state **PASS** explicitly.
- List `uncertain` triage findings on their own, with what each one needs; do not fold them into the other groups.
- Otherwise list, in a short table: what you fixed, what is documented and needs a human (rotation, PVR, architecture
  decision, exception approval), and what still blocks the commit.
- List every finding marked `OVERDUE` first.
- If the report says that no scanner checked some files, say so, even when the result is PASS.

Remember that this audit is the developer-side layer only. SonarQube, Trivy in CodeBuild, Dependabot, GitHub secret
scanning and VA/DAST still run in the pipeline.
