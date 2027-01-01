---
name: security-audit
description: Runs the full developer-side security audit (secrets, third-party packages, code and infrastructure files), repairs what is safe to repair, and writes SECURITY_FINDINGS.md. Use before opening a pull request, after adding or upgrading dependencies, or when the user asks for a security scan, audit or report.
argument-hint: "[--history]"
allowed-tools: Read Grep Glob
---

# Security audit

Scan the whole repository with the organisation's security gate, work through what it finds, and leave the result in
`SECURITY_FINDINGS.md` at the repository root.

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
- `SECURITY_FINDINGS.md`: the result, the open findings with the most serious first, risks that a person accepted, notes, and what was checked;
- `.security-audit/sbom.cdx.json`, a CycloneDX software bill of materials, when Trivy is installed and dependency versions are locked;
- raw tool output in `.security-audit/` (git-ignored) for details.

Exit code 0 = PASS, 1 = FAIL (findings), 2 = BLOCKED (a required tool is unavailable).

**Semgrep** (free Community Edition) runs on every language by default (rules from `SEMGREP_RULES`, default
`p/owasp-top-ten,p/default`, metrics off). ERROR and WARNING results fail; INFO results are listed. If it is missing or cannot
download its rules, the audit is BLOCKED. A developer can turn it off with `SECURE_CODING_SEMGREP=off`; never set that
yourself. The report then shows Semgrep as `OFF`, and `NOT RUN` for languages that nothing scanned: repeat both in chat.

**Optional SonarQube step.** When a SonarQube server answers at `SONAR_HOST_URL` (default `http://localhost:9000`) and
`SONAR_TOKEN` is set, the script also runs `sonar-scanner`, lists bugs, vulnerabilities and security hotspots, and counts
a failed quality gate as FAIL. Otherwise the report notes that SonarQube was skipped; that is not a failure. Do not start
the server, create tokens or install `sonar-scanner` yourself; tell the user how (see the README) if they ask for it.

## 2. If BLOCKED

Tell the user which tool is unavailable and why (from the report's notes). Do not try to install it with sudo, brew,
winget, apt or `curl | sh`. Project-local fixes that use the project's own toolchain are fine when the user agrees, for example
`uv pip install pip-audit bandit ruff` into the existing `.venv`, or adding `eslint` and `eslint-plugin-security` as
devDependencies with the config from the repository templates. Otherwise stop and report.

## 3. If FAIL: choose a route for every finding

Read the report, and the scanner's own output in `.security-audit/` where a row is not clear. Then take one of the three routes in the
secure coding standards ("When a scanner reports something", loaded at session start):

- **Repair** what a rescan can prove. A package moves to a patch or minor release, in the manifest and the lockfile. Code changes
  follow the rule for that weakness, and the feature still works afterwards.
- **Ask** the developer when the finding looks wrong, when only a major release fixes it, or when the repair changes sign-in, permissions,
  encryption or what other systems can reach. Bring the evidence: the path from caller to flagged line, or what would break.
- **Hand over** when nobody here can close it: no fixed release exists, or a credential was exposed and its owner must revoke it.

A passing gate is not the goal by itself, so do not silence a finding to get one. When the developer has agreed that a finding is not a risk, silence
that one rule on that one line (`# nosec B…`, `# noqa: S…`, `eslint-disable-next-line security/…`, `# nosemgrep: …`) and add the
`security-exception:` note from the standards. People, not Claude, change `.gitleaksignore`, `.gitleaks.toml`, `.semgrepignore`,
`.trivyignore` and `.security-exceptions.tsv`.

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
the work: repair the `true_positive` findings first (step 3), write the triage rationale for each `false_positive` in its
**Next step** cell for a reviewer to accept, then run the audit again (step 4) to confirm.

`uncertain` findings are for a person to decide. The verdict depends on code or settings the triage was not shown, and
`ai-triage.md` lists them under **Needs human review** with what is needed. Never treat one as a false positive, dismiss
it or leave it out. Open what it names, tell the user what you found, and put
`Needs human review: <what is needed, and what you found>` in **Next step**. A safe, local fix is still fine. If many are uncertain because of
helper code in the same repository, offer to run the triage again with `--with-helpers`, and say that it sends those
source files to Claude too; add the flag only when the user agrees.

## 4. Run it again and complete the report

Run the script once more after the repairs, so that the report shows the code as it is now. Then edit only the **Next step** cells of
the findings that you asked about or handed over. Each one says who acts and what they do, for example:
`Hand over: no fixed release. <owner> asks the maintainer, ticket <id>. Keep out of UAT and production until then.`

Leave everything else as the script wrote it. The next run reads the **First seen** dates from this file. The days behind **Fix by** are
the agency's to set (`SECURE_CODING_FIX_DAYS`); if the notes say that defaults were used, tell the user.

## 5. Tell the user

Start with the result: PASS, FAIL or BLOCKED. Then, leaving out what does not apply:

1. findings marked `OVERDUE`;
2. what still blocks a commit;
3. what waits for a person: questions for the developer, and handed-over findings with their owner;
4. `uncertain` triage findings in a list of their own, each with what it needs;
5. what you repaired;
6. files that no scanner checked. Say this even when the result is PASS.

This audit covers only the developer's side. SonarQube, Trivy in CodeBuild, Dependabot, GitHub secret
scanning and VA/DAST still run in the pipeline.
