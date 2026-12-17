# Claude Code secure-coding setup

A secure-coding setup for Claude Code. It makes Claude Code write code to a common
secure coding standard and **checks the result automatically** before code can be committed.

It is the **developer-side layer** of the secure SDLC. It catches issues earlier and more cheaply, but it does not
replace SonarQube, Trivy in AWS CodeBuild, Dependabot, GitHub secret scanning, VA scans or Qualys DAST.

| Layer | Where | Controls |
|---|---|---|
| 1. Developer (this package) | Claude Code on the developer's machine or dev container | Secure coding rules, secret scan, SCA, SAST, command guardrails, commit gate |
| 2. Repository | GitHub | Secret scanning + push protection, Dependabot alerts and fix PRs, CODEOWNERS, branch protection |
| 3. Build | AWS CodeBuild | SonarQube, Trivy (dependencies, images, Terraform), quality gates |
| 4. Environment | Dev → UAT → Prod | VA scanning, Qualys DAST, approval gates |

## Install as a Claude Code plugin (macOS)

The repository is also a plugin marketplace with one plugin, `secure-coding`. The plugin is published for **macOS only**
for now: on any other OS its hooks do nothing and Claude Code shows a notice at session start.

1. Install the tools the gate runs. The plugin never installs anything itself:
   ```bash
   brew install jq gitleaks              # required: without them commits are blocked
   brew install uv && uv tool install pip-audit && uv tool install bandit && uv tool install ruff   # Python projects
   ```
   Node projects need npm (or pnpm / Yarn) and ESLint 9+ with `eslint-plugin-security` as devDependencies
   (`templates/eslint.config.mjs`). Java projects need Maven or Gradle with the snippets in `templates/`.
2. In Claude Code (2.1.295 or later):
   ```
   /plugin marketplace add piyushppd/claude-code-secure-coding
   /plugin install secure-coding@secure-coding-tools
   ```
   From a terminal: `claude plugin marketplace add piyushppd/claude-code-secure-coding`, then
   `claude plugin install secure-coding@secure-coding-tools`.
3. Start a new session and run `/hooks` to see the plugin's hooks, then `/secure-coding:security-audit` on a sample repository.

| Plugin part | What it does |
|---|---|
| `SessionStart` hook | Adds a summary of the standards to Claude's context and warns if `jq`, `git` or `gitleaks` is missing |
| `PreToolUse` hook on Bash | Command guard and `git commit` gate (same script as the managed setup) |
| `PreToolUse` hook on file tools | Stands in for the managed deny rules, which a plugin cannot ship: no reading `.env` files, keys, Terraform state or credentials; no editing the exceptions register, gitleaks config, Claude Code settings or installed plugins |
| `Stop` hook | Scans what Claude changed when it finishes a task |
| `secure-coding-standards` skill | The full standards (sections 2 to 7 are identical to `managed/CLAUDE.md`; a test checks this) |
| `security-audit` skill | `/secure-coding:security-audit`: full audit, triage, `SECURITY_AUDIT_REPORT.md` |

**Plugin or managed settings?** A plugin is installed and can be turned off by the developer, and the guards stop Claude
from turning it off but not the developer. For enforcement across a team, use the managed setup below, or force the
plugin on from managed settings with `enabledPlugins` and limit marketplaces with `strictKnownMarketplaces`.

## What is in the package (managed setup)

| File | Deployed to (Linux / WSL) | Purpose |
|---|---|---|
| `managed/CLAUDE.md` | `/etc/claude-code/CLAUDE.md` | Secure coding standards: OWASP/CWE phases, crypto defaults, security context block, fix-vs-document policy, uv rule, AI/LLM patterns |
| `managed/managed-settings.json` | `/etc/claude-code/managed-settings.json` | Enforced policy: deny rules (secrets files, sudo, deploys, scanner bypass), bypass mode disabled, the two hooks |
| `managed/skills/security-audit/SKILL.md` | `/etc/claude-code/.claude/skills/security-audit/SKILL.md` | `/security-audit` skill: full audit, triage, `SECURITY_AUDIT_REPORT.md` |
| `plugins/secure-coding/scripts/security-audit.sh` | `/opt/claude-secure-coding/bin/` | The scanner: detects Python / Node / Java (Maven, Gradle) per sub-project, runs the tools, writes the report |
| `plugins/secure-coding/scripts/hook-stop.sh` | `/opt/claude-secure-coding/bin/` | Stop hook: scans what Claude changed when it finishes a task |
| `plugins/secure-coding/scripts/hook-pretooluse-bash.sh` | `/opt/claude-secure-coding/bin/` | Command guard and `git commit` gate |
| `templates/` | per repository or dev image | `Dockerfile.dev-tools`, `eslint.config.mjs`, Maven/Gradle plugin snippets, `gitleaks.toml`, `security-exceptions.tsv`, `pre-commit-config.yaml`, `env.example` |

On macOS use `/Library/Application Support/ClaudeCode/` instead of `/etc/claude-code/`; on Windows use
`C:\Program Files\ClaudeCode\`. On Windows, install Git for Windows and `jq`, and put the scripts in
`C:\Program Files\Git\opt\claude-secure-coding\bin`, which Git Bash sees as `/opt/claude-secure-coding/bin`, so the hook
paths stay the same. Paths are from the Claude Code docs (settings, memory, skills, hooks), checked 16 Dec 2026.

## How it behaves

1. **While coding**, Claude follows the managed `CLAUDE.md` (guidance, always loaded, cannot be excluded).
2. **When Claude finishes a task**, the Stop hook scans uncommitted changes only: gitleaks; pip-audit / npm audit
   only if a dependency file changed; Bandit + Ruff `S` rules or ESLint security rules on changed files. Java
   build-based tools are skipped here for speed. Findings send Claude back to fix them (once); if they remain, the
   user sees a warning.
3. **Before `git commit`**, the PreToolUse hook runs the full gate on all uncommitted changes, including
   OWASP Dependency-Check and SpotBugs + FindSecBugs for Java. Findings, or a required tool that cannot run, **deny the
   commit**. The same hook blocks `curl | sh`, `sudo`, `--no-verify`, force push, `terraform apply/destroy`, CDK /
   CloudFormation / kubectl / helm deploys, package publishing, scanners run with `--exit-zero` or `|| true`, and shell
   edits to the reports, exceptions register or scanner config.
4. **`/security-audit`** runs everything over the whole repository (add `--history` for git history), fixes what is
   safe to fix, documents the rest, and writes `SECURITY_AUDIT_REPORT.md` (Summary, Tools Run, Findings, Final Status).

Raw tool output goes to `.security-audit/` (git-ignored automatically). Exit codes: 0 PASS, 1 FAIL, 2 BLOCKED.

**Exceptions.** Dependency and Terraform findings with no safe fix can be accepted in `.security-exceptions.tsv`
(advisory id, expiry date, PVR/ticket, reason). Every advisory in a finding must be listed, and an entry stops working
on its expiry date. Secrets use `.gitleaks.toml` / `.gitleaksignore`; SAST uses inline suppressions with a
`[SECURITY-TRADEOFF]` note. Claude is denied write access to the register and gitleaks files, so a human approves each
exception; protect them with CODEOWNERS.

## Deploy

1. **Build the dev image** with the tools pre-installed (`templates/Dockerfile.dev-tools`): `jq`, `git`, `gitleaks`,
   `uv` + `pip-audit`, `bandit`, `ruff`; Node/npm; JDK + Maven/Gradle; optionally `trivy` and `semgrep`. Scan the image with Trivy.
2. **Place the managed files** (table above) with root ownership and no write access for developers. Use MDM, the
   dev-container image or your config-management tool. Keep `managed-settings.json` strict JSON (no comments).
3. **Per repository:** add ESLint 9+ with `eslint-plugin-security` (`templates/eslint.config.mjs`), the Maven or
   Gradle plugin snippet, `.gitleaks.toml`, `.security-exceptions.tsv` and `.env.example`; commit lockfiles; add
   CODEOWNERS for those files and `SECURITY_AUDIT_REPORT.md`.
4. **Java:** request an NVD API key and expose it as `NVD_API_KEY` (from the secrets manager, never in the pom).
   Dependency-Check downloads the NVD database (slow on first run); point developers at a shared data directory or
   mirror, and allow `services.nvd.nist.gov` and the CISA KEV feed through the proxy. If that is impractical, use
   `trivy fs` for Java SCA on the desktop and keep Dependency-Check in CodeBuild.
5. **Humans' commits:** install `templates/pre-commit-config.yaml` (gitleaks + the same gate) and enable GitHub
   secret-scanning push protection, so commits made outside Claude Code get the same checks.
6. **Verify:** run `/status` in Claude Code (expect `Enterprise managed settings (file)`), run `/hooks` to see both hooks,
   then run `/security-audit` on a sample repository.

**Minimum version:** the commit gate sets `onFailure: "block"`, which needs Claude Code 2.1.295 or later. Without it, a hook
that times out or is missing lets the command run. Set `requiredMinimumVersion` in the managed settings if you can.

**Optional hardening:** `allowManagedHooksOnly: true` (ignore project and user hooks) and
`allowManagedPermissionRulesOnly: true` (ignore project and user allow rules). Both are stricter but can break
existing team setups, so pilot them first. File-based managed settings do not reach Claude Code cloud sessions;
use server-managed settings from the claude.ai admin console for those (scripts still need the dev image).

## Design choices

| Choice | Why |
|---|---|
| Complements penetration testing, SAST/DAST platforms and security review; does not replace them | Developer-side scanning cannot give the assurance those provide |
| Rules in managed `CLAUDE.md`; enforcement in hooks and deny rules | Instructions can be ignored; hooks and permissions cannot |
| Changed files scanned at task end; full gate at commit; full audit on demand | Same coverage at the points that matter, without slowing every turn |
| No auto-install: tools pre-installed in the dev image; a missing tool means BLOCKED (fails closed) | Agents must not escalate privileges or pull unvetted binaries |
| Findings go to `SECURITY_AUDIT_REPORT.md` and chat | Works with Claude Code alone; no extra tooling needed |
| Plugin versions checked on 16 Dec 2026: Dependency-Check 13.1.0, SpotBugs Maven 4.10.5.0, FindSecBugs 1.14.0, SpotBugs Gradle 6.5.15 | Re-check before use; pinned versions go stale |
| ESLint flat config | `--ext` and `.eslintrc` were removed in ESLint 9 |
| ISO dates; PDPA and NRIC/FIN handling | Singapore context |
| AI/LLM and Terraform patterns; exceptions register with expiry | Common in AWS + Terraform delivery; AI features need OWASP LLM controls |

## Framework alignment (our mapping)

- **NIST SSDF (SP 800-218 / 800-218A):** PW.4 (reuse well-secured components), PW.5 (secure coding practices),
  PW.7/PW.8 (review and test code), PS.1 (protect code), RV.1 (identify vulnerabilities).
- **NIST SP 800-53:** SA-11 (developer testing), SA-15 (development standards), SI-10 (input validation), IA-5 (authenticators), SC-13 (cryptography).
- **CSA Guidelines and Companion Guide on Securing AI Systems / Agentic AI addendum:** secure development and supply
  chain in the development stage; least-privilege tools and human approval for consequential agent actions.

## Tested

In a Linux container on 16 Dec 2026 with gitleaks 8.30.0, pip-audit 2.10.1, Bandit 1.9.4, Ruff 0.16.9, ESLint 10 +
eslint-plugin-security 4.2.1, Maven with SpotBugs 4.10.5.0 + FindSecBugs 1.14.0: sample Python, Node and Java
projects with planted secrets, vulnerable dependencies and injection flaws were detected and reported; the command guard
and commit gate were exercised with simulated hook input.

On macOS (Apple silicon, stock bash 3.2) on 16 Dec 2026: secret scan, Python, and npm 11, pnpm 12, Yarn 1.22 and Yarn 4
sample projects and workspaces with a planted vulnerable transitive dependency and an `eval` flaw were detected.
`tests/run-tests.sh` covers the gate and hooks offline, and `.github/workflows/test.yml` runs it on Linux, macOS and Windows.

Maven and Gradle projects with planted command and SQL injection were detected too. `.github/workflows/dependency-check.yml`
runs Dependency-Check end to end with the `NVD_API_KEY` repository secret. Without an API key, a first NVD download did not
finish within an hour, so always set the key and download the database before relying on the commit gate.

The plugin (17 Dec 2026, Claude Code 2.1.351): `claude plugin validate --strict` passes for the plugin and the
marketplace, it installs from the marketplace into a clean profile, and `tests/run-tests.sh` covers its hooks with
`uname` stubbed as macOS and as Linux. CI runs the validator on every pull request.

Not tested yet: the plugin in a live Claude Code session on a Mac, and Claude Code itself running on Windows. Pilot it on one team's
repositories before rolling it out.
