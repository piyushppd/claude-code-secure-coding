# Secure coding for Claude Code

This plugin makes Claude Code follow secure coding standards, scans the code that Claude writes, and blocks Claude's commits
while the scan reports problems. It runs scripts on your computer. This page lists what they run, send, store and block.

Built for Claude Code on macOS and Windows (with Git for Windows). It complements pipeline scanning, penetration testing and
security review, and does not replace them.
[Full documentation](https://github.com/piyushppd/claude-code-secure-coding#readme) ·
[Report a problem](https://github.com/piyushppd/claude-code-secure-coding/issues)

## What it runs, and when

| When | What happens |
|---|---|
| A session starts | Adds the plugin's secure coding standards to Claude's context. Checks that `jq`, `git`, `gitleaks` and `semgrep` are installed. |
| Before a shell command | Refuses risky commands, such as `sudo`, a download piped into a shell, a force push, `terraform apply`, cloud deploys and package publishing. |
| Before Claude reads or edits a file | Refuses `.env` files, private keys, Terraform state and stored cloud, SSH and registry credentials. Refuses edits to scanner settings, accepted risks, Claude Code settings and installed plugins. |
| Before `git commit` by Claude | Scans the uncommitted changes. Findings, or a required tool that is missing, block the commit. |
| Claude finishes a task | Scans the uncommitted changes. Claude is asked to fix what is found, for up to three rounds. |
| Every tool call | Adds a line to a local audit log (below). |

It also adds two skills that you start yourself or that Claude uses when they fit your request:
`/secure-coding:security-audit` scans and fixes the whole repository, and `/secure-coding:security-architecture` writes a
security architecture document.

**The plugin installs nothing.** It uses the scanners that are already on your computer: gitleaks and Semgrep always, and
pip-audit, Bandit, Ruff, npm, pnpm or Yarn audit, ESLint, Trivy, OWASP Dependency-Check, SpotBugs and SonarQube when the project
needs them. ESLint, Maven and Gradle load the project's own configuration, and a Java commit scan runs the project's build,
so use the plugin on code that you trust enough to build.

## What leaves your computer

The plugin has no server and no telemetry of its own. The tools that it starts make these connections:

| Sent or downloaded | Where | When |
|---|---|---|
| The rule and the flagged source file (up to 300 lines, otherwise the part around the finding), with detected secrets masked | Claude, through a separate `claude -p` call on your own sign-in, which uses your plan or credits | Semgrep has 1 to 12 findings after a task, or you ask for triage in an audit |
| Semgrep rules are downloaded. Your code is not uploaded, and metrics are off | semgrep.dev | Each Semgrep scan |
| Names and versions of your dependencies | The Python and npm package services (PyPI, your npm registry) | A dependency file changed, or a full audit |
| Vulnerability data and checks are downloaded | Trivy's sources (mirror.gcr.io, ghcr.io), and the NVD for Java, with your NVD key if you have set one | Projects that use those scanners |
| The repository's name | GitHub, through the `gh` tool | The architecture skill checks whether the repository is public |
| Source code and scan results, with your SonarQube token | Only the SonarQube server that you set up, by default on your own computer | Full audit, if that server is running and `SONAR_TOKEN` is set |

## What it stores

- **Audit log:** one line per tool call in `~/.secure-coding/audit`, readable only by you and kept for 90 days. It holds commands, file
  paths, web addresses and search queries, blocked actions, your user name and the computer name. It does not hold your
  prompts, Claude's answers, command output or file contents. Secrets are masked by pattern matching, which can miss some.
- **Scan results:** `.security-audit/` in the repository, which git ignores. The full audit also writes `SECURITY_AUDIT_REPORT.md`.
- **Architecture skill:** documents and a diagram in `docs/`. They describe weaknesses, so keep them in a private repository.

Uninstalling the plugin leaves these files. Delete them yourself if you no longer need them.

## Turn parts off

Set these environment variables, for example under `env` in your Claude Code settings:

| Setting | Effect |
|---|---|
| `SECURE_CODING_AUDIT=off` | No audit log. `SECURE_CODING_AUDIT_DAYS` changes how long it is kept. |
| `SECURE_CODING_SEMGREP=off` | No Semgrep scan, and nothing is downloaded from semgrep.dev. |
| `SECURE_CODING_TRIAGE=off` | No automatic Claude call to triage findings. |
| `SECURE_CODING_FIX_ROUNDS=0` | Findings after a task are only reported. Claude is not asked to fix them. |

To turn everything off, disable the plugin in `/plugin`. The plugin blocks Claude from doing that through the shell, so that the
decision stays with you.

## Before you install

Install `jq`, `git`, `gitleaks` and `semgrep` first. Without `jq`, the guards cannot check anything, so they block Claude's commands
and file access. [Commands for macOS and Windows](https://github.com/piyushppd/claude-code-secure-coding#1-install-the-scanners).

To install from the plugin's own marketplace:

```bash
claude plugin marketplace add https://github.com/piyushppd/claude-code-secure-coding.git
claude plugin install secure-coding@secure-coding-tools
```

## Licence

MIT. The scanners and the Semgrep rules have their own licences and are not included.
