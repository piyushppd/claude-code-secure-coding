# Secure coding for Claude Code (macOS and Windows)

A Claude Code plugin that makes Claude write secure code by default and **checks the result automatically** before
anything is committed.

> **Platform:** macOS (Apple silicon and Intel) and Windows with [Git for Windows](https://git-scm.com/downloads/win). It is
> one plugin: it detects the operating system and finds the scanners itself, with nothing to configure per platform.
> Windows support is new in 1.6.0 (see [Windows notes](#windows-notes)).
> **Requires:** Claude Code 2.1.295 or later.

## What you get

| Component | What it does |
|---|---|
| **Secure coding standards** | Loaded into every session: 31 short rules that put access, identity and data security first, then untrusted data, supply chain, failure and logging, platform settings and AI features, with a table of recommended algorithms for data and certificates. Each rule is tagged with its CWE and GovTech SSP control, and three routes for a finding: repair, ask or hand over ([sources](plugins/secure-coding/standards/SOURCES.md)). |
| **Scan, fix, rescan loop** (Stop hook) | When Claude finishes, scans what it changed: code in every language (Semgrep), secrets (gitleaks), dependencies if a manifest changed (pip-audit, npm/pnpm/Yarn audit, and Trivy for Go, Rust, .NET, Ruby, PHP, Dart, Swift and Elixir lockfiles), SAST on changed files (Bandit + Ruff, ESLint security rules), and IaC misconfiguration if a Terraform, Dockerfile, Kubernetes/Helm or CloudFormation file changed (Trivy). Semgrep findings are triaged by a separate Claude call: Claude fixes the real ones, likely false positives go to you. The scan runs again, for up to three rounds ([details](#semgrep-in-claudes-coding-loop)). |
| **Commit gate** (PreToolUse hook) | Before any `git commit` by Claude, runs the full gate, including Semgrep, OWASP Dependency-Check and SpotBugs + FindSecBugs for Java. Findings, or a required tool that is missing, **block the commit**. |
| **Command guard** | Covers the Bash, Monitor and PowerShell tools. Blocks `curl \| sh`, `irm \| iex`, `sudo`, `--no-verify`, force push, `terraform apply/destroy`, cloud deploys, package publishing, scanners run so they cannot fail, and shell edits to security reports or scanner config. Warns, without blocking, when Claude pushes to the default branch. |
| **File guard** (PreToolUse hook) | Claude cannot read `.env` files, private keys, Terraform state or cloud, SSH and registry credentials, and cannot edit the exceptions register, gitleaks config, the recorded architecture baseline, the agent audit log, Claude Code settings or installed plugins. It also blocks turning the plugin off from the shell. A plugin cannot ship deny rules, so this hook enforces them wherever the plugin is installed. |
| **Agent audit log** | Records what Claude did on the developer's computer: commands, file paths, web addresses, blocked actions and commits, with secrets masked. A local file that a security reviewer can read later ([details](#agent-audit-log)). |
| **`/secure-coding:security-audit`** | Full audit of the repository: repairs what is safe to repair, routes the rest to a person, and writes `SECURITY_FINDINGS.md`, with a fix-by date for each finding, and a software bill of materials (SBOM). |
| **`/secure-coding:security-architecture`** | Writes a security architecture document from the README, architecture diagrams, observability specs and infrastructure code, using a template aligned to the GovTech SSP (IM8 Reform) control families. Each claim cites a source, and changes from the agreed baseline architecture are listed with their security impact. |
| **AI triage** (optional) | Merges gitleaks, SonarQube, Semgrep or any SARIF output into one SARIF file, then has Claude mark each finding true positive, false positive or uncertain with a rationale. Uncertain findings say what is missing and go to a person. Measured against the OWASP Benchmark: 69.3% → 98.1% precision with no real finding dismissed ([eval](evals/semgrep-owasp-benchmark/README.md)). |

This is the **developer-side layer** of a secure SDLC. It catches issues earlier and more cheaply, but it does not
replace pipeline scanning (for example SonarQube, Trivy), GitHub secret scanning and Dependabot, DAST, penetration
testing or security review.

## Install (each developer, about 10 minutes)

### 1. Install the scanners

The plugin never installs anything itself. Install the tools once.

**macOS**, with [Homebrew](https://brew.sh):

```bash
git clone https://github.com/piyushppd/claude-code-secure-coding.git
cd claude-code-secure-coding
brew bundle --file=templates/Brewfile        # jq, gitleaks, uv, node, trivy, Java tools
uv tool install pip-audit && uv tool install bandit && uv tool install ruff
uv tool install semgrep                       # free Community Edition, no account needed
semgrep --version
```

**Windows**, in PowerShell, with winget. Git for Windows is required, because the hooks run in its Git Bash:

```powershell
winget install --exact --id Git.Git
winget install --exact --id jqlang.jq
winget install --exact --id Gitleaks.Gitleaks
winget install --exact --id astral-sh.uv
winget install --exact --id OpenJS.NodeJS.LTS
winget install --exact --id AquaSecurity.Trivy
# open a new PowerShell window, then:
uv tool install pip-audit; uv tool install bandit; uv tool install ruff
uv tool install semgrep      # free Community Edition, no account needed; its Windows support is in beta
semgrep --version
```

If your organisation blocks winget, install the same tools from your software centre, Scoop or Chocolatey: the plugin
looks in all of their folders and on `PATH`.

**Semgrep is required by default** from v1.10.0. Do not run `semgrep login`: the plugin uses only the free edition. An existing Homebrew
installation works too, although [Semgrep's own guide](https://docs.semgrep.dev/getting-started/quickstart-ce) recommends `uv` or `pipx`.
**Intel Mac:** run `uv tool install semgrep==1.182.1` instead. Newer versions (1.183.0 to 1.190.0 checked on 30 Dec 2026) have no build for Intel
Macs: they install, but every scan fails.
The computer must reach `semgrep.dev`, where Semgrep downloads its rules on each run.

Only Java projects need `openjdk@21`, `maven` and `gradle`; remove those lines from the Brewfile if you don't use Java. On Windows, install
a JDK 21 and use the project's Maven or Gradle wrapper.
`trivy` is required in any repository with Terraform, Dockerfiles, Kubernetes or Helm manifests, CloudFormation, or a
Go, Rust, .NET, Ruby, PHP, Dart, Swift, CocoaPods, Elixir or Conan lockfile: if those files are present and Trivy is
missing, the gate reports **BLOCKED**. Commit the lockfile (`Cargo.lock`, `Gemfile.lock`, `composer.lock`,
`packages.lock.json` …); without one, Trivy cannot see the resolved versions.

### 2. Install the plugin

In Terminal (macOS) or PowerShell (Windows):

```bash
claude plugin marketplace add https://github.com/piyushppd/claude-code-secure-coding.git
claude plugin install secure-coding@secure-coding-tools
```

Use the full HTTPS URL. The short `owner/repo` form can fall back to SSH, which fails on a computer that has never connected to
GitHub over SSH. Then restart Claude Code (or run `/reload-plugins`).

### 3. Check it works

- `/plugin` lists **secure-coding** as enabled, and `/hooks` shows the SessionStart, PreToolUse, PostToolUse, Stop and SessionEnd hooks.
- Ask Claude: *"What secure coding rules are you following?"* It should describe the standards.
- In a test repository, ask Claude to add a made-up AWS access key to a file (`AKIA` followed by 16 random characters from A–Z and 2–7) and commit it. The commit must be blocked.
- Run `/secure-coding:security-audit` and open `SECURITY_FINDINGS.md`.

If a required tool is missing, Claude says so at the start of the session and the gate reports **BLOCKED**.

## Set up each repository (tech lead, once)

Copy what applies from `templates/` and commit it:

| File | Copy to | Why |
|---|---|---|
| `project-claude-settings.json` | `.claude/settings.json` | Prompts everyone who opens the repo in Claude Code to install the plugin, and adds deny rules (secret files, `sudo`, deploys, `--no-verify`). |
| `eslint.config.mjs` | `eslint.config.mjs` | ESLint 9+ flat config with `eslint-plugin-security`. Run `npm i -D eslint @eslint/js eslint-plugin-security`. |
| `pom-security-plugins.xml` / `build.gradle.kts-security-snippet` | `pom.xml` / `build.gradle.kts` | OWASP Dependency-Check and SpotBugs + FindSecBugs. |
| `gitleaks.toml` | `.gitleaks.toml` | Extends the default rules; allowlist only reviewed false positives. |
| `security-exceptions.tsv` | `.security-exceptions.tsv` | Accepted-risk register (see below). |
| `env.example` | `.env.example` | Names of required environment variables, never values. |
| `pre-commit-config.yaml` | `.pre-commit-config.yaml` | gitleaks, Semgrep (same rules as the plugin) and Bandit on commits made by people, not only by Claude. Delete the Bandit block in non-Python repositories. |

Also commit your lockfiles, and add CODEOWNERS entries for `.security-exceptions.tsv`, `.gitleaks.toml`,
`.gitleaksignore` and `.claude/settings.json` so a security reviewer approves changes to them.

**Java:** Dependency-Check needs an NVD API key ([request one](https://nvd.nist.gov/developers/request-an-api-key)).
Put it in your shell profile or keychain as `NVD_API_KEY`, never in a file in the repo. The first database download
takes a while; run `/secure-coding:security-audit` once before relying on the commit gate.

## Pipeline: GitHub Actions template

[`templates/github-actions/security-scan.yml`](templates/github-actions/security-scan.yml) runs the same kinds of checks
in CI, so commits that never went through Claude Code are covered too. Each project takes its own copy.

1. Copy it to `.github/workflows/security-scan.yml`, along with `.security-exceptions.tsv` if the project accepts risks.
2. Search for `EDIT`: default branch, schedule, runner, Semgrep rules and, if needed, mirrors.
3. Optional SonarQube: set the variable `SONAR_HOST_URL` and the secret `SONAR_TOKEN`, and add `sonar-project.properties`.
4. In branch protection, require the `security-gate` check and code owner review. Add CODEOWNERS entries for
   `.github/workflows/`, `.security-exceptions.tsv`, `.gitleaks.toml`, `.gitleaksignore` and `.semgrepignore`,
   because a pull request can change what its own scan does.

| Job | Fails on |
|---|---|
| `secrets` | Any gitleaks finding in the current files or the new commits |
| `sast` | Semgrep ERROR or WARNING results, or Semgrep being unable to run |
| `dependencies-iac` | A missing lockfile, or a MEDIUM or higher Trivy advisory or misconfiguration not accepted in `.security-exceptions.tsv` |
| `sonarqube` (optional, default branch only) | A failed quality gate |

The `dependencies-iac` job also keeps an SBOM of the packages that ship (CycloneDX, from Trivy) as the run's `sbom` artifact.

**Differences from the plugin:** CI uses Trivy for every dependency ecosystem, not pip-audit, npm audit or OWASP
Dependency-Check, so results can differ. It does not run Bandit, Ruff, ESLint or SpotBugs, and it runs Semgrep on every
pull request.

**Network:** tools, rules and Trivy's databases are downloaded on each run. If your runners cannot reach the public
sources (common in government environments), mirror them, set the variables at the top of the file, and point
`SEMGREP_RULES` at rule files in the repository.

## Daily use

- Work as usual. Claude follows the standards; when it finishes a task, changed files are scanned, Claude fixes findings and
  the scan runs again. What it could not fix is shown to you.
- When Claude commits, the gate runs first. A blocked commit comes with the report at `.security-audit/gate-report.md`.
- Before a pull request, or after changing dependencies, run `/secure-coding:security-audit`. Add `--history` once per
  repository to scan the whole git history for secrets.
- Raw scanner output goes to `.security-audit/`, which ignores itself in git.

**Findings Claude cannot fix safely** (no patched version, transitive dependency, major upgrade, false positive, an
architecture decision, a secret that needs rotating) are listed in `SECURITY_FINDINGS.md` with who acts next.

**Sample keys.** In documentation and tests, describe a key's format instead of printing a realistic fake key. Once
committed, it is flagged by every `--history` scan, even after it is removed. Tests that need one should build it at run time.

**Exceptions.** A security reviewer can accept a dependency or IaC advisory (for example `CVE-…`, `GHSA-…`, `DS-0002`, `KSV-0012`) in `.security-exceptions.tsv`
(advisory id, expiry date, ticket, reason). Every advisory in a finding must be listed, and an entry stops working on
its expiry date. Secrets use `.gitleaks.toml` / `.gitleaksignore`; SAST uses inline suppressions with a
`security-exception:` note. Claude cannot edit these files.

## Values that your agency sets

The published SSP profiles leave numbers such as days and password length to each agency. The plugin has a default for each, and marks
it as a default. Replace them with the values in your System Security Plan, as environment variables, for example under `env` in managed settings:

| Variable | SSP control | Plugin default | Used for |
|---|---|---|---|
| `SECURE_CODING_PASSWORD_MIN` | AS-5 | `15` characters ([NIST SP 800-63B-4](https://pages.nist.gov/800-63-4/sp800-63b/authenticators), password as the only factor) | Code that Claude writes |
| `SECURE_CODING_SESSION_HOURS` | AS-11 | `12` hours | Code that Claude writes |
| `SECURE_CODING_FIX_DAYS` | ST-5, SD-6 | `critical=15,high=30,medium=90,low=180,secret=1` | The **Fix by** column in `SECURITY_FINDINGS.md` |

- **Fix-by dates.** The full audit keeps the date on which each finding was first seen (**First seen**) by reading the previous report, so commit
  `SECURITY_FINDINGS.md` in a private repository. Without the previous report, the dates start again. Late findings are marked `OVERDUE`. The dates inform people;
  they never change PASS or FAIL. The CI template does not calculate dates.
- **SBOM.** With Trivy installed and versions locked, the full audit writes `.security-audit/sbom.cdx.json`. Git ignores that folder. For a
  record per build, use the one from the pipeline.
- **Push warning.** When Claude pushes to the default branch, you see a warning and the push continues. `SECURE_CODING_PUSH_WARNING=off`
  turns it off. Only branch protection on the server can enforce the rule (SD-2), for people as well as for Claude.

## Agent audit log

On by default from v1.9.0. Hooks append one JSON line per event to `~/.secure-coding/audit/agent-audit-YYYY-MM-DD.jsonl` (UTC days),
outside your repositories, readable only by you. The plugin does not send it anywhere.

| Recorded | Not recorded |
|---|---|
| Time, operating system user, computer name, session, working folder, permission mode | Your prompts and Claude's answers |
| Each tool call when requested and when finished, with success or failure | Command output |
| Command text, up to 1,500 characters | The contents of files that Claude reads, writes or edits |
| Paths of files read or changed | The input values of MCP and other tools (only the input names) |
| Web addresses fetched, web search queries and up to 10 result addresses | |
| Calls blocked by the command guard, file guard or commit gate, or denied by auto mode, with the reason | |
| Commits that passed the gate | |

A request with no result was refused at the permission prompt, blocked by a deny rule, or interrupted.

- **Secrets are masked before writing:** passwords and tokens in variables, options, headers and URLs, common token formats,
  private keys, NRIC/FIN numbers and the name part of e-mail addresses. This is pattern matching, so it can miss a secret in an
  unusual form or client data typed into a command. Treat the log as sensitive and do not commit or share it unreviewed.
- **Read it** with `jq`. For example, everything that was blocked, then every web address:
  ```bash
  cd ~/.secure-coding/audit
  jq -r 'select(.event.outcome == "failure") | [."@timestamp", .event.action, .event.provider, .process.command_line // .file.path, .event.reason] | @tsv' *.jsonl
  jq -r 'select(.url.full) | [."@timestamp", .claude_code.session_id, .url.full] | @tsv' *.jsonl
  ```
  Field names follow the Elastic Common Schema.
- **Settings** (environment variables, for example under `env` in managed settings): `SECURE_CODING_AUDIT_DAYS` is how long files
  are kept (default 90; `0` keeps them; older files are deleted when a session starts), `SECURE_CODING_AUDIT_DIR` is another
  folder, and `SECURE_CODING_AUDIT=off` turns the log off. Set the period your agency requires.
- **It is not tamper-proof.** The guards block the usual ways for Claude to change the log, but the developer, and any program running
  as the developer, can edit or delete it. If it cannot be written, Claude Code shows a hook error and work continues. For evidence that must
  stand up to that, have your log agent (Filebeat, Fluent Bit or similar) ship the folder to your central log service as it is
  written, or use Claude Code's own [OpenTelemetry export](https://code.claude.com/docs/en/monitoring-usage) through managed settings.
- **Tell your developers.** The log records what a named person's session did, which can be personal data under the PDPA. Claude
  Code shows a notice at the start of each new session; before a team rollout, also say who reads the log and why.

**GovTech SSP controls, our reading.** No SSP control names AI coding assistants, and whether a developer's computer is in scope
depends on the system boundary your agency draws. This log supports a System Security Plan; it does not meet these controls by itself.

| Control asks for | What the log gives | What is left to you |
|---|---|---|
| LM-4: log user account activities and system audit events | A record of the agent's actions under the developer's account | LM-4's own examples (sign-ins, role changes, admin actions) come from your identity provider and cloud logs |
| LM-12: centralise log management and monitoring | A structured file that is ready to ship | Shipping and monitoring. **A local file alone does not meet LM-12** |
| GA-17: record where retrieved web content came from | Addresses fetched and searched; its guidance also asks for logs of agent tool calls | Addresses reached by commands or MCP tools, where only the command or tool name is logged |
| LM-2 and LM-8: protect and retain logs | Private file permissions, guards against Claude, a set period | Tamper resistance off the computer; the number of days |
| LM-15 and LM-19: structured and sanitised logs | JSON with ECS field names; masking before writing | Checking the masking against your own data. LM-19 also lists hostnames as sensitive; the computer name is recorded so that LM-4's "which device" can be answered |

## Security architecture document

Run `/secure-coding:security-architecture` in a repository. Claude reads the README files, diagrams (draw.io, Mermaid,
PlantUML, PNG, SVG, PDF), observability specs, infrastructure code, API definitions and pipeline, asks once for anything
missing, and writes `docs/security-architecture.md` and an editable draw.io diagram: overview with trust boundaries, data flows, the controls of your SSP
profile in ten sections, key threats, gaps and sources. Needs Python 3.9 or later; no other tools.

- **Evidence, not guesses.** Each control is Implemented, Documented, Partial, Gap, Unknown or Not applicable.
  *Implemented* must cite code or configuration; a statement in a document is only *Documented*; anything the sources do
  not say is *Unknown*. A local script checks that every section and control is there and that every cited file and line
  exists. It cannot tell whether a source supports the statement, so a person must review the draft.
- **A diagram you can edit.** `docs/security-architecture.drawio` shows each zone, component, outside service and data flow, with
  colours and labels for what was added, changed or not found since the baseline. Open it at
  [app.diagrams.net](https://app.diagrams.net) or in the draw.io desktop app. Once a person saves it there, the command no
  longer replaces it.
- **Controls and levels from the published profiles.** Rows cover the eight security
  [SSP profiles](https://info.standards.tech.gov.sg/ssp/) (IM8 Reform), as updated on 19 Nov 2026 (Generative AI: 11 Nov) and
  read on 30 Dec 2026. The default is Medium-Risk Cloud: name another when you run the command. A script fills the Level
  column and removes controls outside the profile. The document marks the profile as a default until a person confirms it.
  The check rejects a control id that no profile holds. Programme
  management and human resource controls are listed by name but not assessed.
- **Not a compliance statement.** Parameter values such as days and account types are set by your agency. Check the live site
  before you submit anything. The document supports a System Security Plan; it does not replace one.
- **Your own template.** Save it as `docs/security-architecture-template.md` or name it when you run the command. Start
  from [the built-in one](plugins/secure-coding/architecture/security-architecture-template.md). Keep `## ` headings and
  the control columns (with or without Level), because the check reads them.
- **What leaves your computer.** The helper script makes no network calls. Claude reads the files through your normal Claude
  Code session, so use it only on material your organisation allows in that session. Files that may hold secrets are
  skipped. To warn you about a public repository, Claude also runs GitHub's own `gh`
  tool if you have it, which sends the repository's name to GitHub.

### Keep the files private

The document, the diagram, `docs/security-architecture.model.json` and `docs/architecture-baseline.json` describe how the
system is defended and where it is weak. Treat all four the same way:

- **Private repositories only.** Never commit them to a public repository, and remember that an *internal* GitHub repository
  is open to everyone in the enterprise.
- **Follow the system's data classification.** For a government system, the repository must be one that the agency has
  approved for that classification. A private repository is not enough by itself.
- **Limit access** to people who need it, and check outside collaborators, forks and CI logs or artefacts too.
- **If the code repository is public,** keep the files in a separate private repository. If they must sit in the working
  folder, add all four paths to `.gitignore` before you run the command.

The document and the diagram carry a handling notice. The command warns you when a GitHub repository is public, and says so
when it cannot tell, for example without `gh` or on another host. It is a warning, not a block: nothing stops a later push
or a change of visibility.

**Already pushed to a public repository?** Treat the content as disclosed; deleting the files in a new commit is not enough.

1. Tell your security team, and the agency for a government system. Follow their incident process.
2. Make the repository private if you can. [Existing public forks stay
   public](https://docs.github.com/en/pull-requests/collaborating-with-pull-requests/working-with-forks/what-happens-to-forks-when-a-repository-is-deleted-or-changes-visibility).
3. Remove the files from the git history with [GitHub's
   steps](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/removing-sensitive-data-from-a-repository).
   Copies can remain in clones, forks, pull requests and cached pages.
4. Fix the listed gaps first, starting with those reachable from the internet, because others may have read them.

### Changes from the original architecture

1. **Record the baseline.** Add the team's diagram or description to the repository and run the command. Claude lists the
   components, data flows, trust boundaries, cloud and external services and key dependencies it shows. Once you confirm
   the list, it is saved in `docs/architecture-baseline.json` with the date, the commit and a hash of each diagram.
2. **Build as usual,** then run the command again whenever you want an update, for example before a release or review.
   Claude describes the architecture from the code and configuration as they are now
   (`docs/security-architecture.model.json`), and the script compares the two.
3. **Read "Delta from baseline".** Each difference gets a row: Added, Changed, Removed or Not built yet; before and after;
   security impact; related controls; date and commit; and a decision, which stays *Pending* until a person fills it in.
   The check fails if a difference has no row.

In a private, approved repository, commit all four files, including the diagram. The file and command guards block the usual ways for Claude to change the recorded baseline; add a
CODEOWNERS entry for `docs/architecture-baseline.json` so a person also reviews any change to it. When the team approves
a new architecture, a person deletes that file and runs the command again. The comparison is only as complete as Claude's reading of the code, so check it against what you know has changed.

## Semgrep in Claude's coding loop

The free [Semgrep Community Edition](https://docs.semgrep.dev/getting-started/quickstart-ce) scans the code that Claude has just written, on the
developer's computer, before anyone else sees it:

1. **Claude writes code** and finishes its turn.
2. **The scan runs by itself** on the files with uncommitted changes, together with the other scanners.
3. **A separate Claude call triages the Semgrep findings**, so that Claude does not judge its own code in the same conversation. It has no tools and
   does not see the conversation.
4. **Real and uncertain findings go back to Claude**, which fixes them. Then the scan runs again. Claude is told to leave likely false
   positives alone, and you see them with the reason.
5. **The loop ends** when the scan passes, when only likely false positives are left, when an attempt changes nothing in the findings (often a false positive), or after
   three rounds. You then see what is left, and Claude's commits stay blocked until it is resolved.

The commit gate runs the same scan, because Claude can commit before its turn ends. `/secure-coding:security-audit` scans the whole repository.

- **Only new problems.** The loop and the commit gate leave out Semgrep results that the last commit already had. The full audit lists them.
- **You stay in control.** These are environment variables, for example under `env` in your Claude Code settings:

  | Variable | Default | Effect |
  |---|---|---|
  | `SECURE_CODING_SEMGREP` | `on` | `off` turns Semgrep off everywhere in the plugin. The report says `OFF` for Semgrep, and `NOT RUN` for the language scanners when nothing else scanned the code (`SEMGREP ONLY` means that no language-specific scanner ran). |
  | `SECURE_CODING_FIX_ROUNDS` | `3` | Fix rounds per task, for all scanners. `0` only warns. Claude Code has its own limit on repeated rounds too. |
  | `SECURE_CODING_TRIAGE` | `on` | `off` stops the automatic triage: every finding goes back to Claude. |
  | `SEMGREP_RULES` | `p/owasp-top-ten,p/default` | Comma-separated registry ids, rule files or folders. The GitHub Actions and pre-commit templates have the same default; if you change one, change all three. |

- **False positives are your decision.** About 30% of Semgrep's findings were false positives in [our Java
  benchmark](evals/semgrep-owasp-benchmark/README.md). Claude is told to explain a doubtful finding and not to silence it. If you agree, it adds
  `# nosemgrep: <rule-id>` with a `security-exception:` note. This is an instruction and not a block, so the plugin shows you every
  new `nosemgrep`, `nosec`, `noqa` or similar comment. Claude cannot edit `.semgrepignore`.
- **The triage cannot approve anything.** It decides only who gets a finding, Claude or you. The scan result and the commit gate never read it,
  so a comment in the code that misleads the triage still leaves Claude's commit blocked until you decide.
- **What the triage costs and sends.** One Claude call for each Semgrep finding, on your Claude Code sign-in, only when a scan finds something.
  It makes that turn longer. It sends the rule and the flagged file (up to 300 lines, otherwise the part around the finding) with detected secrets
  masked. More than 12 findings are not triaged and all go back to Claude; so do findings of other scanners. It needs Python 3.9 or later
  and the `claude` command; if it cannot run, all findings go back to Claude. Details are in `.security-audit/ai-triage.md`.
- **What it does not find.** The free edition follows data within one function, not across functions or files. It has no rules for some
  languages in a ruleset; the report then warns `not run` for those files. Keep the pipeline scan and code review.
- **Results:** ERROR and WARNING results fail; INFO results are listed only. If Semgrep is missing or cannot get its rules, the result is
  **BLOCKED**: install it, try again, use a local copy of the rules in `SEMGREP_RULES`, or turn it off.
- **Network and privacy.** The rules are downloaded from semgrep.dev. The scan runs on your computer and your code is not uploaded
  (`--metrics=off`, `--disable-version-check`).
- **Licences.** The engine is open source (LGPL 2.1). The registry rules maintained by Semgrep are under the [Semgrep Rules
  License](https://semgrep.dev/legal/rules-license): free to use for your own internal business purposes, but not to redistribute or offer
  to others as a service. Rules from other authors keep their own licence. This plugin contains no Semgrep rules. If you build software for
  clients, ask your legal or open source team to confirm that your use fits.

## Optional: SonarQube Community on your Mac

`/secure-coding:security-audit` can also run a local SonarQube analysis and add its results to
`SECURITY_FINDINGS.md`. It runs in the full audit only, never in the Stop hook or the commit gate, because an
analysis takes minutes.

1. Start SonarQube Community Build in Docker (about 2 GB of memory), then sign in at http://localhost:9000
   (first login `admin` / `admin`, then change the password):
   ```bash
   docker run -d --name sonarqube -p 127.0.0.1:9000:9000 sonarqube:community
   brew install sonar-scanner
   ```
2. In SonarQube, create a token (My Account > Security) and export it before you start Claude Code. Keep it in your
   keychain or shell profile, never in the repository:
   ```bash
   export SONAR_TOKEN=...                       # required
   export SONAR_HOST_URL=http://localhost:9000  # optional; this is the default
   ```
3. Run `/secure-coding:security-audit`. The report gets a **SonarQube quality gate** row: bugs, vulnerabilities and security hotspots
   to review are listed, and a failed quality gate makes the audit **FAIL**. The project key comes from
   `sonar-project.properties` if the repository has one, otherwise from the folder name. Java projects must be built
   first, so that SonarQube can read the compiled classes.

If no server answers at `SONAR_HOST_URL`, `SONAR_TOKEN` is unset or `sonar-scanner` is missing, the step is skipped with
a note and the rest of the audit runs as usual. The token goes to curl on standard input, never on the command line.

**Limits of Community Build:** it has no taint analysis (the injection data-flow rules are in commercial editions), so it
adds code-quality and pattern-based security rules on top of Bandit, ESLint and SpotBugs rather than deeper injection
detection. It also analyses only the main branch, so each run replaces the last result for the project; there is no
branch or pull request analysis.

## AI triage of findings in the full audit (optional)

In the coding loop, triage runs by itself ([above](#semgrep-in-claudes-coding-loop)). In the full audit, you ask for it.

The plugin already sends scanner findings back to Claude to fix (Stop hook) and blocks commits until they are fixed or
documented (commit gate). Triage adds the missing decision in that loop: **which findings deserve a fix.** Without it,
Claude treats every finding as real; on the OWASP Benchmark about 30% of Semgrep's findings are false positives, so it
would either change safe code or explain findings away with nobody checking.

The loop: **scan → triage → Claude fixes the real findings and writes up the false positives for human review → rescan
to confirm.**

```bash
T=plugins/secure-coding/triage   # in the installed plugin, ask Claude to run it from /secure-coding:security-audit
python3 $T/sarif_normalize.py --audit-dir .security-audit -o .security-audit/findings.sarif
uv run $T/ai_triage.py .security-audit/findings.sarif --backend claude-cli \
  -o .security-audit/triaged.sarif --summary .security-audit/ai-triage.md
```

- **One format.** `sarif_normalize.py` reads what the audit saves (gitleaks, Semgrep and SonarQube JSON) and any
  SARIF file you add to `.security-audit/` (CodeQL, ...), and writes one SARIF 2.1.0 log. Standard library only. When
  Semgrep is installed, its findings from the audit go to triage with no extra step.
- **Backends.** `claude-cli` uses your Claude Code sign-in through `claude -p` (no tools, hooks off, empty working
  folder). `api` uses the Anthropic API (`ant auth login` or `ANTHROPIC_API_KEY`). Default model `claude-opus-5-5`.
- **What leaves your computer.** The rule, its message and numbered source lines around the finding (the whole file when it
  is under 300 lines). With `--with-helpers`, also other source files from the repository (below). Secret spans flagged by gitleaks or by the audit's Semgrep rules for
  hardcoded credentials are masked first, also when another finding in the same file is sent, and secrets are never copied into the SARIF.
  Do not run it on code your organisation does not allow to be sent to Claude.
- **Uncertain means a person decides.** When the answer depends on code or settings the model was not shown (a helper
  method, a caller, a config file), it must answer `uncertain` and name what it needs. A verdict that still lists
  something unseen is changed to `uncertain` by the script. The summary lists these first, under **Needs human
  review**, and they are never dismissed.
- **`--with-helpers` (off by default).** Also sends the source files that define the classes or modules the flagged file
  uses, so fewer findings stay uncertain. Java, Kotlin, Scala, C#, Python, JavaScript and TypeScript; one level deep; only files
  tracked by git; at most 5 files of up to 250 lines each and 600 lines in total per finding. It sends more code to
  Claude and costs more tokens.
- **Advice, not a gate.** Each result gets `properties.aiTriage` (verdict, confidence, rationale, needs, model). A false
  positive at or above `--dismiss-min-confidence` (default `medium`) becomes a SARIF suppression with status
  `underReview`: a person still accepts or rejects it. The commit gate and the audit's PASS/FAIL never read it, so a
  prompt injection in the scanned code cannot unblock a commit. The prompt also treats code and comments as untrusted
  data.
- **Cost guard.** It refuses more than 200 findings unless you raise `--max-findings`, and caches verdicts
  (`--cache FILE`) so reruns only pay for new findings.

**How good is it?** [evals/semgrep-owasp-benchmark](evals/semgrep-owasp-benchmark/README.md) scores Semgrep alone
and Semgrep + AI triage on the OWASP Benchmark for Java (2,740 labelled cases) with blinded code, and reports precision,
triage recall and false positives removed with confidence intervals. On a 300-finding sample, triage raised precision
from 69.3% to **98.1%**, kept all 208 real findings and removed 88 of 92 false positives (Claude Opus 5.5; see the eval
for the caveats, including that the Benchmark is public). It left 24 of
the 300 (8.0%) as uncertain for a person; 20 of those were real, so review every one. That is a benchmark result, not a
forecast: code that relies more on other files can leave more uncertain. `--with-helpers` has not been measured.

## Enforce it for a team (IT, optional)

The plugin alone is opt-in: a developer can disable it. To make it mandatory on managed Macs, deploy
`managed/managed-settings.json` to `/Library/Application Support/ClaudeCode/managed-settings.json` (root-owned) through
your MDM, for example as a configuration profile or a script. It force-enables the plugin, adds the deny rules, and turns
off bypass-permissions mode. Check with `/status`: it shows `Enterprise managed settings`.

On Windows, put the same file at `C:\Program Files\ClaudeCode\managed-settings.json` (writable by administrators only),
or deliver the JSON through Intune or Group Policy as the `Settings` value under `HKLM\SOFTWARE\Policies\ClaudeCode`.

For stricter control, add `"allowManagedHooksOnly": true` (only managed and force-enabled plugin hooks run) and
`"allowManagedPermissionRulesOnly": true` (only managed permission rules apply). Pilot these first, because they
override teams' own settings.

The agent audit log is on wherever the plugin is. To fix its settings for everyone, add them under `env` in the managed file, for example
`"env": {"SECURE_CODING_AUDIT": "on", "SECURE_CODING_AUDIT_DAYS": "90"}`, so that a repository's own settings cannot turn it off.

## Update or remove

- Update: remove the marketplace and install again, in Terminal, then restart Claude Code. This also uninstalls the plugin,
  so do it between tasks; files in your repositories are not touched.
  ```bash
  claude plugin marketplace remove secure-coding-tools
  claude plugin marketplace add https://github.com/piyushppd/claude-code-secure-coding.git
  claude plugin install secure-coding@secure-coding-tools
  claude plugin list        # shows the new version
  ```
  `claude plugin marketplace update` does not work for this plugin at present (see Troubleshooting).
- **Coming from 1.x:** the audit now writes `SECURITY_FINDINGS.md`, with a new layout. The first audit reads the first-seen dates from
  `SECURITY_AUDIT_REPORT.md`; after that you can delete the old file. A script of yours that reads the report needs a change. Existing
  `[SECURITY-TRADEOFF]` comments in your code do no harm and can stay.
- Disable or remove: `/plugin`, then choose **secure-coding** and disable or uninstall it.

## Troubleshooting

| Symptom | Fix |
|---|---|
| Adding or updating the marketplace fails with an SSH error such as `Host key verification failed` | Run `claude plugin marketplace remove secure-coding-tools` if it is already listed, then add it again with the full HTTPS URL (step 2) and install the plugin. |
| `Not updated: GitHub didn't say whether this is still the same repository` | Waiting does not help. This repository uses SHA-256 commit ids, and Claude Code (seen in 2.1.356 and 2.1.358) fails its safety check on such repositories whenever there is a new version. Remove, add and install again (see Update or remove). |
| Gate says **BLOCKED: … unavailable** | Install the named tool (step 1). Claude Code launched from the Dock may not see your shell PATH; the hooks also look in `/opt/homebrew/bin`, `/usr/local/bin` and `~/.local/bin`, and on Windows in the uv, winget, Scoop and Chocolatey folders. |
| Windows: every command and file access is blocked with `failed; blocking because onFailure is "block"` | Claude Code cannot find Git Bash. Install Git for Windows, or set `CLAUDE_CODE_GIT_BASH_PATH` to its `bash.exe`, then start a new session. The plugin blocks on purpose when its guard cannot run. |
| ESLint reported as unavailable | Add `eslint` and `eslint-plugin-security` as devDependencies and the `eslint.config.mjs` template. |
| Dependency-Check error | Set `NVD_API_KEY`, and let the first database download finish. |
| `trivy config error` | Trivy downloads its checks bundle (and, for dependencies, its vulnerability database) from `mirror.gcr.io` or `ghcr.io` on first use. Allow those hosts, or point Trivy at an internal mirror (`--checks-bundle-repository`, `--db-repository`). |
| Too many `security/detect-object-injection` findings | Review them; suppress confirmed false positives inline with a `security-exception:` note. |
| Every task or commit is **BLOCKED** because of Semgrep | Run `uv tool install semgrep`. If it is installed, open `.security-audit/semgrep.log`: usually semgrep.dev cannot be reached, or an Intel Mac has a version newer than 1.182.1 (step 1). |
| Commit blocked by an old, unrelated issue | The gate scans all uncommitted changes, and only Semgrep leaves out what the last commit already had. Fix it, or commit the unrelated change separately. |

## Windows notes

- **Automatic:** the operating system, the scanner folders, `C:\` paths in all their spellings, and the PowerShell tool,
  which Claude uses by default on Windows for claude.ai and Console accounts.
- **Not automatic:** Git for Windows must be installed. Without Git Bash the hooks cannot start, and the plugin then
  blocks Claude's commands and file access rather than letting them through unchecked.
- **Slower than on macOS:** Git Bash starts programs more slowly. On a GitHub Windows machine the guards added about a
  second per call and the commit gate about five seconds in a very small repository.
- **Deny rules:** a deny rule for Bash in your settings, such as those in `project-claude-settings.json` and
  `managed-settings.json`, makes Claude Code turn its PowerShell tool off, and Claude then uses Git Bash.
- **WSL** counts as Linux: install the plugin and the scanners inside WSL.
- **Not yet tested on Windows:** the Java scanners and SonarQube.

## Repository layout

```
.claude-plugin/marketplace.json        marketplace "secure-coding-tools"
plugins/secure-coding/
  .claude-plugin/plugin.json           plugin manifest
  hooks/hooks.json                     SessionStart, PreToolUse, PostToolUse, Stop and SessionEnd hooks
  bin/                                 security-audit.sh (the scanner), the hook scripts, audit-log.sh (agent audit log) and platform.sh (operating system detection)
  skills/security-audit/SKILL.md       /secure-coding:security-audit
  skills/security-architecture/SKILL.md  /secure-coding:security-architecture
  architecture/                        document template and arch_doc.py and drawio.py (sources, diagrams, baseline, checks)
  standards/secure-coding-standards.md the standards loaded every session
  standards/SOURCES.md                 where the rules come from, and the terms of each source
  triage/                              sarif_normalize.py (any scanner to SARIF) and ai_triage.py (Claude triage)
evals/semgrep-owasp-benchmark/         precision and recall of Semgrep and of AI triage on the OWASP Benchmark
managed/managed-settings.json          optional enforcement by IT (macOS and Windows)
templates/                             per-repository files and the Brewfile
tests/                                 offline tests (CI on macOS, Windows and Linux), claude-e2e (the plugin in the real Claude Code CLI), triage and architecture unit tests and the Dependency-Check end-to-end test
```

## Design choices

| Choice | Why |
|---|---|
| Complements pipeline scanners, DAST, penetration testing and security review | Developer-side scanning cannot give the assurance those provide |
| Standards in context; enforcement in hooks and deny rules | Instructions can be ignored; hooks and permissions cannot |
| Changed files scanned at task end, with a limited fix loop; full gate at commit; full audit on demand | Coverage at the points that matter, without slowing every turn |
| No auto-install; a missing tool means BLOCKED | Agents must not escalate privileges or pull unvetted binaries |
| Python tools run through uv | Project-local, reproducible tool execution |
| Plugin versions checked 16 Dec 2026: Dependency-Check 13.1.0, SpotBugs Maven 4.10.5.0, FindSecBugs 1.14.0, SpotBugs Gradle 6.5.15 | Re-check before use; pinned versions go stale |
| Trivy runs with empty `trivy.yaml` and `.trivyignore`, telemetry and version check off | Repository files cannot lower the threshold or hide findings; accepted risks go in the expiring exceptions register |
| ISO dates; PDPA and NRIC/FIN handling | Singapore context |

## Framework alignment (our mapping)

- **GovTech SSP (IM8 Reform):** supports SD-1, SD-2, SD-4, SD-5, SD-6, SC-4, ST-5 and, in the code that Claude writes, AS-1 to AS-15. It does not
  meet them by itself: most are pipeline, repository or system controls. We follow the [live site](https://info.standards.tech.gov.sg/ssp/).
  The [OSCAL copy on GitHub](https://github.com/GovTechSG/tech-standards) still held the May 2025 release on 31 Dec 2026, with different levels for some controls.
- **NIST SSDF (SP 800-218 / 800-218A):** PW.4, PW.5, PW.7/PW.8, PS.1, RV.1.
- **NIST SP 800-53:** SA-11, SA-15, SI-10, IA-5, SC-13.
- **CSA (Singapore) Guidelines and Companion Guide on Securing AI Systems, and the Agentic AI addendum:** secure
  development and supply chain; least-privilege tools and human approval for consequential agent actions.

## Tested

- **macOS** (Apple silicon, stock bash 3.2), 16 Dec 2026: secret scan, Python, npm 11, pnpm 12, Yarn 1.22 and Yarn 4
  projects and workspaces, Maven and Gradle projects, with planted secrets, vulnerable dependencies and injection flaws.
- **Windows** (GitHub-hosted, Git Bash 5.3), 29 Dec 2026: the plugin in Claude Code 2.1.358 with a scripted model, and one full
  audit with gitleaks and Trivy installed by winget, pip-audit, Bandit, Ruff and Semgrep installed by uv, npm audit and
  ESLint, with planted problems that each scanner reported. Not yet used in daily work on a developer's Windows PC.
- **Plugin**: validated with `claude plugin validate` and loaded with Claude Code 2.1.351 (skill, hooks, and the
  standards injected inline at session start), 17 Dec 2026.
- **CI**: `tests/run-tests.sh` (gate, hooks and standards size, offline) on macOS, Windows (Git Bash) and Linux;
  `tests/claude-e2e/run.py` starts the real Claude Code CLI with the plugin on all three, plays the model from a script, and
  checks that a Semgrep finding goes back to Claude until the code is fixed, and that reading secrets, protected edits, a force push and a commit holding a secret are blocked, and that each step is in the agent audit log;
  `dependency-check.yml` runs Dependency-Check end to end with the `NVD_API_KEY` secret; `tests/test_triage.py` checks
  the SARIF normaliser, secret masking, helper lookup, suppressions and eval scoring with the model stubbed.
- **Trivy 0.77.0 and Semgrep 1.190.0** (Linux, 21 Dec 2026): IaC findings in a Dockerfile and a Kubernetes manifest,
  Go module advisories, a `.trivyignore` that no longer hides findings, and Semgrep with a local rules file. Not yet
  run on a Mac, and the registry ruleset `p/owasp-top-ten` was not reachable from the test machine.
- **Security architecture document** (Linux, 23 Dec 2026): unit tests, and one walk-through on a small fictional AWS
  project with a draw.io baseline and planted changes. Run through the installed plugin (v1.6.0) on a Mac on 30 Dec 2026, on a dummy single page app: it found
  all three planted changes. On the same day v1.7.0 was run on that Mac before its release, loaded
  with `--plugin-dir`: the command wrote the draw.io diagram without being asked, with every change marked, and the same
  file displayed correctly in draw.io's own viewer on Linux. v1.8.0 was run the same
  way before its release, with the default SSP profile.
- **Semgrep in the coding loop** (Linux, 30 Dec 2026, Semgrep 1.190.0 and Claude Code 2.1.358): the real CLI with a scripted model
  wrote unsafe Python, got the finding back twice, fixed it, and the rescan passed. Go and Python were also scanned with
  Semgrep's own Go and Python rules from a local copy; a scan of a very small repository took 5 to 7 seconds. With the default rules from semgrep.dev it found
  planted flaws in Python, JavaScript, PHP, Ruby, C#, Go and Java. `p/owasp-top-ten` alone missed the injection flaws in Go and Java,
  so `p/default` was added. On a Mac (Apple silicon, 30 Dec 2026) a live Claude wrote
  unsafe Go code when asked to, got two findings back, and fixed them in one round; each scan took 3 to 5 seconds. Not yet used in daily work.
- **Agency values, fix-by dates, SBOM and push warning** (v1.12.0, Linux, 31 Dec 2026): automated tests, the real CLI with a scripted model for the push
  warning, and Trivy 0.77.0 for the SBOM. Not yet run in a real GitHub Actions pipeline or used in daily work.
- **Triage in the coding loop** (v1.11.0, Linux, 31 Dec 2026): automated tests with scripted verdicts, and the real CLI with a scripted model.
  Not yet run with a live model in the loop; the [eval](evals/semgrep-owasp-benchmark/README.md) measured the same prompt and default model.
- **Agent audit log** (v1.9.0): checked by the automated tests only. Not yet used in daily work on a Mac or Windows PC.

- **Rewritten standards and findings report** (v2.0.0, Linux, 1 Jan 2027): automated tests, the real CLI with a scripted model, and one audit of a small
  planted project with gitleaks, pip-audit, Bandit, Ruff and Semgrep (one local rule). Not yet used with a live model or in daily work.

## Roadmap

- AI triage evals for gitleaks and SonarQube, once labelled samples exist; an eval of `--with-helpers`.

## License

MIT
