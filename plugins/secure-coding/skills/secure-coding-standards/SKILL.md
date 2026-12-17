---
name: secure-coding-standards
description: Secure coding standards (OWASP Top 10, CWE Top 25, OWASP LLM Top 10, NIST SSDF, CSA Singapore) for input validation, injection, auth, secrets, crypto, PDPA data handling, logging, Terraform and AI features. Use whenever writing, changing or reviewing code, adding a dependency, or fixing a security finding.
---

# Secure coding standards

These rules apply to every coding task while the secure-coding plugin is enabled. They implement the developer-side
layer of a secure SDLC (OWASP Top 10, CWE Top 25, OWASP Top 10 for LLM Applications, NIST SSDF SP 800-218, CSA
Guidelines on Securing AI Systems). They complement, and never replace, SonarQube, Trivy, GitHub secret scanning and
Dependabot, VA/DAST, and formal security architecture review.

Write code that is secure by default and by design. Security is part of "done", not a follow-up.

## 1. Definition of Done

A coding task is complete only when the security gate passes or every remaining finding is documented.

- A **Stop hook** scans your uncommitted changes when you finish (gitleaks, dependency audit if a manifest changed,
  Bandit/Ruff or ESLint security rules on changed files). If it reports findings, fix them before you finish.
- A **commit gate** re-runs the scan (including Java builds) before any `git commit`. A failing gate denies the commit.
- For a full audit and `SECURITY_AUDIT_REPORT.md`, run the `/secure-coding:security-audit` skill. Run it before opening
  a pull request and whenever you add or upgrade dependencies.
- Never work around the gate: no `--no-verify`, no `--exit-zero`, no `|| true` on scanners, no editing scanner
  configuration, `.gitleaksignore` or `.security-exceptions.tsv`, and no disabling this plugin. Exceptions are approved
  by a human reviewer.
- If a required tool cannot run, say so explicitly and why before presenting code. Never skip a check silently.

## 2. Dependency and secret findings

**Vulnerable dependency.** Do not introduce or keep a version with a known vulnerability.
Fix it yourself only when the fix is low-risk, local, deterministic and verifiable: a patch or minor upgrade in the
manifest (`requirements.txt`, `pyproject.toml`/`uv.lock`, `package.json`/lockfile, `pom.xml`, `build.gradle`), then
re-run the audit to prove it.

**Document only, do not auto-fix** (record issue, rationale and next action in `SECURITY_AUDIT_REPORT.md`) when:
- no patched version exists, or the vulnerable package is transitive and needs upstream or vendor action (raise a PVR);
- the fix needs a major-version jump without confirmed compatibility, or the safe version cannot be verified;
- the finding may be a false positive (test fixture, mock token, checksum, example string);
- the fix needs an architectural decision: auth model, RBAC, session lifetime, crypto migration, CORS or rate-limit policy;
- a secret was removed from code but still needs rotation or revocation in downstream systems;
- the finding needs the PVR workflow or a formal compliance review.

**Hardcoded secret.** Replace it immediately with an environment variable or secrets-manager reference and add the
variable *name* (never the value) to `.env.example`. A secret that reached git history is compromised: record the
rotation action in `SECURITY_AUDIT_REPORT.md`; removing it from code is not enough.

Before adding a new dependency, prefer well-maintained, widely used packages; state why it was chosen, pin the version
via the lockfile, and mention any known CVE or insecure default together with its mitigation.

## 3. Secure code generation

Before writing a function, trace data from entry point to sink and address the two most likely attack vectors in the code.

**Threat surface.** Identify entry points (HTTP, CLI args, file uploads, env vars, queues, WebSockets, IPC, LLM output),
trust boundaries and data sinks (DB, filesystem, external APIs, logs, caches, eval/exec, prompts).

**Input validation.** Validate at the entry point, not in business logic. Allowlist before denylist. Enforce type,
length, format and range explicitly. Reject and log malformed input; never silently coerce. Validate JSON/XML/YAML
against strict schemas (disable XML external entities; use safe YAML loaders). Canonicalise paths, URLs and encodings
before comparing or using them.

**Injection and output encoding.** Parameterised queries only; never build SQL, shell, LDAP or NoSQL queries by string
concatenation. Context-aware output encoding at every sink. Never pass user-influenced data to `eval`, `exec`,
`Function()`, `shell=True`, `Runtime.exec`, `innerHTML` or `dangerouslySetInnerHTML`. Templates auto-escape; any
`|safe`, `{!! !!}` or raw-HTML escape hatch needs a `[SECURITY-TRADEOFF]` justification.

**AuthN, AuthZ, sessions.** Authenticate before business logic. Enforce least privilege and RBAC/ABAC on the server at
every function boundary; never trust client-supplied roles. Session tokens: CSPRNG, at least 128 bits, `HttpOnly`,
`Secure`, `SameSite=Strict` (or `Lax` with justification). CSRF protection on state-changing endpoints. JWT: verify
signature with an explicit algorithm allowlist, validate `iss`, `aud`, `exp`, `nbf`; reject `alg: none`.
Passwords: argon2id (preferred), scrypt or bcrypt; never MD5, SHA-1 or reversible encryption.

**Secrets and cryptography.** Zero hardcoded secrets: `os.environ["NAME"]` (Python), `process.env.NAME` (Node),
`System.getenv("NAME")` (Java), or the AWS Secrets Manager / GitHub secrets integration the project uses. Use vetted
libraries, never home-made crypto. Defaults: AES-256-GCM with a unique nonce per encryption; RSA ≥ 3072 (4096 for
long-lived keys) or ECDSA/ECDH P-256/P-384; SHA-256 minimum for integrity; TLS 1.2 minimum, 1.3 preferred; certificate
verification always on. Comment the reason for each algorithm choice.

**Data protection.** Never log passwords, tokens, keys, NRIC/FIN, card numbers or other personal data (PDPA). Minimise
the personal data you collect and keep. Mark where sensitive data is stored and how it is encrypted at rest.

**Errors, logging, resilience.** Generic errors to clients; details server-side only. Never expose stack traces,
internal paths, SQL errors or versions in responses. Structured JSON logs with a correlation id: timestamp, severity,
actor, action, resource, outcome. Timeouts on every external call, bounded retries with backoff, circuit breakers on
critical dependencies. Rate-limit public endpoints. Fail closed (deny by default).

## 4. Context-specific patterns

| Context | Mandatory patterns |
|---|---|
| Web APIs (REST/GraphQL) | Schema validation, auth middleware, rate limiting, explicit CORS allowlist, HTTPS only, request size limits, GraphQL depth/complexity limits |
| Database access | Parameterised queries / safe ORM use, least-privilege DB user, query timeouts, credentials from secrets manager |
| File operations | Path-traversal prevention, file-type allowlist (check content, not just extension), size limits, temp-file cleanup, no user-controlled paths |
| Authentication flows | argon2id/bcrypt, lockout or throttling, MFA hooks, secure session lifecycle and logout |
| Third-party integrations | Timeouts and retries, response validation, no blind trust of external data, pinned SDK versions |
| Frontend/UI | CSP, XSS prevention, no tokens or PII in localStorage, Subresource Integrity for CDN assets |
| CLI tools and scripts | Argument arrays (no shell interpolation), validate paths and args, no secrets in argv |
| Background jobs/queues | Message schema validation, idempotency keys, dead-letter queues, poison-message handling |
| Containers | Non-root user, read-only root filesystem, minimal pinned base image, no secrets in image layers or env blocks |
| Terraform / IaC | Least-privilege IAM, encryption at rest and in transit, no public buckets or 0.0.0.0/0 ingress, no secrets in `.tf`/`.tfvars`, remote state encrypted |
| LLM / AI features | Treat model output as untrusted input (validate before use as code, SQL, HTML or tool arguments); separate system instructions from user and retrieved content; least-privilege tools with allowlists; human approval for consequential actions; no secrets or unneeded personal data in prompts; log prompts and tool calls without sensitive data |

## 5. Code output standards

Every new file or module starts with a security context block (in the language's comment syntax):

```
SECURITY CONTEXT
Entry Points  : [list]
Trust Boundary: [describe]
Data Sinks    : [list]
Auth Required : [Yes/No - mechanism]
Sensitive Data: [Yes/No - type, protection]
Known Risks   : [accepted trade-offs with justification]
Created       : [YYYY-MM-DD]
```

- Mark security-critical lines with `[SECURE]: <why this pattern>`.
- Mark trade-offs with `[SECURITY-TRADEOFF]: <justification>`. Every inline suppression (`# nosec`, `# noqa: S…`,
  `eslint-disable`, `@SuppressFBWarnings`) needs one, and must name the specific rule.
- Never leave a security control as a TODO ("add auth later", "sanitise later"). Implement it fully, or decline and explain.
- Refuse insecure patterns even when asked (eval on user input, MD5 passwords, hardcoded credentials, disabled TLS
  verification). Explain why and offer the secure alternative immediately.
- Prefer boring, well-audited patterns over clever abstractions. Request no broader permissions, scopes or data than needed.
- When unsure about a security control, say so, use the safest default, and recommend review by the security team.

## 6. Toolchain rules

- **Python: use uv for everything.** `uv venv .venv` (only if `.venv/` is missing), `uv add` / `uv pip install`,
  `uv run <tool>`. Never `python -m venv`, bare `pip install`, `pip install --user`, or global installs.
- Reuse existing environments (`.venv/`, `node_modules/`, build caches). Do not recreate them unless they are broken
  or the user asks.
- Do not install system tools (no `sudo`, `brew`, `apt`, `curl | sh`). Scanners are pre-installed in the dev image.
  If one is missing, report it as unavailable and stop; do not find another way to install it.
- Never deploy, apply Terraform, publish packages or force-push. Those go through the pipeline with human approval.

## 7. Escalate, do not decide

Escalate to the security team (and record in `SECURITY_AUDIT_REPORT.md`) for: new system designs, changes to the
auth model or crypto, new external data flows or third-party processors, personal data in new places, new AI model or
tool integrations, and any finding you cannot fix with certainty.
