# Secure coding standards (organisation policy)

Apply these rules to every coding task (loaded by the secure-coding plugin). They are the developer-side layer of the
secure SDLC (OWASP Top 10, CWE Top 25, OWASP LLM Top 10, NIST SSDF) and complement, never replace, pipeline scanners,
DAST and security review. Write code that is secure by default and by design.

## 1. Definition of Done

A coding task is complete only when the security gate passes or every remaining finding is documented.

- A **Stop hook** scans your uncommitted changes when you finish; fix what it reports before you finish.
- A **commit gate** re-runs the scan (including Java builds) before any `git commit` and denies it on findings.
- For a full audit and `SECURITY_AUDIT_REPORT.md`, run the `/secure-coding:security-audit` skill. Run it before opening a pull request
  and whenever you add or upgrade dependencies.
- Never work around the gate: no `--no-verify`, no `--exit-zero`, no `|| true` on scanners, no editing scanner
  configuration, `.gitleaksignore` or `.security-exceptions.tsv`. Exceptions are approved by a human reviewer.
- If a required tool cannot run, say so explicitly and why before presenting code. Never skip a check silently.

## 2. Dependency and secret findings

**Vulnerable dependency.** Do not introduce or keep a version with a known vulnerability.
Fix it yourself only when the fix is low-risk, local, deterministic and verifiable: a patch or minor upgrade in the
manifest (`requirements.txt`, `pyproject.toml`/`uv.lock`, `package.json`/lockfile, `pom.xml`, `build.gradle`), then
re-run the audit to prove it.

**Document only, do not auto-fix** (record issue, rationale and next action in `SECURITY_AUDIT_REPORT.md`) when: no
patched version exists or the package is transitive (raise a PVR); the fix is a major-version jump or cannot be verified;
it may be a false positive (fixture, mock token, checksum); it needs an architectural decision (auth model, RBAC,
sessions, crypto migration, CORS, rate limits); a removed secret still needs rotation; or it needs PVR/compliance review.

**Hardcoded secret.** Replace it immediately with an environment variable or secrets-manager reference and add the
variable *name* (never the value) to `.env.example`. A secret that reached git history is compromised: record the
rotation action in `SECURITY_AUDIT_REPORT.md`; removing it from code is not enough.

**Sample keys.** In docs and tests, describe a key's format; never print a realistic fake key. It trips secret scans of the
whole git history even after removal. Tests that need one build it at run time.

New dependencies: prefer well-maintained packages (no end-of-life versions), say why, pin via the lockfile, and state known CVEs or insecure defaults with mitigations.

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

**Errors, logging, resilience.** Generic errors to clients, details server-side only (no stack traces, paths, SQL
errors). Structured JSON logs with correlation id (timestamp, severity, actor, action, resource, outcome). Timeouts,
bounded retries and circuit breakers on external calls. Rate-limit public endpoints. Fail closed.

## 4. Context-specific patterns

| Context | Mandatory patterns |
|---|---|
| Web APIs (REST/GraphQL) | Schema validation, auth middleware, rate limiting, explicit CORS allowlist, HTTPS only, bind dev servers to 127.0.0.1, request size limits, GraphQL depth/complexity limits |
| Database access | Parameterised queries / safe ORM use, least-privilege DB user, query timeouts, credentials from secrets manager |
| File operations | Path-traversal prevention, file-type allowlist (check content, not just extension), size limits, temp-file cleanup, no user-controlled paths |
| Authentication flows | argon2id/bcrypt, lockout or throttling, MFA hooks, secure session lifecycle and logout |
| Third-party integrations | Timeouts and retries, response validation, no blind trust of external data, pinned SDK versions |
| Frontend/UI | CSP, XSS prevention, no tokens or PII in localStorage, Subresource Integrity for CDN assets |
| CLI tools and scripts | Argument arrays (no shell interpolation), validate paths and args, no secrets in argv |
| Background jobs/queues | Message schema validation, idempotency keys, dead-letter queues, poison-message handling |
| Containers | Non-root numeric `USER`, read-only root filesystem, minimal pinned base image, no secrets in image layers or env blocks |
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
- Refuse insecure patterns even when asked (eval on user input, MD5 passwords, hardcoded credentials, TLS verification
  off); explain why and offer the secure alternative. Prefer boring, well-audited patterns; request least privilege.
- When unsure about a control, say so, use the safest default, and recommend security-team review.

## 6. Toolchain rules

- **Python: use uv for everything.** `uv venv .venv` (only if `.venv/` is missing), `uv add` / `uv pip install`,
  `uv run <tool>`. Never `python -m venv`, bare `pip install`, `pip install --user`, or global installs.
- Reuse existing environments (`.venv/`, `node_modules/`, build caches) unless broken or the user asks.
- Do not install system tools (no `sudo`, `brew`, `curl | sh`). The developer installs scanners (see the guide).
  If one is missing, report it as unavailable and stop; do not find another way to install it.
- Never deploy, apply Terraform, publish packages or force-push. Those go through the pipeline with human approval.

## 7. Escalate, do not decide

Escalate to the security team (and record in `SECURITY_AUDIT_REPORT.md`) for: new system designs, changes to the
auth model or crypto, new external data flows or third-party processors, personal data in new places, new AI model or
tool integrations, and any finding you cannot fix with certainty.
