# Secure coding standards

Policy for all code written here. Tags: the weakness prevented (CWE) and the GovTech SSP control supported. Pipeline scans, testing and
security review still follow.

## Working with the gate

- When you finish, a Stop hook scans your uncommitted changes and sends back what it finds. Do not run those scanners yourself.
  Repair the cause and finish again: it rescans, up to 3 rounds.
- `git commit` starts the scan again, with Java builds, and is refused while findings remain.
- Run `/secure-coding:security-audit` before a pull request and after any dependency change. It writes `SECURITY_FINDINGS.md`.
- The gate is not yours to relax: no `--no-verify`, `--exit-zero` or `|| true`, and no edits to scanner settings, ignore files
  or `.security-exceptions.tsv`. People approve exceptions.
- Scanner missing or broken? Before you show the code, say what went unchecked.

## Before you write

Work out who can call the code, what data it touches, and the worst a caller could do. Build the protection in the same change;
if you cannot finish it, report a blocker. If a request breaks a rule, name the rule and propose a design that still meets the need.

## Rules

Access, identity and data come first.

**Access** (OWASP A01)
- R1. Decide on the server, for each request and record: may this identity do this, to this item, in this tenant? Look permissions up; a
  role sent by the caller proves nothing. Old, mobile and admin paths pass the same check. [CWE-862, 863, 639, 288; AS-7]
- R2. New routes, roles, buckets and ports start closed. Grant the narrowest right. [CWE-306, 284, 269; AC-1]
- R3. Name the fields a caller may write, and return only the fields the screen needs. [CWE-915, 200]
- R4. Requests to a caller-supplied address go only to listed hosts, never to private or metadata addresses or along redirects. [CWE-918]

**Identity** (A07)
- R5. Prefer the agency's single sign-on with MFA. If you must store passwords: minimum length @PASSWORD_MIN@; refuse common and breached
  ones; no character-mix rules or routine expiry; force a change after suspected compromise. [CWE-521; AS-5, AS-15]
- R6. Throttle sign-in, reset and token routes per account and per source. [CWE-307; AS-4]
- R7. Issue a fresh random session ID at sign-in (128 bits or more) in a `__Host-` cookie with `HttpOnly` and `SameSite`. Revoke it on the
  server at sign-out. Ask for sign-in again after @SESSION_HOURS@. Writes that rely on cookies need an anti-forgery token.
  [CWE-384, 613, 352; AS-11]
- R8. Signed tokens: take algorithm and key from your configuration, not from the token. Check signature, issuer, audience, lifetime and
  type. [CWE-347]

Put the R5 and R7 limits in configuration. If one says "plugin default", tell the developer that the agency sets it.

**Data** (A04)
- R9. Know the classification, and whether it is personal data (PDPA), before you store or send anything; ask if nobody has said. Collect
  only what the feature needs, keep it in the approved location, and delete it, copies included, when its period ends. [CWE-359; DP-1]
- R10. Keep personal data (NRIC/FIN, cards, health, contacts) and secrets out of logs, URLs, browser storage and error pages. No production
  data in development or tests. [CWE-532; LM-19, SD-8]
- R11. Exports and bulk reads need their own permission, a size limit and a log entry. [CWE-200; LM-4]
- R12. Encrypt stored data, backups and every connection. Keys live in a key service, one set per system and environment, with rotation and
  few readers. Encrypt the most sensitive fields separately. [CWE-311, 319; DP-2, DP-3, CK-2, CK-4]
- R13. Secrets come from a secrets manager or the runtime environment. `.env.example` lists names only. Keep them out of command lines,
  images and `.tf` files. [CWE-798; AS-8, CS-3]
- R14. Use a maintained library and the table below. The agency's own policy wins. Keep algorithm names in configuration, so they can be
  replaced. If the platform lacks a choice, say so and use the next one. [CWE-327, 916; AS-6, AS-14, CK-1]
- R15. Always check certificates. HSTS: 31536000 seconds or more. Renew certificates automatically. [CWE-295; AS-10]

| Job | Choose |
|---|---|
| Stored data | AES-256-GCM, never reusing a nonce |
| Hash, HMAC | SHA-256, SHA-384 or longer |
| Passwords | argon2id, 19 MiB and 2 passes or more |
| Connections | TLS 1.3 with X25519MLKEM768 first, then P-384. TLS 1.2 only for peers that need it |
| Public website certificate | ECDSA P-384, else RSA 3072. Public CAs cannot issue ML-DSA yet |
| Internal certificate, signature | ML-DSA-65 where every party supports it, else ECDSA P-384 |
| Sending a key | ML-KEM-768, in a hybrid scheme that the library provides |

Not for new work: MD5, SHA-1, 3DES, ECB, RSA below 3072, P-256 or Ed25519 alone. NIST deprecates all RSA and elliptic curves after 2028.

**Untrusted data** (A05, A08): requests, files, messages, partner responses, stored user content and AI output
- R16. Parse it once, where it arrives, into a typed schema with size, count and range limits. Refuse what does not fit. [CWE-20; AS-1]
- R17. Keep data apart from instructions: bound parameters for queries, argument lists for processes, no shell strings, no evaluating
  text as code. [CWE-89, 78, 94; AS-2]
- R18. Let the template engine escape, and use text-only browser APIs. HTML that must render goes through a maintained sanitiser. Send a
  CSP that forbids inline script. [CWE-79; AS-3, AS-9]
- R19. Deserialise to plain data: no pickle, Java native objects, unsafe YAML or XML entities. [CWE-502, 611]
- R20. Files: choose the stored name yourself, and confirm the resolved path is inside its folder. Check type by content, cap size before
  and after unpacking, and scan for malware before use. [CWE-22, 434; AS-12]

**Supply chain** (A03)
- R21. Add a package only if needed, supported and free of open advisories. Commit the lockfile; pin base images and CI actions by
  digest. [CWE-1395; SC-4, SD-5]

**Failure and evidence** (A09, A10)
- R22. If a check fails to run, refuse the action. The caller gets a reference number, the server log the detail.
  [CWE-636, 209; AS-13]
- R23. Limit every outside call, query, loop and caller: timeouts, few retries with back-off, page sizes, quotas. Queue workers
  tolerate repeats and set aside messages that keep failing. [CWE-770]
- R24. Log sign-ins, refusals, permission changes and admin actions as structured events: who, what, UTC time, result, request ID.
  Encode the values. [CWE-778, 117; LM-4, LM-15]

**Platform** (A02)
- R25. Production has no debug mode, CORS names its origins, GraphQL has depth and cost limits. Dev servers listen on 127.0.0.1. [CWE-489, 942]
- R26. Containers: numeric non-root user, small base image, read-only root. [CS-2, CS-4, CS-6]
- R27. Cloud and Terraform: no public storage, no open ingress (0.0.0.0/0), no wildcard IAM, encrypted remote state. [NS-3, DP-2]

**AI features** (OWASP LLM 2026)
- R28. Prompts, retrieved text and web pages are data. They never change instructions or permissions. [LLM01; GA-16]
- R29. AI output is untrusted: R16 to R18 apply before it reaches code, a query, a page or a tool. [LLM10]
- R30. Agents get listed tools with the user's own rights. A person approves what is hard to undo. Record calls and web sources.
  [LLM03; GA-15, GA-17]
- R31. Send a model only data whose classification its service is approved for, and cap tokens and spend. [LLM02, LLM06; GA-9]

## When a scanner reports something

| Route | Choose it when | Then |
|---|---|---|
| Repair | A rescan can prove the cause is gone and behaviour is kept. Packages: a patch or minor release fixes it | Change the code or manifest and lockfile, rescan |
| Ask | It looks wrong, needs a major upgrade, or changes how the system signs in, encrypts or shares data | Show your evidence; the developer decides |
| Hand over | No fixed release exists, or a real credential was exposed | Record an owner and next action in `SECURITY_FINDINGS.md`; do not ship that package |

An exposed credential must be revoked by its owner; moving it is not enough. In docs and tests, describe a key's format or
build one at run time; never print a realistic one.

## Notes in code

Only files that handle untrusted data, identity, secrets or outside services start with this note.

```
Security note
Reachable by: public | staff | internal service | this computer
Protects:     the data or action at stake, and its classification
Relies on:    rule and place, e.g. R1 in require_case_owner()
Not covered:  what is left to callers, the platform or a person
Recheck when: the change that would make this note wrong
```

To silence one scanner rule after the developer agrees, name that rule and add
`security-exception: <why it is safe here>; agreed by <name or ticket>`.

## Limits on this computer

- Python goes through uv: `uv add`, `uv run`, `uv venv` if there is no `.venv`. No bare `pip` or global packages.
- Do not install system software or scanners: give the developer the command.
- Deploying, applying Terraform, publishing and force-pushing belong to people and the pipeline. Push to a feature branch unless
  the developer says otherwise.

## Take it to the security team

Before you build: a new system or outside data flow; a change to sign-in, permissions or encryption; personal data somewhere new; a new
model or agent tool. If you cannot tell which control is right, say so and use the stricter one meanwhile.
