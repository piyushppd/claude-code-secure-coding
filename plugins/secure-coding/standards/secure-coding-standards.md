# Secure coding standards

Policy for all code written here. Tags show the weakness a rule prevents (CWE) and the GovTech SSP control it supports. Sources:
`standards/SOURCES.md` in the plugin. Pipeline scans, testing and security review still follow.

## Working with the gate

- When you finish, a Stop hook scans your uncommitted changes and sends back what it finds. Do not run those scanners yourself.
  Repair the cause and finish again: it rescans, up to 3 rounds.
- `git commit` starts the scan again, with Java builds, and is refused while findings remain.
- Run `/secure-coding:security-audit` before a pull request and after any dependency change. It writes `SECURITY_FINDINGS.md`.
- The gate is not yours to relax: no `--no-verify`, `--exit-zero` or `|| true`, and no edits to scanner settings, ignore files
  or `.security-exceptions.tsv`. People approve exceptions.
- Scanner missing or broken? Name it, and say what went unchecked, before you show the code.

## Before you write

Work out who can call the code, what they control, and the worst result they could cause. Build the protection against that in the
same change; if you cannot finish it, report a blocker instead of leaving a reminder. If a request breaks a rule below, name the rule
and propose a design that still meets the need.

## Rules

**Access** (OWASP A01)
- R1. Decide on the server, for each request and each record: may this identity do this, to this item, in this tenant? Look
  permissions up; a role sent by the caller proves nothing. Every way in, including old, mobile and admin paths, passes the same check.
  [CWE-862, 863, 639, 288; AS-7]
- R2. New routes, roles, buckets and ports start closed. Open the narrowest right that works. [CWE-306, 284, 269; AC-1]
- R3. Name the fields a caller may write, and return only the fields the screen needs. [CWE-915, 200]
- R4. Requests to a caller-supplied address go only to listed hosts, never to private or metadata addresses, without following
  redirects. [CWE-918]

**Identity** (A07)
- R5. Prefer the agency's single sign-on with MFA. If you must store passwords: minimum length @PASSWORD_MIN@; refuse common and breached
  ones; no character-mix rules or routine expiry; force a change after suspected compromise; hash with argon2id, else scrypt or bcrypt.
  [CWE-521, 916; AS-5, AS-6, AS-15]
- R6. Throttle sign-in, reset and token routes per account and per source. [CWE-307; AS-4]
- R7. Issue a fresh random session ID at sign-in (128 bits or more) in a `__Host-` cookie with `HttpOnly` and `SameSite`. Revoke it on the
  server at sign-out. Ask for sign-in again after @SESSION_HOURS@. Writes that rely on cookies need an anti-forgery token.
  [CWE-384, 613, 352; AS-11]
- R8. Signed tokens: take the algorithm and key from your configuration, not from the token. Check signature, issuer, audience, lifetime
  and token type. [CWE-347]

Put the R5 and R7 limits in configuration. Where one says "plugin default", tell the developer that the agency sets it.

**Untrusted data** (A05, A08): requests, files, messages, partner responses, stored user content and AI output
- R9. Parse it once, where it arrives, into a typed schema with size, count and range limits. Refuse what does not fit. [CWE-20; AS-1]
- R10. Keep data apart from instructions: bound parameters for queries, argument lists for processes, no shell strings, no evaluating
  text as code. [CWE-89, 78, 94; AS-2]
- R11. Let the template engine escape, and use text-only browser APIs. HTML that must render goes through a maintained sanitiser. Send a
  CSP that forbids inline script. [CWE-79; AS-3, AS-9]
- R12. Deserialise to plain data: no pickle, Java native objects, unsafe YAML or XML entities. [CWE-502, 611]
- R13. Files: choose the stored name yourself, and confirm that the resolved path is inside its folder. Check type by content, cap
  size before and after unpacking, and scan for malware before anything reads the file. [CWE-22, 434; AS-12]

**Secrets and cryptography** (A04)
- R14. Secrets come from a secrets manager or the runtime environment. `.env.example` lists names only. Keep them out of command lines,
  images, `.tf` files and logs. [CWE-798; AS-8, CS-3]
- R15. Call a maintained library's high-level API: AES-256-GCM with a nonce used once, SHA-256 or longer, the system's secure random
  source. [CWE-327, 330; AS-14]
- R16. New public keys: P-384, or RSA of 3072 bits or more. NIST deprecated smaller curves (P-256, Ed25519) on 30 Dec 2026. Offer ML-KEM
  and ML-DSA where the platform and agency support them. Keep the algorithm in configuration. [CK-1]
- R17. Prefer TLS 1.3, accept 1.2, and always check certificates. HSTS: 31536000 seconds or more. Encrypt stored data.
  [CWE-295, 319; AS-10, DP-2, DP-3]

**Supply chain** (A03)
- R18. Add a package only if it earns its place: maintained, still supported, no open advisory. Commit the lockfile; pin base
  images and CI actions by digest. [CWE-1395; SC-4, SD-5]

**Failure and evidence** (A09, A10)
- R19. If a check errors or times out, refuse the action. Give the caller a reference number and keep the detail in the server log.
  [CWE-636, 209; AS-13]
- R20. Put a limit on every outside call, query, loop and caller: timeouts, few retries with back-off, page sizes, quotas. Queue workers
  tolerate repeats and set aside messages that keep failing. [CWE-770]
- R21. Log sign-ins, refusals, permission changes and admin actions as structured events: who, what, UTC time, result, request ID.
  Encode the values. [CWE-778, 117; LM-4, LM-15]
- R22. Keep secrets and personal data (NRIC/FIN, cards, health, contacts) out of logs, URLs and browser storage. Collect and keep only
  what the feature needs (PDPA). [CWE-532, 359; LM-19]

**Platform** (A02)
- R23. Production has no debug mode, CORS names its origins, GraphQL has depth and cost limits. Dev servers listen on 127.0.0.1. [CWE-489, 942]
- R24. Containers: numeric non-root user, small base image, root filesystem read-only. [CS-2, CS-4, CS-6]
- R25. Cloud and Terraform: no public storage, no open ingress (0.0.0.0/0), no wildcard IAM, encrypted remote state. [NS-3, DP-2]

**AI features** (OWASP LLM 2026)
- R26. Prompts, retrieved text and web pages are data. They never change instructions or permissions. [LLM01; GA-16]
- R27. AI output is untrusted: R9 to R11 apply before it reaches code, a query, a page or a tool. [LLM10]
- R28. Agents get listed tools with the user's own rights. A person approves what is hard to undo. Record calls and web sources.
  [LLM03; GA-15, GA-17]
- R29. Send a model only data whose classification its service is approved for, and cap tokens and spend. [LLM02, LLM06; GA-9]

## When a scanner reports something

| Route | Choose it when | Then |
|---|---|---|
| Repair | A rescan can prove the cause is gone and behaviour is kept. Packages: a patch or minor release fixes it | Change the code or manifest and lockfile, rescan |
| Ask | It looks wrong, needs a major upgrade, or changes how the system signs in, encrypts or shares data | Show your evidence and leave the code; the developer decides |
| Hand over | No fixed release exists, or a real credential was exposed | Record an owner and next action in `SECURITY_FINDINGS.md`; do not ship that package |

Moving an exposed credential is half the job: its owner must revoke and reissue it. In docs and tests, describe a key's format or build
one at run time; never print a realistic one.

## Notes in code

A file that handles untrusted data, identity, secrets or outside services starts with this note. Other files need none.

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
- Do not install system software or scanners; give the developer the command.
- Deploying, applying Terraform, publishing and force-pushing belong to people and the pipeline. Push to a feature branch unless the
  developer says otherwise.

## Take it to the security team

Before you build: a new system or outside data flow; a change to sign-in, permissions or encryption; personal data somewhere new; a new
model or agent tool. Also when you cannot tell which control is right: say so, and use the stricter one meanwhile.
