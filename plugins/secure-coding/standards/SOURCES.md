# Where the coding rules come from

The rules in `secure-coding-standards.md` are written for this plugin. The sources below were used for what to cover and for numbers such as
key and password lengths. The rules cite them; they do not quote them. Everything was read on 1 January 2027.

Claude does not load this file. It is for people who review or change the rules.

## Sources and their terms

| Source | Version | Terms, and how we use it |
|---|---|---|
| [OWASP Top 10](https://top10.owasp.org/2025/0x00_2025-Introduction/) | 2025 | Creative Commons, share-alike in the [project repository](https://github.com/OWASP/Top10). Category ids only |
| [OWASP ASVS](https://github.com/OWASP/ASVS) | 5.0.0 (May 2025) | CC BY-SA 4.0. Section numbers only |
| [OWASP Top 10 for LLM Applications](https://genai.owasp.org/resource/owasp-genai-llm-top-10-2026/) | 2026 | CC BY-SA 4.0. Entry ids only |
| [CWE](https://cwe.mitre.org/) and the [CWE Top 25](https://cwe.mitre.org/top25/archive/2026/2026_cwe_top25.html) | 2026 list | [Free to use, with MITRE's notice on copies](https://cwe.mitre.org/about/termsofuse.html). Ids only. CWE is a trademark of The MITRE Corporation |
| [NIST SP 800-218, SSDF](https://csrc.nist.gov/pubs/sp/800/218/final) | 1.1 (final). Version 1.2 is a draft of 17 Dec 2025 and is not used | Not subject to copyright in the United States; NIST asks for attribution |
| [NIST SP 800-63B](https://pages.nist.gov/800-63-4/sp800-63b/authenticators) | Revision 4 | As above |
| [NIST cryptographic transitions](https://csrc.nist.gov/projects/crypto-transitions) | Update of 30 Dec 2026 | As above |
| [CSA Quantum-Safe Handbook](https://www.csa.gov.sg/resources/publications/quantum-safe-handbook-and-quantum-readiness-index/) | Version 1, 16 Jul 2026 | Cited and summarised in our own words |
| [CA/Browser Forum TLS Baseline Requirements](https://github.com/cabforum/servercert) | 2.3.2, 3 Dec 2026 | Cited for the allowed keys and lifetimes |
| [GovTech control catalogue](https://info.standards.tech.gov.sg/control-catalog/) (SSP, IM8 Reform) | Live site, Nov 2026 | The [site's terms](https://info.standards.tech.gov.sg/terms-of-use) restrict copying and adapting. Control ids only, with our own reading of each |

**When you change a rule,** write it from what the code must do. Do not paste or lightly edit text from a source: a share-alike licence does not
fit this repository's MIT licence, and the GovTech site's terms do not allow it.

## Rule by rule

| Rule | OWASP Top 10 | ASVS 5.0.0 | SSP control | Other |
|---|---|---|---|---|
| R1 to R2 | A01 | V8.2, V8.3, V8.4, V13.2 | AS-7, AC-1 | CWE Top 25: 306, 284, 862, 288, 269, 863 |
| R3 | A01 | V15.3 | | |
| R4 | A01 | V1.3, V13.2, V15.3 | | CWE Top 25: 918 |
| R5 | A07 | V6.2, V6.3 | AS-5, AS-15, AC-2, AC-12 | SP 800-63B-4, section 3.1.1.2 |
| R6 | A07 | V6.3, V2.4 | AS-4, AC-24 | SP 800-63B-4, section 3.2.2 |
| R7 | A07, A01 | V3.3, V3.5, V7.2, V7.3, V7.4 | AS-11 | |
| R8 | A07, A08 | V9.1, V9.2 | | |
| R9 | A04, A06 | V14.1, V14.2 | DP-1, DP-10 | Singapore PDPA |
| R10 | A09 | V14.2, V14.3, V16.2 | LM-19, SD-8 | |
| R11 | A01 | V2.4, V15.3 | LM-4, LM-5 | |
| R12 | A04 | V11.1, V12.1, V12.2, V12.3, V14.2 | DP-2, DP-3, CK-2, CK-3, CK-4 | |
| R13 | A04, A07 | V13.3 | AS-8, CS-3, SD-1 | |
| R14 | A04 | V11.2, V11.3, V11.4, V11.5, V11.6 | AS-6, AS-14, CK-1 | See "Algorithms" below |
| R15 | A04 | V12.2, V12.3, V3.4 | AS-10, DP-3 | |
| R16 | A05 | V2.2, V1.1 | AS-1 | CWE Top 25: 20 |
| R17 | A05 | V1.2, V1.3 | AS-2 | CWE Top 25: 78, 89, 94 |
| R18 | A05 | V1.2, V1.3, V3.2, V3.4 | AS-3, AS-9 | CWE Top 25: 79 |
| R19 | A08 | V1.5 | | CWE Top 25: 502 |
| R20 | A01, A06 | V5.2, V5.3, V5.4 | AS-12 | CWE Top 25: 22, 434 |
| R21 | A03 | V15.1, V15.2 | SC-4, SD-5, CS-1 | SSDF PW.4 |
| R22 | A10 | V16.5, V13.4 | AS-13 | |
| R23 | A06, A10 | V2.4, V15.2, V16.5 | | |
| R24 | A09 | V16.2, V16.3, V16.4 | LM-4, LM-15 | |
| R25 | A02 | V13.4, V3.4, V4.3 | | SSDF PW.9 |
| R26 | A02 | | CS-2, CS-4, CS-6 | |
| R27 | A02 | V13.2 | NS-3, DP-2, AC-1 | |
| R28 to R31 | | | GA-9, GA-15, GA-16, GA-17 | LLM01, LLM02, LLM03, LLM06, LLM10 |
| Scanner findings | A03 | V15.1 | SD-4, SD-5, SD-6, ST-5 | SSDF RV.1, RV.2, PW.7 |

The ASVS sections and SSP controls are our mapping. They show where a rule came from, not that code which follows the rule meets the whole control.

## Algorithms (R14 and R15)

Your agency's cryptographic policy comes first. Check this section again at least twice a year: the dates moved on 30 December 2026.

**What the authorities say**

- **NIST**, [per-algorithm timelines](https://csrc.nist.gov/projects/crypto-transitions/timelines), written for the United States:
  - AES, SHA-256 and longer, ML-KEM, ML-DSA and SLH-DSA are acceptable with no end date. ML-KEM-768 and ML-DSA-65 are the recommended default sizes.
  - Elliptic curves below 384 bits (the page names P-256 and Ed25519) are deprecated now and disallowed for new protection after 2027.
  - RSA and P-384 or larger are acceptable through 2028, then deprecated. NIST plans to disallow them for new protection after 2032.
  - An older key exchange may still be one half of a hybrid with ML-KEM. We read that as covering X25519MLKEM768, which CSA's handbook also describes. X25519 alone is not a long-term choice.
- **CSA**, [Quantum-Safe Handbook](https://www.csa.gov.sg/resources/publications/quantum-safe-handbook-and-quantum-readiness-index/) (16 July 2026):
  move to AES-256 and hashes of 256 bits or more, ML-KEM for key exchange, and ML-DSA or SLH-DSA for signatures. Hybrids are a sound interim step.
- **CSA dates**, [October](https://www.csa.gov.sg/news-events/press-releases/csa-sets-out-quantum-safe-migration-timeline-for-organisations-and-launches-new-grant/) and
  [December 2026](https://www.csa.gov.sg/alerts-and-advisories/advisories/ad-2026-020): owners of critical information infrastructure submit a plan by 31 March 2027
  and finish by the end of 2031. Other exposed organisations are advised to plan by 2027 and finish by 2035.
- **GovTech**, [DP-2 and DP-3](https://info.standards.tech.gov.sg/control-catalog/cybersecurity/dp/): encrypt stored data and data in transit, with TLS 1.2 as the minimum.
  The data protection controls name no cipher, curve or post-quantum algorithm.
- **OWASP**, [password storage](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html): the smallest argon2id setting is 19 MiB, 2 passes, 1 lane. Without argon2id: scrypt.

**What you can use today**

| Where | Key exchange (X25519MLKEM768) | ML-DSA |
|---|---|---|
| Browsers | On by default in Chrome and Edge 131, Firefox 132, Safari 26 | Not for website certificates |
| OpenSSL | On by default from 3.5 | From 3.5 |
| Node.js | On by default from 22.20 and 24.5 | From 24.5 |
| Go | On by default from 1.24 | No public package in 1.26 |
| Java | On by default from JDK 27 | API from JDK 24, not in its TLS |
| Python | Depends on the OpenSSL that it was built with | Depends on the library |
| AWS | KMS, Secrets Manager, S3 and CloudFront; load balancers need a post-quantum policy that you select | KMS keys and AWS Private CA |
| Public certificate authorities | Not applicable | **Not allowed** for website certificates |

From [Cloudflare's support list](https://developers.cloudflare.com/ssl/post-quantum-cryptography/pqc-support/) and
[AWS](https://aws.amazon.com/security/post-quantum-cryptography). The Python row is our own understanding.

**Public website certificates.** The [CA/Browser Forum rules](https://github.com/cabforum/servercert/blob/main/docs/BR.md) (version 2.3.2, 3 December 2026) allow only
RSA and the curves P-256, P-384 and P-521. A certificate lasts at most 200 days now, 100 days from 15 March 2027 and 47 days from 15 March 2029, so renewal must be automatic.
Recorded traffic is protected by the key exchange, not by the certificate. Turn the hybrid exchange on first; the certificate can follow when authorities may issue one.

## Choices that are ours

- **Order.** Access, identity and data security come first. Access and identity hold seven places in the 2026 CWE Top 25, and the other controls exist to protect the data.
- **RSA 3072.** NIST still accepts 2048 bits; we ask for more in new work.
- **P-384 over P-256.** This follows NIST's December 2026 dates. P-256 is still widely accepted, and an agency may allow it.
- **Combining sources.** No single source recommends the whole algorithm table. We took the choice that satisfies NIST and CSA and that common libraries support.
- **Notes in code.** Only files where a mistake has security consequences carry a note, so that the notes stay worth reading.
- **Default limits.** The password length default of 15 is the NIST minimum for a password used alone. The 12-hour session is the plugin's own default.
