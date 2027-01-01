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
| [GovTech control catalogue](https://info.standards.tech.gov.sg/control-catalog/) (SSP, IM8 Reform) | Live site, Nov 2026 | The [site's terms](https://info.standards.tech.gov.sg/terms-of-use) restrict copying and adapting. Control ids only, with our own reading of each |

**When you change a rule,** write it from what the code must do. Do not paste or lightly edit text from a source: a share-alike licence does not
fit this repository's MIT licence, and the GovTech site's terms do not allow it.

## Rule by rule

| Rule | OWASP Top 10 | ASVS 5.0.0 | SSP control | Other |
|---|---|---|---|---|
| R1 to R2 | A01 | V8.2, V8.3, V8.4, V13.2 | AS-7, AC-1 | CWE Top 25: 306, 284, 862, 288, 269, 863 |
| R3 | A01 | V15.3 | | |
| R4 | A01 | V1.3, V13.2, V15.3 | | CWE Top 25: 918 |
| R5 | A07 | V6.2, V6.3, V11.4 | AS-5, AS-6, AS-15, AC-2, AC-12 | SP 800-63B-4, section 3.1.1.2 |
| R6 | A07 | V6.3, V2.4 | AS-4, AC-24 | SP 800-63B-4, section 3.2.2 |
| R7 | A07, A01 | V3.3, V3.5, V7.2, V7.3, V7.4 | AS-11 | |
| R8 | A07, A08 | V9.1, V9.2 | | |
| R9 | A05 | V2.2, V1.1 | AS-1 | CWE Top 25: 20 |
| R10 | A05 | V1.2, V1.3 | AS-2 | CWE Top 25: 78, 89, 94 |
| R11 | A05 | V1.2, V1.3, V3.2, V3.4 | AS-3, AS-9 | CWE Top 25: 79 |
| R12 | A08 | V1.5 | | CWE Top 25: 502 |
| R13 | A01, A06 | V5.2, V5.3, V5.4 | AS-12 | CWE Top 25: 22, 434 |
| R14 | A04, A07 | V13.3 | AS-8, CS-3, SD-1 | |
| R15 | A04 | V11.2, V11.3, V11.4, V11.5 | AS-14 | |
| R16 | A04 | V11.2, V11.6 | CK-1 | NIST cryptographic transitions |
| R17 | A04 | V12.1, V12.2, V12.3, V3.4 | AS-10, DP-2, DP-3 | |
| R18 | A03 | V15.1, V15.2 | SC-4, SD-5, CS-1 | SSDF PW.4 |
| R19 | A10 | V16.5, V13.4 | AS-13 | |
| R20 | A06, A10 | V2.4, V15.2, V16.5 | | |
| R21 | A09 | V16.2, V16.3, V16.4 | LM-4, LM-15 | |
| R22 | A09 | V14.2, V14.3, V16.2 | LM-19 | Singapore PDPA |
| R23 | A02 | V13.4, V3.4, V4.3 | | SSDF PW.9 |
| R24 | A02 | | CS-2, CS-4, CS-6 | |
| R25 | A02 | V13.2 | NS-3, DP-2, AC-1 | |
| R26 to R29 | | | GA-9, GA-15, GA-16, GA-17 | LLM01, LLM02, LLM03, LLM06, LLM10 |
| Scanner findings | A03 | V15.1 | SD-4, SD-5, SD-6, ST-5 | SSDF RV.1, RV.2, PW.7 |

The ASVS sections and SSP controls are our mapping. They show where a rule came from, not that code which follows the rule meets the whole control.

## Choices that are ours

- **Order.** Access and identity come first, because they hold seven places in the 2026 CWE Top 25 and OWASP ranks broken access control first.
- **Public keys (R16).** On 30 December 2026 NIST deprecated elliptic curves below 384 bits, including P-256 and Ed25519, with disallowance
  after 2027, and plans to deprecate RSA and larger curves after 2028. That guidance is American. A Singapore agency's own cryptographic policy comes
  first where it says something else.
- **Notes in code.** Only files where a mistake has security consequences carry a note, so that the notes stay worth reading.
- **Default limits.** The password length default of 15 is the NIST minimum for a password used alone. The 12-hour session is the plugin's own default.
