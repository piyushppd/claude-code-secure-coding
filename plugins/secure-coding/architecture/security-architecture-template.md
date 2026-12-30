# Security architecture: <<system name>>

<!-- guide: Fill every <<placeholder>> and delete every guide comment. Keep the numbered headings and control rows.
Control rows: every control in a published GovTech System Security Plan (SSP) profile (IM8 Reform), except those listed in
section 18. Never type a level: `arch_doc.py levels` fills the Level column from the SSP profile row below. Parameter
values (days, account types, locations) are not in the published profiles: the agency sets them.
SSP profile: keep the default until a person confirms it or chooses another, then write the exact name, for example Low-Risk
Cloud (`user:2026-01-31`). Add a second one before the brackets with +, for example Medium-Risk Cloud + Generative AI
(default, to be confirmed by the system owner). Leave the SSP source row as it is. -->

**Handling:** This document describes the system's defences and weaknesses. Keep it, its diagram and its two model files in a
private repository that is approved for the data classification below, share them only with people who need them, and do not
publish them.

| Item | Value |
|---|---|
| Status | Draft for human review |
| Data classification | <<classification, or "To be confirmed by the system owner">> |
| SSP profile | Medium-Risk Cloud (default, to be confirmed by the system owner) |
| SSP source | [Published SSP profiles](https://info.standards.tech.gov.sg/ssp/), updated 19 Nov 2026 (Generative AI: 11 Nov 2026), read 30 Dec 2026. The site gives no version number |
| Generated on | <<YYYY-MM-DD>> |
| Source revision | <<git commit, plus "with uncommitted changes" if so>> |

**How to read the control tables.** *Implemented*: seen in code or configuration. *Documented*: described in a document,
diagram or by the user, not seen in code or configuration. *Partial*: only part is met. *Gap*: the sources show it is
missing. *Unknown*: the sources do not say. *Not applicable*: does not apply, with the reason. *Level*: 0, 1 or 2 in the
SSP profile above, where 0 is mandatory. Until the system owner confirms the profile, the levels are provisional and a status
cannot be read as compliant or non-compliant. This is a design description, not an assessment: it does not show that a control works in the running system.

## 1. Summary

<!-- guide: Five to eight sentences: what the system does, who uses it, where it runs, and the most important gaps. -->
<<summary>>

## 2. Scope and context

<!-- guide: Users and roles, external systems, environments (Dev, UAT, Prod), what is out of scope, assumptions. -->
<<scope and context>>

## 3. Architecture overview

<!-- guide: One Mermaid flowchart with a subgraph for each trust boundary. Draw only components and flows a source shows.
Name the draw.io file that `arch_doc.py draw` writes next to this document. -->
Editable diagram: `<<name of the .drawio file>>` in this folder.

<<mermaid diagram>>

| Component | Purpose | Technology | Trust zone | Source |
|---|---|---|---|---|
| <<component>> | <<purpose>> | <<technology>> | <<zone>> | <<source>> |

## 4. Delta from baseline

<!-- guide: One row for each line of `arch_doc.py delta`, and no other rows. Item: the key, for example component:cache.
Change: Added, Changed, Removed or Not built yet. Security impact: start with Higher, Lower, No change or Unknown, then
why. Related controls: only published controls whose statement covers the change, or "No matching SSP control". Decision:
Pending; people fill it in. With no baseline, or no differences, say so and delete the table. -->
<<baseline: its source files, date and commit, and the number of changes by type>>

| Item | Change | Baseline | Now | Security impact | Related controls | Date and commit | Decision |
|---|---|---|---|---|---|---|---|
| <<type:id>> | <<change>> | <<baseline>> | <<now>> | <<impact>> | <<controls>> | <<date and commit>> | Pending |

## 5. Data protection and cryptography

| Data flow | From | To | Data and classification | Protocol and encryption | Authentication | Source |
|---|---|---|---|---|---|---|
| <<flow>> | <<from>> | <<to>> | <<data>> | <<protocol>> | <<authentication>> | <<source>> |

| Control | Title | Level | Status | How it is met, or what is missing | Evidence | Next action |
|---|---|---|---|---|---|---|
| DP-1 | Data Residency | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| DP-2 | Data at Rest Encryption | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| DP-3 | Data in Transit Encryption | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| DP-4 | Central Cloud Tenant Management | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| DP-5 | Sanitisation | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| DP-6 | Witness Sanitisation and Destruction of Storage Devices | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| DP-10 | Secure Data Wipe and Verification | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| CK-1 | Cryptographic Key Establishment | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| CK-2 | Cryptographic Key Rotation | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| CK-3 | Cryptographic Key Management | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| CK-4 | Cryptographic Key Storage | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |

## 6. Identity and access

<!-- guide: Cover public users, internal users, administrators and service identities separately. -->
<<identity and access design>>

| Control | Title | Level | Status | How it is met, or what is missing | Evidence | Next action |
|---|---|---|---|---|---|---|
| AC-1 | Principle of Least Privilege | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| AC-2 | Multi-Factor Authentication (MFA) | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| AC-3 | Inactive and Expired Accounts | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| AC-4 | Access Review | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| AC-5 | Endpoint Device Hardening | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| AC-6 | Default Credentials | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| AC-7 | Singpass/Corppass for Public Users | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| AC-8 | Automated Account Lifecycle Management | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| AC-9 | Endpoint Device Management | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| AC-10 | Identity and Device-Based Access Control | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| AC-11 | Single User Endpoints | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| AC-12 | Single Sign-On (SSO) for Internal Services and Accounts | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| AC-13 | Static Credential Expiry and Rotation | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| AC-14 | Inventory of Accounts | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| AC-16 | Separation of Duties | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| AC-18 | Unauthorised Accounts | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| AC-19 | Account Provisioning Control Validation | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| AC-20 | Account Deprovisioning Control Validation | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| AC-21 | Access Authorisation Control Validation | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| AC-22 | Access Rights Binding Control Validation | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| AC-23 | Password Reuse Restrictions | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| AC-24 | Account Lockout on Failed Authentication Attempts | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |

## 7. Network security

<<network zones, entry points and allowed flows>>

| Control | Title | Level | Status | How it is met, or what is missing | Evidence | Next action |
|---|---|---|---|---|---|---|
| NS-1 | Network and System Component Segmentation | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| NS-2 | Access Restrictions on CSP Resources Outside Virtual Network | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| NS-3 | Deny by Default - Allow by Exception | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| NS-4 | Inter-Private Network Connectivity | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| NS-5 | Network and Application Layer Filtering | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| NS-6 | Valid and Trusted SSL/TLS Certificates | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| NS-7 | Secure Inter-Service Communication | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| NS-8 | Secure Cloud and On-Premises Connectivity | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| NS-9 | Intrusion Prevention System (IPS)/Intrusion Detection System (IDS) | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| NS-10 | Private Network Connectivity | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| NS-11 | Alerts on Firewall Configuration Changes | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |

## 8. Application security

<<application security design>>

| Control | Title | Level | Status | How it is met, or what is missing | Evidence | Next action |
|---|---|---|---|---|---|---|
| AS-1 | Input Validation | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| AS-2 | Parameterised Interfaces | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| AS-3 | Output Sanitisation | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| AS-4 | Authentication Mechanism Rate-Limiting | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| AS-5 | Password Requirements | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| AS-6 | Password Salting and Hashing | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| AS-7 | Access Control Check Enforcement | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| AS-8 | Secrets Management | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| AS-9 | Content Security Policy (CSP) | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| AS-10 | HTTP Strict Transport Security (HSTS) | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| AS-11 | Session Management | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| AS-12 | Malware Scanning of Uploaded Files | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| AS-13 | Exposure of Internal System Details | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| AS-14 | Secure Cryptographic Libraries | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| AS-15 | Password Change | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |

## 9. Infrastructure and containers

<<hosting, compute and container design>>

| Control | Title | Level | Status | How it is met, or what is missing | Evidence | Next action |
|---|---|---|---|---|---|---|
| IS-1 | Management Agents | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| IS-2 | Automated Patch Management Tools | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| IS-3 | Restricted Administrator Privileges | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| IS-4 | Least Functionality | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| IS-5 | Host System Hardening | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| IS-6 | Remote Administration | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| IS-7 | Malware Protection | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| IS-8 | Endpoint Detection and Response (EDR) | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| IS-9 | End-of-Support (EOS) Assets | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| IS-10 | Synchronise time clocks | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| IS-11 | Central Domain Name Registration | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| IS-12 | DNS Security Extensions (DNSSEC) | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| IS-13 | Defensive Domain Name Registration | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| IS-14 | Singapore SMS Sender ID Registry Registration | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| IS-15 | Official URL shorteners | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| CS-1 | Unique Base Container Image Tags | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| CS-2 | Minimal Base Container Images | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| CS-3 | Runtime Container Secrets | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| CS-4 | Non-Privileged Container User | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| CS-5 | Dockerfile Linting | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| CS-6 | Read-Only Container Root Filesystem | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| CS-7 | Container Image Scanning | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| CS-8 | Private Container Image Registries | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| CS-9 | Container Orchestrator API Access Control | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| CS-10 | Container Workload Segmentation | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| CS-11 | Container Runtime Security | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| DC-1 | Separate hosting | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| DC-2 | Physical Access Controls | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |

## 10. Secure development and supply chain

<<path from commit to production, its security checks, and security testing>>

| Control | Title | Level | Status | How it is met, or what is missing | Evidence | Next action |
|---|---|---|---|---|---|---|
| SD-1 | Push Protection for Secrets | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| SD-2 | Default Branch Push Permissions | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| SD-3 | Continuous Integration (CI) Tests | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| SD-4 | Static Analysis | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| SD-5 | Dependency Scanning | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| SD-6 | Secret Detection | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| SD-7 | CI Environment Variable Secrets Management | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| SD-8 | Deployment Environment Segregation | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| SD-9 | Dynamic Analysis | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| SD-10 | Secure Software Development Lifecycle (SSDLC) | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| SC-1 | Code Repository | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| SC-2 | Commit Signing | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| SC-3 | Peer Review | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| SC-4 | Dependency Manifest Version Pinning | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| SC-5 | Build and Release Process | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| SC-6 | Dependency Installation during Deployment | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| SC-7 | Software Artefact Signing | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| SC-8 | Software Artefact Signature Verification | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| SC-9 | Internal Code Collaboration and Sharing | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| ST-1 | Vulnerability Assessment | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| ST-2 | Cloud Security Posture Management | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| ST-3 | Public Vulnerability Disclosure Programme | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| ST-4 | Security Testing Programme | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| ST-5 | Vulnerability Management | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |

## 11. Logging, monitoring and observability

<!-- guide: Use the observability specs: what is logged, traced and measured, where it goes, who is alerted. -->
| Signal | Produced by | Sent to | Retention | Alert and recipient | Source |
|---|---|---|---|---|---|
| <<signal>> | <<producer>> | <<destination>> | <<retention>> | <<alert>> | <<source>> |

| Control | Title | Level | Status | How it is met, or what is missing | Evidence | Next action |
|---|---|---|---|---|---|---|
| LM-1 | Separate Log Storage | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| LM-2 | Tamper-Resistant Log Storage | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| LM-3 | Network Flow Logging | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| LM-4 | Audit Logging | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| LM-5 | Database Logging | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| LM-6 | Access Logging | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| LM-7 | Host Security Event Logging | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| LM-8 | Security Log Retention | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| LM-9 | Security Monitoring and Alerting | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| LM-10 | Resource Usage Monitoring and Alerting | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| LM-11 | Service Level Monitoring and Alerting | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| LM-12 | Central Security Log Management and Monitoring | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| LM-13 | Anomalous Database Activity Monitoring | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| LM-14 | Web Defacement Monitoring | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| LM-15 | Structured Log Formatting | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| LM-16 | Key Signals Monitoring | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| LM-17 | Software delivery performance monitoring | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| LM-19 | Log Sanitisation | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| LM-21 | Detection Updates | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |

## 12. Resilience and recovery

<<availability, backup and recovery design>>

| Control | Title | Level | Status | How it is met, or what is missing | Evidence | Next action |
|---|---|---|---|---|---|---|
| RS-1 | Multi-AZ Deployment | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| RS-2 | Dynamic Resource Scaling | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| RS-3 | Load Testing | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| BR-1 | Backup | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| BR-2 | Recovery Testing | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| BR-3 | Backup Retention | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| BR-4 | Disaster Recovery Plan | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| BR-5 | Business Continuity Plan | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| BR-6 | Business Continuity Exercise | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |

## 13. Third parties and SaaS

| Service | Purpose | Data shared | How it is connected | Source |
|---|---|---|---|---|
| <<service>> | <<purpose>> | <<data>> | <<connection>> | <<source>> |

| Control | Title | Level | Status | How it is met, or what is missing | Evidence | Next action |
|---|---|---|---|---|---|---|
| SA-1 | Supplier Assessments and Reviews | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| SA-2 | SaaS Account Management Tool Validation Testing | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| SA-3 | SaaS WOG Credential Storage Restriction | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| SA-4 | SaaS Provider Encryption or Bring Your Own Key (BYOK) | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| SA-5 | Attestation Report Review | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| TP-4 | Contracts to Govern Third-Party Scope and Responsibilities | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |

## 14. Generative AI

<!-- guide: If the system itself does not use generative AI, say so here in one line. If it does, add + Generative AI
to the SSP profile row. Using an AI coding tool to build the system does not count. -->
<<models, where they run, what data they receive, what they can do>>

| Control | Title | Level | Status | How it is met, or what is missing | Evidence | Next action |
|---|---|---|---|---|---|---|
| DP-8 | Data Classification Disclosure | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| GA-9 | External AI API services - Data classification | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| GA-10 | External AI SaaS - Data classification | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| GA-11 | Self-hosted generative AI models - Environments | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| GA-12 | Self-hosted generative AI models - Model formats | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| GA-13 | Self-hosted generative AI models - Model artefact scanning | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| GA-14 | Application safeguards - File uploads | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| GA-15 | Application safeguards - Consequential actions | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| GA-16 | Application safeguards - Handling of web content | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| GA-17 | Application safeguards - Provenance of web content | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| GA-18 | Application safeguards - Accuracy of output and actions | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| GA-19 | Application safeguards - Safety of output and actions | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| GA-20 | Application safeguards - Quality of output and actions | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| GA-21 | Deployment and use - Disclaimers on beta status | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| GA-22 | Deployment and use - Disclaimers on risks and limitations | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| GA-23 | Deployment and use - Risk acceptance and approval | <<level>> | <<status>> | <<how>> | <<evidence>> | <<next action>> |

## 15. Key threats

<!-- guide: The few threats that matter most, one or more for each trust boundary in section 3. Not a full threat model. -->
| Trust boundary | Threat | Mitigation in the design | What remains | Related controls |
|---|---|---|---|---|
| <<boundary>> | <<threat>> | <<mitigation>> | <<residual>> | <<controls>> |

## 16. Gaps and open questions

<!-- guide: Most serious first. Propose an owner role, never a name. Do not accept risks or set due dates. -->
| No. | Gap or question | Why it matters | Proposed action | Proposed owner role | Related controls |
|---|---|---|---|---|---|
| 1 | <<gap>> | <<impact>> | <<action>> | <<role>> | <<controls>> |

## 17. Sources

<!-- guide: Every file used, any that could not be read, and every place where two sources disagree. Keep the SSP row. -->
| Source | Used for | Limits or conflicts |
|---|---|---|
| [Published SSP profiles](https://info.standards.tech.gov.sg/ssp/), updated 19 Nov 2026 (Generative AI: 11 Nov 2026) | Control ids, titles and levels | Copy read on 30 Dec 2026; check the live site before submission |
| <<source>> | <<use>> | <<limits>> |

## 18. Outside this document

These controls are in a published SSP profile but need the full System Security Plan or an organisation process, so they
have no row above:

- Security Programme Management: PM-1 Cybersecurity Incident Management Plan; PM-2 Risk Assessment; PM-3 System Security Plan (SSP) Development; PM-4 Approval of Residual Risks; PM-5 Central Submission of Approved System Security Plan (SSP); PM-6 System Documentation; PM-7 Certification; PM-8 SaaS Whitelisting; PM-9 Cybersecurity Incident Response Testing; PM-10 Cybersecurity Leadership and Oversight.
- Human Resource: HR-1 Security Awareness Training; HR-2 Security Screening of Employees; HR-3 Employee Termination Process.

These are in the SSP control catalogue but in none of the published security profiles, so they are not assessed: AC-15
Validation Testing of Automated Account Lifecycle Management; DP-7 Data Loss Prevention; LM-18 Whole of Government
Application Analytics (WOGAA); LM-20 User and Entity Behaviour Analytics. The Digital Service Standards are a separate
assessment. Controls outside the SSP profile named at the top have no row.

## 19. Review and approval

<!-- guide: Leave this table exactly as it is. People complete it. -->
| Role | Name | Decision | Date |
|---|---|---|---|
| System owner | | | |
| Security reviewer | | | |
