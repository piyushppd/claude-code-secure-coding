# Security architecture: <<system name>>

<!-- guide: Fill every <<placeholder>> and delete every guide comment. Keep the numbered headings and control rows.
Control ids and titles: GovTech System Security Plan (SSP) control catalogue (IM8 Reform),
https://info.standards.tech.gov.sg/control-catalog/, read Dec 2026. Levels and parameter values are left out on
purpose: they depend on the SSP profile and change, so take them from the live site. -->

| Item | Value |
|---|---|
| Status | Draft for human review |
| Data classification | <<classification, or "To be confirmed by the system owner">> |
| SSP profile | <<profile, or "To be confirmed by the system owner">> |
| Generated on | <<YYYY-MM-DD>> |
| Source revision | <<git commit, plus "with uncommitted changes" if so>> |

**How to read the control tables.** *Implemented*: seen in code or configuration. *Documented*: described in a document,
diagram or by the user, not seen in code or configuration. *Partial*: only part is met. *Gap*: the sources show it is
missing. *Unknown*: the sources do not say. *Not applicable*: does not apply, with the reason. This is a design
description, not an assessment: it does not show that a control works in the running system.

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
why. Decision: Pending; people fill it in. With no baseline, or no differences, say so and delete the table. -->
<<baseline: its source files, date and commit, and the number of changes by type>>

| Item | Change | Baseline | Now | Security impact | Related controls | Date and commit | Decision |
|---|---|---|---|---|---|---|---|
| <<type:id>> | <<change>> | <<baseline>> | <<now>> | <<impact>> | <<controls>> | <<date and commit>> | Pending |

## 5. Data protection and cryptography

| Data flow | From | To | Data and classification | Protocol and encryption | Authentication | Source |
|---|---|---|---|---|---|---|
| <<flow>> | <<from>> | <<to>> | <<data>> | <<protocol>> | <<authentication>> | <<source>> |

| Control | Title | Status | How it is met, or what is missing | Evidence | Next action |
|---|---|---|---|---|---|
| DP-1 | Data Residency | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| DP-2 | Data at Rest Encryption | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| DP-3 | Data in Transit Encryption | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| DP-7 | Data Loss Prevention | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| CK-1 | Cryptographic Key Establishment | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| CK-2 | Cryptographic Key Rotation | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| CK-3 | Cryptographic Key Management | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| CK-4 | Cryptographic Key Storage | <<status>> | <<how>> | <<evidence>> | <<next action>> |

## 6. Identity and access

<!-- guide: Cover public users, internal users, administrators and service identities separately. -->
<<identity and access design>>

| Control | Title | Status | How it is met, or what is missing | Evidence | Next action |
|---|---|---|---|---|---|
| AC-1 | Principle of Least Privilege | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| AC-2 | Multi-Factor Authentication (MFA) | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| AC-3 | Inactive and Expired Accounts | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| AC-6 | Default Credentials | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| AC-7 | Singpass/Corppass for Public Users | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| AC-8 | Automated Account Lifecycle Management | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| AC-10 | Identity and Device-Based Access Control | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| AC-12 | Single Sign-On (SSO) for Internal Services and Accounts | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| AC-13 | Static Credential Expiry and Rotation | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| AC-16 | Separation of Duties | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| AC-24 | Account Lockout on Failed Authentication Attempts | <<status>> | <<how>> | <<evidence>> | <<next action>> |

## 7. Network security

<<network zones, entry points and allowed flows>>

| Control | Title | Status | How it is met, or what is missing | Evidence | Next action |
|---|---|---|---|---|---|
| NS-1 | Network and System Component Segmentation | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| NS-2 | Access Restrictions on CSP Resources Outside Virtual Network | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| NS-3 | Deny by Default - Allow by Exception | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| NS-4 | Inter-Private Network Connectivity | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| NS-5 | Network and Application Layer Filtering | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| NS-6 | Valid and Trusted SSL/TLS Certificates | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| NS-7 | Secure Inter-Service Communication | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| NS-8 | Secure Cloud and On-Premises Connectivity | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| NS-9 | Intrusion Prevention System (IPS)/Intrusion Detection System (IDS) | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| NS-10 | Private Network Connectivity | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| NS-11 | Alerts on Firewall Configuration Changes | <<status>> | <<how>> | <<evidence>> | <<next action>> |

## 8. Application security

<<application security design>>

| Control | Title | Status | How it is met, or what is missing | Evidence | Next action |
|---|---|---|---|---|---|
| AS-1 | Input Validation | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| AS-2 | Parameterised Interfaces | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| AS-3 | Output Sanitisation | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| AS-4 | Authentication Mechanism Rate-Limiting | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| AS-5 | Password Requirements | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| AS-6 | Password Salting and Hashing | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| AS-7 | Access Control Check Enforcement | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| AS-8 | Secrets Management | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| AS-9 | Content Security Policy (CSP) | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| AS-10 | HTTP Strict Transport Security (HSTS) | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| AS-11 | Session Management | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| AS-12 | Malware Scanning of Uploaded Files | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| AS-13 | Exposure of Internal System Details | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| AS-14 | Secure Cryptographic Libraries | <<status>> | <<how>> | <<evidence>> | <<next action>> |

## 9. Infrastructure and containers

<<hosting, compute and container design>>

| Control | Title | Status | How it is met, or what is missing | Evidence | Next action |
|---|---|---|---|---|---|
| IS-2 | Automated Patch Management Tools | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| IS-3 | Restricted Administrator Privileges | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| IS-4 | Least Functionality | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| IS-5 | Host System Hardening | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| IS-6 | Remote Administration | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| IS-7 | Malware Protection | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| IS-8 | Endpoint Detection and Response (EDR) | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| IS-9 | End-of-Support (EOS) Assets | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| CS-2 | Minimal Base Container Images | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| CS-3 | Runtime Container Secrets | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| CS-4 | Non-Privileged Container User | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| CS-6 | Read-Only Container Root Filesystem | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| CS-7 | Container Image Scanning | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| CS-8 | Private Container Image Registries | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| CS-9 | Container Orchestrator API Access Control | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| CS-10 | Container Workload Segmentation | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| CS-11 | Container Runtime Security | <<status>> | <<how>> | <<evidence>> | <<next action>> |

## 10. Secure development and supply chain

<<path from commit to production, and its security checks>>

| Control | Title | Status | How it is met, or what is missing | Evidence | Next action |
|---|---|---|---|---|---|
| SD-1 | Push Protection for Secrets | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| SD-2 | Default Branch Push Permissions | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| SD-3 | Continuous Integration (CI) Tests | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| SD-4 | Static Analysis | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| SD-5 | Dependency Scanning | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| SD-6 | Secret Detection | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| SD-7 | CI Environment Variable Secrets Management | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| SD-8 | Deployment Environment Segregation | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| SD-9 | Dynamic Analysis | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| SC-3 | Peer Review | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| SC-4 | Dependency Manifest Version Pinning | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| SC-5 | Build and Release Process | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| SC-7 | Software Artefact Signing | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| SC-8 | Software Artefact Signature Verification | <<status>> | <<how>> | <<evidence>> | <<next action>> |

## 11. Logging, monitoring and observability

<!-- guide: Use the observability specs: what is logged, traced and measured, where it goes, who is alerted. -->
| Signal | Produced by | Sent to | Retention | Alert and recipient | Source |
|---|---|---|---|---|---|
| <<signal>> | <<producer>> | <<destination>> | <<retention>> | <<alert>> | <<source>> |

| Control | Title | Status | How it is met, or what is missing | Evidence | Next action |
|---|---|---|---|---|---|
| LM-1 | Separate Log Storage | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| LM-2 | Tamper-Resistant Log Storage | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| LM-3 | Network Flow Logging | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| LM-4 | Audit Logging | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| LM-5 | Database Logging | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| LM-6 | Access Logging | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| LM-7 | Host Security Event Logging | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| LM-8 | Security Log Retention | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| LM-9 | Security Monitoring and Alerting | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| LM-10 | Resource Usage Monitoring and Alerting | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| LM-11 | Service Level Monitoring and Alerting | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| LM-12 | Central Security Log Management and Monitoring | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| LM-15 | Structured Log Formatting | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| LM-19 | Log Sanitisation | <<status>> | <<how>> | <<evidence>> | <<next action>> |

## 12. Resilience and recovery

<<availability, backup and recovery design>>

| Control | Title | Status | How it is met, or what is missing | Evidence | Next action |
|---|---|---|---|---|---|
| RS-1 | Multi-AZ Deployment | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| RS-2 | Dynamic Resource Scaling | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| RS-3 | Load Testing | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| BR-1 | Backup | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| BR-2 | Recovery Testing | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| BR-3 | Backup Retention | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| BR-4 | Disaster Recovery Plan | <<status>> | <<how>> | <<evidence>> | <<next action>> |

## 13. Third parties and SaaS

| Service | Purpose | Data shared | How it is connected | Source |
|---|---|---|---|---|
| <<service>> | <<purpose>> | <<data>> | <<connection>> | <<source>> |

| Control | Title | Status | How it is met, or what is missing | Evidence | Next action |
|---|---|---|---|---|---|
| SA-1 | Supplier Assessments and Reviews | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| SA-4 | SaaS Provider Encryption or Bring Your Own Key (BYOK) | <<status>> | <<how>> | <<evidence>> | <<next action>> |

## 14. Generative AI

<!-- guide: If the system itself does not use generative AI, say so here and mark each row Not applicable. Using an AI
coding tool to build the system does not count. -->
<<models, where they run, what data they receive, what they can do>>

| Control | Title | Status | How it is met, or what is missing | Evidence | Next action |
|---|---|---|---|---|---|
| DP-8 | Data Classification Disclosure | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| GA-9 | External AI API services - Data classification | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| GA-10 | External AI SaaS - Data classification | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| GA-11 | Self-hosted generative AI models - Environments | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| GA-12 | Self-hosted generative AI models - Model formats | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| GA-13 | Self-hosted generative AI models - Model artefact scanning | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| GA-14 | Application safeguards - File uploads | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| GA-15 | Application safeguards - Consequential actions | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| GA-16 | Application safeguards - Handling of web content | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| GA-17 | Application safeguards - Provenance of web content | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| GA-18 | Application safeguards - Accuracy of output and actions | <<status>> | <<how>> | <<evidence>> | <<next action>> |
| GA-19 | Application safeguards - Safety of output and actions | <<status>> | <<how>> | <<evidence>> | <<next action>> |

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

<!-- guide: Every file used, any that could not be read, and every place where two sources disagree. -->
| Source | Used for | Limits or conflicts |
|---|---|---|
| <<source>> | <<use>> | <<limits>> |

## 18. Outside this document

These need the full System Security Plan or an organisation process, not this design description: Security Programme
Management (PM), Security Testing (ST), Human Resource (HR), Datacentre (DC), Third Party Management (TP), Digital
Service Standards, and the controls of the families above that have no row here.

## 19. Review and approval

<!-- guide: Leave this table exactly as it is. People complete it. -->
| Role | Name | Decision | Date |
|---|---|---|---|
| System owner | | | |
| Security reviewer | | | |
