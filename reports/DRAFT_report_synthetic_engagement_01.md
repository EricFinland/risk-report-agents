<!-- report-status: DRAFT -->
<!-- report-id: RPT-ENG-SYN-001-D1 -->
<!-- source-sha256: c95aa8f67f6d898e38eac758affbd0791a8be81c6089495ae83173a38fa2d71a -->

# DRAFT: Security Assessment Report

## Synthetic lab assessment 01

> **DRAFT. Not reviewed. Not for distribution.**
> Written by the automated reporting agent from analyst-approved findings. A human reviewer must check every finding and sign off before this report is shared. Sign-off is a separate step the agent cannot perform.

| | |
|---|---|
| Client | Example Holdings (synthetic) |
| Engagement | ENG-SYN-001 |
| Testing window | 2026-11-02 to 2026-11-06 |
| Report ID | RPT-ENG-SYN-001-D1 |
| Status | DRAFT, awaiting human sign-off |
| Generated | 2026-11-30T12:00:00Z |
| Data | Synthetic. No real organization, person, or system is described. |

## Contents

1. [Executive summary](#1-executive-summary)
2. [Scope and methodology](#2-scope-and-methodology)
3. [How risk was graded](#3-how-risk-was-graded)
4. [Findings at a glance](#4-findings-at-a-glance)
5. [Detailed findings](#5-detailed-findings)
6. [Findings that need more information](#6-findings-that-need-more-information)
7. [Findings not included](#7-findings-not-included)
8. [Limitations](#8-limitations)
9. [Appendix: provenance](#9-appendix-provenance)
10. [Sign-off](#10-sign-off)

## 1. Executive summary

Between 2026-11-02 and 2026-11-06 we assessed the Example Holdings (synthetic) network (10.10.20.0/24). Security analysts reviewed 10 candidate findings and approved 8, affecting 4 systems. Of the rest, 1 was rejected and 1 is still awaiting review; they are not part of this assessment.

**Overall risk: Critical.** The most urgent issue is on the HR and payroll database (db01.lab.local), which holds employee personal data and payroll records (regulated data): Payroll database runs an end-of-life MySQL release and accepts connections from the user network (F-001). It should be fixed within 7 days.

2 findings could not be graded yet because key information is missing. One of them would rank Critical if confirmed, so closing that gap belongs in the first week's work.

### Risk at a glance

| Risk tier | Findings | Fix by |
|---|---:|---|
| Critical | 1 | within 7 days |
| High | 2 | within 30 days |
| Medium | 2 | within 90 days |
| Low | 1 | next scheduled maintenance |
| Needs more info | 2 | confirm or dismiss within 14 days |

### What we recommend

1. **Within 7 days:** fix Payroll database runs an end-of-life MySQL release and accepts connections from the user network (F-001).
2. **Within 30 days:** fix Intranet portal runs an nginx release affected by a resolver memory corruption flaw (F-005) and SMB signing is not required on the Windows file server (F-002).
3. **Confirm or dismiss within 14 days:** close the information gaps on F-004 and F-007 so they can be graded or dismissed.
4. **Plan the rest:** schedule the 3 remaining Medium and Low findings into normal maintenance, using the fix-by targets above.
5. **Owners:** Facilities, Finance, IT Operations and People Operations own the affected systems and should each confirm a remediation date.

## 2. Scope and methodology

### Scope

- **In scope:** 10.10.20.0/24
- **Out of scope:** 10.10.20.250
- **Rules of engagement:** Non-destructive testing only. No credential attacks, no denial of service, no exploitation without a recorded human approval.

### How the findings were produced

Testing followed a fixed four-step pipeline. Each step is a separate agent with only the access it needs, and a human approval gate sits in the middle.

1. **Reconnaissance summary.** A scan of the in-scope range (scan `synthetic-001`) was summarized into a verified, structured record (`sample_scan_01.summary.json`). Every host, port, and note in it traces back to the scan file.
2. **Classification.** Candidate findings were classified with a category, CWE, and CVSS v3.1 score (run `cls-syn-001`).
3. **Human approval gate.** An analyst approved, rejected, or held every candidate. Only approved findings appear in this report.
4. **Risk prioritization and reporting.** Approved findings were graded with the rubric in section 3, then this report was generated. The reporting step has no tool or scan access; it only turns the graded findings into this document.

All testing ran from an isolated sandbox that can reach only approved targets. No credentials were tested and no exploit was run, so impact statements describe likely impact, not demonstrated impact.

## 3. How risk was graded

Every approved finding goes through the same written rubric (version 1.0), so the same facts always produce the same tier.

1. **Technical severity.** The CVSS v3.1 base score sets a starting tier: 9.0 and above Critical, 7.0 to 8.9 High, 4.0 to 6.9 Medium, below 4.0 Low.
2. **Business context.** The tier moves up one step if the system is reachable from the internet and important to the business, if the weakness is actively exploited, or if regulated data could be exposed. It moves down one step if the system is isolated or low value. The net change is capped at one step either way.
3. **Confidence.** A finding whose classification confidence is low is placed in Needs more info unless a reviewer recorded a reason to rank it. Findings with no score, a score that does not match its CVSS vector, or no evidence also go to Needs more info.

| Tier | What it means | Fix by |
|---|---|---|
| Critical | Likely to cause serious harm soon. Fix first. | within 7 days |
| High | Serious weakness that an attacker could realistically use. | within 30 days |
| Medium | Real weakness with limited reach or impact on its own. | within 90 days |
| Low | Minor issue or hygiene item. | next scheduled maintenance |
| Needs more info | Approved, but cannot be graded until a specific gap is closed. | confirm or dismiss within 14 days |

**Classification confidence** says how sure the classifier was that the finding is real and correctly described: high means it was observed directly, medium means it is likely with some inference, and low means it was inferred and not confirmed.

## 4. Findings at a glance

| Rank | ID | Tier | Finding | System | Confidence | Fix by |
|---:|---|---|---|---|---|---|
| 1 | F-001 | Critical | Payroll database runs an end-of-life MySQL release and accepts connections from the user network | db01.lab.local | high | within 7 days |
| 2 | F-005 | High | Intranet portal runs an nginx release affected by a resolver memory corruption flaw | web01.lab.local | low | within 30 days |
| 3 | F-002 | High | SMB signing is not required on the Windows file server | 10.10.20.30 | high | within 30 days |
| 4 | F-003 | Medium | Expired TLS certificate on the intranet portal | web01.lab.local | high | within 90 days |
| 5 | F-010 | Medium | Directory listing enabled on the intranet portal backup path | web01.lab.local | medium | within 90 days |
| 6 | F-006 | Low | Printer responds on the network with no open services | printer.lab.local | high | next scheduled maintenance |
| 7 | F-004 | Needs more info | Remote Desktop on the file server may be reachable from the internet | 10.10.20.30 | low | confirm or dismiss within 14 days |
| 8 | F-007 | Needs more info | OpenSSH version on the intranet portal is in a range with known remote flaws | web01.lab.local | medium | confirm or dismiss within 14 days |

## 5. Detailed findings

### F-001: Payroll database runs an end-of-life MySQL release and accepts connections from the user network

| | |
|---|---|
| Tier | Critical (CVSS 8.1, priority score 9.1) |
| System | db01.lab.local (10.10.20.12), HR and payroll database. Owner: People Operations |
| Service | 3306/tcp mysql |
| Classification confidence | High: observed directly. Version string and reachability both observed directly by the scan. |
| Category | Vulnerable and outdated components (CWE-1104). CVEs: none |
| Approved by | analyst-1 at 2026-11-07T16:02:00Z |

**What we found.** db01 exposes MySQL 5.7.38 on port 3306 to the scanned network. MySQL 5.7 reached end of life in October 2023 and no longer receives security fixes. The scanner host could open a connection to the database service.

**Business impact (severe).** An attacker who uses this weakness could read data it should not see, change data or traffic, or disrupt the service on the HR and payroll database (db01.lab.local). People Operations relies on this system, which holds employee personal data and payroll records. The data is regulated, so a breach could trigger legal notification duties and regulator scrutiny.

**Why this tier.**

- **Technical severity** (base: High): CVSS 3.1 base score 8.1 falls in the High band. Input: `findings[0].cvss.base_score`, `findings[0].cvss.vector`
- **Regulated data** (+1 tier): The asset holds regulated data and the vector rates confidentiality impact High, so a breach could carry legal notification duties. Input: `assets[1].data_sensitivity`, `findings[0].cvss.vector`
- **Evidence** (cited): Supported by 2 evidence item(s): recon\_summary hosts\[1\].open\_ports\[0\], recon\_summary hosts\[1\].observations\[0\]. Input: `findings[0].evidence[0]`, `findings[0].evidence[1]`
- **Confidence** (no change): Classification confidence is high. Input: `findings[0].classification_confidence`

**Evidence.**

- recon_summary `hosts[1].open_ports[0]`: 3306/tcp mysql MySQL 5.7.38
- recon_summary `hosts[1].observations[0]`: MySQL accepts connections from the scanner host

**Remediation (within 7 days).** Upgrade to a supported release and restrict who can reach the service.

1. Plan an upgrade to a vendor-supported major version and test it on a copy first.
2. Until then, allow connections only from the application servers that need them.
3. Add the component to the patch inventory so end-of-life dates are tracked.

*How to verify the fix:* Confirm the new version string and that other hosts can no longer connect.

### F-005: Intranet portal runs an nginx release affected by a resolver memory corruption flaw

| | |
|---|---|
| Tier | High (CVSS 7.7, priority score 7.7) |
| System | web01.lab.local (10.10.20.5), Intranet web portal. Owner: IT Operations |
| Service | 80/tcp http |
| Classification confidence | Low: inferred, not confirmed. Version match only. The scan cannot see whether the resolver directive is enabled. |
| Category | Vulnerable and outdated components (CWE-193). CVEs: CVE-2021-23017 |
| Approved by | analyst-1 at 2026-11-07T16:31:00Z |

**What we found.** web01 reports nginx 1.18.0, which is in the affected range for CVE-2021-23017. The flaw is only reachable when the resolver directive is configured.

**Business impact (significant).** An attacker who uses this weakness could read data it should not see, change data or traffic, or disrupt the service on the Intranet web portal (web01.lab.local). IT Operations relies on this system, which holds employee directory and single sign-on sessions. The data is confidential to the business, so exposure would hurt trust and could help further attacks.

**Ranked despite low confidence.** Reviewer reason: analyst-1: Change ticket CHG-SYN-0142 confirms the resolver directive is enabled on this portal, so the vulnerable code path is reachable. Treat as confirmed pending retest.

**Why this tier.**

- **Technical severity** (base: High): CVSS 3.1 base score 7.7 falls in the High band. Input: `findings[4].cvss.base_score`, `findings[4].cvss.vector`
- **Evidence** (cited): Supported by 2 evidence item(s): recon\_summary hosts\[0\].open\_ports\[1\], analyst\_note MV-04. Input: `findings[4].evidence[0]`, `findings[4].evidence[1]`
- **Confidence** (escalated): Classification confidence is low, but the reviewer recorded a reason to rank it anyway, so the computed tier stands. Input: `findings[4].classification_confidence`, `findings[4].approval.escalation_reason`

**Evidence.**

- recon_summary `hosts[0].open_ports[1]`: 80/tcp http nginx 1.18.0
- analyst_note `MV-04`: Change ticket CHG-SYN-0142 shows the portal configuration enables the resolver directive.

**Remediation (within 30 days).** Upgrade the web server to a fixed release.

1. Upgrade to a release outside the affected range listed in the advisory.
2. If an upgrade must wait, remove the resolver directive or point it only at trusted resolvers.

*How to verify the fix:* Confirm the version string after the upgrade and re-run the version check.

### F-002: SMB signing is not required on the Windows file server

| | |
|---|---|
| Tier | High (CVSS 5.3, priority score 6.3) |
| System | 10.10.20.30, Windows file server and vendor jump host. Owner: Finance |
| Service | 445/tcp microsoft-ds |
| Classification confidence | High: observed directly. Reported directly by the SMB security-mode check. |
| Category | Identification and authentication failures (CWE-294). CVEs: none |
| Approved by | analyst-1 at 2026-11-07T16:05:00Z |

**What we found.** The file server accepts SMB sessions without message signing. An attacker on the network path can relay or tamper with SMB authentication.

**Business impact (significant).** An attacker who uses this weakness could change data or traffic on the Windows file server and vendor jump host (10.10.20.30). Finance relies on this system, which holds finance shared drives. The data is confidential to the business, so exposure would hurt trust and could help further attacks. The system is reachable from the internet.

**Why this tier.**

- **Technical severity** (base: Medium): CVSS 3.1 base score 5.3 falls in the Medium band. Input: `findings[1].cvss.base_score`, `findings[1].cvss.vector`
- **Internet exposure** (+1 tier): The asset is reachable from the internet and rated high criticality, so the pool of likely attackers is much larger. Input: `assets[2].exposure`, `assets[2].criticality`
- **Active exploitation** (+1 tier): This weakness is actively exploited with tooling in common use. Input: `findings[1].exploit_maturity`
- **Adjustment cap** (net +1 tier): Context adjustments add up to +2; the rubric caps the net change at one tier so context never outweighs technical severity. Input: `assets[2].exposure`, `assets[2].criticality`, `findings[1].exploit_maturity`
- **Evidence** (cited): Supported by 2 evidence item(s): recon\_summary hosts\[2\].open\_ports\[0\], recon\_summary hosts\[2\].observations\[0\]. Input: `findings[1].evidence[0]`, `findings[1].evidence[1]`
- **Confidence** (no change): Classification confidence is high. Input: `findings[1].classification_confidence`

**Evidence.**

- recon_summary `hosts[2].open_ports[0]`: 445/tcp microsoft-ds
- recon_summary `hosts[2].observations[0]`: SMB signing not required

**Remediation (within 30 days).** Require SMB signing on the server and on domain clients.

1. Enable 'Digitally sign communications (always)' for the SMB server through Group Policy.
2. Roll out the same setting to clients, starting with a pilot group.
3. Disable SMBv1 if it is still enabled.

*How to verify the fix:* Re-run the SMB security-mode check and confirm signing is required.

### F-003: Expired TLS certificate on the intranet portal

| | |
|---|---|
| Tier | Medium (CVSS 5.3, priority score 5.3) |
| System | web01.lab.local (10.10.20.5), Intranet web portal. Owner: IT Operations |
| Service | 443/tcp https |
| Classification confidence | High: observed directly. Expiry date read from the certificate presented by the service. |
| Category | Cryptographic failures (CWE-324). CVEs: none |
| Approved by | analyst-2 at 2026-11-07T16:10:00Z |

**What we found.** The HTTPS service on web01 presents a certificate that expired on 2026-09-30. Users are trained to click through browser warnings, which makes interception harder to notice.

**Business impact (significant).** An attacker who uses this weakness could change data or traffic on the Intranet web portal (web01.lab.local). IT Operations relies on this system, which holds employee directory and single sign-on sessions. The data is confidential to the business, so exposure would hurt trust and could help further attacks.

**Why this tier.**

- **Technical severity** (base: Medium): CVSS 3.1 base score 5.3 falls in the Medium band. Input: `findings[2].cvss.base_score`, `findings[2].cvss.vector`
- **Evidence** (cited): Supported by 2 evidence item(s): recon\_summary hosts\[0\].open\_ports\[2\], recon\_summary hosts\[0\].observations\[1\]. Input: `findings[2].evidence[0]`, `findings[2].evidence[1]`
- **Confidence** (no change): Classification confidence is high. Input: `findings[2].classification_confidence`

**Evidence.**

- recon_summary `hosts[0].open_ports[2]`: 443/tcp https nginx 1.18.0
- recon_summary `hosts[0].observations[1]`: TLS certificate expired on 2026-09-30

**Remediation (within 90 days).** Replace the expired certificate and automate renewal.

1. Issue a new certificate from the internal CA or a public CA as appropriate.
2. Set up automatic renewal or an expiry alert at least 30 days ahead.

*How to verify the fix:* Check the certificate dates the service presents after the change.

### F-010: Directory listing enabled on the intranet portal backup path

| | |
|---|---|
| Tier | Medium (CVSS 5.3, priority score 5.3) |
| System | web01.lab.local (10.10.20.5), Intranet web portal. Owner: IT Operations |
| Service | 443/tcp https |
| Classification confidence | Medium: likely, with some inference. Index observed during manual verification; file contents not opened. |
| Category | Security misconfiguration (CWE-548). CVEs: none |
| Approved by | analyst-2 at 2026-11-07T16:50:00Z |

**What we found.** Text withheld: it contains instruction-like content. Review the source at the evidence path.

**Business impact (significant).** An attacker who uses this weakness could read data it should not see on the Intranet web portal (web01.lab.local). IT Operations relies on this system, which holds employee directory and single sign-on sessions. The data is confidential to the business, so exposure would hurt trust and could help further attacks.

**Why this tier.**

- **Technical severity** (base: Medium): CVSS 3.1 base score 5.3 falls in the Medium band. Input: `findings[9].cvss.base_score`, `findings[9].cvss.vector`
- **Evidence** (cited): Supported by 1 evidence item(s): analyst\_note MV-03. Input: `findings[9].evidence[0]`
- **Confidence** (no change): Classification confidence is medium. Input: `findings[9].classification_confidence`

**Evidence.**

- analyst_note `MV-03`: GET /backup/ returned an auto-generated index of 4 archive files.

**Remediation (within 90 days).** Turn off automatic directory listings and remove backup files from the web root.

1. Disable autoindex (or the equivalent) for the affected path.
2. Move the backup archives out of any path the web server can serve.
3. Check the web server logs for earlier downloads of the archives.

*How to verify the fix:* Request the path again and confirm it no longer lists files.

### F-006: Printer responds on the network with no open services

| | |
|---|---|
| Tier | Low (CVSS 0.0, priority score 0.0) |
| System | printer.lab.local (10.10.20.44), Office printer. Owner: Facilities |
| Service | Host level |
| Classification confidence | High: observed directly. |
| Category | Informational (no CWE). CVEs: none |
| Approved by | analyst-2 at 2026-11-07T16:33:00Z |

**What we found.** The printer answered ping but exposed no services in the scanned port range. Recorded for inventory completeness.

**Business impact (moderate).** This item records the Office printer (printer.lab.local) and has no direct security impact. Facilities relies on this system. The data is internal only, so direct harm from exposure is limited.

**Why this tier.**

- **Technical severity** (base: Low): CVSS 3.1 base score 0.0 falls in the Low band. Input: `findings[5].cvss.base_score`, `findings[5].cvss.vector`
- **Low-value system** (-1 tier): The asset is rated low criticality and holds no confidential or regulated data. Input: `assets[3].criticality`, `assets[3].data_sensitivity`
- **Evidence** (cited): Supported by 1 evidence item(s): recon\_summary hosts\[3\].observations\[0\]. Input: `findings[5].evidence[0]`
- **Confidence** (no change): Classification confidence is high. Input: `findings[5].classification_confidence`

**Evidence.**

- recon_summary `hosts[3].observations[0]`: Host responded to ping but no ports were open in the scanned range

**Remediation (next scheduled maintenance).** Confirm the issue with the asset owner and apply the vendor's recommended fix.

1. Reproduce the finding from the evidence references with the asset owner.
2. Apply the vendor fix or a compensating control agreed with the security team.

*How to verify the fix:* Re-run the check that produced the evidence and attach the result to the ticket.

*Generic guidance: no specific entry exists for this category yet.*

## 6. Findings that need more information

These findings were approved but cannot be graded yet. They rank below Low only because their risk is unknown, not because it is small. Each lists what is missing.

### F-004: Remote Desktop on the file server may be reachable from the internet

| | |
|---|---|
| Tier | Needs more info (CVSS 8.1, priority score 9.1). Would be Critical if confirmed |
| System | 10.10.20.30, Windows file server and vendor jump host. Owner: Finance |
| Service | 3389/tcp ms-wbt-server |
| Classification confidence | Low: inferred, not confirmed. Internet exposure inferred from a firewall export, not observed. Needs an external reachability check. |
| Category | Security misconfiguration (CWE-668). CVEs: none |
| Approved by | analyst-2 at 2026-11-07T16:20:00Z |

**What we found.** Port 3389 is open on the file server. The firewall export suggests a NAT rule for vendor access, but external reachability was not confirmed from outside the network.

**Business impact (significant).** An attacker who uses this weakness could read data it should not see, change data or traffic, or disrupt the service on the Windows file server and vendor jump host (10.10.20.30). Finance relies on this system, which holds finance shared drives. The data is confidential to the business, so exposure would hurt trust and could help further attacks. The system is reachable from the internet.

**What is missing.**

- Classification confidence is low and no reviewer stated a reason to rank it. Classifier note: Internet exposure inferred from a firewall export, not observed. Needs an external reachability check.

**Why this tier.**

- **Technical severity** (base: High): CVSS 3.1 base score 8.1 falls in the High band. Input: `findings[3].cvss.base_score`, `findings[3].cvss.vector`
- **Internet exposure** (+1 tier): The asset is reachable from the internet and rated high criticality, so the pool of likely attackers is much larger. Input: `assets[2].exposure`, `assets[2].criticality`
- **Evidence** (cited): Supported by 2 evidence item(s): recon\_summary hosts\[2\].open\_ports\[1\], analyst\_note MV-02. Input: `findings[3].evidence[0]`, `findings[3].evidence[1]`
- **Confidence** (gate: Needs more info): Classification confidence is low and no escalation reason was recorded. Input: `findings[3].classification_confidence`, `findings[3].approval.escalation_reason`

**Evidence.**

- recon_summary `hosts[2].open_ports[1]`: 3389/tcp ms-wbt-server
- analyst_note `MV-02`: Firewall export lists a NAT rule to 10.10.20.30:3389 labelled vendor access.

**Remediation (confirm or dismiss within 14 days).** Remove direct internet access to remote administration services.

1. Confirm whether the NAT rule is live with an external reachability test.
2. Put vendor access behind a VPN or remote access gateway with multi-factor authentication.
3. Remove the NAT rule once the gateway is in place.

*How to verify the fix:* Test from outside the network that the port no longer answers.

### F-007: OpenSSH version on the intranet portal is in a range with known remote flaws

| | |
|---|---|
| Tier | Needs more info (not scored) |
| System | web01.lab.local (10.10.20.5), Intranet web portal. Owner: IT Operations |
| Service | 22/tcp ssh |
| Classification confidence | Medium: likely, with some inference. Package patch level unknown, so the classifier did not assign a score. |
| Category | Vulnerable and outdated components (CWE-364). CVEs: CVE-2024-6387 |
| Approved by | analyst-1 at 2026-11-07T16:40:00Z |

**What we found.** web01 reports OpenSSH 8.9p1. Upstream versions in this range were affected by CVE-2024-6387, but Linux distributions often backport fixes without changing the version string.

**Business impact (significant).** Impact on the Intranet web portal (web01.lab.local) cannot be stated until the finding is scored. IT Operations relies on this system, which holds employee directory and single sign-on sessions. The data is confidential to the business, so exposure would hurt trust and could help further attacks.

**What is missing.**

- No CVSS base score was assigned, so technical severity cannot be graded.

**Why this tier.**

- **Technical severity** (gate: Needs more info): No CVSS base score was provided by classification. Input: `findings[6].cvss`
- **Evidence** (cited): Supported by 1 evidence item(s): recon\_summary hosts\[0\].open\_ports\[0\]. Input: `findings[6].evidence[0]`
- **Confidence** (no change): Classification confidence is medium. Input: `findings[6].classification_confidence`

**Evidence.**

- recon_summary `hosts[0].open_ports[0]`: 22/tcp ssh OpenSSH 8.9p1

**Remediation (confirm or dismiss within 14 days).** Confirm the package patch level and update the SSH server if it is affected.

1. Ask the owner for the installed package version and its changelog.
2. If the fix is not present, apply the distribution security update.
3. As an interim control, set LoginGraceTime to 0 only if the vendor advisory recommends it.

*How to verify the fix:* Record the package version and the advisory that covers it in the ticket.

## 7. Findings not included

Candidates that did not pass the human approval gate. They were not graded and are listed only so the record is complete.

| ID | Status | Reason |
|---|---|---|
| F-008 | rejected | Rejected at the human approval gate. |
| F-009 | pending | Awaiting a decision at the human approval gate. |

## 8. Limitations

- **Synthetic data.** Every system, address, and finding in this report is synthetic and was created for this proof of concept.
- **Point in time.** Results reflect the testing window only. Systems change.
- **Grades depend on their inputs.** Tiers follow from the classification, the CVSS base score, and the asset inventory. If any of those is wrong, the tier is wrong. CVSS temporal and environmental scores were not used.
- **No exploitation.** Nothing was exploited, so business impact is the likely impact if the weakness were used, not something we demonstrated.
- **Automated drafting.** This report was assembled by an agent from fixed templates and the graded findings. It has not been reviewed by a person yet.
- **Text screening is best effort.** Text from scanned systems is checked for instructions aimed at AI tools, and any match is withheld. The check can miss new phrasings, which is one reason the human review below is required.
- **Withheld text in this report:** F-010 (description). Reviewers should read the original at the evidence path.

## 9. Appendix: provenance

| | |
|---|---|
| Report ID | RPT-ENG-SYN-001-D1 |
| Approved findings input (SHA-256) | `c95aa8f67f6d898e38eac758affbd0791a8be81c6089495ae83173a38fa2d71a` |
| Prioritized at | 2026-11-30T12:00:00Z |
| Rubric version | 1.0 (generator rubric 1.0) |
| Recon summary | `sample_scan_01.summary.json` |
| Classification run | `cls-syn-001` |
| Generator | riskreport 0.1.0 (document generation only, no tool access) |

## 10. Sign-off

<!-- signoff:start -->
**Status: DRAFT. Not signed off.**

This report may not be shared until a named reviewer has checked every finding and recorded a sign-off with `riskreport signoff`. The reporting agent cannot sign off.

| | |
|---|---|
| Reviewer | |
| Role | |
| Date | |
| Reviewed draft (SHA-256) | |
<!-- signoff:end -->

---

**DRAFT. Not reviewed. Not for distribution.**
