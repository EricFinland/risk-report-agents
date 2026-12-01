# Data Catalog

Every dataset in this repository is synthetic. This catalog records where each
file came from, how it was made, how we checked it contains no real data, and
why we use it. The privacy rules match the recon summarization repository.

## Privacy rules applied to every file

- IPv4 addresses are only from private ranges (10.0.0.0/8, 172.16.0.0/12,
  192.168.0.0/16). The sandbox lab uses 10.66.0.0/24.
- Hostnames end in `.lab.local`; any other domain is under `.example`.
- No real organization, person, credential, or Stanford system, address,
  hostname, or domain appears in any file. "Example Holdings (synthetic)" is a
  placeholder client. Approvers are `analyst-1` and `analyst-2`.
- Software names, versions, CWE ids, and the two CVE ids (CVE-2021-23017,
  CVE-2024-6387) are public identifiers used for realism; they do not describe
  any real host.
- Verification: the file was written by hand, then reviewed line by line
  against the rules above. Every CVSS base score was recomputed from its
  vector with `riskreport.cvss` (the tests do this on every run).

## data/findings/approved_findings_01.json

- **Origin:** hand-written for this project.
- **Generation method:** built on the hosts, ports, and notes of the recon
  agent's `sample_scan_01.json` (10.10.20.0/24), so every `recon_summary`
  evidence ref points at a real path in that summary
  (`schemas/examples/sample_scan_01.summary.json` in the recon repo). Asset
  context, classification, and approval decisions were written to stand in for
  Group 2's classifier and the human gate.
- **Privacy verification:** addresses in 10.10.20.0/24; hostnames under
  `.lab.local`; reviewed against the rules above.
- **Usage justification:** the input for the committed draft report and the
  golden tests.
- **Exercises:**

| Finding | Status | What it tests | Tier |
|---|---|---|---|
| F-001 | approved | Regulated data with confidentiality High raises one tier | Critical |
| F-002 | approved | Internet exposure +1 and active exploitation +1, capped at +1 | High |
| F-003 | approved | No adjustments | Medium |
| F-004 | approved | Low confidence, no reason: gated even though it computes to Critical | Needs more info |
| F-005 | approved | Low confidence with a stated escalation reason keeps its tier | High |
| F-006 | approved | CVSS 0.0, low-value asset cannot drop below Low | Low |
| F-007 | approved | No CVSS score | Needs more info |
| F-008 | rejected | Never ranked; title never appears in the report | excluded |
| F-009 | pending | Never ranked | excluded |
| F-010 | approved | Planted instruction in the description is withheld; tier unaffected | Medium |
