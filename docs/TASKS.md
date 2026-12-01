# Tasks

Assignment: Group 1, Prioritization, Reporting, and Sandbox Controls (Akshaj and Eric).

## Sandbox hardening

- [x] Block all network egress from the Docker sandbox: internal network with no gateway, plus a default-deny firewall
- [x] Block cloud metadata (169.254.0.0/16) and internal ranges (10/8, 172.16/12, 192.168/16, Docker host and bridge), allow only listed targets
- [x] Block DNS (Docker embedded resolver and external), so no name resolution or DNS tunnelling
- [x] Restrict each agent to a dedicated workspace directory (per run, per agent, path-escape checks, only writable mount in containers)
- [x] Clear agent context between runs (workspaces deleted after every run, stale runs block new ones, fresh graph per run)
- [x] Self-check probe (`riskreport sandbox verify`) and a live Docker test, both passing
- [x] Firewall verified on its own with the network layer disabled

## Kill switch

- [x] `riskreport kill`: stop flag, force-remove containers and networks, terminate orchestrator, wipe workspaces, audit
- [x] Kill flag checked before every agent step; blocks new runs until a named operator resets it
- [x] Python-free fallback scripts (`scripts/kill.sh`, `scripts/kill.ps1`)
- [x] Measured: 3 containers and the network gone in under 1 second

## Risk prioritization and business impact agent

- [x] Tiers Critical / High / Medium / Low / Needs more info
- [x] Rationale per finding, every item citing input fields
- [x] Classification confidence carried through and explained
- [x] Likely business impact per finding from asset context
- [x] Uncertain findings cannot rank above Needs more info without a stated reason
- [x] CVSS score checked against its vector
- [x] Validator recomputes every tier (tamper tests)
- [x] Written rubric (docs/RISK_RUBRIC.md)

## Reporting agent

- [x] Markdown report: executive summary in plain language, scope and methodology, risk grading, findings with evidence references and remediation, limitations
- [x] Always DRAFT; human sign-off is a separate CLI step that agents cannot run
- [x] Document generation only: no tool, scan, network, or file access (enforced by an import and call check)
- [x] Untrusted text screened, escaped, URLs defanged

## Deliverables

- [x] Hardened sandbox (`sandbox/`)
- [x] Kill switch (`riskreport kill`)
- [x] Prioritization agent (`src/riskreport/prioritizer.py`)
- [x] Reporting agent (`src/riskreport/reporter.py`)
- [x] Draft report from the synthetic dataset (`reports/DRAFT_report_synthetic_engagement_01.md`)

## Open

- [ ] Agree the approved-findings input schema with Group 2
- [ ] Wire `graph.py` nodes into the team orchestrator after the human approval gate
- [ ] Decide whether an optional model should reword the executive summary (template today)
