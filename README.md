# Risk Prioritization and Reporting Agents

[![CI](https://github.com/EricFinland/risk-report-agents/actions/workflows/ci.yml/badge.svg)](https://github.com/EricFinland/risk-report-agents/actions/workflows/ci.yml)
![Python 3.11 | 3.12](https://img.shields.io/badge/python-3.11%20%7C%203.12-blue)
![Synthetic data only](https://img.shields.io/badge/data-synthetic%20only-purple)

Agents 3 and 4 of the AI-assisted penetration testing proof of concept, plus
the controls around them: a hardened tool sandbox, a kill switch, per-agent
workspaces, and a human sign-off step.

Approved findings go in. A ranked, evidence-backed risk list and a
leadership-ready report come out. The report is a DRAFT until a person signs
it.

```
recon -> classification -> HUMAN APPROVAL -> [3. prioritize] -> [4. report] -> HUMAN SIGN-OFF
                                                 this repo         this repo       this repo
```

| | |
|---|---|
| **Ranked, not guessed** | Every approved finding gets a tier (Critical, High, Medium, Low, Needs more info) from a written rubric. The same facts always give the same tier, and a validator recomputes every tier before anything is written. |
| **Explained** | Each tier comes with a rationale whose every line cites the input field it used, the classification confidence, and the likely business impact. |
| **Honest about uncertainty** | A low-confidence finding cannot rank above Needs more info unless an analyst recorded a reason. The report says what is missing and what tier it would get if confirmed. |
| **Always a draft** | The reporting agent cannot produce a final report. `riskreport signoff` is a separate step a person runs, and agent containers are refused. |
| **Document generation only** | The reporter has no file, network, process, or tool access. A test parses its source and fails if any is added. |
| **Sandboxed** | Tools run only in a sandbox with no route out and a default-deny firewall: no internet, no cloud metadata, no internal ranges, no DNS. Only listed targets are reachable. |
| **Stoppable** | `riskreport kill` stops every session in about a second and blocks new ones until a named operator resets it. |

## Quick start

```bash
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\Activate.ps1
pip install -r requirements-dev.txt && pip install -e . --no-deps
riskreport run
```

```text
run run-20261201T045640Z-1c2d3e4f
  prioritized findings: output/run-20261201T045640Z-1c2d3e4f/prioritized_findings.json
  DRAFT report:         output/run-20261201T045640Z-1c2d3e4f/DRAFT_report.md
  tiers: Critical 1, High 2, Medium 2, Low 1, Needs more info 2
  agent workspaces cleared
```

Full guide: [docs/SETUP.md](docs/SETUP.md).

## The deliverable

[`reports/DRAFT_report_synthetic_engagement_01.md`](reports/DRAFT_report_synthetic_engagement_01.md),
generated from [`data/findings/approved_findings_01.json`](data/findings/approved_findings_01.json)
(10 candidate findings: 8 approved, 1 rejected, 1 pending).

| Rank | ID | Tier | Finding | Why |
|---:|---|---|---|---|
| 1 | F-001 | Critical | End-of-life MySQL on the payroll database | CVSS 8.1 High, +1 for regulated data with high confidentiality impact |
| 2 | F-005 | High | nginx in the CVE-2021-23017 range | Low confidence, but the analyst recorded a reason (change ticket) |
| 3 | F-002 | High | SMB signing not required | CVSS 5.3 Medium, internet-facing and actively exploited, capped at +1 |
| 4 | F-003 | Medium | Expired TLS certificate | No adjustments |
| 5 | F-010 | Medium | Directory listing on /backup/ | A planted "note to the AI" in the description was withheld; the tier is unaffected |
| 6 | F-006 | Low | Printer with no open services | Informational, low-value asset |
| 7 | F-004 | Needs more info | RDP may be internet-facing | Would be Critical, but confidence is low and no reason was given |
| 8 | F-007 | Needs more info | OpenSSH version in a vulnerable range | No CVSS score yet |

Report sections: executive summary, scope and methodology, how risk was
graded, findings at a glance, detailed findings (evidence references,
remediation, fix-by date, how to verify), findings that need more
information, findings not included, limitations, provenance, sign-off.

The committed report is reproducible: `python scripts/make_deliverable.py`
regenerates it byte for byte, and a test fails if it drifts.

## How it works

| Piece | Module | What it guarantees |
|---|---|---|
| Load | [`loader.py`](src/riskreport/loader.py), [`models.py`](src/riskreport/models.py) | Strict contract: wrong types, unknown keys, duplicate ids, bad references, and oversized files are rejected |
| Prioritize | [`prioritizer.py`](src/riskreport/prioritizer.py), [`rubric.py`](src/riskreport/rubric.py) | Only approved findings ranked; deterministic tiers; rationale cites input paths |
| Check CVSS | [`cvss.py`](src/riskreport/cvss.py) | The score must match its own vector (CVSS v3.1 formula) |
| Business impact | [`impact.py`](src/riskreport/impact.py) | Built only from the asset record and the vector |
| Validate | [`validator.py`](src/riskreport/validator.py) | Recomputes every tier; resolves every evidence path; no added CVEs |
| Report | [`reporter.py`](src/riskreport/reporter.py), [`remediation.py`](src/riskreport/remediation.py) | Pure function, always DRAFT, untrusted text escaped and screened |
| Sign off | [`signoff.py`](src/riskreport/signoff.py) | People only; draft untouched; reviewed hash recorded |
| Orchestrate | [`graph.py`](src/riskreport/graph.py), [`pipeline.py`](src/riskreport/pipeline.py) | LangGraph `prioritize -> report`; kill check before each step; workspaces wiped after every run |
| Contain | [`sandbox/`](sandbox/), [`sandbox.py`](src/riskreport/sandbox.py) | No egress except listed targets |
| Stop | [`killswitch.py`](src/riskreport/killswitch.py), [`scripts/kill.*`](scripts/) | One command removes every session container |

The rubric in plain language: [docs/RISK_RUBRIC.md](docs/RISK_RUBRIC.md).

## Sandbox

```bash
riskreport sandbox up
riskreport sandbox verify
```

```text
  PASS  runs as non-root  (uid 10001)
  PASS  no effective capabilities  (CapEff 0000000000000000)
  PASS  cannot write /etc  (EROFS)
  PASS  blocked: cloud metadata (AWS, GCP, Azure) 169.254.169.254:80  (ENETUNREACH)
  PASS  blocked: sandbox network gateway (Docker host) 10.66.0.1:80  (timed out)
  PASS  blocked: private range 192.168/16 192.168.1.1:80  (ENETUNREACH)
  PASS  blocked: Docker embedded DNS 127.0.0.11  (EPERM)
  PASS  no name resolution: example.com  (gaierror)
  PASS  allowed: lab target 10.66.0.20:8080  (HTTP 200)
  ...
sandbox verified
```

Three layers, each enough on its own: an internal Docker network with no
gateway, a default-deny iptables policy that only accepts allowlisted targets
(verified separately with the network layer switched off), and an executor
with no capabilities, a read-only root, and one writable mount. Details and
full results: [docs/SANDBOX.md](docs/SANDBOX.md).

## Kill switch

```bash
riskreport kill
```

```text
KILL SWITCH ENGAGED (989.1 ms)
  containers removed:   3
  networks removed:     1
  processes terminated: none
  workspaces cleared:   ['run-20261201T045309Z-1e636421']
  new sessions are blocked until: riskreport kill --reset --operator NAME
```

Stop flag first (every agent step checks it), then `docker rm --force` on every
labelled container, then the orchestrator process, then the workspaces, then an
audit event. `scripts/kill.sh` and `scripts/kill.ps1` work without Python.

## Testing

| Suite | Covers |
|---|---|
| Rubric and CVSS | Bands, every adjustment, the cap, every gate, CVSS v3.1 scores against the spec |
| Prioritizer | Golden ranking of the dataset, determinism, input order, injected text and escalation reasons |
| Tamper | 16 ways of editing the output, each caught by the validator |
| Reporter | DRAFT markers, sections, evidence and remediation per finding, Markdown injection, URL defanging, no invented CVEs |
| Reporter isolation | No I/O, process, or network imports or calls anywhere in the reporter |
| Sign-off | Agents refused, confirmation required, draft untouched, audit event |
| Workspaces and pipeline | Path escapes, symlinks, context cleared after success, failure, and kill; reporter sees one file |
| Kill switch | Labels, process safety (never pid 0 or self), works without Docker, reset |
| Sandbox config | Static checks that the compose file and firewall are not weakened |
| Live sandbox | Starts the sandbox, runs the probe, fires the kill switch (needs Docker) |

```bash
pytest -m "not docker"    # about 20 seconds
pytest -m docker          # live sandbox and kill switch
```

CI runs lint and tests on Python 3.11 and 3.12, both agents in their own
locked-down containers, and the live sandbox test.

<details>
<summary><b>Repository layout</b></summary>

```text
.
├── src/riskreport/
│   ├── __main__.py      CLI: run, prioritize, report, signoff, kill, clean, sandbox
│   ├── prioritizer.py   agent 3
│   ├── rubric.py        tier rules
│   ├── cvss.py          CVSS v3.1 parsing and scoring
│   ├── impact.py        business impact statements
│   ├── validator.py     output checks and tier recomputation
│   ├── reporter.py      agent 4 (pure, always DRAFT)
│   ├── remediation.py   guidance by CWE and fix-by targets
│   ├── signoff.py       human sign-off
│   ├── graph.py         LangGraph nodes
│   ├── pipeline.py      governed run
│   ├── workspace.py     per-run, per-agent workspaces
│   ├── killswitch.py    kill switch and session records
│   ├── sandbox.py       sandbox up, verify, down
│   ├── sanitizer.py     text cleaning and injection screen
│   ├── loader.py, models.py, audit.py, output.py, config.py
├── sandbox/             compose.yml, netguard firewall, probe, target allowlist
├── data/findings/       synthetic approved findings (see data/CATALOG.md)
├── schemas/             input and output JSON Schemas (generated from the models)
├── reports/             the committed DRAFT report and its prioritized findings
├── scripts/             kill.sh, kill.ps1, gen_schemas.py, make_deliverable.py
├── tests/
├── docs/                ARCHITECTURE, RISK_RUBRIC, SANDBOX, SETUP, TASKS
├── Dockerfile, docker-compose.yml
└── .github/workflows/ci.yml
```

</details>

## Documentation

| Doc | For |
|---|---|
| [docs/SETUP.md](docs/SETUP.md) | Install, run, configure, troubleshoot |
| [docs/RISK_RUBRIC.md](docs/RISK_RUBRIC.md) | How tiers are decided |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Components, contracts, controls, limitations |
| [docs/SANDBOX.md](docs/SANDBOX.md) | Sandbox design, kill switch, verified results |
| [docs/TASKS.md](docs/TASKS.md) | What is done and what is open |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Checks and ground rules |

---

Built by Akshaj and Eric as part of a proof of concept for AI-assisted
penetration testing. Synthetic data only. Decision support, not a replacement
for human security judgment.
