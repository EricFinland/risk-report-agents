# Architecture

## Where this fits

```
Trusted control plane (LangGraph orchestrator):

  1. recon summarization -> 2. classification / CVSS -> HUMAN APPROVAL -> 3. risk prioritization -> 4. reporting -> HUMAN SIGN-OFF
     (Group: env + recon)    (Group 2)                  (mandatory gate)    (this repo)              (this repo)      (this repo)

Tool execution happens only in the hardened sandbox (sandbox/compose.yml), started,
checked, and killed from the control plane.
```

This repository is agents 3 and 4 plus the controls around them: the
sandbox, the kill switch, per-agent workspaces, and the human sign-off step.

## Components

| Component | Module | Input | Output |
|---|---|---|---|
| Loader | `loader.py`, `models.py` | JSON file | validated pydantic model, or `InputError` |
| Prioritization agent | `prioritizer.py`, `rubric.py`, `cvss.py`, `impact.py` | `ApprovedFindings` | `PrioritizedFindings` |
| Validator | `validator.py` | output + input | list of problems (empty means write) |
| Reporting agent | `reporter.py`, `remediation.py` | `PrioritizedFindings` | DRAFT Markdown text |
| Sign-off | `signoff.py` | DRAFT report file | `<report>.signed.md` + audit event |
| Graph | `graph.py` | run id | LangGraph `START -> prioritize -> report -> END` |
| Pipeline | `pipeline.py` | input path, settings | `output/<run_id>/` deliverables |
| Workspaces | `workspace.py` | run id, agent | `workspaces/<run_id>/<agent>/{in,out}` |
| Kill switch | `killswitch.py` | (none) | everything stopped, audit event |
| Sandbox control | `sandbox.py` | settings | session up, verify, down |
| Text screening | `sanitizer.py` | untrusted text | cleaned text, or withheld with a flag |
| Audit | `audit.py` | events | append-only `output/audit.log.jsonl` |

## Contracts

### Input: approved findings (`schemas/approved_findings.schema.json`, 0.1.0, draft)

What we expect from classification after the human gate. Agreed shape is
pending with Group 2; the sample is `data/findings/approved_findings_01.json`.

```text
ApprovedFindings
├── schema_version, engagement (scope, window, rules of engagement, data_classification="synthetic")
├── source        recon_summary, scan_id, classification_run_id
├── assets[]      id, ip, hostname, role, business_owner, criticality, exposure, data_sensitivity, data_types
└── findings[]    id, title, description, category, cwe, asset_id, port, protocol, service,
                  cvss {version, base_score, vector} | null, cve_ids,
                  classification_confidence (high|medium|low), confidence_note, exploit_maturity,
                  evidence[] {source, ref, text},
                  approval {status (approved|rejected|pending), approver, decided_at, comment, escalation_reason}
```

Strict: unknown keys, wrong types, duplicate ids, unknown asset references,
malformed CVE/CWE ids, and evidence refs that are not identifiers are all
rejected before any work starts.

`assets[]` is the business context the prioritizer needs (criticality,
exposure, data sensitivity). It is analyst-maintained inventory, so
instruction-like text there stops the run instead of being published.

### Output: prioritized findings (`schemas/prioritized_findings.schema.json`, 0.1.0)

One entry per approved finding, in rank order, with `tier`, `computed_tier`,
`base_score`, `priority_score`, `classification_confidence`,
`needs_more_info`, `escalation`, `rationale[]` (each citing input paths),
`business_impact {level, impact_types, summary}`, `evidence[]` (with flags for
withheld text), and the approver. Plus `tier_counts`, `excluded[]`, the
engagement and source blocks, and the SHA-256 of the input file.

The reporter reads only this document.

## The prioritization agent

Deterministic by design; see [RISK_RUBRIC.md](RISK_RUBRIC.md). It never calls
a model and never sends text anywhere, so planted text cannot change a tier.

Before anything is written, `validator.validate` checks the output against the
schema and the input:

- exactly the approved findings are ranked; rejected and pending ones are in `excluded`;
- ranks run 1..N and tiers are in order;
- **every tier, computed tier, and score is recomputed with the rubric** and must match;
- a low-confidence finding above Needs more info must have a real escalation reason in the input;
- `needs_more_info` is set exactly when the tier is Needs more info;
- CVE ids, asset, and evidence references match the input exactly (nothing added);
- every evidence path in every rationale item resolves in the input;
- `tier_counts` and `input_sha256` match.

`tests/test_validator.py` tampers with the output 16 different ways and
checks each one is caught.

## The reporting agent

`reporter.render(doc, report_id=..., generated_at=...)` is a pure function:
it opens no files, runs nothing, and has no network access.
`tests/test_reporter_isolation.py` parses the source of the reporter and
every module it imports and fails on any import or call that could run a
process, open a socket, or touch the filesystem.

Report sections: executive summary (plain language, no CVSS or CWE jargon,
risk at a glance, what we recommend, owners), scope and methodology, how risk
was graded, findings at a glance, detailed findings (tier, system, service,
confidence, category, approver, what we found, business impact, why this
tier with input citations, evidence, remediation with fix-by target and
verification step), findings that need more information, findings not
included, limitations, provenance, sign-off.

**Always DRAFT.** `render` has no option to turn DRAFT off and asserts the
markers are present before returning: an HTML status comment on line 1, a
`# DRAFT:` title, a banner at the top and the bottom, and an unsigned sign-off
block.

**Untrusted text.** Every string that came from upstream is cleaned,
re-screened for instructions aimed at an AI (defense in depth, even though the
prioritizer already screened it), Markdown-escaped so it cannot add links,
HTML, headings, or table cells, and has URLs defanged (`http[:]//`). CVE ids
can only come from the input.

**Remediation** text is static, keyed by CWE in `remediation.py`. Unknown
CWEs get a generic entry that says so in the report.

## Human sign-off

`riskreport signoff REPORT --reviewer NAME --role ROLE --i-have-reviewed`

- refuses inside agent containers (`RISKREPORT_AGENT_CONTEXT=1` is set in the image and the sandbox);
- refuses without `--i-have-reviewed`, refuses names that are not plain names;
- refuses anything that is not an unsigned DRAFT report;
- never modifies the draft; writes `<report>.signed.md` with the DRAFT markers
  replaced by the reviewer, role, time, and the SHA-256 of the exact draft reviewed;
- appends a `report_signed_off` audit event.

## Orchestration, workspaces, and context

`riskreport run` (or `pipeline.run`):

1. refuses to start if the kill switch is engaged or an earlier run left a workspace behind;
2. records a session (pid) so the kill switch can stop it;
3. copies the input into `workspaces/<run>/prioritizer/in/`;
4. invokes a freshly built LangGraph graph (no checkpointer). The prioritize
   node checks the kill flag, works only inside its workspace, then copies its
   output, and only its output, into the reporter's `in/`. The report node
   checks the kill flag and works only inside its own workspace;
5. copies the two deliverables to `output/<run>/`;
6. **always** deletes every workspace of the run and appends a `pipeline_run`
   audit event, whether the run succeeded, failed validation, or was killed.

`Workspace.path()` refuses absolute paths, `..`, and symlinks that resolve
outside the workspace. In Docker (`docker-compose.yml`), each agent container
has its own workspace as its only writable mount, no network, no
capabilities, and a read-only root filesystem.

## Sandbox and kill switch

See [SANDBOX.md](SANDBOX.md).

## Security controls (contract mapping)

| Control | Implementation | Where | NIST AI RMF |
|---|---|---|---|
| No egress from the sandbox | Internal network with no gateway; default-deny iptables with metadata and private ranges dropped; capability-free executor | `sandbox/` | 6c, 6d |
| Least privilege | Agents: no network, no tools, read-only root, one workspace mount. Reporter: no I/O at all | `docker-compose.yml`, `reporter.py` | 6d |
| Context isolation | Per-run, per-agent workspaces, deleted after every run; stale runs block new ones; reporter sees only the prioritized file | `workspace.py`, `graph.py`, `pipeline.py` | 6d |
| Emergency stop | `riskreport kill`: stop flag, `docker rm -f`, process termination, workspace wipe, audit | `killswitch.py`, `scripts/kill.*` | 6g |
| Human in the loop | Only approved findings are ranked; low confidence needs a stated human reason; reports stay DRAFT until a person signs off | `prioritizer.py`, `rubric.py`, `signoff.py` | 6g |
| Output verification | Tier recomputation, evidence path resolution, no added CVEs | `validator.py` | 6a, 6b |
| Prompt injection | Deterministic prioritizer (no model); text screened twice and withheld; Markdown escaping and URL defanging | `sanitizer.py`, `reporter.py` | 6a |
| Audit trail | Append-only JSON Lines for runs, kills, resets, sandbox up/verify/down, sign-off | `audit.py` | 6h |
| Input validation | Size cap, strict types, duplicate keys and NaN rejected, id and reference checks | `loader.py`, `models.py` | 6b |

## Known limitations

- The input contract is our draft until Group 2 confirms it.
- The rubric uses CVSS base scores only, no temporal or environmental metrics.
- Business impact is template text from inventory fields; it is only as good as the asset inventory.
- Injection screening is heuristic. It is defense in depth: the prioritizer
  never uses a model, so a missed phrase can only end up as escaped text in a
  DRAFT that a person must review.
- One sandbox session at a time (fixed lab subnet).

## Open decisions

- Final input schema with Group 2 (field names for asset context and approval).
- Whether the team wants an optional model to reword the executive summary. If
  so it should follow the recon agent's pattern: aggregate facts only, grounding
  check, template fallback.
- How the team orchestrator imports this package (git dependency or monorepo).
