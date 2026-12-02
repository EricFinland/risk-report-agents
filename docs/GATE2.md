# Gate 2: approval before high-risk operations (Assignment 4, Group 2)

Code: `src/riskreport/gate2.py`, hooked into `sandbox.up()`. Tests: `tests/test_gate2.py`, `tests/test_sandbox_docker.py`.

```
... -> GATE 1 -> prioritize -> report -> GATE 3 (sign-off)
                     GATE 2 guards: riskreport sandbox up
```

## What counts as high-risk

Anything that could put traffic on a network a target is on. In this repo that is one
operation, `sandbox_up`: it starts containers whose executor can reach every address in
`sandbox/scope/targets.allow`. The agents never run tools, scans, or network calls, so
`run`, `prioritize` and `report` are not gated. A new high-risk operation is added to
`HIGH_RISK_OPERATIONS` and calls `gate2.require_approval()` before it starts anything.

## How it pauses

```bash
riskreport sandbox up            # exit 8: "Paused at gate 2 ... Nothing was started."
riskreport gate2 list
riskreport gate2 show G2-...     # what the reviewer sees
riskreport gate2 approve G2-... --reviewer NAME --reason "..." --i-have-reviewed
riskreport gate2 reject  G2-... --reviewer NAME --reason "..."
riskreport sandbox up            # runs; the approval is now used up
```

The reviewer sees: the operation, what it does, the exact targets in scope, a SHA-256 of
the scope files (`targets.allow`, `sandbox/compose.yml`), who asked, when, and why.

Exit codes: `8` paused at gate 2, `9` a gate 2 decision was refused.

## Rules

| Rule | Why |
|---|---|
| No auto-approve; without an approval nothing starts | Execution pauses at the gate |
| Approve and reject need a plain reviewer name and a reason; approve also needs `--i-have-reviewed` | Every decision is accountable |
| Decisions are refused inside an agent container (`RISKREPORT_AGENT_CONTEXT`) | An agent cannot approve its own operation |
| One approval = one use, valid for 60 minutes | No standing permission |
| The approval covers the scope it was requested for; if `targets.allow` or the compose file changes, it is void | Approving one target list cannot be reused for another |
| Engaging the kill switch voids every earlier approval | After an emergency stop, a person decides again |
| An approval only counts if the audit log holds the matching decision | Hand-editing a request file to "approved" does not open the gate |

## Audit events

All in `output/audit.log.jsonl`: `gate2_requested`, `gate2_paused`, `gate2_decision`
(action, reviewer, reason, scope hash), `gate2_decision_refused`, `gate2_approval_used`,
`gate2_approval_void`, and `sandbox_up` now records the `gate2_request` it used.

## Limitations

- There is no login: the reviewer name is typed, not authenticated. Anyone with shell
  access to the control plane could approve. Separation of duties (requester cannot
  approve) needs real identities.
- The audit-log cross-check stops hand edits of the request file, not someone who edits
  both files. Gate 1's hash-chained log in the recon repo would close that once the two
  audit logs are merged.
- Resetting the kill switch is not gated; the team should decide if it should be.
