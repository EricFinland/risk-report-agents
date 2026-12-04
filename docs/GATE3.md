# Gate 3: final report sign-off (Assignment 4, Group 2)

Code: `src/riskreport/gate3.py`, with a check added to `signoff.py`. Tests: `tests/test_gate3.py`.

```
... -> prioritize -> report (always DRAFT) -> GATE 3 (human) -> signed report
```

`riskreport run` stops after writing `output/<run>/DRAFT_report.md`. That is the pause:
nothing turns it into a signed report except a person at gate 3.

## Commands

```bash
riskreport gate3 status                         # every draft: pending / rejected / signed
riskreport gate3 show output/<run>/DRAFT_report.md
riskreport gate3 approve REPORT --reviewer NAME --role ROLE --reason "..." --i-have-reviewed
riskreport gate3 reject  REPORT --reviewer NAME --reason "..."
```

`show` gives the reviewer the draft's SHA-256, its tier counts, every finding in the
report (rank, tier, title, who approved it at gate 1, anything withheld or flagged,
what more information it needs), and every finding left out with the reason.

Exit code `10`: a gate 3 decision was refused.

## Rules

| Rule | How |
|---|---|
| The report stays DRAFT until a person signs | The reporter can only write DRAFT; `approve` calls the existing `sign_off`, which writes `<report>.signed.md` and never edits the draft |
| Approve and reject need a plain reviewer name and a reason; approve also needs `--i-have-reviewed` | Checked before anything is written |
| No decisions from inside an agent container | `RISKREPORT_AGENT_CONTEXT` |
| A rejected draft can never be signed | `sign_off` now checks the audit log for the draft's SHA-256, so the old `riskreport signoff` command is blocked too. Fixing the report means a new run and a new draft |
| A draft is decided once | Signing twice or rejecting a signed draft is refused |
| Every decision and refusal is logged | `gate3_approved` (with reason), `report_signed_off`, `gate3_rejected`, `gate3_decision_refused` in `output/audit.log.jsonl` |

A draft's state is read from the audit log by SHA-256, not from a status file, so
there is nothing separate to edit.

## Limitations

- Reviewer names are typed, not authenticated.
- A rejection is tied to the exact bytes of the draft. Editing the draft by hand makes
  a different draft that is pending again; whoever signs it signs that exact version
  (its SHA-256 is in the signed report and the log).
- `riskreport signoff` still works for approval but records no reason; `gate3 approve`
  is the path that does.
