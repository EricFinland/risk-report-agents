# Setup

## Requirements

- Python 3.11 or 3.12
- Docker (Docker Desktop on Windows and macOS) for the sandbox and the agent containers

## Install

macOS / Linux:

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt
pip install -e . --no-deps
```

Windows PowerShell:

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements-dev.txt
pip install -e . --no-deps
```

Windows note: keep the project in a short path (for example `C:\dev\risk-report-agents`).
Run workspaces nest a few folders deep, and Windows refuses paths over 260 characters
unless long paths are enabled. You can also point `OUTPUT_DIR` and `WORKSPACE_ROOT` at a
short folder.

## Run the agents

```bash
riskreport run                                       # sample dataset -> output/<run_id>/
riskreport run --input path/to/approved_findings.json
```

Each run writes `output/<run_id>/prioritized_findings.json` and
`output/<run_id>/DRAFT_report.md`, deletes its agent workspaces, and appends
to `output/audit.log.jsonl`.

One agent at a time:

```bash
riskreport prioritize --input data/findings/approved_findings_01.json --output prioritized.json
riskreport report --input prioritized.json --output DRAFT_report.md
```

## Sign off a report (people only)

```bash
riskreport signoff output/<run_id>/DRAFT_report.md --reviewer "Your Name" --role "Engagement lead" --i-have-reviewed
```

Writes `DRAFT_report.signed.md` next to the draft. Refused inside agent containers.

## Sandbox

```bash
riskreport sandbox up        # builds netguard, starts netguard + executor + lab target
riskreport sandbox verify    # 24 isolation checks from inside the executor
riskreport sandbox status
riskreport sandbox down      # removes containers and network, clears the workspace
```

## Kill switch

```bash
riskreport kill                                  # stop everything now
riskreport kill --reset --operator "Your Name"   # allow new sessions again
```

Without Python: `sh scripts/kill.sh` or `powershell -File scripts/kill.ps1`.

## Agents in containers

See the header of `docker-compose.yml`. CI runs the same steps.

## Configuration

| Variable | Default | Meaning |
|---|---|---|
| `OUTPUT_DIR` | `output` | Deliverables and the audit log |
| `WORKSPACE_ROOT` | `workspaces` | Per-run agent workspaces (deleted after each run) |
| `AUDIT_LOG_PATH` | `$OUTPUT_DIR/audit.log.jsonl` | Append-only audit trail |
| `SESSION_STATE_DIR` | `$OUTPUT_DIR/.sessions` | Live sessions and the kill flag |
| `MAX_INPUT_BYTES` | `5000000` | Larger input files are rejected before parsing |

## Tests

```bash
pytest -m "not docker"   # about 20 seconds, no Docker needed
pytest -m docker         # live sandbox + kill switch, needs Docker
ruff check . && ruff format --check .
```

After changing a model, run `python scripts/gen_schemas.py`. After changing
the rubric, reporter, or dataset, run `python scripts/make_deliverable.py`.
The contract tests fail until you do.

## Troubleshooting

- **`workspaces from an earlier run still exist`**: a run was interrupted. Run `riskreport clean`.
- **`kill switch engaged`** (exit 5): someone ran `riskreport kill`. Reset with `--reset --operator`.
- **Docker Desktop on Windows stuck starting, log says `remove ...\run\dockerInference: The file cannot be accessed by the system`**: quit Docker Desktop, rename `%LOCALAPPDATA%\Docker\run` (and `%LOCALAPPDATA%\docker-secrets-engine` if the log names it), and start it again.

## Exit codes

| Code | Meaning |
|:---:|---|
| 0 | Success |
| 2 | Input file could not be loaded or broke the contract |
| 3 | Prioritized output failed validation; nothing written |
| 4 | Configuration or stale-workspace problem |
| 5 | Kill switch engaged |
| 6 | Sign-off refused |
| 7 | Sandbox failed to start or failed verification |
