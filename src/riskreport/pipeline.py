"""Run the two agents end to end: approved findings -> prioritized -> DRAFT report.

`run()` is the full, governed run used by the CLI:

- refuses to start while the kill switch is engaged or while workspaces from
  an earlier run still exist (context is never carried between runs);
- gives each agent its own workspace holding only the input it may see;
- checks the kill switch before every step (inside the LangGraph nodes);
- validates the prioritized output before anything is written;
- copies the two deliverables to output/<run_id>/, then deletes every
  workspace of the run, whether it succeeded, failed, or was killed;
- appends one audit event per run.

`prioritize_file()` and `report_file()` are the single-agent steps.
"""

from __future__ import annotations

import hashlib
import shutil
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from riskreport import __version__
from riskreport.audit import append_audit_event
from riskreport.config import Settings
from riskreport.killswitch import check_not_killed, register_session, unregister_session
from riskreport.loader import load_model
from riskreport.models import ApprovedFindings, PrioritizedFindings
from riskreport.output import write_json_atomic, write_text_atomic
from riskreport.prioritizer import prioritize
from riskreport.reporter import render
from riskreport.validator import PrioritizationValidationError, validate
from riskreport.workspace import WorkspaceError, clear_run, create, leftovers, new_run_id

PRIORITIZED_NAME = "prioritized_findings.json"
REPORT_NAME = "DRAFT_report.md"


def _stamp(now: datetime | None) -> str:
    return (now or datetime.now(UTC)).isoformat(timespec="seconds").replace("+00:00", "Z")


def prioritize_file(
    input_path: Path, out_path: Path, *, max_bytes: int, now: datetime | None = None
) -> PrioritizedFindings:
    """Agent 3: load approved findings, rank them, validate, write. Nothing written on failure."""
    doc = load_model(input_path, ApprovedFindings, max_bytes=max_bytes)
    sha = hashlib.sha256(input_path.read_bytes()).hexdigest()
    result = prioritize(doc, input_sha256=sha, now=now)
    problems = validate(result, doc, input_sha256=sha)
    if problems:
        raise PrioritizationValidationError(problems)
    write_json_atomic(out_path, result.model_dump(mode="json"))
    return result


def report_file(
    prioritized_path: Path,
    out_path: Path,
    *,
    report_id: str,
    max_bytes: int,
    now: datetime | None = None,
) -> str:
    """Agent 4: load prioritized findings and write the DRAFT Markdown report."""
    doc = load_model(prioritized_path, PrioritizedFindings, max_bytes=max_bytes)
    text = render(doc, report_id=report_id, generated_at=_stamp(now))
    write_text_atomic(out_path, text)
    return text


@dataclass
class RunResult:
    run_id: str
    prioritized_path: Path
    report_path: Path
    tier_counts: dict[str, int] = field(default_factory=dict)


def run(input_path: Path, settings: Settings, *, now: datetime | None = None) -> RunResult:
    """Full governed run. See the module docstring."""
    from riskreport.graph import build_graph  # local import: graph imports this module

    check_not_killed(settings.state_dir, "run")
    stale = leftovers(settings.workspace_root)
    if stale:
        raise WorkspaceError(
            f"workspaces from an earlier run still exist ({', '.join(stale)}); "
            "run `riskreport clean` so no context carries over"
        )
    run_id = new_run_id(now)
    register_session(settings.state_dir, run_id, kind="pipeline")
    event: dict = {
        "event": "pipeline_run",
        "run_id": run_id,
        "agent_version": __version__,
        "input": str(input_path),
        "outcome": "error",
    }
    try:
        if input_path.is_file():
            event["input_sha256"] = hashlib.sha256(input_path.read_bytes()).hexdigest()
        prioritizer_ws = create(settings.workspace_root, run_id, "prioritizer")
        shutil.copyfile(input_path, prioritizer_ws.path("in/approved_findings.json"))

        final = build_graph(settings).invoke({"run_id": run_id, "now": now})

        dest = settings.output_dir / run_id
        prioritized_path, report_path = dest / PRIORITIZED_NAME, dest / REPORT_NAME
        dest.mkdir(parents=True, exist_ok=False)
        shutil.copyfile(final["prioritized_path"], prioritized_path)
        shutil.copyfile(final["report_path"], report_path)

        counts = final["tier_counts"]
        event.update(
            outcome="ok",
            tier_counts=counts,
            prioritized=str(prioritized_path),
            report=str(report_path),
        )
        return RunResult(run_id, prioritized_path, report_path, counts)
    except Exception as exc:
        event.update(outcome=type(exc).__name__, error=str(exc)[:2000])
        raise
    finally:
        event["workspace_cleared"] = clear_run(settings.workspace_root, run_id)
        unregister_session(settings.state_dir, run_id)
        append_audit_event(settings.audit_log_path, event)
