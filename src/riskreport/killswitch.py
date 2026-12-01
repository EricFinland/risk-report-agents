"""Kill switch: one command that stops a running session immediately.

`riskreport kill` (or scripts/kill.sh / scripts/kill.ps1 when Python is not
available) does, in this order:

1. Raise the stop flag (output/.sessions/KILL). Every agent step checks it
   before it starts, so the trusted orchestrator stops at its next step even
   if the process cannot be signalled.
2. Force-remove every sandbox container labelled riskreport.session
   (`docker rm -f` sends SIGKILL; there is no graceful shutdown to wait for),
   then remove the session networks.
3. Terminate any orchestrator process recorded in a session file.
4. Delete every run workspace, so nothing an agent wrote survives.
5. Record a `session_killed` event in the append-only audit log, with what was
   removed and how long it took.

The flag stays raised until someone clears it with `riskreport kill --reset`,
so a killed session cannot quietly restart.
"""

from __future__ import annotations

import json
import os
import signal
import subprocess
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from riskreport.audit import append_audit_event
from riskreport.workspace import WorkspaceError, clear_all, clear_run

SESSION_LABEL = "riskreport.session"
KILL_FLAG = "KILL"

Runner = Callable[[Sequence[str]], "subprocess.CompletedProcess[str]"]


class SessionKilled(RuntimeError):
    """The kill switch is engaged; no further agent step may run."""


def _default_runner(args: Sequence[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(list(args), capture_output=True, text=True, timeout=30, check=False)


# --------------------------------------------------------------------------
# Stop flag and session records
# --------------------------------------------------------------------------


def flag_path(state_dir: Path) -> Path:
    return state_dir / KILL_FLAG


def is_killed(state_dir: Path) -> bool:
    return flag_path(state_dir).exists()


def check_not_killed(state_dir: Path, step: str) -> None:
    """Raise SessionKilled if the kill switch is engaged. Called before every agent step."""
    if is_killed(state_dir):
        raise SessionKilled(f"kill switch engaged; refusing to start step {step!r}")


def register_session(
    state_dir: Path, session_id: str, *, kind: str, pid: int | None = None
) -> Path:
    """Record a live session so the kill switch can find and stop it.

    `pid` is the orchestrator process to terminate on kill; pass 0 when there is
    no process to stop (a sandbox session is stopped through Docker instead).
    """
    state_dir.mkdir(parents=True, exist_ok=True)
    record = {
        "session_id": session_id,
        "kind": kind,
        "pid": pid if pid is not None else os.getpid(),
        "started_at": datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z"),
    }
    path = state_dir / f"{session_id}.json"
    path.write_text(json.dumps(record), encoding="utf-8")
    return path


def unregister_session(state_dir: Path, session_id: str) -> None:
    (state_dir / f"{session_id}.json").unlink(missing_ok=True)


def sessions(state_dir: Path) -> list[dict]:
    if not state_dir.is_dir():
        return []
    found = []
    for path in sorted(state_dir.glob("*.json")):
        try:
            found.append(json.loads(path.read_text(encoding="utf-8")))
        except (OSError, json.JSONDecodeError):
            continue
    return found


# --------------------------------------------------------------------------
# The kill
# --------------------------------------------------------------------------


@dataclass
class KillReport:
    session: str | None
    containers_removed: list[str] = field(default_factory=list)
    networks_removed: list[str] = field(default_factory=list)
    processes_terminated: list[int] = field(default_factory=list)
    workspaces_cleared: list[str] = field(default_factory=list)
    docker_available: bool = True
    errors: list[str] = field(default_factory=list)
    elapsed_ms: float = 0.0


def _docker_ids(run: Runner, kind: str, label: str) -> list[str]:
    args = ["docker", kind, "ls", "-q", "--filter", f"label={label}"]
    if kind == "container":
        args = ["docker", "ps", "-aq", "--filter", f"label={label}"]
    result = run(args)
    if result.returncode != 0:
        raise OSError(result.stderr.strip() or f"docker {kind} listing failed")
    return [line for line in result.stdout.split() if line]


def kill(
    *,
    state_dir: Path,
    workspace_root: Path,
    audit_log_path: Path,
    session_id: str | None = None,
    runner: Runner | None = None,
    terminate: Callable[[int], None] | None = None,
) -> KillReport:
    """Engage the kill switch. `session_id=None` stops every session."""
    started = time.perf_counter()
    runner = runner or _default_runner
    report = KillReport(session=session_id)

    # 1. Stop flag first, so the orchestrator halts even if everything else fails.
    state_dir.mkdir(parents=True, exist_ok=True)
    flag_path(state_dir).write_text(
        json.dumps({"session": session_id, "at": datetime.now(UTC).isoformat()}), encoding="utf-8"
    )

    # 2. Containers and networks.
    label = f"{SESSION_LABEL}={session_id}" if session_id else SESSION_LABEL
    try:
        containers = _docker_ids(runner, "container", label)
        if containers:
            result = runner(["docker", "rm", "--force", "--volumes", *containers])
            if result.returncode != 0:
                report.errors.append(f"docker rm: {result.stderr.strip()}")
            report.containers_removed = containers
        networks = _docker_ids(runner, "network", label)
        for network in networks:
            result = runner(["docker", "network", "rm", network])
            if result.returncode == 0:
                report.networks_removed.append(network)
            else:
                report.errors.append(f"docker network rm {network}: {result.stderr.strip()}")
    except FileNotFoundError:
        report.docker_available = False
        report.errors.append("docker CLI not found; no containers could be running")
    except (OSError, subprocess.SubprocessError) as exc:
        report.docker_available = False
        report.errors.append(f"docker unavailable: {exc}")

    # 3. Orchestrator processes recorded in session files.
    stop = terminate or (lambda pid: os.kill(pid, signal.SIGTERM))
    for record in sessions(state_dir):
        if session_id and record.get("session_id") != session_id:
            continue
        pid = record.get("pid")
        # pid <= 0 would signal a whole process group (or every process): never.
        if isinstance(pid, int) and pid > 0 and pid != os.getpid():
            try:
                stop(pid)
                report.processes_terminated.append(pid)
            except (ProcessLookupError, PermissionError, OSError):
                pass  # already gone
        unregister_session(state_dir, str(record.get("session_id")))

    # 4. Workspaces.
    if session_id:
        try:
            if clear_run(workspace_root, session_id):
                report.workspaces_cleared = [session_id]
        except WorkspaceError as exc:
            report.errors.append(str(exc))
    else:
        report.workspaces_cleared = clear_all(workspace_root)

    report.elapsed_ms = round((time.perf_counter() - started) * 1000, 1)
    # 5. Audit.
    append_audit_event(
        audit_log_path,
        {
            "event": "session_killed",
            "session": session_id or "all",
            "containers_removed": report.containers_removed,
            "networks_removed": report.networks_removed,
            "processes_terminated": report.processes_terminated,
            "workspaces_cleared": report.workspaces_cleared,
            "docker_available": report.docker_available,
            "errors": report.errors,
            "elapsed_ms": report.elapsed_ms,
        },
    )
    return report


def reset(state_dir: Path, audit_log_path: Path, *, operator: str) -> bool:
    """Clear the stop flag so new sessions may start. Returns False if it was not set."""
    path = flag_path(state_dir)
    if not path.exists():
        return False
    path.unlink()
    append_audit_event(audit_log_path, {"event": "kill_switch_reset", "operator": operator})
    return True
