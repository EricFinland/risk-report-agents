"""Control-plane commands for the hardened Docker sandbox (sandbox/compose.yml).

The orchestrator side starts, checks, and stops one sandbox per session. The
sandbox is where tools would run against approved targets; the agents in this
repo never execute tools, so here it is exercised by the self-check probe.
"""

from __future__ import annotations

import json
import os
import subprocess
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from riskreport import gate2
from riskreport.audit import append_audit_event
from riskreport.config import Settings
from riskreport.killswitch import (
    Runner,
    check_not_killed,
    register_session,
    sessions,
    unregister_session,
)
from riskreport.workspace import check_run_id, clear_run, create, new_run_id

ROOT = Path(__file__).resolve().parents[2]
COMPOSE_FILE = ROOT / "sandbox" / "compose.yml"


class SandboxError(RuntimeError):
    """A sandbox command failed."""


def _runner_with_env(env: dict[str, str]) -> Runner:
    def run(args: Sequence[str]) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            list(args), capture_output=True, text=True, timeout=600, check=False, env=env
        )

    return run


def _sandbox_ids() -> tuple[str, str]:
    """uid:gid for the executor, so it can write its workspace bind mount.

    On Linux the executor runs as the calling (non-root) user, who owns the
    workspace. As root, or on Windows and macOS (Docker Desktop maps ownership),
    it uses the fixed unprivileged 10001.
    """
    getuid = getattr(os, "getuid", None)
    if getuid is None or getuid() == 0:
        return "10001", "10001"
    return str(getuid()), str(os.getgid())


def _compose(session_id: str, workspace: Path) -> tuple[list[str], dict[str, str]]:
    project = f"rr-{session_id.lower()}"
    uid, gid = _sandbox_ids()
    env = {
        **os.environ,
        "SANDBOX_UID": uid,
        "SANDBOX_GID": gid,
        "SESSION_ID": session_id,
        "WORKSPACE": str(workspace.resolve()),
        "COMPOSE_PROJECT_NAME": project,
    }
    return ["docker", "compose", "-f", str(COMPOSE_FILE), "-p", project], env


@dataclass(frozen=True)
class Session:
    session_id: str
    workspace: Path


def _active(settings: Settings) -> list[dict]:
    return [s for s in sessions(settings.state_dir) if s.get("kind") == "sandbox"]


def up(settings: Settings, *, runner: Runner | None = None) -> Session:
    """Start a fresh sandbox session with an empty executor workspace (needs gate 2 approval)."""
    check_not_killed(settings.state_dir, "sandbox up")
    if _active(settings):
        raise SandboxError("a sandbox session is already running; stop it first")
    # Gate 2: a person must approve this high-risk operation. Raises Gate2Pending
    # (nothing started) until there is an unused, valid approval.
    approval = gate2.require_approval(settings, "sandbox_up")
    session_id = new_run_id()
    ws = create(settings.workspace_root, session_id, "executor")
    base, env = _compose(session_id, ws.root)
    run = runner or _runner_with_env(env)
    register_session(settings.state_dir, session_id, kind="sandbox", pid=0)
    result = run([*base, "up", "-d", "--build", "--wait"])
    append_audit_event(
        settings.audit_log_path,
        {
            "event": "sandbox_up",
            "session": session_id,
            "returncode": result.returncode,
            "gate2_request": approval["request_id"],
        },
    )
    if result.returncode != 0:
        down(settings, session_id, runner=runner)
        raise SandboxError(f"docker compose up failed: {result.stderr.strip()[-2000:]}")
    return Session(session_id, ws.root)


def current(settings: Settings) -> str:
    active = _active(settings)
    if not active:
        raise SandboxError("no sandbox session is running (start one with `riskreport sandbox up`)")
    return str(active[0]["session_id"])


def verify(
    settings: Settings, session_id: str | None = None, *, runner: Runner | None = None
) -> dict:
    """Run the egress and isolation self-check inside the executor."""
    session_id = check_run_id(session_id or current(settings))
    workspace = settings.workspace_root / session_id / "executor"
    base, env = _compose(session_id, workspace)
    run = runner or _runner_with_env(env)
    result = run([*base, "exec", "-T", "executor", "python", "/probe/verify_egress.py"])
    try:
        report = json.loads(result.stdout)
    except json.JSONDecodeError as exc:
        raise SandboxError(
            f"probe produced no report (exit {result.returncode}): {result.stderr.strip()[-2000:]}"
        ) from exc
    append_audit_event(
        settings.audit_log_path,
        {
            "event": "sandbox_verified",
            "session": session_id,
            "passed": report.get("passed"),
            "failed_checks": [c["check"] for c in report.get("checks", []) if not c["passed"]],
        },
    )
    return report


def down(
    settings: Settings, session_id: str | None = None, *, runner: Runner | None = None
) -> None:
    """Stop the session, remove its containers and network, and clear its workspace."""
    session_id = check_run_id(session_id or current(settings))
    workspace = settings.workspace_root / session_id / "executor"
    base, env = _compose(session_id, workspace)
    run = runner or _runner_with_env(env)
    result = run([*base, "down", "--volumes", "--remove-orphans", "--timeout", "0"])
    cleared = clear_run(settings.workspace_root, session_id)
    unregister_session(settings.state_dir, session_id)
    append_audit_event(
        settings.audit_log_path,
        {
            "event": "sandbox_down",
            "session": session_id,
            "returncode": result.returncode,
            "workspace_cleared": cleared,
        },
    )
