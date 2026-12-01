"""Per-run, per-agent workspaces, and clearing them between runs.

Each agent gets its own directory, workspaces/<run_id>/<agent>/, with an
`in/` folder holding only the input it is allowed to see and an `out/` folder
for what it produces. In Docker, that directory is the only writable mount
the agent container has. Paths are resolved and checked so an agent cannot
read or write outside its own workspace (no `..`, no absolute paths, no
symlinks pointing out).

Clearing context: when a run ends, for any reason, its whole workspace tree
is deleted. A new run refuses to start while leftovers from an earlier run
exist until they are cleared, so no agent ever sees another run's files.
"""

from __future__ import annotations

import re
import secrets
import shutil
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

AGENTS = ("prioritizer", "reporter", "executor")
_DRIVE = re.compile(r"^[A-Za-z]:")
_RUN_ID = re.compile(r"^run-\d{8}T\d{6}Z-[0-9a-f]{8}$")


class WorkspaceError(RuntimeError):
    """A workspace rule was broken (bad id, path escape, stale context)."""


def new_run_id(now: datetime | None = None) -> str:
    stamp = (now or datetime.now(UTC)).strftime("%Y%m%dT%H%M%SZ")
    return f"run-{stamp}-{secrets.token_hex(4)}"


def check_run_id(run_id: str) -> str:
    if not _RUN_ID.match(run_id):
        raise WorkspaceError(f"invalid run id {run_id!r}")
    return run_id


@dataclass(frozen=True)
class Workspace:
    root: Path
    run_id: str
    agent: str

    @property
    def in_dir(self) -> Path:
        return self.root / "in"

    @property
    def out_dir(self) -> Path:
        return self.root / "out"

    def path(self, relative: str) -> Path:
        """Resolve `relative` inside this workspace, refusing anything that escapes it."""
        # Drive letters and backslashes are refused on every OS, not just Windows, so
        # the same input is rejected wherever the agent runs.
        if "\\" in relative or _DRIVE.match(relative):
            raise WorkspaceError(f"{self.agent}: path {relative!r} is outside its workspace")
        candidate = Path(relative)
        if candidate.is_absolute() or candidate.drive or ".." in candidate.parts:
            raise WorkspaceError(f"{self.agent}: path {relative!r} is outside its workspace")
        resolved = (self.root / candidate).resolve()
        if not resolved.is_relative_to(self.root.resolve()):
            raise WorkspaceError(f"{self.agent}: path {relative!r} resolves outside its workspace")
        return resolved


def create(workspace_root: Path, run_id: str, agent: str) -> Workspace:
    """Create an empty workspace for `agent` in `run_id`. Fails if it already exists."""
    check_run_id(run_id)
    if agent not in AGENTS:
        raise WorkspaceError(f"unknown agent {agent!r}")
    root = workspace_root / run_id / agent
    root.mkdir(parents=True, exist_ok=False)
    (root / "in").mkdir()
    (root / "out").mkdir()
    return Workspace(root=root, run_id=run_id, agent=agent)


def leftovers(workspace_root: Path) -> list[str]:
    """Run directories still present under the workspace root."""
    if not workspace_root.is_dir():
        return []
    return sorted(p.name for p in workspace_root.iterdir() if p.is_dir())


def clear_run(workspace_root: Path, run_id: str) -> bool:
    """Delete every agent workspace of `run_id`. Returns True if anything was removed."""
    check_run_id(run_id)
    target = workspace_root / run_id
    if not target.exists():
        return False
    shutil.rmtree(target)
    return True


def clear_all(workspace_root: Path) -> list[str]:
    """Delete every run workspace. Used by the kill switch and `riskreport clean`."""
    removed = []
    for name in leftovers(workspace_root):
        shutil.rmtree(workspace_root / name)
        removed.append(name)
    return removed
