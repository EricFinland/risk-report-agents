"""Live sandbox test: start it, prove egress is blocked, kill it.

Needs a running Docker daemon and pulls/builds small images on first run, so
it is skipped when Docker is not available. CI runs it on ubuntu-latest.
"""

import shutil
import subprocess
import time

import pytest

from riskreport import gate2, killswitch, sandbox
from riskreport.workspace import leftovers


def _docker_ok() -> bool:
    if not shutil.which("docker"):
        return False
    try:
        result = subprocess.run(["docker", "info"], capture_output=True, timeout=20, check=False)
    except (OSError, subprocess.SubprocessError):
        return False
    return result.returncode == 0


pytestmark = [
    pytest.mark.docker,
    pytest.mark.skipif(not _docker_ok(), reason="Docker daemon not available"),
]


def _labelled() -> list[str]:
    out = subprocess.run(
        ["docker", "ps", "-aq", "--filter", f"label={killswitch.SESSION_LABEL}"],
        capture_output=True,
        text=True,
        check=True,
    )
    return out.stdout.split()


def test_sandbox_blocks_egress_and_the_kill_switch_stops_it(settings):
    # Gate 2: the sandbox does not start until a person approves it.
    with pytest.raises(gate2.Gate2Pending) as paused:
        sandbox.up(settings)
    assert _labelled() == []
    gate2.decide(
        settings,
        paused.value.request_id,
        action="approve",
        reviewer="CI Reviewer",
        reason="Live egress test against the lab target only.",
        reviewed=True,
    )
    session = sandbox.up(settings)
    try:
        report = sandbox.verify(settings, session.session_id)
        failed = [c for c in report["checks"] if not c["passed"]]
        assert report["passed"], failed
        assert len(_labelled()) == 3

        started = time.perf_counter()
        result = killswitch.kill(
            state_dir=settings.state_dir,
            workspace_root=settings.workspace_root,
            audit_log_path=settings.audit_log_path,
        )
        elapsed = time.perf_counter() - started
        assert len(result.containers_removed) == 3
        assert _labelled() == []
        assert leftovers(settings.workspace_root) == []
        assert elapsed < 30
    finally:
        subprocess.run(
            [
                "docker",
                "compose",
                "-p",
                f"rr-{session.session_id.lower()}",
                "down",
                "-v",
                "-t",
                "0",
            ],
            capture_output=True,
            check=False,
        )
