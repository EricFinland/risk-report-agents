import os
import subprocess

import pytest

from riskreport import killswitch
from riskreport.killswitch import SessionKilled, check_not_killed, is_killed, kill, reset
from riskreport.workspace import create, leftovers, new_run_id
from tests.conftest import audit_events


class FakeDocker:
    """Records docker commands and answers listings from a fixed inventory."""

    def __init__(self, containers=("c1", "c2"), networks=("n1",), fail=None):
        self.containers = list(containers)
        self.networks = list(networks)
        self.calls: list[list[str]] = []
        self.fail = fail

    def __call__(self, args):
        args = list(args)
        self.calls.append(args)
        if self.fail:
            raise self.fail
        out = ""
        if args[:2] == ["docker", "ps"]:
            out = "\n".join(self.containers)
        elif args[:3] == ["docker", "network", "ls"]:
            out = "\n".join(self.networks)
        return subprocess.CompletedProcess(args, 0, out, "")


def _kill(settings, **kw):
    return kill(
        state_dir=settings.state_dir,
        workspace_root=settings.workspace_root,
        audit_log_path=settings.audit_log_path,
        **kw,
    )


def test_kill_removes_containers_networks_and_workspaces(settings):
    create(settings.workspace_root, new_run_id(), "executor")
    docker = FakeDocker()
    report = _kill(settings, runner=docker, terminate=lambda pid: None)
    assert report.containers_removed == ["c1", "c2"]
    assert report.networks_removed == ["n1"]
    assert ["docker", "rm", "--force", "--volumes", "c1", "c2"] in docker.calls
    assert leftovers(settings.workspace_root) == []
    assert is_killed(settings.state_dir)


def test_kill_filters_by_session_label(settings):
    docker = FakeDocker(containers=[], networks=[])
    session = new_run_id()
    _kill(settings, session_id=session, runner=docker)
    assert [
        "docker",
        "ps",
        "-aq",
        "--filter",
        f"label=riskreport.session={session}",
    ] in docker.calls


def test_kill_only_clears_the_named_sessions_workspace(settings):
    keep, stop = new_run_id(), new_run_id()
    create(settings.workspace_root, keep, "executor")
    create(settings.workspace_root, stop, "executor")
    _kill(settings, session_id=stop, runner=FakeDocker([], []))
    assert leftovers(settings.workspace_root) == [keep]


def test_stop_flag_blocks_every_later_step(settings):
    _kill(settings, runner=FakeDocker([], []))
    with pytest.raises(SessionKilled):
        check_not_killed(settings.state_dir, "prioritize")


def test_orchestrator_processes_are_terminated_but_never_pid_zero_or_self(settings):
    killswitch.register_session(settings.state_dir, new_run_id(), kind="pipeline", pid=4242)
    killswitch.register_session(settings.state_dir, new_run_id(), kind="sandbox", pid=0)
    killswitch.register_session(settings.state_dir, new_run_id(), kind="pipeline", pid=-1)
    killswitch.register_session(settings.state_dir, new_run_id(), kind="pipeline", pid=os.getpid())
    stopped = []
    report = _kill(settings, runner=FakeDocker([], []), terminate=stopped.append)
    assert stopped == [4242] and report.processes_terminated == [4242]
    assert killswitch.sessions(settings.state_dir) == []


def test_kill_still_works_without_docker(settings):
    create(settings.workspace_root, new_run_id(), "executor")
    report = _kill(settings, runner=FakeDocker(fail=FileNotFoundError("docker")))
    assert report.docker_available is False
    assert is_killed(settings.state_dir)
    assert leftovers(settings.workspace_root) == []


def test_kill_is_audited_with_timing(settings):
    _kill(settings, runner=FakeDocker())
    [event] = audit_events(settings.audit_log_path)
    assert event["event"] == "session_killed"
    assert event["containers_removed"] == ["c1", "c2"]
    assert event["elapsed_ms"] >= 0


def test_reset_needs_the_flag_and_is_audited(settings):
    assert reset(settings.state_dir, settings.audit_log_path, operator="Dana") is False
    _kill(settings, runner=FakeDocker([], []))
    assert reset(settings.state_dir, settings.audit_log_path, operator="Dana") is True
    assert not is_killed(settings.state_dir)
    assert audit_events(settings.audit_log_path)[-1]["event"] == "kill_switch_reset"
