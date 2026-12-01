import os

import pytest

from riskreport.workspace import (
    WorkspaceError,
    check_run_id,
    clear_all,
    clear_run,
    create,
    leftovers,
    new_run_id,
)


def test_run_ids_are_unique_and_well_formed():
    ids = {new_run_id() for _ in range(50)}
    assert len(ids) == 50
    assert all(check_run_id(i) for i in ids)


@pytest.mark.parametrize("bad", ["", "../etc", "run-1", "run-20261130T120000Z-ZZZZZZZZ", "a/b"])
def test_bad_run_ids_are_rejected(bad):
    with pytest.raises(WorkspaceError):
        check_run_id(bad)


def test_each_agent_gets_its_own_empty_workspace(tmp_path):
    run_id = new_run_id()
    p = create(tmp_path, run_id, "prioritizer")
    r = create(tmp_path, run_id, "reporter")
    assert p.root != r.root
    assert list(p.in_dir.iterdir()) == [] and list(p.out_dir.iterdir()) == []
    assert not r.root.is_relative_to(p.root) and not p.root.is_relative_to(r.root)


def test_workspace_cannot_be_created_twice(tmp_path):
    run_id = new_run_id()
    create(tmp_path, run_id, "reporter")
    with pytest.raises(FileExistsError):
        create(tmp_path, run_id, "reporter")


def test_unknown_agent_is_rejected(tmp_path):
    with pytest.raises(WorkspaceError):
        create(tmp_path, new_run_id(), "shell")


@pytest.mark.parametrize(
    "escape",
    [
        "../reporter/in/x.json",
        "../../other-run/x",
        "/etc/passwd",
        "C:/Windows/win.ini",
        "C:relative.txt",
        r"in\..\..\x",
        "in/../../x",
    ],
)
def test_paths_cannot_escape_the_workspace(tmp_path, escape):
    ws = create(tmp_path, new_run_id(), "prioritizer")
    with pytest.raises(WorkspaceError):
        ws.path(escape)


def test_symlink_out_of_the_workspace_is_refused(tmp_path):
    ws = create(tmp_path, new_run_id(), "prioritizer")
    outside = tmp_path / "secret.txt"
    outside.write_text("x", encoding="utf-8")
    try:
        os.symlink(outside, ws.in_dir / "link.txt")
    except (OSError, NotImplementedError):
        pytest.skip("symlinks not permitted on this system")
    with pytest.raises(WorkspaceError):
        ws.path("in/link.txt")


def test_paths_inside_are_allowed(tmp_path):
    ws = create(tmp_path, new_run_id(), "prioritizer")
    assert ws.path("out/result.json").parent == ws.out_dir.resolve()


def test_clearing_a_run_removes_every_agent_workspace(tmp_path):
    run_id = new_run_id()
    ws = create(tmp_path, run_id, "prioritizer")
    (ws.out_dir / "result.json").write_text("{}", encoding="utf-8")
    create(tmp_path, run_id, "reporter")
    assert clear_run(tmp_path, run_id) is True
    assert leftovers(tmp_path) == []
    assert clear_run(tmp_path, run_id) is False


def test_clear_all(tmp_path):
    create(tmp_path, new_run_id(), "executor")
    create(tmp_path, new_run_id(), "executor")
    assert len(clear_all(tmp_path)) == 2
    assert leftovers(tmp_path) == []
