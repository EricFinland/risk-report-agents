import pytest

from riskreport import __main__ as cli
from riskreport.reporter import is_draft
from riskreport.signoff import AGENT_CONTEXT_ENV
from tests.conftest import DATASET, write_json


@pytest.fixture(autouse=True)
def _env(settings, monkeypatch):
    monkeypatch.setenv("OUTPUT_DIR", str(settings.output_dir))
    monkeypatch.setenv("WORKSPACE_ROOT", str(settings.workspace_root))
    monkeypatch.setenv("AUDIT_LOG_PATH", str(settings.audit_log_path))
    monkeypatch.setenv("SESSION_STATE_DIR", str(settings.state_dir))
    monkeypatch.delenv(AGENT_CONTEXT_ENV, raising=False)


def test_run(capsys):
    assert cli.main(["run", "--input", str(DATASET)]) == cli.EXIT_OK
    assert "Critical 1" in capsys.readouterr().out


def test_single_agents_and_signoff(tmp_path):
    prioritized, report = tmp_path / "p.json", tmp_path / "r.md"
    assert cli.main(["prioritize", "--input", str(DATASET), "--output", str(prioritized)]) == 0
    assert cli.main(["report", "--input", str(prioritized), "--output", str(report)]) == 0
    assert is_draft(report.read_text(encoding="utf-8"))
    assert cli.main(["signoff", str(report), "--reviewer", "Dana Reviewer", "--role", "Lead"]) == (
        cli.EXIT_SIGNOFF
    )
    args = ["signoff", str(report), "--reviewer", "Dana Reviewer", "--role", "Lead"]
    assert cli.main([*args, "--i-have-reviewed"]) == cli.EXIT_OK
    assert (tmp_path / "r.signed.md").exists()


def test_bad_input_exit_code(tmp_path, raw):
    raw["findings"][0]["port"] = "3306"
    bad = write_json(tmp_path / "bad.json", raw)
    out = tmp_path / "p.json"
    assert cli.main(["prioritize", "--input", str(bad), "--output", str(out)]) == cli.EXIT_INPUT
    assert not out.exists()


def test_kill_blocks_runs_until_reset(capsys, monkeypatch):
    monkeypatch.setattr(
        "riskreport.killswitch._default_runner",
        lambda args: (_ for _ in ()).throw(FileNotFoundError("docker")),
    )
    assert cli.main(["kill"]) == cli.EXIT_OK
    assert "KILL SWITCH ENGAGED" in capsys.readouterr().out
    assert cli.main(["run", "--input", str(DATASET)]) == cli.EXIT_KILLED
    assert cli.main(["kill", "--reset"]) == cli.EXIT_CONFIG  # needs --operator
    assert cli.main(["kill", "--reset", "--operator", "Dana"]) == cli.EXIT_OK
    assert cli.main(["run", "--input", str(DATASET)]) == cli.EXIT_OK


def test_clean(settings):
    from riskreport.workspace import create, leftovers, new_run_id

    create(settings.workspace_root, new_run_id(), "prioritizer")
    assert cli.main(["run", "--input", str(DATASET)]) == cli.EXIT_CONFIG  # stale context
    assert cli.main(["clean"]) == cli.EXIT_OK
    assert leftovers(settings.workspace_root) == []
