import json

import pytest

from riskreport import graph as graph_module
from riskreport import pipeline
from riskreport.killswitch import SessionKilled, flag_path
from riskreport.reporter import is_draft
from riskreport.validator import PrioritizationValidationError
from riskreport.workspace import WorkspaceError, create, leftovers, new_run_id
from tests.conftest import DATASET, FIXED_NOW, audit_events, write_json


def test_full_run_writes_both_deliverables_and_clears_context(settings):
    result = pipeline.run(DATASET, settings, now=FIXED_NOW)
    assert result.prioritized_path.parent == settings.output_dir / result.run_id
    assert is_draft(result.report_path.read_text(encoding="utf-8"))
    data = json.loads(result.prioritized_path.read_text(encoding="utf-8"))
    assert len(data["findings"]) == 8
    assert result.tier_counts["Critical"] == 1
    assert leftovers(settings.workspace_root) == []
    [event] = audit_events(settings.audit_log_path)
    assert event["outcome"] == "ok" and event["workspace_cleared"] is True


def test_two_runs_share_nothing(settings):
    first = pipeline.run(DATASET, settings, now=FIXED_NOW)
    second = pipeline.run(DATASET, settings)
    assert first.run_id != second.run_id
    assert leftovers(settings.workspace_root) == []
    assert first.report_path.read_text(encoding="utf-8").count(first.run_id) >= 1
    assert first.run_id not in second.report_path.read_text(encoding="utf-8")


def test_reporter_only_sees_the_prioritized_file(settings, monkeypatch):
    seen = {}
    real = graph_module.report_file

    def spy(path, out, **kw):
        seen["files"] = sorted(p.name for p in path.parent.parent.rglob("*") if p.is_file())
        return real(path, out, **kw)

    monkeypatch.setattr(graph_module, "report_file", spy)
    pipeline.run(DATASET, settings, now=FIXED_NOW)
    assert seen["files"] == ["prioritized_findings.json"]


def test_run_refuses_to_start_with_leftover_context(settings):
    create(settings.workspace_root, new_run_id(), "prioritizer")
    with pytest.raises(WorkspaceError, match="riskreport clean"):
        pipeline.run(DATASET, settings)


def test_run_refuses_to_start_while_killed(settings):
    settings.state_dir.mkdir(parents=True)
    flag_path(settings.state_dir).write_text("{}", encoding="utf-8")
    with pytest.raises(SessionKilled):
        pipeline.run(DATASET, settings)


def test_kill_between_agents_stops_the_report_and_clears_context(settings, monkeypatch):
    real = graph_module.prioritize_file

    def prioritize_then_kill(*args, **kwargs):
        result = real(*args, **kwargs)
        flag_path(settings.state_dir).parent.mkdir(parents=True, exist_ok=True)
        flag_path(settings.state_dir).write_text("{}", encoding="utf-8")
        return result

    monkeypatch.setattr(graph_module, "prioritize_file", prioritize_then_kill)
    with pytest.raises(SessionKilled, match="report"):
        pipeline.run(DATASET, settings, now=FIXED_NOW)
    assert leftovers(settings.workspace_root) == []
    assert not any(settings.output_dir.glob("run-*"))
    assert audit_events(settings.audit_log_path)[-1]["outcome"] == "SessionKilled"


def test_validation_failure_writes_nothing(settings, monkeypatch):
    monkeypatch.setattr(pipeline, "validate", lambda *a, **k: ["forced problem"])
    with pytest.raises(PrioritizationValidationError):
        pipeline.run(DATASET, settings)
    assert not any(settings.output_dir.glob("run-*"))
    assert leftovers(settings.workspace_root) == []


def test_bad_input_is_audited(settings, tmp_path, raw):
    raw["findings"][0]["port"] = "3306"
    bad = write_json(tmp_path / "bad.json", raw)
    with pytest.raises(Exception, match="contract"):
        pipeline.run(bad, settings)
    assert audit_events(settings.audit_log_path)[-1]["outcome"] == "InputError"
