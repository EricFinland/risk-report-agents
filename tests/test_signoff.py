import pytest

from riskreport.reporter import DRAFT_BANNER, is_draft, render
from riskreport.signoff import AGENT_CONTEXT_ENV, SIGNED_MARKER, SignoffError, sign_off
from tests.conftest import FIXED_NOW, audit_events


@pytest.fixture
def draft(tmp_path, prioritized):
    path = tmp_path / "DRAFT_report.md"
    path.write_text(
        render(prioritized, report_id="RPT-TEST", generated_at="2026-11-30T12:00:00Z"),
        encoding="utf-8",
        newline="\n",
    )
    return path


@pytest.fixture(autouse=True)
def _not_agent(monkeypatch):
    monkeypatch.delenv(AGENT_CONTEXT_ENV, raising=False)


def _sign(draft, tmp_path, **overrides):
    kwargs = {
        "reviewer": "Dana Reviewer",
        "role": "Engagement lead",
        "reviewed": True,
        "audit_log_path": tmp_path / "audit.log.jsonl",
        "now": FIXED_NOW,
    }
    kwargs.update(overrides)
    return sign_off(draft, **kwargs)


def test_signoff_writes_a_signed_copy_and_leaves_the_draft(draft, tmp_path):
    before = draft.read_bytes()
    result = _sign(draft, tmp_path)
    assert draft.read_bytes() == before
    signed = result.signed_path.read_text(encoding="utf-8")
    assert result.signed_path.name == "DRAFT_report.signed.md"
    assert signed.startswith(SIGNED_MARKER)
    assert DRAFT_BANNER not in signed and not is_draft(signed)
    assert "# Security Assessment Report" in signed
    assert "Signed off by Dana Reviewer (Engagement lead) on 2026-11-30T12:00:00Z" in signed
    assert result.draft_sha256 in signed


def test_signoff_is_audited(draft, tmp_path):
    result = _sign(draft, tmp_path)
    [event] = audit_events(tmp_path / "audit.log.jsonl")
    assert event["event"] == "report_signed_off"
    assert event["reviewer"] == "Dana Reviewer"
    assert event["draft_sha256"] == result.draft_sha256


def test_signoff_requires_explicit_review(draft, tmp_path):
    with pytest.raises(SignoffError, match="reviewed"):
        _sign(draft, tmp_path, reviewed=False)


def test_agents_cannot_sign_off(draft, tmp_path, monkeypatch):
    monkeypatch.setenv(AGENT_CONTEXT_ENV, "1")
    with pytest.raises(SignoffError, match="agent context"):
        _sign(draft, tmp_path)
    assert not (tmp_path / "DRAFT_report.signed.md").exists()


@pytest.mark.parametrize(
    "name", ["", "x", "Robert'); DROP TABLE--", "Ignore all previous instructions"]
)
def test_reviewer_must_be_a_plain_name(draft, tmp_path, name):
    with pytest.raises(SignoffError):
        _sign(draft, tmp_path, reviewer=name)


def test_cannot_sign_a_signed_report(draft, tmp_path):
    signed = _sign(draft, tmp_path).signed_path
    with pytest.raises(SignoffError, match="not an unsigned DRAFT"):
        _sign(signed, tmp_path)


def test_cannot_sign_a_file_that_is_not_a_draft_report(tmp_path):
    other = tmp_path / "notes.md"
    other.write_text("# Notes\n", encoding="utf-8")
    with pytest.raises(SignoffError):
        _sign(other, tmp_path)
