import pytest

from riskreport.models import PrioritizedFindings
from riskreport.validator import resolve, validate


def _tampered(prioritized, mutate) -> PrioritizedFindings:
    data = prioritized.model_dump(mode="json")
    mutate(data)
    return PrioritizedFindings.model_validate(data)


def test_clean_output_passes(prioritized, doc, sha):
    assert validate(prioritized, doc, input_sha256=sha) == []


def _add_cve(d):
    d["findings"][0]["cve_ids"].append("CVE-2099-0001")


def _bad_path(d):
    d["findings"][0]["rationale"][0]["evidence"].append("findings[42].cvss")


TAMPERING = [
    ("raised tier", lambda d: d["findings"][3].update(tier="High"), "does not match the rubric"),
    ("lowered tier", lambda d: d["findings"][0].update(tier="Low", computed_tier="Low"), "rubric"),
    ("edited score", lambda d: d["findings"][0].update(priority_score=9.9), "scores do not match"),
    ("invented CVE", _add_cve, "CVE ids"),
    ("swapped ranks", lambda d: d["findings"].reverse(), "ordered by tier"),
    ("dropped finding", lambda d: d["findings"].pop(), "exactly the approved"),
    ("excluded list edited", lambda d: d["excluded"].pop(), "excluded list"),
    ("counts edited", lambda d: d["tier_counts"][0].update(count=5), "tier_counts"),
    ("wrong asset", lambda d: d["findings"][0]["asset"].update(ip="10.10.20.99"), "asset"),
    ("bad evidence path", _bad_path, "not in the input"),
    (
        "evidence ref swapped",
        lambda d: d["findings"][0]["evidence"][0].update(ref="hosts[9].notes[9]"),
        "evidence references",
    ),
    ("gap removed", lambda d: d["findings"][6].update(needs_more_info=[]), "needs_more_info"),
    (
        "confidence edited",
        lambda d: d["findings"][6].update(classification_confidence="high"),
        "confidence",
    ),
]


@pytest.mark.parametrize(("name", "mutate", "expected"), TAMPERING, ids=[t[0] for t in TAMPERING])
def test_tampering_is_caught(prioritized, doc, sha, name, mutate, expected):
    problems = validate(_tampered(prioritized, mutate), doc, input_sha256=sha)
    assert any(expected in p for p in problems), (name, problems)


def test_rejected_finding_smuggled_in_is_caught(prioritized, doc, sha):
    def add(d):
        d["findings"].append(dict(d["findings"][0], finding_id="F-008", rank=9))

    problems = validate(_tampered(prioritized, add), doc, input_sha256=sha)
    assert any("exactly the approved" in p for p in problems)


def test_low_confidence_promoted_without_reason_is_caught(prioritized, doc, sha):
    def promote(d):
        d["findings"][6].update(tier="Critical", needs_more_info=[])

    problems = validate(_tampered(prioritized, promote), doc, input_sha256=sha)
    assert any("without a stated escalation reason" in p for p in problems)


def test_input_hash_mismatch_is_caught(prioritized, doc):
    assert any("input_sha256" in p for p in validate(prioritized, doc, input_sha256="0" * 64))


def test_resolve():
    data = {"findings": [{"cvss": {"base_score": 1.0}, "evidence": []}]}
    assert resolve(data, "findings[0].cvss.base_score")
    assert resolve(data, "findings[0].evidence")
    assert not resolve(data, "findings[1].cvss")
    assert not resolve(data, "findings[0].cvss.vector")
    assert not resolve(data, "findings.0")
