import pytest

from riskreport.rubric import band, decide, shift
from tests.conftest import model_of


@pytest.mark.parametrize(
    ("score", "tier"),
    [
        (10.0, "Critical"),
        (9.0, "Critical"),
        (8.9, "High"),
        (7.0, "High"),
        (6.9, "Medium"),
        (4.0, "Medium"),
        (3.9, "Low"),
        (0.1, "Low"),
        (0.0, "Low"),
    ],
)
def test_bands_follow_first(score, tier):
    assert band(score) == tier


def test_shift_stays_inside_graded_tiers():
    assert shift("Critical", +1) == "Critical"
    assert shift("Low", -1) == "Low"
    assert shift("Medium", +1) == "High"
    assert shift("High", -1) == "Medium"


def _decide(raw, finding_id):
    doc = model_of(raw)
    index = next(i for i, f in enumerate(doc.findings) if f.id == finding_id)
    finding = doc.findings[index]
    aindex = next(i for i, a in enumerate(doc.assets) if a.id == finding.asset_id)
    return decide(finding, doc.assets[aindex], index, aindex)


def _finding(raw, finding_id):
    return next(f for f in raw["findings"] if f["id"] == finding_id)


def _asset(raw, asset_id):
    return next(a for a in raw["assets"] if a["id"] == asset_id)


def test_regulated_data_with_high_confidentiality_raises_one_tier(raw):
    d = _decide(raw, "F-001")
    assert (d.tier, d.priority_score) == ("Critical", 9.1)
    assert "regulated_data_disclosure" in [r.factor for r in d.rationale]


def test_net_adjustment_is_capped_at_one_tier(raw):
    d = _decide(raw, "F-002")  # internet exposure +1 and active exploitation +1
    assert d.tier == "High"
    assert any(r.factor == "adjustment_cap" and r.effect == "net +1 tier" for r in d.rationale)


def test_isolated_asset_lowers_one_tier(raw):
    _asset(raw, "A-01")["exposure"] = "isolated"
    assert _decide(raw, "F-003").tier == "Low"


def test_low_value_asset_cannot_go_below_low(raw):
    assert _decide(raw, "F-006").tier == "Low"


def test_missing_cvss_needs_more_info(raw):
    d = _decide(raw, "F-007")
    assert d.tier == "Needs more info" and d.computed_tier is None
    assert any("No CVSS" in gap for gap in d.needs_more_info)


def test_score_that_does_not_match_its_vector_needs_more_info(raw):
    _finding(raw, "F-001")["cvss"]["base_score"] = 9.8  # vector says 8.1
    d = _decide(raw, "F-001")
    assert d.tier == "Needs more info"
    assert any("does not match its vector" in gap for gap in d.needs_more_info)


def test_no_evidence_needs_more_info(raw):
    _finding(raw, "F-003")["evidence"] = []
    assert _decide(raw, "F-003").tier == "Needs more info"


def test_low_confidence_without_reason_cannot_rank_above_needs_more_info(raw):
    d = _decide(raw, "F-004")
    assert d.tier == "Needs more info"
    assert d.computed_tier == "Critical"  # what it would be, kept for the report


def test_low_confidence_with_stated_reason_keeps_its_tier(raw):
    d = _decide(raw, "F-005")
    assert d.tier == "High"
    assert d.escalation and "CHG-SYN-0142" in d.escalation


def test_blank_escalation_reason_does_not_count(raw):
    _finding(raw, "F-005")["approval"]["escalation_reason"] = "   "
    assert _decide(raw, "F-005").tier == "Needs more info"


def test_every_rationale_item_cites_input_fields(raw):
    for finding in raw["findings"]:
        if finding["approval"]["status"] != "approved":
            continue
        for item in _decide(raw, finding["id"]).rationale:
            assert item.evidence, (finding["id"], item.factor)
