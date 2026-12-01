import json

import pytest

from riskreport.loader import InputError, load_model
from riskreport.models import ApprovedFindings
from tests.conftest import write_json


def _load(path, **kw):
    return load_model(path, ApprovedFindings, **kw)


def test_dataset_loads(doc):
    assert len(doc.findings) == 10 and len(doc.assets) == 4


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ('{"a": 1, "a": 2}', "duplicate key"),
        ('{"a": NaN}', "non-standard JSON constant"),
        ("[1, 2]", "top-level value must be an object"),
        ('{"a": ', "not valid JSON"),
    ],
)
def test_malformed_json_is_rejected(tmp_path, text, message):
    path = tmp_path / "bad.json"
    path.write_text(text, encoding="utf-8")
    with pytest.raises(InputError, match=message):
        _load(path)


def test_oversized_file_is_rejected_before_parsing(tmp_path, raw):
    path = write_json(tmp_path / "big.json", raw)
    with pytest.raises(InputError, match="over the"):
        _load(path, max_bytes=100)


VIOLATIONS = [
    (lambda d: d["findings"][0].update(port="3306"), "port"),
    (lambda d: d["findings"][0].update(asset_id="A-99"), "unknown asset"),
    (lambda d: d["findings"][0].update(severity="Critical"), "severity"),
    (lambda d: d["findings"][0].update(cve_ids=["CVE-NOPE"]), "invalid CVE"),
    (lambda d: d["findings"][0].update(classification_confidence="certain"), "confidence"),
    (lambda d: d["findings"][1].update(id="F-001"), "unique"),
    (lambda d: d["findings"][0]["evidence"][0].update(ref="see [this](http://x)"), "ref"),
    (lambda d: d["assets"][0].update(ip="10.10.20.300"), "ip"),
    (lambda d: d["engagement"].update(data_classification="production"), "data_classification"),
    (lambda d: d["findings"][7]["approval"].update(escalation_reason="x"), "escalation_reason"),
    (lambda d: d["findings"][0]["approval"].update(approver=None), "approver"),
]


@pytest.mark.parametrize(("mutate", "message"), VIOLATIONS, ids=[v[1] for v in VIOLATIONS])
def test_contract_violations_are_rejected(tmp_path, raw, mutate, message):
    mutate(raw)
    path = write_json(tmp_path / "bad.json", raw)
    with pytest.raises(InputError, match=message):
        _load(path)


def test_error_lists_every_problem(tmp_path, raw):
    raw["findings"][0]["port"] = "x"
    raw["findings"][1]["port"] = "y"
    path = tmp_path / "bad.json"
    path.write_text(json.dumps(raw), encoding="utf-8")
    with pytest.raises(InputError) as info:
        _load(path)
    assert "findings.0.port" in str(info.value) and "findings.1.port" in str(info.value)
