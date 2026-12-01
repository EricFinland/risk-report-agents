"""Committed schemas and the committed deliverable stay in sync with the code."""

import importlib.util
import json
from pathlib import Path

from jsonschema import Draft202012Validator

from riskreport.models import ApprovedFindings, PrioritizedFindings
from riskreport.reporter import is_draft
from tests.conftest import DATASET

ROOT = Path(__file__).resolve().parents[1]


def _script(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_committed_schemas_match_the_models():
    gen = _script("gen_schemas")
    for name, (model, title) in gen.TARGETS.items():
        committed = (ROOT / "schemas" / name).read_text(encoding="utf-8")
        assert committed == gen.render(model, title), f"run python scripts/gen_schemas.py ({name})"


def test_dataset_matches_the_input_schema():
    schema = json.loads((ROOT / "schemas" / "approved_findings.schema.json").read_text("utf-8"))
    Draft202012Validator(schema).validate(json.loads(DATASET.read_text(encoding="utf-8")))
    assert ApprovedFindings.model_json_schema()["title"] == "ApprovedFindings"


def test_committed_deliverable_is_what_the_agents_produce():
    make = _script("make_deliverable")
    prioritized, report = make.build()
    assert make.PRIORITIZED.read_text(encoding="utf-8") == prioritized, (
        "run python scripts/make_deliverable.py"
    )
    assert make.REPORT.read_text(encoding="utf-8") == report, (
        "run python scripts/make_deliverable.py"
    )


def test_committed_deliverable_is_a_valid_draft():
    make = _script("make_deliverable")
    PrioritizedFindings.model_validate_json(make.PRIORITIZED.read_text(encoding="utf-8"))
    assert is_draft(make.REPORT.read_text(encoding="utf-8"))
