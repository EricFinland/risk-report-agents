from __future__ import annotations

import copy
import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from riskreport.config import Settings
from riskreport.loader import load_model
from riskreport.models import ApprovedFindings
from riskreport.prioritizer import prioritize

ROOT = Path(__file__).resolve().parents[1]
DATASET = ROOT / "data" / "findings" / "approved_findings_01.json"
FIXED_NOW = datetime(2026, 11, 30, 12, 0, 0, tzinfo=UTC)


@pytest.fixture
def raw() -> dict:
    """The synthetic dataset as a plain dict, safe to mutate."""
    return copy.deepcopy(json.loads(DATASET.read_text(encoding="utf-8")))


@pytest.fixture
def doc() -> ApprovedFindings:
    return load_model(DATASET, ApprovedFindings)


@pytest.fixture
def sha() -> str:
    return hashlib.sha256(DATASET.read_bytes()).hexdigest()


@pytest.fixture
def prioritized(doc, sha):
    return prioritize(doc, input_sha256=sha, now=FIXED_NOW)


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    out = tmp_path / "out"
    return Settings(
        output_dir=out,
        workspace_root=tmp_path / "ws",
        audit_log_path=out / "audit.log.jsonl",
        state_dir=out / ".sessions",
    )


def write_json(path: Path, data: dict) -> Path:
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def model_of(data: dict) -> ApprovedFindings:
    return ApprovedFindings.model_validate(data)


def audit_events(path: Path) -> list[dict]:
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
