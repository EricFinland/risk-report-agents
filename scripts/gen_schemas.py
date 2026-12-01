"""Regenerate schemas/*.schema.json from the pydantic models.

Run after any model change: python scripts/gen_schemas.py
tests/test_contract.py fails if the committed schemas are stale.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from riskreport.models import ApprovedFindings, PrioritizedFindings  # noqa: E402

TARGETS = {
    "approved_findings.schema.json": (ApprovedFindings, "Approved findings (input contract)"),
    "prioritized_findings.schema.json": (PrioritizedFindings, "Prioritized findings"),
}


def render(model, title: str) -> str:
    schema = model.model_json_schema()
    schema = {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "title": title,
        **{k: v for k, v in schema.items() if k != "title"},
    }
    return json.dumps(schema, indent=2) + "\n"


def main() -> None:
    for name, (model, title) in TARGETS.items():
        (ROOT / "schemas" / name).write_text(render(model, title), encoding="utf-8", newline="\n")
        print(f"wrote schemas/{name}")


if __name__ == "__main__":
    main()
