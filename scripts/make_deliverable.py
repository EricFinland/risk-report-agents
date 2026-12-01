"""Regenerate the committed deliverable in reports/ from the synthetic dataset.

    python scripts/make_deliverable.py

Uses a fixed timestamp and report id so the output is byte-for-byte
reproducible; tests/test_contract.py fails if the committed files drift from
what the agents produce today.
"""

from __future__ import annotations

import sys
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from riskreport.pipeline import prioritize_file, report_file  # noqa: E402

DATASET = ROOT / "data" / "findings" / "approved_findings_01.json"
PRIORITIZED = ROOT / "reports" / "prioritized_findings_01.json"
REPORT = ROOT / "reports" / "DRAFT_report_synthetic_engagement_01.md"
FIXED_NOW = datetime(2026, 11, 30, 12, 0, 0, tzinfo=UTC)
REPORT_ID = "RPT-ENG-SYN-001-D1"


def build() -> tuple[str, str]:
    """Return (prioritized JSON text, report text) without touching reports/."""
    import tempfile

    with tempfile.TemporaryDirectory() as tmp:
        p = Path(tmp) / "prioritized.json"
        r = Path(tmp) / "report.md"
        prioritize_file(DATASET, p, max_bytes=5_000_000, now=FIXED_NOW)
        report_file(p, r, report_id=REPORT_ID, max_bytes=5_000_000, now=FIXED_NOW)
        return p.read_text(encoding="utf-8"), r.read_text(encoding="utf-8")


def main() -> None:
    prioritized, report = build()
    PRIORITIZED.parent.mkdir(parents=True, exist_ok=True)
    PRIORITIZED.write_text(prioritized, encoding="utf-8", newline="\n")
    REPORT.write_text(report, encoding="utf-8", newline="\n")
    print(f"wrote {PRIORITIZED.relative_to(ROOT)}")
    print(f"wrote {REPORT.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
