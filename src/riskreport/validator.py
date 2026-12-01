"""Check a prioritized-findings document against its schema and its input.

Nothing is written unless this returns no problems. The checks are what make
the output trustworthy downstream: they recompute every tier with the rubric,
so an edited tier, score, or rank is caught, and they resolve every evidence
pointer in every rationale against the input document.
"""

from __future__ import annotations

import json
import re
from functools import lru_cache
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator

from riskreport.models import TIER_ORDER, ApprovedFindings, PrioritizedFindings
from riskreport.prioritizer import screen_escalation
from riskreport.rubric import decide
from riskreport.sanitizer import looks_like_prompt_injection

SCHEMA_PATH = Path(__file__).resolve().parents[2] / "schemas" / "prioritized_findings.schema.json"
_TOKEN = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)((?:\[\d+\])*)")


class PrioritizationValidationError(ValueError):
    """The prioritized document failed validation; `problems` lists why."""

    def __init__(self, problems: list[str]):
        self.problems = problems
        super().__init__("prioritized findings failed validation: " + "; ".join(problems))


@lru_cache(maxsize=1)
def _schema_validator() -> Draft202012Validator:
    return Draft202012Validator(json.loads(SCHEMA_PATH.read_text(encoding="utf-8")))


def resolve(document: Any, path: str) -> bool:
    """Return True if a path like findings[3].cvss.base_score exists in `document`."""
    node = document
    for part in path.split("."):
        match = _TOKEN.fullmatch(part)
        if not match or not isinstance(node, dict) or match.group(1) not in node:
            return False
        node = node[match.group(1)]
        for index in re.findall(r"\[(\d+)\]", match.group(2)):
            if not isinstance(node, list) or int(index) >= len(node):
                return False
            node = node[int(index)]
    return True


def validate(
    out: PrioritizedFindings, doc: ApprovedFindings, *, input_sha256: str | None = None
) -> list[str]:
    """Return every problem found; an empty list means the output can be written."""
    problems: list[str] = []
    data = out.model_dump(mode="json")
    problems += [f"schema: {err.message}" for err in _schema_validator().iter_errors(data)]
    raw = doc.model_dump(mode="json")

    if input_sha256 is not None and out.input_sha256 != input_sha256:
        problems.append("input_sha256 does not match the input file")

    approved = {f.id for f in doc.findings if f.approval.status == "approved"}
    ranked = [f.finding_id for f in out.findings]
    if sorted(ranked) != sorted(approved):
        problems.append(
            f"ranked findings {sorted(ranked)} must be exactly the approved ones {sorted(approved)}"
        )
    expected_excluded = {f.id: f.approval.status for f in doc.findings if f.id not in approved}
    if {e.finding_id: e.status for e in out.excluded} != expected_excluded:
        problems.append("excluded list must be exactly the rejected and pending findings")

    if [f.rank for f in out.findings] != list(range(1, len(out.findings) + 1)):
        problems.append("ranks must run 1..N in list order")
    positions = [TIER_ORDER.index(f.tier) for f in out.findings]
    if positions != sorted(positions):
        problems.append("findings must be ordered by tier (Critical first, Needs more info last)")

    counts = {c.tier: c.count for c in out.tier_counts}
    for tier in TIER_ORDER:
        if counts.get(tier) != sum(1 for f in out.findings if f.tier == tier):
            problems.append(f"tier_counts for {tier} does not match the findings")

    index = {f.id: i for i, f in enumerate(doc.findings)}
    asset_index = {a.id: i for i, a in enumerate(doc.assets)}
    for item in out.findings:
        if item.finding_id not in index:
            continue
        where = f"{item.finding_id}"
        source, _ = screen_escalation(doc.findings[index[item.finding_id]])
        asset = doc.asset(source.asset_id)
        expected = decide(source, asset, index[item.finding_id], asset_index[asset.id])

        if item.tier != expected.tier or item.computed_tier != expected.computed_tier:
            problems.append(
                f"{where}: tier {item.tier}/{item.computed_tier} does not match the rubric "
                f"({expected.tier}/{expected.computed_tier})"
            )
        if (item.base_score, item.priority_score) != (expected.base_score, expected.priority_score):
            problems.append(f"{where}: scores do not match the rubric")
        if item.classification_confidence != source.classification_confidence:
            problems.append(f"{where}: classification_confidence differs from the input")
        if item.classification_confidence == "low" and item.tier != "Needs more info":
            reason = (source.approval.escalation_reason or "").strip()
            if not reason or looks_like_prompt_injection(reason) or not item.escalation:
                problems.append(
                    f"{where}: low-confidence finding ranked above Needs more info "
                    "without a stated escalation reason"
                )
        if (item.tier == "Needs more info") != bool(item.needs_more_info):
            problems.append(
                f"{where}: needs_more_info must be set exactly when tier is Needs more info"
            )
        if item.cve_ids != list(source.cve_ids):
            problems.append(f"{where}: CVE ids differ from the input (none may be added)")
        if item.asset.id != source.asset_id or item.asset.ip != asset.ip:
            problems.append(f"{where}: asset does not match the input")
        if [(e.source, e.ref) for e in item.evidence] != [
            (e.source, e.ref) for e in source.evidence
        ]:
            problems.append(f"{where}: evidence references differ from the input")
        if not item.rationale or not item.business_impact.summary:
            problems.append(f"{where}: rationale and business impact are required")
        for entry in item.rationale:
            if not entry.evidence:
                problems.append(f"{where}: rationale factor {entry.factor} cites no evidence")
            for path in entry.evidence:
                if not resolve(raw, path):
                    problems.append(f"{where}: rationale cites {path}, which is not in the input")
    return problems
