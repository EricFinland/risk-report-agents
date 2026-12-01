"""Risk prioritization and business impact agent (agent 3 of 4).

Reads the approved-findings document (classification output after the human
approval gate) and writes the prioritized-findings document. It only ranks
findings an analyst approved; rejected and pending ones are listed as
excluded with the reason. It has no tools, no network access, and no model:
every tier comes from the rubric in rubric.py, so it is reproducible and the
validator can recompute it.
"""

from __future__ import annotations

from datetime import UTC, datetime

from riskreport import impact
from riskreport.loader import InputError
from riskreport.models import (
    OUTPUT_SCHEMA_VERSION,
    TIER_ORDER,
    ApprovedFindings,
    AssetRef,
    EvidenceOut,
    ExcludedFinding,
    Finding,
    PrioritizedFinding,
    PrioritizedFindings,
    TierCount,
)
from riskreport.rubric import RUBRIC_VERSION, TierDecision, decide
from riskreport.sanitizer import check_text, clean_text, looks_like_prompt_injection

_EXPLOIT_ORDER = {"active": 0, "poc": 1, "unknown": 2, "none": 3}


def _screen_inventory(doc: ApprovedFindings) -> None:
    """Asset inventory and engagement text are analyst-maintained, never scan output.

    Instruction-like text there means the input was tampered with, so the run
    stops instead of publishing it.
    """
    fields: list[tuple[str, str]] = [
        ("engagement.name", doc.engagement.name),
        ("engagement.client", doc.engagement.client),
        ("engagement.rules_of_engagement", doc.engagement.rules_of_engagement),
    ]
    for i, asset in enumerate(doc.assets):
        fields += [
            (f"assets[{i}].role", asset.role),
            (f"assets[{i}].business_owner", asset.business_owner),
            (f"assets[{i}].hostname", asset.hostname or ""),
        ]
        fields += [(f"assets[{i}].data_types[{j}]", t) for j, t in enumerate(asset.data_types)]
    flagged = [path for path, value in fields if looks_like_prompt_injection(value)]
    if flagged:
        raise InputError(f"instruction-like text in analyst-maintained fields: {flagged}")


def screen_escalation(finding: Finding) -> tuple[Finding, list[str]]:
    """Drop an escalation reason that is itself instruction-like; it cannot lift a gate."""
    reason = finding.approval.escalation_reason
    if reason and looks_like_prompt_injection(reason):
        approval = finding.approval.model_copy(update={"escalation_reason": None})
        note = (
            "The escalation reason was withheld because it contains instruction-like text, "
            "so it was not accepted."
        )
        return finding.model_copy(update={"approval": approval}), [note]
    return finding, []


def _sort_key(item: tuple[int, Finding, TierDecision]) -> tuple:
    index, finding, decision = item
    computed = (
        TIER_ORDER.index(decision.computed_tier) if decision.computed_tier else len(TIER_ORDER)
    )
    return (
        TIER_ORDER.index(decision.tier),
        computed,
        -(decision.priority_score if decision.priority_score is not None else -1.0),
        _EXPLOIT_ORDER[finding.exploit_maturity],
        finding.id,
    )


def prioritize(
    doc: ApprovedFindings, *, input_sha256: str, now: datetime | None = None
) -> PrioritizedFindings:
    """Rank every approved finding in `doc`. Pure function of its inputs (plus `now`)."""
    _screen_inventory(doc)
    asset_index = {asset.id: i for i, asset in enumerate(doc.assets)}

    decided: list[tuple[int, Finding, TierDecision]] = []
    excluded: list[ExcludedFinding] = []
    for index, original in enumerate(doc.findings):
        status = original.approval.status
        if status != "approved":
            reason = (
                "Rejected at the human approval gate."
                if status == "rejected"
                else ("Awaiting a decision at the human approval gate.")
            )
            excluded.append(ExcludedFinding(finding_id=original.id, status=status, reason=reason))
            continue
        finding, notes = screen_escalation(original)
        decision = decide(
            finding, doc.asset(finding.asset_id), index, asset_index[finding.asset_id]
        )
        if finding.classification_confidence == "low":
            # Only matters when the reason was needed to lift the confidence gate.
            decision.needs_more_info.extend(notes)
        decided.append((index, finding, decision))

    decided.sort(key=_sort_key)
    findings: list[PrioritizedFinding] = []
    for rank, (_, finding, decision) in enumerate(decided, start=1):
        asset = doc.asset(finding.asset_id)
        title = check_text(finding.title, limit=256)
        description = check_text(finding.description)
        note = check_text(finding.confidence_note) if finding.confidence_note else None
        escalation = check_text(decision.escalation) if decision.escalation else None
        findings.append(
            PrioritizedFinding(
                rank=rank,
                finding_id=finding.id,
                title=title.text,
                title_flags=list(title.flags),
                description=description.text,
                description_flags=list(description.flags),
                category=clean_text(finding.category),
                cwe=finding.cwe,
                cve_ids=list(finding.cve_ids),
                asset=AssetRef(
                    id=asset.id,
                    ip=asset.ip,
                    hostname=asset.hostname,
                    role=clean_text(asset.role),
                    business_owner=clean_text(asset.business_owner),
                    criticality=asset.criticality,
                    exposure=asset.exposure,
                    data_sensitivity=asset.data_sensitivity,
                    data_types=[clean_text(t) for t in asset.data_types],
                ),
                port=finding.port,
                protocol=finding.protocol,
                service=clean_text(finding.service) if finding.service else None,
                tier=decision.tier,
                computed_tier=decision.computed_tier,
                base_score=decision.base_score,
                priority_score=decision.priority_score,
                classification_confidence=finding.classification_confidence,
                confidence_note=note.text if note else None,
                exploit_maturity=finding.exploit_maturity,
                needs_more_info=[check_text(gap).text for gap in decision.needs_more_info],
                escalation=escalation.text if escalation else None,
                rationale=decision.rationale,
                business_impact=impact.assess(finding, asset),
                evidence=[
                    EvidenceOut(
                        source=ev.source,
                        ref=ev.ref,
                        text=(checked := check_text(ev.text)).text,
                        flags=list(checked.flags),
                    )
                    for ev in finding.evidence
                ],
                approved_by=clean_text(finding.approval.approver or ""),
                approved_at=finding.approval.decided_at or "",
            )
        )

    counts = [
        TierCount(tier=tier, count=sum(1 for f in findings if f.tier == tier))
        for tier in TIER_ORDER
    ]
    stamp = (now or datetime.now(UTC)).isoformat(timespec="seconds").replace("+00:00", "Z")
    return PrioritizedFindings(
        schema_version=OUTPUT_SCHEMA_VERSION,
        generated_at=stamp,
        rubric_version=RUBRIC_VERSION,
        input_sha256=input_sha256,
        engagement=doc.engagement,
        source=doc.source,
        tier_counts=counts,
        findings=findings,
        excluded=excluded,
    )
