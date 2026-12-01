"""The risk rubric: how one approved finding becomes a tier.

Deterministic on purpose. The same input always gives the same tier, every
step is written into the rationale with a pointer to the input field it used,
and the validator can recompute the tier to catch tampering. See
docs/RISK_RUBRIC.md for the rules in plain language.

Steps:
1. Base tier from the CVSS v3.1 base score (FIRST qualitative bands).
2. Context adjustments from the asset and threat data, each +1 or -1 tier,
   with the net capped at one tier either way.
3. Gates that send the finding to "Needs more info": no CVSS score, a score
   that does not match its vector, no evidence, or low classification
   confidence without a stated escalation reason.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from riskreport.cvss import CvssError, base_score, parse_vector
from riskreport.models import GRADED_TIERS, Asset, Finding, RationaleItem, Tier

RUBRIC_VERSION = "1.0"
MAX_NET_ADJUSTMENT = 1
SCORE_TOLERANCE = 0.05


@dataclass(frozen=True)
class Adjustment:
    factor: str
    delta: int
    detail: str
    evidence: tuple[str, ...]


@dataclass
class TierDecision:
    tier: Tier
    computed_tier: Tier | None
    base_score: float | None
    priority_score: float | None
    needs_more_info: list[str] = field(default_factory=list)
    escalation: str | None = None
    rationale: list[RationaleItem] = field(default_factory=list)


def band(score: float) -> Tier:
    """FIRST CVSS v3.1 qualitative band, with 0.0 (None) folded into Low."""
    if score >= 9.0:
        return "Critical"
    if score >= 7.0:
        return "High"
    if score >= 4.0:
        return "Medium"
    return "Low"


def shift(tier: Tier, delta: int) -> Tier:
    """Move a graded tier by `delta` steps, staying within Critical..Low."""
    index = GRADED_TIERS.index(tier) - delta
    return GRADED_TIERS[max(0, min(len(GRADED_TIERS) - 1, index))]


def adjustments(finding: Finding, asset: Asset, fpath: str, apath: str) -> list[Adjustment]:
    """Context adjustments that apply to this finding, in a fixed order."""
    found: list[Adjustment] = []
    if asset.exposure == "internet" and asset.criticality in ("critical", "high"):
        found.append(
            Adjustment(
                "internet_exposed_important_asset",
                +1,
                f"The asset is reachable from the internet and rated {asset.criticality} "
                "criticality, so the pool of likely attackers is much larger.",
                (f"{apath}.exposure", f"{apath}.criticality"),
            )
        )
    if finding.exploit_maturity == "active":
        found.append(
            Adjustment(
                "known_exploited",
                +1,
                "This weakness is actively exploited with tooling in common use.",
                (f"{fpath}.exploit_maturity",),
            )
        )
    if finding.cvss is not None and asset.data_sensitivity == "regulated":
        try:
            confidentiality = parse_vector(finding.cvss.vector).confidentiality
        except CvssError:
            confidentiality = None
        if confidentiality == "H":
            found.append(
                Adjustment(
                    "regulated_data_disclosure",
                    +1,
                    "The asset holds regulated data and the vector rates confidentiality "
                    "impact High, so a breach could carry legal notification duties.",
                    (f"{apath}.data_sensitivity", f"{fpath}.cvss.vector"),
                )
            )
    if asset.exposure == "isolated":
        found.append(
            Adjustment(
                "isolated_asset",
                -1,
                "The asset sits on an isolated network segment, which limits who can reach it.",
                (f"{apath}.exposure",),
            )
        )
    if asset.criticality == "low" and asset.data_sensitivity in ("internal", "public"):
        found.append(
            Adjustment(
                "low_value_asset",
                -1,
                "The asset is rated low criticality and holds no confidential or regulated data.",
                (f"{apath}.criticality", f"{apath}.data_sensitivity"),
            )
        )
    return found


def decide(finding: Finding, asset: Asset, findex: int, aindex: int) -> TierDecision:
    """Apply the rubric to one approved finding. `findex`/`aindex` are input list positions."""
    fpath, apath = f"findings[{findex}]", f"assets[{aindex}]"
    rationale: list[RationaleItem] = []
    gaps: list[str] = []
    computed: Tier | None = None
    score: float | None = None
    priority: float | None = None

    # 1. Base tier from CVSS.
    if finding.cvss is None:
        gaps.append("No CVSS base score was assigned, so technical severity cannot be graded.")
        rationale.append(
            RationaleItem(
                factor="base_severity",
                effect="gate: Needs more info",
                detail="No CVSS base score was provided by classification.",
                evidence=[f"{fpath}.cvss"],
            )
        )
    else:
        score = finding.cvss.base_score
        try:
            expected = base_score(parse_vector(finding.cvss.vector))
        except CvssError as exc:
            expected = None
            gaps.append(f"The CVSS vector could not be parsed ({exc}).")
        if expected is not None and abs(expected - score) > SCORE_TOLERANCE:
            gaps.append(
                f"The CVSS base score {score} does not match its vector, which scores "
                f"{expected}. The classification must be corrected before ranking."
            )
        base = band(score)
        rationale.append(
            RationaleItem(
                factor="base_severity",
                effect=f"base: {base}",
                detail=f"CVSS 3.1 base score {score} falls in the {base} band.",
                evidence=[f"{fpath}.cvss.base_score", f"{fpath}.cvss.vector"],
            )
        )

        # 2. Context adjustments, net capped at one tier.
        found = adjustments(finding, asset, fpath, apath)
        for adj in found:
            rationale.append(
                RationaleItem(
                    factor=adj.factor,
                    effect=f"{adj.delta:+d} tier",
                    detail=adj.detail,
                    evidence=list(adj.evidence),
                )
            )
        total = sum(adj.delta for adj in found)
        net = max(-MAX_NET_ADJUSTMENT, min(MAX_NET_ADJUSTMENT, total))
        if net != total:
            rationale.append(
                RationaleItem(
                    factor="adjustment_cap",
                    effect=f"net {net:+d} tier",
                    detail=f"Context adjustments add up to {total:+d}; the rubric caps the net "
                    "change at one tier so context never outweighs technical severity.",
                    evidence=[ev for adj in found for ev in adj.evidence],
                )
            )
        computed = shift(base, net)
        priority = round(max(0.0, min(10.0, score + net)), 1)

    # 3. Evidence.
    if finding.evidence:
        refs = ", ".join(f"{ev.source} {ev.ref}" for ev in finding.evidence)
        rationale.append(
            RationaleItem(
                factor="evidence",
                effect="cited",
                detail=f"Supported by {len(finding.evidence)} evidence item(s): {refs}.",
                evidence=[f"{fpath}.evidence[{i}]" for i in range(len(finding.evidence))],
            )
        )
    else:
        gaps.append("No evidence was attached to the finding.")
        rationale.append(
            RationaleItem(
                factor="evidence",
                effect="gate: Needs more info",
                detail="The approved finding carries no evidence items.",
                evidence=[f"{fpath}.evidence"],
            )
        )

    # 4. Classification confidence.
    escalation: str | None = None
    confidence = finding.classification_confidence
    reason = (finding.approval.escalation_reason or "").strip()
    if confidence == "low" and not reason:
        gaps.append(
            "Classification confidence is low and no reviewer stated a reason to rank it."
            + (f" Classifier note: {finding.confidence_note}" if finding.confidence_note else "")
        )
        effect = "gate: Needs more info"
        detail = "Classification confidence is low and no escalation reason was recorded."
        evidence = [f"{fpath}.classification_confidence", f"{fpath}.approval.escalation_reason"]
    elif confidence == "low":
        escalation = f"{finding.approval.approver}: {reason}"
        effect = "escalated"
        detail = (
            "Classification confidence is low, but the reviewer recorded a reason to rank it "
            "anyway, so the computed tier stands."
        )
        evidence = [f"{fpath}.classification_confidence", f"{fpath}.approval.escalation_reason"]
    else:
        effect = "no change"
        detail = f"Classification confidence is {confidence}."
        evidence = [f"{fpath}.classification_confidence"]
    rationale.append(
        RationaleItem(
            factor="classification_confidence", effect=effect, detail=detail, evidence=evidence
        )
    )

    tier: Tier = "Needs more info" if gaps or computed is None else computed
    return TierDecision(
        tier=tier,
        computed_tier=computed,
        base_score=score,
        priority_score=priority,
        needs_more_info=gaps,
        escalation=escalation,
        rationale=rationale,
    )
