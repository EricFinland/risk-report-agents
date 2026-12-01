"""Reporting agent (agent 4 of 4): prioritized findings in, Markdown report out.

Document generation only. This module is a pure function from a validated
`PrioritizedFindings` document to Markdown text: it opens no files, runs no
tools or scans, and makes no network calls (tests/test_reporter_isolation.py
enforces that from the import list). Reading the input and writing the file
happen in pipeline.py.

Every report it produces is a DRAFT. There is no parameter that turns that
off; the only way to a signed report is signoff.py, run by a human.
"""

from __future__ import annotations

import re
from collections import Counter

from riskreport import __version__
from riskreport.models import GRADED_TIERS, TIER_ORDER, PrioritizedFinding, PrioritizedFindings
from riskreport.remediation import FIX_BY, guidance_for, has_specific_guidance
from riskreport.rubric import RUBRIC_VERSION
from riskreport.sanitizer import WITHHELD_TEXT, clean_text, looks_like_prompt_injection

DRAFT_MARKER = "<!-- report-status: DRAFT -->"
DRAFT_BANNER = "**DRAFT. Not reviewed. Not for distribution.**"
SIGNOFF_START = "<!-- signoff:start -->"
SIGNOFF_END = "<!-- signoff:end -->"

_MD_SPECIAL = re.compile(r"([\\`*_\[\]<>|#!~])")
# GitHub-flavored Markdown turns bare URLs into links. Defang them so the report
# never carries a clickable link that came from a scanned host.
_URL_SCHEME = re.compile(r"(?i)\b(https?|ftp|file)://")
_WWW = re.compile(r"(?i)\bwww\.")

TIER_MEANING = {
    "Critical": "Likely to cause serious harm soon. Fix first.",
    "High": "Serious weakness that an attacker could realistically use.",
    "Medium": "Real weakness with limited reach or impact on its own.",
    "Low": "Minor issue or hygiene item.",
    "Needs more info": "Approved, but cannot be graded until a specific gap is closed.",
}
_CONFIDENCE = {
    "high": "High: observed directly.",
    "medium": "Medium: likely, with some inference.",
    "low": "Low: inferred, not confirmed.",
}


def md(text: str | None) -> str:
    """Escape untrusted text for inline Markdown (no links, HTML, tables, or headings)."""
    if text is None:
        return ""
    cleaned = clean_text(text)
    if cleaned != WITHHELD_TEXT and looks_like_prompt_injection(cleaned):
        cleaned = WITHHELD_TEXT  # defense in depth: never trust the upstream screen alone
    cleaned = _WWW.sub("www[.]", _URL_SCHEME.sub(r"\1[:]//", cleaned))
    return _MD_SPECIAL.sub(r"\\\1", cleaned)


def _code(value: str) -> str:
    """Inline code span. Markdown escapes do not work inside code, so drop backticks instead."""
    cleaned = clean_text(value)
    if looks_like_prompt_injection(cleaned):
        cleaned = "withheld"
    return "`" + cleaned.replace("`", "'") + "`"


FACTOR_LABEL = {
    "base_severity": "Technical severity",
    "internet_exposed_important_asset": "Internet exposure",
    "known_exploited": "Active exploitation",
    "regulated_data_disclosure": "Regulated data",
    "isolated_asset": "Isolated system",
    "low_value_asset": "Low-value system",
    "adjustment_cap": "Adjustment cap",
    "evidence": "Evidence",
    "classification_confidence": "Confidence",
}


def _asset_name(f: PrioritizedFinding) -> str:
    return md(f.asset.hostname or f.asset.ip)


def _service(f: PrioritizedFinding) -> str:
    if f.port is None:
        return "Host level"
    parts = [f"{f.port}/{f.protocol or '?'}"]
    if f.service:
        parts.append(md(f.service))
    return " ".join(parts)


def _plural(count: int, word: str, plural: str | None = None) -> str:
    return f"{count} {word if count == 1 else (plural or word + 's')}"


def _join(items: list[str]) -> str:
    if len(items) <= 1:
        return "".join(items)
    return ", ".join(items[:-1]) + " and " + items[-1]


# --------------------------------------------------------------------------
# Sections
# --------------------------------------------------------------------------


def _header(doc: PrioritizedFindings, report_id: str, generated_at: str) -> list[str]:
    e = doc.engagement
    return [
        DRAFT_MARKER,
        f"<!-- report-id: {report_id} -->",
        f"<!-- source-sha256: {doc.input_sha256} -->",
        "",
        "# DRAFT: Security Assessment Report",
        "",
        f"## {md(e.name)}",
        "",
        f"> {DRAFT_BANNER}",
        "> Written by the automated reporting agent from analyst-approved findings. A human "
        "reviewer must check every finding and sign off before this report is shared. Sign-off "
        "is a separate step the agent cannot perform.",
        "",
        "| | |",
        "|---|---|",
        f"| Client | {md(e.client)} |",
        f"| Engagement | {md(e.id)} |",
        f"| Testing window | {md(e.window_start)} to {md(e.window_end)} |",
        f"| Report ID | {md(report_id)} |",
        "| Status | DRAFT, awaiting human sign-off |",
        f"| Generated | {md(generated_at)} |",
        "| Data | Synthetic. No real organization, person, or system is described. |",
        "",
        "## Contents",
        "",
        "1. [Executive summary](#1-executive-summary)",
        "2. [Scope and methodology](#2-scope-and-methodology)",
        "3. [How risk was graded](#3-how-risk-was-graded)",
        "4. [Findings at a glance](#4-findings-at-a-glance)",
        "5. [Detailed findings](#5-detailed-findings)",
        "6. [Findings that need more information](#6-findings-that-need-more-information)",
        "7. [Findings not included](#7-findings-not-included)",
        "8. [Limitations](#8-limitations)",
        "9. [Appendix: provenance](#9-appendix-provenance)",
        "10. [Sign-off](#10-sign-off)",
        "",
    ]


def _executive_summary(doc: PrioritizedFindings) -> list[str]:
    e = doc.engagement
    counts = Counter(f.tier for f in doc.findings)
    graded = [f for f in doc.findings if f.tier in GRADED_TIERS]
    gaps = [f for f in doc.findings if f.tier == "Needs more info"]
    rejected = sum(1 for x in doc.excluded if x.status == "rejected")
    pending = sum(1 for x in doc.excluded if x.status == "pending")
    submitted = len(doc.findings) + len(doc.excluded)
    systems = len({f.asset.id for f in doc.findings})

    lines = ["## 1. Executive summary", ""]
    intro = (
        f"Between {md(e.window_start)} and {md(e.window_end)} we assessed the "
        f"{md(e.client)} network ({md(', '.join(e.in_scope))}). Security analysts reviewed "
        f"{_plural(submitted, 'candidate finding')} and approved {len(doc.findings)}, "
        f"affecting {_plural(systems, 'system')}."
    )
    held = []
    if rejected:
        held.append(f"{rejected} was rejected" if rejected == 1 else f"{rejected} were rejected")
    if pending:
        held.append(
            f"{pending} is still awaiting review"
            if pending == 1
            else f"{pending} are awaiting review"
        )
    if held:
        intro += f" Of the rest, {_join(held)}; they are not part of this assessment."
    lines += [intro, ""]

    if graded:
        top = graded[0]
        overall = top.tier
        holds = (
            f", which holds {_join([md(t) for t in top.asset.data_types])}"
            if top.asset.data_types
            else ""
        )
        regulated = " (regulated data)" if top.asset.data_sensitivity == "regulated" else ""
        lines += [
            f"**Overall risk: {overall}.** The most urgent issue is on the "
            f"{md(top.asset.role)} ({_asset_name(top)}){holds}{regulated}: {md(top.title)} "
            f"({top.finding_id}). It should be fixed {FIX_BY[top.tier]}.",
            "",
        ]
    else:
        lines += ["**Overall risk: not yet graded.** No finding could be graded yet.", ""]

    if gaps:
        would = [f for f in gaps if f.computed_tier in ("Critical", "High")]
        sentence = (
            f"{_plural(len(gaps), 'finding')} could not be graded yet because key information "
            "is missing."
        )
        if len(would) == 1:
            sentence += (
                f" One of them would rank {would[0].computed_tier} if confirmed, so closing that "
                "gap belongs in the first week's work."
            )
        elif would:
            sentence += (
                f" {len(would)} of them would rank High or Critical if confirmed, so closing those "
                "gaps belongs in the first week's work."
            )
        lines += [sentence, ""]

    lines += ["### Risk at a glance", "", "| Risk tier | Findings | Fix by |", "|---|---:|---|"]
    for tier in TIER_ORDER:
        lines.append(f"| {tier} | {counts.get(tier, 0)} | {FIX_BY[tier]} |")
    lines.append("")

    lines += ["### What we recommend", ""]
    step = 1
    for tier in ("Critical", "High"):
        items = [f for f in graded if f.tier == tier]
        if items:
            names = _join([f"{md(f.title)} ({f.finding_id})" for f in items])
            lines.append(f"{step}. **{FIX_BY[tier].capitalize()}:** fix {names}.")
            step += 1
    if gaps:
        names = _join([f.finding_id for f in gaps])
        lines.append(
            f"{step}. **{FIX_BY['Needs more info'].capitalize()}:** close the information gaps "
            f"on {names} so they can be graded or dismissed."
        )
        step += 1
    rest = [f for f in graded if f.tier in ("Medium", "Low")]
    if rest:
        remaining = _plural(len(rest), "remaining Medium and Low finding")
        lines.append(
            f"{step}. **Plan the rest:** schedule the {remaining} into normal maintenance, "
            "using the fix-by targets above."
        )
        step += 1
    lines.append(
        f"{step}. **Owners:** "
        + _join(sorted({md(f.asset.business_owner) for f in doc.findings}))
        + " own the affected systems and should each confirm a remediation date."
    )
    lines.append("")
    return lines


def _scope(doc: PrioritizedFindings) -> list[str]:
    e, s = doc.engagement, doc.source
    out_of_scope = ", ".join(md(x) for x in e.out_of_scope) or "none listed"
    return [
        "## 2. Scope and methodology",
        "",
        "### Scope",
        "",
        f"- **In scope:** {md(', '.join(e.in_scope))}",
        f"- **Out of scope:** {out_of_scope}",
        f"- **Rules of engagement:** {md(e.rules_of_engagement)}",
        "",
        "### How the findings were produced",
        "",
        "Testing followed a fixed four-step pipeline. Each step is a separate agent with only "
        "the access it needs, and a human approval gate sits in the middle.",
        "",
        f"1. **Reconnaissance summary.** A scan of the in-scope range (scan {_code(s.scan_id)}) "
        f"was summarized into a verified, structured record ({_code(s.recon_summary)}). Every "
        "host, port, and note in it traces back to the scan file.",
        f"2. **Classification.** Candidate findings were classified with a category, CWE, and "
        f"CVSS v3.1 score (run {_code(s.classification_run_id)}).",
        "3. **Human approval gate.** An analyst approved, rejected, or held every candidate. Only "
        "approved findings appear in this report.",
        "4. **Risk prioritization and reporting.** Approved findings were graded with the "
        "rubric in section 3, then this report was generated. The reporting step has no tool or "
        "scan access; it only turns the graded findings into this document.",
        "",
        "All testing ran from an isolated sandbox that can reach only approved targets. No "
        "credentials were tested and no exploit was run, so impact statements describe likely "
        "impact, not demonstrated impact.",
        "",
    ]


def _grading(doc: PrioritizedFindings) -> list[str]:
    lines = [
        "## 3. How risk was graded",
        "",
        "Every approved finding goes through the same written rubric (version "
        f"{md(doc.rubric_version)}), so the same facts always produce the same tier.",
        "",
        "1. **Technical severity.** The CVSS v3.1 base score sets a starting tier: 9.0 and "
        "above Critical, 7.0 to 8.9 High, 4.0 to 6.9 Medium, below 4.0 Low.",
        "2. **Business context.** The tier moves up one step if the system is reachable from the "
        "internet and important to the business, if the weakness is actively exploited, or if "
        "regulated data could be exposed. It moves down one step if the system is isolated or "
        "low value. The net change is capped at one step either way.",
        "3. **Confidence.** A finding whose classification confidence is low is placed in "
        "Needs more info unless a reviewer recorded a reason to rank it. Findings with no score, "
        "a score that does not match its CVSS vector, or no evidence also go to Needs more info.",
        "",
        "| Tier | What it means | Fix by |",
        "|---|---|---|",
    ]
    for tier in TIER_ORDER:
        lines.append(f"| {tier} | {TIER_MEANING[tier]} | {FIX_BY[tier]} |")
    lines += [
        "",
        "**Classification confidence** says how sure the classifier was that the finding is real "
        "and correctly described: high means it was observed directly, medium means it is likely "
        "with some inference, and low means it was inferred and not confirmed.",
        "",
    ]
    return lines


def _glance(doc: PrioritizedFindings) -> list[str]:
    lines = [
        "## 4. Findings at a glance",
        "",
        "| Rank | ID | Tier | Finding | System | Confidence | Fix by |",
        "|---:|---|---|---|---|---|---|",
    ]
    for f in doc.findings:
        lines.append(
            f"| {f.rank} | {f.finding_id} | {f.tier} | {md(f.title)} | {_asset_name(f)} | "
            f"{f.classification_confidence} | {FIX_BY[f.tier]} |"
        )
    lines.append("")
    return lines


def _finding(f: PrioritizedFinding) -> list[str]:
    score = (
        f"CVSS {f.base_score}, priority score {f.priority_score}"
        if f.base_score is not None
        else "not scored"
    )
    tier_cell = f"{f.tier} ({score})"
    if f.tier == "Needs more info" and f.computed_tier:
        tier_cell += f". Would be {f.computed_tier} if confirmed"
    cves = ", ".join(f.cve_ids) or "none"
    host = md(f.asset.hostname) + f" ({f.asset.ip})" if f.asset.hostname else f.asset.ip
    confidence = _CONFIDENCE[f.classification_confidence]
    if f.confidence_note:
        confidence += f" {md(f.confidence_note)}"
    lines = [
        f"### {f.finding_id}: {md(f.title)}",
        "",
        "| | |",
        "|---|---|",
        f"| Tier | {tier_cell} |",
        f"| System | {host}, {md(f.asset.role)}. Owner: {md(f.asset.business_owner)} |",
        f"| Service | {_service(f)} |",
        f"| Classification confidence | {confidence} |",
        f"| Category | {md(f.category)} ({f.cwe or 'no CWE'}). CVEs: {cves} |",
        f"| Approved by | {md(f.approved_by)} at {md(f.approved_at)} |",
        "",
        f"**What we found.** {md(f.description)}",
        "",
        f"**Business impact ({f.business_impact.level}).** {md(f.business_impact.summary)}",
        "",
    ]
    if f.escalation:
        lines += [f"**Ranked despite low confidence.** Reviewer reason: {md(f.escalation)}", ""]
    if f.needs_more_info:
        lines += ["**What is missing.**", ""]
        lines += [f"- {md(gap)}" for gap in f.needs_more_info]
        lines.append("")
    lines += ["**Why this tier.**", ""]
    for item in f.rationale:
        cited = ", ".join(_code(path) for path in item.evidence)
        label = FACTOR_LABEL.get(item.factor, item.factor)
        lines.append(f"- **{md(label)}** ({md(item.effect)}): {md(item.detail)} Input: {cited}")
    lines += ["", "**Evidence.**", ""]
    if f.evidence:
        for ev in f.evidence:
            lines.append(f"- {ev.source} {_code(ev.ref)}: {md(ev.text)}")
    else:
        lines.append("- None attached.")
    g = guidance_for(f.cwe)
    lines += ["", f"**Remediation ({FIX_BY[f.tier]}).** {g.action}", ""]
    lines += [f"{i}. {s}" for i, s in enumerate(g.steps, start=1)]
    lines += ["", f"*How to verify the fix:* {g.verify}"]
    if not has_specific_guidance(f.cwe):
        lines += ["", "*Generic guidance: no specific entry exists for this category yet.*"]
    lines.append("")
    return lines


def _details(doc: PrioritizedFindings) -> list[str]:
    lines = ["## 5. Detailed findings", ""]
    graded = [f for f in doc.findings if f.tier in GRADED_TIERS]
    if not graded:
        return lines + ["No finding could be graded.", ""]
    for f in graded:
        lines += _finding(f)
    return lines


def _gaps(doc: PrioritizedFindings) -> list[str]:
    gaps = [f for f in doc.findings if f.tier == "Needs more info"]
    lines = ["## 6. Findings that need more information", ""]
    if not gaps:
        return lines + ["None. Every approved finding could be graded.", ""]
    lines += [
        "These findings were approved but cannot be graded yet. They rank below Low only "
        "because their risk is unknown, not because it is small. Each lists what is missing.",
        "",
    ]
    for f in gaps:
        lines += _finding(f)
    return lines


def _excluded(doc: PrioritizedFindings) -> list[str]:
    lines = ["## 7. Findings not included", ""]
    if not doc.excluded:
        return lines + ["None. Every candidate finding was approved.", ""]
    lines += [
        "Candidates that did not pass the human approval gate. They were not graded and are "
        "listed only so the record is complete.",
        "",
        "| ID | Status | Reason |",
        "|---|---|---|",
    ]
    lines += [f"| {x.finding_id} | {x.status} | {md(x.reason)} |" for x in doc.excluded]
    lines.append("")
    return lines


def _limitations(doc: PrioritizedFindings) -> list[str]:
    withheld = [
        f"{f.finding_id} ({field})"
        for f in doc.findings
        for field, flags in (
            ("title", f.title_flags),
            ("description", f.description_flags),
            *((f"evidence {ev.ref}", ev.flags) for ev in f.evidence),
        )
        if "possible_prompt_injection" in flags
    ]
    lines = [
        "## 8. Limitations",
        "",
        "- **Synthetic data.** Every system, address, and finding in this report is synthetic and "
        "was created for this proof of concept.",
        "- **Point in time.** Results reflect the testing window only. Systems change.",
        "- **Grades depend on their inputs.** Tiers follow from the classification, the CVSS "
        "base score, and the asset inventory. If any of those is wrong, the tier is wrong. CVSS "
        "temporal and environmental scores were not used.",
        "- **No exploitation.** Nothing was exploited, so business impact is the likely impact "
        "if the weakness were used, not something we demonstrated.",
        "- **Automated drafting.** This report was assembled by an agent from fixed templates "
        "and the graded findings. It has not been reviewed by a person yet.",
        "- **Text screening is best effort.** Text from scanned systems is checked for "
        "instructions aimed at AI tools, and any match is withheld. The check can miss new "
        "phrasings, which is one reason the human review below is required.",
    ]
    if withheld:
        lines.append(
            "- **Withheld text in this report:** "
            + ", ".join(md(w) for w in withheld)
            + ". Reviewers should read the original at the evidence path."
        )
    lines.append("")
    return lines


def _provenance(doc: PrioritizedFindings, report_id: str) -> list[str]:
    return [
        "## 9. Appendix: provenance",
        "",
        "| | |",
        "|---|---|",
        f"| Report ID | {md(report_id)} |",
        f"| Approved findings input (SHA-256) | `{doc.input_sha256}` |",
        f"| Prioritized at | {md(doc.generated_at)} |",
        f"| Rubric version | {md(doc.rubric_version)} (generator rubric {RUBRIC_VERSION}) |",
        f"| Recon summary | {_code(doc.source.recon_summary)} |",
        f"| Classification run | {_code(doc.source.classification_run_id)} |",
        f"| Generator | riskreport {__version__} (document generation only, no tool access) |",
        "",
    ]


def _signoff() -> list[str]:
    return [
        "## 10. Sign-off",
        "",
        SIGNOFF_START,
        "**Status: DRAFT. Not signed off.**",
        "",
        "This report may not be shared until a named reviewer has checked every finding and "
        "recorded a sign-off with `riskreport signoff`. The reporting agent cannot sign off.",
        "",
        "| | |",
        "|---|---|",
        "| Reviewer | |",
        "| Role | |",
        "| Date | |",
        "| Reviewed draft (SHA-256) | |",
        SIGNOFF_END,
        "",
        "---",
        "",
        DRAFT_BANNER,
        "",
    ]


def render(doc: PrioritizedFindings, *, report_id: str, generated_at: str) -> str:
    """Return the DRAFT Markdown report for `doc`."""
    lines: list[str] = []
    lines += _header(doc, report_id, generated_at)
    lines += _executive_summary(doc)
    lines += _scope(doc)
    lines += _grading(doc)
    lines += _glance(doc)
    lines += _details(doc)
    lines += _gaps(doc)
    lines += _excluded(doc)
    lines += _limitations(doc)
    lines += _provenance(doc, report_id)
    lines += _signoff()
    text = "\n".join(lines).rstrip("\n") + "\n"
    if not is_draft(text):
        raise AssertionError("reporter must only ever produce DRAFT reports")
    return text


def is_draft(text: str) -> bool:
    """True if `text` carries every DRAFT marker the reporter writes."""
    return (
        text.startswith(DRAFT_MARKER)
        and text.count(DRAFT_BANNER) >= 2
        and "# DRAFT: Security Assessment Report" in text
        and SIGNOFF_START in text
    )
