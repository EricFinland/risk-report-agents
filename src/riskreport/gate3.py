"""Gate 3: a person signs off the final report, or sends it back.

The reporting agent can only write DRAFT reports. Gate 3 is the pause after
`riskreport run`: the draft stays DRAFT until a reviewer decides.

    riskreport gate3 status                      # every draft and where it stands
    riskreport gate3 show output/<run>/DRAFT_report.md
    riskreport gate3 approve REPORT --reviewer NAME --role ROLE --reason "..." --i-have-reviewed
    riskreport gate3 reject  REPORT --reviewer NAME --reason "..."

`approve` runs the existing sign-off (signoff.py), which writes
`<report>.signed.md` and never changes the draft, then records the reason.
`reject` leaves the draft as DRAFT, records who and why, and blocks that exact
draft (by SHA-256) from ever being signed; fixing it means a new run and a new
draft. Every decision and refusal goes to the audit log.

A draft's state comes from the audit log, keyed by the draft's SHA-256:
pending (no decision), rejected, or signed.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from dataclasses import dataclass
from pathlib import Path

from riskreport.audit import append_audit_event
from riskreport.config import Settings
from riskreport.loader import InputError, load_model
from riskreport.models import PrioritizedFindings
from riskreport.reporter import is_draft
from riskreport.sanitizer import clean_text, looks_like_prompt_injection
from riskreport.signoff import AGENT_CONTEXT_ENV, SignoffError, sign_off

GATE = "gate3_final_report_signoff"
_NAME = re.compile(r"^[A-Za-z][A-Za-z .'-]{1,79}$")
MAX_REASON = 2000
PRIORITIZED_NAME = "prioritized_findings.json"


class Gate3Error(RuntimeError):
    """A gate 3 decision was refused."""


@dataclass(frozen=True)
class ReportState:
    draft: Path
    sha256: str
    status: str  # pending | rejected | signed
    decided_by: str | None = None
    reason: str | None = None


def _events(audit_log_path: Path) -> list[dict]:
    if not audit_log_path.is_file():
        return []
    found = []
    for line in audit_log_path.read_text(encoding="utf-8").splitlines():
        try:
            found.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return found


def state_of(draft: Path, audit_log_path: Path) -> ReportState:
    raw = draft.read_bytes()
    if not is_draft(raw.decode("utf-8")):
        raise Gate3Error(f"{draft} is not an unsigned DRAFT report")
    digest = hashlib.sha256(raw).hexdigest()
    for event in reversed(_events(audit_log_path)):
        if event.get("draft_sha256") != digest:
            continue
        if event.get("event") == "report_signed_off":
            return ReportState(draft, digest, "signed", event.get("reviewer"))
        if event.get("event") == "gate3_rejected":
            return ReportState(
                draft, digest, "rejected", event.get("reviewer"), event.get("reason")
            )
    return ReportState(draft, digest, "pending")


def check_signable(audit_log_path: Path, draft_sha256: str) -> None:
    """Called by sign_off: refuse a draft that was rejected or already signed."""
    for event in _events(audit_log_path):
        if event.get("draft_sha256") != draft_sha256:
            continue
        if event.get("event") == "gate3_rejected":
            raise Gate3Error(
                f"this draft was rejected at gate 3 by {event.get('reviewer')}: "
                f"{event.get('reason')}. Produce a new draft instead."
            )
        if event.get("event") == "report_signed_off":
            raise Gate3Error(f"this draft was already signed off by {event.get('reviewer')}")


def drafts(settings: Settings) -> list[Path]:
    """Draft reports the pipeline wrote under output/<run>/."""
    if not settings.output_dir.is_dir():
        return []
    return sorted(settings.output_dir.glob("*/DRAFT_report.md"))


def _plain(label: str, value: str, limit: int) -> str:
    value = clean_text(value or "")
    if not value:
        raise Gate3Error(f"{label} is required")
    if len(value) > limit or looks_like_prompt_injection(value):
        raise Gate3Error(f"{label} must be plain text")
    return value


def _refused(audit_log_path: Path, draft: Path, action: str, problem: str) -> Gate3Error:
    append_audit_event(
        audit_log_path,
        {
            "event": "gate3_decision_refused",
            "gate": GATE,
            "draft": str(draft),
            "action": action,
            "problem": problem,
        },
    )
    return Gate3Error(problem)


def _check_person(reviewer: str) -> str:
    if os.environ.get(AGENT_CONTEXT_ENV):
        raise Gate3Error("gate 3 decisions must be made by a person, not from an agent context")
    reviewer = _plain("reviewer", reviewer, 80)
    if not _NAME.match(reviewer):
        raise Gate3Error("reviewer must be a plain name (letters, spaces, . ' -)")
    return reviewer


def reject(draft: Path, *, reviewer: str, reason: str, audit_log_path: Path) -> ReportState:
    """Send the draft back. It stays DRAFT and can never be signed."""
    try:
        reviewer = _check_person(reviewer)
        reason = _plain("reason", reason, MAX_REASON)
        state = state_of(draft, audit_log_path)
        if state.status != "pending":
            raise Gate3Error(f"this draft is already {state.status}")
    except Gate3Error as exc:
        raise _refused(audit_log_path, draft, "reject", str(exc)) from exc
    append_audit_event(
        audit_log_path,
        {
            "event": "gate3_rejected",
            "gate": GATE,
            "draft": str(draft),
            "draft_sha256": state.sha256,
            "reviewer": reviewer,
            "reason": reason,
        },
    )
    return ReportState(draft, state.sha256, "rejected", reviewer, reason)


def approve(
    draft: Path,
    *,
    reviewer: str,
    role: str,
    reason: str,
    reviewed: bool,
    audit_log_path: Path,
):
    """Sign off through signoff.sign_off, then record the reason. Returns its SignoffResult."""
    try:
        reviewer = _check_person(reviewer)
        reason = _plain("reason", reason, MAX_REASON)
        status = state_of(draft, audit_log_path).status
        if status != "pending":
            raise Gate3Error(f"this draft is already {status}")
        result = sign_off(
            draft, reviewer=reviewer, role=role, reviewed=reviewed, audit_log_path=audit_log_path
        )
    except (Gate3Error, SignoffError) as exc:
        raise _refused(audit_log_path, draft, "approve", str(exc)) from exc
    append_audit_event(
        audit_log_path,
        {
            "event": "gate3_approved",
            "gate": GATE,
            "draft": str(draft),
            "draft_sha256": result.draft_sha256,
            "signed": str(result.signed_path),
            "reviewer": reviewer,
            "reason": reason,
        },
    )
    return result


def describe(draft: Path, audit_log_path: Path, *, max_bytes: int = 5_000_000) -> str:
    """What the reviewer sees before deciding."""
    state = state_of(draft, audit_log_path)
    lines = [
        f"Gate 3: {draft}  [{state.status}]",
        f"  draft sha256: {state.sha256}",
    ]
    if state.decided_by:
        lines.append(
            f"  decided by:   {state.decided_by}" + (f": {state.reason}" if state.reason else "")
        )
    prioritized = draft.with_name(PRIORITIZED_NAME)
    if not prioritized.is_file():
        lines.append(f"  ({PRIORITIZED_NAME} not found next to the draft; read the report itself)")
        return "\n".join(lines)
    try:
        doc = load_model(prioritized, PrioritizedFindings, max_bytes=max_bytes)
    except InputError as exc:
        lines.append(f"  could not read {PRIORITIZED_NAME}: {exc}")
        return "\n".join(lines)
    counts = ", ".join(f"{c.tier} {c.count}" for c in doc.tier_counts if c.count)
    lines.append(f"  tiers:        {counts or 'no ranked findings'}")
    lines.append("  findings in the report:")
    for f in doc.findings:
        withheld = sum(bool(e.flags) for e in f.evidence) + bool(
            f.title_flags or f.description_flags
        )
        note = f"  ({withheld} text item(s) withheld or flagged)" if withheld else ""
        lines.append(
            f"    #{f.rank} {f.finding_id} [{f.tier}] {f.title}  approved by {f.approved_by}{note}"
        )
        if f.needs_more_info:
            lines.append(f"        needs more info: {'; '.join(f.needs_more_info)}")
    if doc.excluded:
        lines.append("  not in the report (not approved at gate 1):")
        for e in doc.excluded:
            lines.append(f"    {e.finding_id} {e.status}: {e.reason}")
    return "\n".join(lines)
