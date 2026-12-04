"""Human sign-off: the only way a DRAFT report becomes a signed report.

Run by a person from the CLI (`riskreport signoff ... --i-have-reviewed`).
It refuses to run inside an agent container (RISKREPORT_AGENT_CONTEXT is set
there), never changes the draft itself, writes the signed copy next to it,
and records the reviewer and the SHA-256 of the exact draft they reviewed in
the audit log.
"""

from __future__ import annotations

import hashlib
import os
import re
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from riskreport.audit import append_audit_event
from riskreport.output import write_text_atomic
from riskreport.reporter import (
    DRAFT_BANNER,
    DRAFT_MARKER,
    SIGNOFF_END,
    SIGNOFF_START,
    is_draft,
    md,
)
from riskreport.sanitizer import clean_text, looks_like_prompt_injection

AGENT_CONTEXT_ENV = "RISKREPORT_AGENT_CONTEXT"
SIGNED_MARKER = "<!-- report-status: SIGNED -->"
_NAME = re.compile(r"^[A-Za-z][A-Za-z .'-]{1,79}$")


class SignoffError(RuntimeError):
    """Sign-off was refused."""


@dataclass(frozen=True)
class SignoffResult:
    signed_path: Path
    draft_sha256: str


def _check_name(label: str, value: str) -> str:
    value = clean_text(value)
    if not _NAME.match(value) or looks_like_prompt_injection(value):
        raise SignoffError(f"{label} must be a plain name (letters, spaces, . ' -), got {value!r}")
    return value


def sign_off(
    draft_path: Path,
    *,
    reviewer: str,
    role: str,
    reviewed: bool,
    audit_log_path: Path,
    now: datetime | None = None,
) -> SignoffResult:
    """Write `<draft>.signed.md` after checks; the draft file is left untouched."""
    if os.environ.get(AGENT_CONTEXT_ENV):
        raise SignoffError("sign-off must be run by a person, not from an agent context")
    if not reviewed:
        raise SignoffError("confirm you reviewed every finding (--i-have-reviewed)")
    reviewer = _check_name("reviewer", reviewer)
    role = _check_name("role", role)

    raw = draft_path.read_bytes()
    text = raw.decode("utf-8")
    if not is_draft(text):
        raise SignoffError(f"{draft_path.name} is not an unsigned DRAFT report")
    digest = hashlib.sha256(raw).hexdigest()
    # Gate 3: a draft rejected by a reviewer, or already signed, cannot be signed.
    from riskreport.gate3 import Gate3Error, check_signable  # gate3 imports this module

    try:
        check_signable(audit_log_path, digest)
    except Gate3Error as exc:
        raise SignoffError(str(exc)) from exc
    when = (now or datetime.now(UTC)).isoformat(timespec="seconds").replace("+00:00", "Z")

    start, end = text.index(SIGNOFF_START), text.index(SIGNOFF_END) + len(SIGNOFF_END)
    block = "\n".join(
        [
            SIGNOFF_START,
            f"**Status: Signed off by {md(reviewer)} ({md(role)}) on {when}.**",
            "",
            "| | |",
            "|---|---|",
            f"| Reviewer | {md(reviewer)} |",
            f"| Role | {md(role)} |",
            f"| Date | {when} |",
            f"| Reviewed draft (SHA-256) | `{digest}` |",
            SIGNOFF_END,
        ]
    )
    signed = text[:start] + block + text[end:]
    signed = signed.replace(DRAFT_MARKER, SIGNED_MARKER, 1)
    signed = signed.replace(
        "# DRAFT: Security Assessment Report", "# Security Assessment Report", 1
    )
    signed = signed.replace(
        "| Status | DRAFT, awaiting human sign-off |", "| Status | Signed off |", 1
    )
    signed = signed.replace(
        f"> {DRAFT_BANNER}\n> Written by the automated reporting agent from analyst-approved "
        "findings. A human reviewer must check every finding and sign off before this report is "
        "shared. Sign-off is a separate step the agent cannot perform.",
        f"> **Signed off by {md(reviewer)} ({md(role)}) on {when}.** Drafted by the automated "
        "reporting agent from analyst-approved findings and reviewed by the person named here.",
        1,
    )
    signed = signed.replace(DRAFT_BANNER, f"**Signed off by {md(reviewer)} on {when}.**")
    if DRAFT_BANNER in signed or is_draft(signed):
        raise SignoffError("could not remove every DRAFT marker; the draft was edited by hand")

    out = draft_path.with_name(draft_path.name.removesuffix(".md") + ".signed.md")
    write_text_atomic(out, signed)
    append_audit_event(
        audit_log_path,
        {
            "event": "report_signed_off",
            "draft": str(draft_path),
            "draft_sha256": digest,
            "signed": str(out),
            "reviewer": reviewer,
            "role": role,
        },
    )
    return SignoffResult(signed_path=out, draft_sha256=digest)
