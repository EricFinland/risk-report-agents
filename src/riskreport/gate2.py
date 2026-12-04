"""Gate 2: a person approves every high-risk operation before it runs.

High-risk here means anything that could put traffic on a network a target is
on. Today that is one operation: starting the sandbox (`riskreport sandbox up`),
whose executor can reach every address in sandbox/scope/targets.allow. The
agents themselves never run tools, so nothing else in this repo qualifies.

How it pauses:

    $ riskreport sandbox up
    Paused at gate 2: waiting for approval of G2-...      (exit 8, nothing started)
    $ riskreport gate2 show G2-...                         (what the reviewer sees)
    $ riskreport gate2 approve G2-... --reviewer NAME --reason "..." --i-have-reviewed
    $ riskreport sandbox up                                (now runs; the approval is used up)

Rules:
- No auto-approve. Without an approved request the operation does not start.
- Approve and reject need a plain reviewer name and a reason. Approving also
  needs --i-have-reviewed. Decisions are refused from inside an agent container.
- An approval is used once, expires after APPROVAL_TTL, and only covers the
  scope it was requested for: if targets.allow or the sandbox compose file
  changes, it no longer counts. Engaging the kill switch voids every earlier
  approval.
- The request file alone is not trusted: an approval only counts if the audit
  log also holds the matching decision, so hand-editing a request to
  "approved" does not open the gate.
- Every request, decision, refusal, pause and use is appended to the audit log.
"""

from __future__ import annotations

import getpass
import hashlib
import json
import os
import re
import secrets
from datetime import UTC, datetime, timedelta
from pathlib import Path

from riskreport.audit import append_audit_event
from riskreport.config import Settings
from riskreport.output import write_json_atomic
from riskreport.sanitizer import clean_text, looks_like_prompt_injection
from riskreport.signoff import AGENT_CONTEXT_ENV

GATE = "gate2_high_risk_operation"
APPROVAL_TTL = timedelta(minutes=60)

ROOT = Path(__file__).resolve().parents[2]
SCOPE_FILES: dict[str, Path] = {
    "targets_allow": ROOT / "sandbox" / "scope" / "targets.allow",
    "sandbox_compose": ROOT / "sandbox" / "compose.yml",
}

HIGH_RISK_OPERATIONS: dict[str, str] = {
    "sandbox_up": (
        "Start the sandbox: containers on the lab network whose executor can reach every "
        "address in sandbox/scope/targets.allow."
    ),
}

_REQUEST_ID = re.compile(r"^G2-\d{8}T\d{6}Z-[0-9a-f]{8}$")
_NAME = re.compile(r"^[A-Za-z][A-Za-z .'-]{1,79}$")
MAX_REASON = 2000


class Gate2Error(RuntimeError):
    """A gate 2 request or decision was refused."""


class Gate2Pending(RuntimeError):  # noqa: N818 - it is a pause, not an error
    """The operation is paused until a person decides on `request_id`."""

    def __init__(self, request_id: str, operation: str) -> None:
        super().__init__(f"{operation} is waiting for gate 2 approval of {request_id}")
        self.request_id = request_id
        self.operation = operation


def _now(now: datetime | None) -> datetime:
    return now or datetime.now(UTC)


def _stamp(when: datetime) -> str:
    return when.isoformat(timespec="seconds").replace("+00:00", "Z")


def _parse(stamp: str) -> datetime:
    return datetime.fromisoformat(stamp.replace("Z", "+00:00"))


def requests_dir(settings: Settings) -> Path:
    # Not state_dir: the kill switch treats every JSON file there as a session.
    return settings.output_dir / ".gate2"


def scope_snapshot() -> dict:
    """What the operation would be allowed to touch, and a hash that changes if it does."""
    digest = hashlib.sha256()
    files = {}
    for name, path in sorted(SCOPE_FILES.items()):
        data = path.read_bytes()
        files[name] = hashlib.sha256(data).hexdigest()
        digest.update(name.encode() + b"\0" + data + b"\0")
    targets = [
        line.strip()
        for line in SCOPE_FILES["targets_allow"].read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]
    return {"targets": targets, "files_sha256": files, "scope_sha256": digest.hexdigest()}


def _path(settings: Settings, request_id: str) -> Path:
    if not _REQUEST_ID.match(request_id):
        raise Gate2Error(f"not a gate 2 request id: {request_id!r}")
    return requests_dir(settings) / f"{request_id}.json"


def load(settings: Settings, request_id: str) -> dict:
    path = _path(settings, request_id)
    if not path.is_file():
        raise Gate2Error(f"no gate 2 request {request_id}")
    return json.loads(path.read_text(encoding="utf-8"))


def list_requests(settings: Settings) -> list[dict]:
    folder = requests_dir(settings)
    if not folder.is_dir():
        return []
    found = []
    for path in sorted(folder.glob("G2-*.json")):
        try:
            found.append(json.loads(path.read_text(encoding="utf-8")))
        except (OSError, json.JSONDecodeError):
            continue
    return found


def request(
    settings: Settings,
    operation: str,
    *,
    requested_by: str | None = None,
    reason: str | None = None,
    now: datetime | None = None,
) -> dict:
    """Open a pending request for `operation` and log it."""
    if operation not in HIGH_RISK_OPERATIONS:
        raise Gate2Error(f"{operation!r} is not a known high-risk operation")
    when = _now(now)
    record = {
        "request_id": f"G2-{when.strftime('%Y%m%dT%H%M%SZ')}-{secrets.token_hex(4)}",
        "gate": GATE,
        "operation": operation,
        "description": HIGH_RISK_OPERATIONS[operation],
        "scope": scope_snapshot(),
        "requested_by": clean_text(requested_by or getpass.getuser())[:80],
        "reason": clean_text(reason or f"requested by `riskreport {operation.replace('_', ' ')}`")[
            :MAX_REASON
        ],
        "requested_at": _stamp(when),
        "status": "pending",
    }
    write_json_atomic(_path(settings, record["request_id"]), record)
    append_audit_event(
        settings.audit_log_path,
        {
            "event": "gate2_requested",
            "gate": GATE,
            "request_id": record["request_id"],
            "operation": operation,
            "requested_by": record["requested_by"],
            "reason": record["reason"],
            "targets": record["scope"]["targets"],
            "scope_sha256": record["scope"]["scope_sha256"],
        },
    )
    return record


def _refuse(settings: Settings, request_id: str, action: str, problem: str) -> None:
    append_audit_event(
        settings.audit_log_path,
        {
            "event": "gate2_decision_refused",
            "gate": GATE,
            "request_id": request_id,
            "action": action,
            "problem": problem,
        },
    )
    raise Gate2Error(problem)


def decide(
    settings: Settings,
    request_id: str,
    *,
    action: str,
    reviewer: str,
    reason: str,
    reviewed: bool = False,
    now: datetime | None = None,
) -> dict:
    """Approve or reject a pending request. Raises Gate2Error (and logs it) if not allowed."""
    record = load(settings, request_id)
    when = _now(now)
    if action not in ("approve", "reject"):
        _refuse(settings, request_id, action, f"unknown action {action!r}")
    if os.environ.get(AGENT_CONTEXT_ENV):
        _refuse(settings, request_id, action, "gate 2 decisions must be made by a person")
    reviewer = clean_text(reviewer or "")
    if not _NAME.match(reviewer) or looks_like_prompt_injection(reviewer):
        _refuse(settings, request_id, action, "reviewer must be a plain name")
    reason = clean_text(reason or "")
    if not reason:
        _refuse(settings, request_id, action, f"{action} needs a reason")
    if len(reason) > MAX_REASON or looks_like_prompt_injection(reason):
        _refuse(settings, request_id, action, "reason must be plain text under 2000 characters")
    if action == "approve" and not reviewed:
        _refuse(settings, request_id, action, "confirm you reviewed it (--i-have-reviewed)")
    if record["status"] != "pending":
        _refuse(settings, request_id, action, f"request is already {record['status']}")
    if action == "approve":
        if when - _parse(record["requested_at"]) > APPROVAL_TTL:
            _refuse(settings, request_id, action, "request has expired; run the operation again")
        if scope_snapshot()["scope_sha256"] != record["scope"]["scope_sha256"]:
            _refuse(settings, request_id, action, "scope changed since the request; request again")

    record.update(
        status="approved" if action == "approve" else "rejected",
        reviewer=reviewer,
        decision_reason=reason,
        decided_at=_stamp(when),
    )
    write_json_atomic(_path(settings, request_id), record)
    append_audit_event(
        settings.audit_log_path,
        {
            "event": "gate2_decision",
            "gate": GATE,
            "request_id": request_id,
            "operation": record["operation"],
            "action": action,
            "reviewer": reviewer,
            "reason": reason,
            "scope_sha256": record["scope"]["scope_sha256"],
        },
    )
    return record


def _audit_events(settings: Settings) -> list[dict]:
    path = settings.audit_log_path
    if not path.is_file():
        return []
    events = []
    for line in path.read_text(encoding="utf-8").splitlines():
        try:
            events.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return events


def _usable(record: dict, events: list[dict], scope_sha: str, when: datetime) -> str | None:
    """None if this approved request may be used now, else why not."""
    decided = _parse(record["decided_at"])
    if when - decided > APPROVAL_TTL:
        return "approval expired"
    if record["scope"]["scope_sha256"] != scope_sha:
        return "scope changed since approval"
    logged = any(
        e.get("event") == "gate2_decision"
        and e.get("request_id") == record["request_id"]
        and e.get("action") == "approve"
        and e.get("reviewer") == record.get("reviewer")
        for e in events
    )
    if not logged:
        return "no matching approval in the audit log"
    kills = [_parse(e["timestamp"]) for e in events if e.get("event") == "session_killed"]
    if kills and max(kills) >= decided:
        return "kill switch engaged after the approval"
    return None


def require_approval(settings: Settings, operation: str, *, now: datetime | None = None) -> dict:
    """Use one valid approval for `operation`, or pause (raise Gate2Pending).

    Called by the high-risk operation itself, after the kill-switch check and
    before anything starts.
    """
    if operation not in HIGH_RISK_OPERATIONS:
        raise Gate2Error(f"{operation!r} is not a known high-risk operation")
    when = _now(now)
    scope_sha = scope_snapshot()["scope_sha256"]
    events = _audit_events(settings)
    mine = [r for r in list_requests(settings) if r.get("operation") == operation]

    for record in mine:
        if record.get("status") != "approved":
            continue
        problem = _usable(record, events, scope_sha, when)
        if problem is None:
            record.update(status="used", used_at=_stamp(when))
            write_json_atomic(_path(settings, record["request_id"]), record)
            append_audit_event(
                settings.audit_log_path,
                {
                    "event": "gate2_approval_used",
                    "gate": GATE,
                    "request_id": record["request_id"],
                    "operation": operation,
                    "reviewer": record["reviewer"],
                },
            )
            return record
        record.update(status="void", void_reason=problem)
        write_json_atomic(_path(settings, record["request_id"]), record)
        append_audit_event(
            settings.audit_log_path,
            {
                "event": "gate2_approval_void",
                "gate": GATE,
                "request_id": record["request_id"],
                "operation": operation,
                "problem": problem,
            },
        )

    waiting = next(
        (
            r
            for r in mine
            if r.get("status") == "pending"
            and when - _parse(r["requested_at"]) <= APPROVAL_TTL
            and r["scope"]["scope_sha256"] == scope_sha
        ),
        None,
    ) or request(settings, operation, now=when)
    append_audit_event(
        settings.audit_log_path,
        {
            "event": "gate2_paused",
            "gate": GATE,
            "request_id": waiting["request_id"],
            "operation": operation,
        },
    )
    raise Gate2Pending(waiting["request_id"], operation)


def describe(record: dict) -> str:
    """What the reviewer sees."""
    lines = [
        f"Gate 2 request {record['request_id']}  [{record['status']}]",
        f"  operation:    {record['operation']}",
        f"  what it does: {record['description']}",
        f"  targets:      {', '.join(record['scope']['targets']) or '(none)'}",
        f"  scope sha256: {record['scope']['scope_sha256']}",
        f"  requested by: {record['requested_by']} at {record['requested_at']}",
        f"  reason:       {record['reason']}",
    ]
    if record.get("reviewer"):
        lines.append(
            f"  decision:     {record['status']} by {record['reviewer']} at "
            f"{record['decided_at']}: {record['decision_reason']}"
        )
    if record.get("void_reason"):
        lines.append(f"  void:         {record['void_reason']}")
    return "\n".join(lines)
