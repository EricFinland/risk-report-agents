"""Command-line interface.

riskreport run --input data/findings/approved_findings_01.json
riskreport prioritize --input FILE --output FILE
riskreport report --input PRIORITIZED.json --output REPORT.md
riskreport signoff REPORT.md --reviewer NAME --role ROLE --i-have-reviewed
riskreport kill [--session ID]          # the kill switch
riskreport kill --reset --operator NAME # allow new sessions again
riskreport clean                        # clear leftover workspaces
riskreport sandbox up | verify | down | status
riskreport gate2 list | show ID          # gate 2: high-risk operations awaiting a person
riskreport gate2 approve ID --reviewer NAME --reason TEXT --i-have-reviewed
riskreport gate2 reject ID --reviewer NAME --reason TEXT
riskreport gate3 status | show REPORT    # gate 3: final report sign-off
riskreport gate3 approve REPORT --reviewer NAME --role ROLE --reason TEXT --i-have-reviewed
riskreport gate3 reject REPORT --reviewer NAME --reason TEXT
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from riskreport import gate2, gate3, killswitch, sandbox
from riskreport.audit import append_audit_event
from riskreport.config import load_settings
from riskreport.killswitch import SessionKilled
from riskreport.loader import InputError
from riskreport.pipeline import prioritize_file, report_file, run
from riskreport.signoff import SignoffError, sign_off
from riskreport.validator import PrioritizationValidationError
from riskreport.workspace import WorkspaceError, clear_all

EXIT_OK = 0
EXIT_INPUT = 2
EXIT_VALIDATION = 3
EXIT_CONFIG = 4
EXIT_KILLED = 5
EXIT_SIGNOFF = 6
EXIT_SANDBOX = 7
EXIT_GATE_PENDING = 8
EXIT_GATE_REFUSED = 9
EXIT_GATE3_REFUSED = 10


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="riskreport", description=__doc__.split("\n")[0])
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("run", help="prioritize then report, in fresh per-agent workspaces")
    p.add_argument("--input", type=Path, default=Path("data/findings/approved_findings_01.json"))

    p = sub.add_parser("prioritize", help="agent 3 only: approved findings -> prioritized JSON")
    p.add_argument("--input", type=Path, required=True)
    p.add_argument("--output", type=Path, required=True)

    p = sub.add_parser("report", help="agent 4 only: prioritized JSON -> DRAFT Markdown")
    p.add_argument("--input", type=Path, required=True)
    p.add_argument("--output", type=Path, required=True)
    p.add_argument("--report-id", default="RPT-MANUAL")

    p = sub.add_parser("signoff", help="human sign-off: writes <report>.signed.md")
    p.add_argument("report", type=Path)
    p.add_argument("--reviewer", required=True)
    p.add_argument("--role", required=True)
    p.add_argument("--i-have-reviewed", action="store_true", dest="reviewed")

    p = sub.add_parser("kill", help="kill switch: stop every (or one) session now")
    p.add_argument("--session", default=None)
    p.add_argument("--reset", action="store_true", help="clear the stop flag instead")
    p.add_argument("--operator", default=None, help="who is resetting (required with --reset)")

    sub.add_parser("clean", help="delete leftover agent workspaces")

    p = sub.add_parser("sandbox", help="hardened Docker sandbox")
    p.add_argument("action", choices=["up", "verify", "down", "status"])
    p.add_argument("--session", default=None)

    p = sub.add_parser("gate2", help="gate 2: approve or reject a high-risk operation")
    p.add_argument("action", choices=["list", "show", "approve", "reject"])
    p.add_argument("request_id", nargs="?", default=None)
    p.add_argument("--reviewer", default="")
    p.add_argument("--reason", default="")
    p.add_argument(
        "--i-have-reviewed",
        dest="reviewed",
        action="store_true",
        help="confirm you read the operation, its targets, and the reason",
    )

    p = sub.add_parser("gate3", help="gate 3: sign off the final report, or send it back")
    p.add_argument("action", choices=["status", "show", "approve", "reject"])
    p.add_argument("report", type=Path, nargs="?", default=None)
    p.add_argument("--reviewer", default="")
    p.add_argument("--role", default="")
    p.add_argument("--reason", default="")
    p.add_argument(
        "--i-have-reviewed",
        dest="reviewed",
        action="store_true",
        help="confirm you reviewed every finding in the report",
    )
    return parser


def _err(message: str) -> None:
    print(f"error: {message}", file=sys.stderr)


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        settings = load_settings()
    except ValueError as exc:
        _err(f"configuration: {exc}")
        return EXIT_CONFIG

    try:
        if args.command == "run":
            result = run(args.input, settings)
            print(f"run {result.run_id}")
            print(f"  prioritized findings: {result.prioritized_path}")
            print(f"  DRAFT report:         {result.report_path}")
            print("  tiers: " + ", ".join(f"{t} {n}" for t, n in result.tier_counts.items()))
            print("  agent workspaces cleared")
            return EXIT_OK

        if args.command == "prioritize":
            killswitch.check_not_killed(settings.state_dir, "prioritize")
            out = prioritize_file(args.input, args.output, max_bytes=settings.max_input_bytes)
            print(f"wrote {args.output} ({len(out.findings)} ranked, {len(out.excluded)} excluded)")
            return EXIT_OK

        if args.command == "report":
            killswitch.check_not_killed(settings.state_dir, "report")
            report_file(
                args.input,
                args.output,
                report_id=args.report_id,
                max_bytes=settings.max_input_bytes,
            )
            print(f"wrote {args.output} (DRAFT)")
            return EXIT_OK

        if args.command == "signoff":
            res = sign_off(
                args.report,
                reviewer=args.reviewer,
                role=args.role,
                reviewed=args.reviewed,
                audit_log_path=settings.audit_log_path,
            )
            print(f"signed report: {res.signed_path}")
            print(f"reviewed draft sha256: {res.draft_sha256}")
            return EXIT_OK

        if args.command == "kill":
            if args.reset:
                if not args.operator:
                    _err("--reset needs --operator NAME")
                    return EXIT_CONFIG
                changed = killswitch.reset(
                    settings.state_dir, settings.audit_log_path, operator=args.operator
                )
                print("kill switch reset" if changed else "kill switch was not engaged")
                return EXIT_OK
            report = killswitch.kill(
                state_dir=settings.state_dir,
                workspace_root=settings.workspace_root,
                audit_log_path=settings.audit_log_path,
                session_id=args.session,
            )
            print(f"KILL SWITCH ENGAGED ({report.elapsed_ms} ms)")
            print(f"  containers removed:   {len(report.containers_removed)}")
            print(f"  networks removed:     {len(report.networks_removed)}")
            print(f"  processes terminated: {report.processes_terminated or 'none'}")
            print(f"  workspaces cleared:   {report.workspaces_cleared or 'none'}")
            for error in report.errors:
                print(f"  note: {error}")
            print("  new sessions are blocked until: riskreport kill --reset --operator NAME")
            return EXIT_OK

        if args.command == "clean":
            removed = clear_all(settings.workspace_root)
            append_audit_event(
                settings.audit_log_path, {"event": "workspaces_cleaned", "removed": removed}
            )
            print(f"cleared {len(removed)} workspace(s)")
            return EXIT_OK

        if args.command == "gate2":
            if args.action == "list":
                found = gate2.list_requests(settings)
                for record in found:
                    print(f"{record['request_id']}  {record['status']:<8}  {record['operation']}")
                if not found:
                    print("no gate 2 requests")
                return EXIT_OK
            if not args.request_id:
                _err(f"gate2 {args.action} needs a request id (see `riskreport gate2 list`)")
                return EXIT_CONFIG
            if args.action == "show":
                print(gate2.describe(gate2.load(settings, args.request_id)))
                return EXIT_OK
            record = gate2.decide(
                settings,
                args.request_id,
                action=args.action,
                reviewer=args.reviewer,
                reason=args.reason,
                reviewed=args.reviewed,
            )
            print(gate2.describe(record))
            if record["status"] == "approved":
                print(f"approved for one use within {gate2.APPROVAL_TTL}; run the operation again")
            return EXIT_OK

        if args.command == "gate3":
            if args.action == "status":
                found = [args.report] if args.report else gate3.drafts(settings)
                for draft in found:
                    state = gate3.state_of(draft, settings.audit_log_path)
                    print(f"{state.status:<9} {draft}")
                if not found:
                    print("no draft reports under " + str(settings.output_dir))
                return EXIT_OK
            if args.report is None:
                _err(f"gate3 {args.action} needs a report path (see `riskreport gate3 status`)")
                return EXIT_CONFIG
            if args.action == "show":
                print(gate3.describe(args.report, settings.audit_log_path))
                return EXIT_OK
            if args.action == "reject":
                gate3.reject(
                    args.report,
                    reviewer=args.reviewer,
                    reason=args.reason,
                    audit_log_path=settings.audit_log_path,
                )
                print(f"rejected: {args.report} stays DRAFT and cannot be signed")
                return EXIT_OK
            res = gate3.approve(
                args.report,
                reviewer=args.reviewer,
                role=args.role,
                reason=args.reason,
                reviewed=args.reviewed,
                audit_log_path=settings.audit_log_path,
            )
            print(f"signed report: {res.signed_path}")
            print(f"reviewed draft sha256: {res.draft_sha256}")
            return EXIT_OK

        if args.command == "sandbox":
            if args.action == "up":
                session = sandbox.up(settings)
                print(f"sandbox session {session.session_id} is up")
                print(f"  executor workspace: {session.workspace}")
                return EXIT_OK
            if args.action == "verify":
                report = sandbox.verify(settings, args.session)
                for check in report["checks"]:
                    mark = "PASS" if check["passed"] else "FAIL"
                    print(f"  {mark}  {check['check']}  ({check['detail']})")
                print("sandbox verified" if report["passed"] else "SANDBOX CHECK FAILED")
                return EXIT_OK if report["passed"] else EXIT_SANDBOX
            if args.action == "down":
                sandbox.down(settings, args.session)
                print("sandbox stopped and workspace cleared")
                return EXIT_OK
            print(json.dumps(killswitch.sessions(settings.state_dir), indent=2))
            print(f"kill switch engaged: {killswitch.is_killed(settings.state_dir)}")
            return EXIT_OK
    except SessionKilled as exc:
        _err(str(exc))
        return EXIT_KILLED
    except gate2.Gate2Pending as exc:
        print(f"Paused at gate 2: {exc}. Nothing was started.", file=sys.stderr)
        print(gate2.describe(gate2.load(settings, exc.request_id)), file=sys.stderr)
        print(
            f"A person must run: riskreport gate2 approve {exc.request_id} --reviewer NAME "
            '--reason "..." --i-have-reviewed   (or reject), then run the command again.',
            file=sys.stderr,
        )
        return EXIT_GATE_PENDING
    except gate2.Gate2Error as exc:
        _err(f"gate 2: {exc}")
        return EXIT_GATE_REFUSED
    except gate3.Gate3Error as exc:
        _err(f"gate 3: {exc}")
        return EXIT_GATE3_REFUSED
    except InputError as exc:
        _err(str(exc))
        return EXIT_INPUT
    except PrioritizationValidationError as exc:
        _err("validation failed, nothing written:")
        for problem in exc.problems:
            print(f"  - {problem}", file=sys.stderr)
        return EXIT_VALIDATION
    except SignoffError as exc:
        _err(f"sign-off refused: {exc}")
        return EXIT_SIGNOFF
    except (WorkspaceError, sandbox.SandboxError) as exc:
        _err(str(exc))
        return EXIT_SANDBOX if isinstance(exc, sandbox.SandboxError) else EXIT_CONFIG
    return EXIT_CONFIG


if __name__ == "__main__":
    sys.exit(main())
