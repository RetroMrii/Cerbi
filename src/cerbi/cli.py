"""Cerbi command-line interface."""

import argparse
from importlib.metadata import version
from pathlib import Path
import json
import sys


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cerbi",
        description=(
            "Evidence-driven security analytics and decision support framework."
        ),
    )

    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {version('cerbi')}",
    )
    parser.add_argument("--debug", action="store_true", help="Show tracebacks for operational errors")
    parser.add_argument("--max-review-bytes", type=int, default=8 * 1024 * 1024,
                        help="Review input byte limit, 1..8388608 (default: 8388608)")
    commands = parser.add_subparsers(dest="command")
    for command, help_text in (
        ("init", "Create a new workspace from explicit investigation configuration"),
        ("acquire", "Acquire and preserve explicitly approved source IDs"),
        ("evidence", "Inspect the preserved evidence register and verify integrity"),
        ("verify", "Verify selected preserved artifact IDs"),
        ("analyze", "Create an immutable run using explicit artifact selections"),
        ("replay", "Reconstruct an existing run without acquiring evidence"),
        ("validation", "Prepare or submit an explicit independent review"),
        ("swot", "Prepare or evaluate staged decision-support submissions"),
        ("report", "Publish a new report-only handoff package"),
        ("status", "Inspect lifecycle state and next actions"),
        ("demo", "Execute the supplied synthetic example in separate CLI processes"),
    ):
        sub = commands.add_parser(command, help=help_text, description=help_text)
        if command in ("validation", "swot"):
            actions = sub.add_subparsers(dest="action", required=True)
            parsers = [("prepare", actions.add_parser("prepare", help="Write an editable submission and bound inventory")),
                       ("submit" if command == "validation" else "evaluate", actions.add_parser(
                           "submit" if command == "validation" else "evaluate", help="Validate and retain a new submission revision"))]
        else:
            parsers = [(command, sub)]
        for action, target in parsers:
            target.add_argument("--workspace", required=True, type=Path, help="Explicit investigation workspace directory")
            if command in ("analyze", "replay", "validation", "swot", "report"):
                target.add_argument("--run", required=command != "report", help="Immutable analysis run ID")
            if command == "init":
                target.add_argument("--config", required=True, type=Path)
            if command == "acquire":
                target.add_argument("--source", nargs="+", required=True, help="Explicit approved source IDs")
            if command in ("verify", "evidence"):
                target.add_argument("--artifact", nargs="+", required=command == "verify")
            if command == "analyze":
                target.add_argument("--primary", nargs="+", required=True)
                for role in ("independent", "external", "publications"):
                    target.add_argument("--" + role, nargs="*", default=[])
            if command in ("swot", "report") or (command == "validation" and action == "prepare"):
                target.add_argument("--validation-revision", help="Explicit retained validation revision (default: latest)")
            if command in ("validation", "swot"):
                target.add_argument("--output" if action == "prepare" else "--submission", required=True, type=Path)
            if command in ("report", "demo"):
                target.add_argument("--output", required=True, type=Path, help="New report package directory")
            if command == "report":
                target.add_argument("--detailed", action="store_true", help="Include structured usernames and source addresses")
            if command == "demo":
                target.add_argument("--example", required=True, type=Path, help="Path to examples/synthetic_investigation")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command is None:
        parser.print_help()
        return 0
    from cerbi.investigation.files import OperatorError
    from cerbi.preservation import PreservationError
    try:
        result, code = _execute(args)
    except (OperatorError, PreservationError, OSError) as error:
        if args.debug:
            raise
        if isinstance(error, OperatorError):
            category, code, message = error.category, error.code, str(error)
        elif isinstance(error, PreservationError):
            category, code, message = error.category, 6, str(error)
        else:
            category, code, message = "FilesystemFailure", 4, f"{type(error).__name__}: check access and incomplete output state"
        from cerbi.reporting.export import privacy
        print(json.dumps(privacy({"error": category, "message_detail": message, "exit_code": code}), sort_keys=True), file=sys.stderr)
        return code
    from cerbi.reporting.export import privacy
    print(json.dumps(privacy(result, detailed=True), ensure_ascii=False, sort_keys=True, indent=2, allow_nan=False))
    return code


def _execute(args) -> tuple[dict, int]:
    from cerbi.investigation import Investigation
    from cerbi.investigation.workspace import Workspace
    from cerbi.reporting import export_package
    from cerbi.validation import validation_to_dict, ValidationService
    command = args.command
    if command == "init":
        ws = Workspace.create(args.workspace, args.config)
        return {"investigation_id": ws.investigation_id, "configured": True}, 0
    if command == "demo":
        from cerbi.investigation.demo import demonstrate
        return demonstrate(args.example, args.workspace, args.output), 0
    investigation = Investigation(args.workspace, max_review_bytes=args.max_review_bytes)
    if command == "status":
        return investigation.status(), 0
    if command == "acquire":
        outcome = investigation.acquire(args.source)
        code = 6 if outcome["preservation_failures"] or outcome["not_attempted"] else (5 if outcome["acquisition_failures"] else 0)
        return outcome, code
    if command in ("evidence", "verify"):
        inventory = investigation.inventory(args.artifact)
        failed = inventory["discovery_issues"] or any(e["integrity"]["status"] != "verified" for e in inventory["evidence"])
        return inventory, 7 if failed else 0
    if command == "analyze":
        run = investigation.analyze(args.run, primary=args.primary, independent=args.independent, external=args.external, publications=args.publications)
    else:
        run = investigation.replay(args.run) if getattr(args, "run", None) else None
    if command in ("analyze", "replay"):
        result = {"run_id": run.run_id, "replay_fingerprint": run.fingerprint,
            "normalization": run.normalization, "validation_inventory": validation_to_dict(ValidationService().review(run.validation_context))}
        failed = any(a["failures"] for g in run.normalization.values() for a in g["artifacts"])
        insufficient = all(r.analysis.processing_status.value in ("insufficient_input", "failed") for r in run.validation_context.runs)
        return result, 8 if failed or insufficient else 0
    if command in ("validation", "swot"):
        if args.action == "prepare":
            return investigation.prepare(run, command, args.output, args.validation_revision), 0
        if command == "validation":
            return investigation.validation_submit(run, args.submission), 0
        return investigation.decision_submit(run, args.submission, args.validation_revision), 0
    return export_package(investigation, args.output, run, validation_revision=args.validation_revision, detailed=args.detailed), 0
