"""`analysis` subcommands. Only the standard library loads at import time.

Report Analysis modules and jsonschema (the `analysis` extra) load inside the handlers, so a scan
never imports them. Diagnostics are fixed text and counts; source text, report text and model text
are never printed.
"""
import argparse
import json
import os
import re
import sys
from pathlib import Path

REPORT_LIMIT = 64 * 1024 * 1024
MISSING = "install the analysis extra: crab-risk-scan[analysis]"


def fail(command, message):
    print(f"crab-risk-scan analysis {command}: error: {message}", file=sys.stderr)
    return 2


def revision(value):
    from ..pipeline import identifier
    return identifier(value)


def fingerprint(value):
    if not re.fullmatch(r"[0-9a-f]{64}", value):
        raise argparse.ArgumentTypeError("expected a 64-character lowercase hex fingerprint")
    return value


def severities(value):
    from ..evidence import LEVELS
    levels = [level.strip() for level in value.split(",")]
    if not all(level in LEVELS for level in levels):
        raise argparse.ArgumentTypeError(f"expected a comma-separated list of: {', '.join(LEVELS)}")
    return levels


def max_findings(value):
    try:
        count = int(value)
    except ValueError:
        count = 0
    if not 1 <= count <= 1000:
        raise argparse.ArgumentTypeError("expected an integer from 1 to 1000")
    return count


def _load(path):
    """The validated schema-3 report, or a fixed error message."""
    from ..evidence import INVALID, load_json, validate_saved_flow
    from ..validation import report_validator
    try:
        report = load_json(path, REPORT_LIMIT)
    except INVALID:
        return None, "invalid or unreadable schema-3 report"
    if not report_validator().is_valid(report):
        return None, "invalid schema-3 report"
    try:
        for hit in report["findings"]:
            if "data_flow" in hit:
                validate_saved_flow(hit["data_flow"])
    except INVALID:
        return None, "invalid schema-3 report"
    return report, None


def _excerpt_label(row):
    return (f"{row['path']}:{row['start_line']}-{row['end_line']} {row['role']} {row['integrity']} "
            f"redactions={len(row['redactions'])}")


def summary(plan, output):
    """Locations, states and the digest; never excerpt or report text."""
    findings = []
    for item in plan.items:
        ref = item["finding"]
        row = {"fingerprint": ref["fingerprint"], "producer": ref["producer"], "rule": ref["rule"]}
        if "result" in item:
            result = item["result"]
            row.update(status="not_submitted", verdict=result["verdict"], reason=result["reason"],
                       source_check=result["evidence"]["source_check"], rule_reference=False, excerpts=[])
        else:
            row.update(status="to_submit", verdict=None, reason=None, source_check=item["evidence"]["source_check"],
                       rule_reference=item["request"]["rule_reference"] is not None,
                       excerpts=[_excerpt_label(excerpt) for excerpt in item["evidence"]["excerpts"]])
        findings.append(row)
    from . import prompt
    return {"provider": plan.provider, "revision_check": plan.subject["revision_check"],
            "unknown_revision_accepted": plan.subject["unknown_revision_accepted"], "fields": list(prompt.FIELDS),
            "rule_reference_used": sum(1 for row in findings if row["rule_reference"]),
            "selection": plan.selection, "findings": findings,
            "over_limit": [ref["fingerprint"] for ref in plan.over_limit], "payload_sha256": plan.payload_sha256,
            "output": output}


def run_preview(args):
    try:
        from ..validation import report_validator  # noqa: F401
    except ModuleNotFoundError as exc:
        if exc.name not in ("jsonschema", "referencing"):
            raise
        return fail("preview", MISSING)
    from ..evidence import network_path
    from ..reports import UnsafeOutputError
    from ..reports.files import exclusive_file
    from . import checkout, excerpts, plan as planning, providers

    if any(network_path(str(path)) for path in (args.report, args.source, args.provider_config, args.output)):
        return fail("preview", "expected local report, source, provider configuration and output paths")
    source = args.source
    if source.is_symlink() or not source.is_dir():
        return fail("preview", "expected a source directory")
    try:
        inside = args.output.resolve().is_relative_to(source.resolve())
    except (OSError, RuntimeError, ValueError):
        inside = True
    if inside:
        return fail("preview", "write the output outside --source; it contains source excerpts")
    report, error = _load(args.report)
    if error:
        return fail("preview", error)
    try:
        provider = providers.load_config(args.provider_config, source, environ=os.environ)
    except providers.ProviderConfigError as exc:
        return fail("preview", str(exc))
    try:
        selection = excerpts.select(report, args.finding, args.severity, args.include_suppressed, args.max_findings)
    except ValueError:
        return fail("preview", "unknown finding: --finding names no finding of the report")
    try:
        subject = planning.bind(report, source, args.revision, args.accept_unknown_revision)
    except checkout.RevisionConflict:
        return fail("preview", "conflicting revisions: the checkout HEAD and --revision differ")
    result = planning.prepare(report, source, subject, provider, selection)
    data = (json.dumps(result.payload(), indent=2, ensure_ascii=False) + "\n").encode("utf-8", "replace")
    try:
        with exclusive_file(args.output, untrusted=(source,)) as stream:
            stream.write(data)
    except FileExistsError:
        return fail("preview", "output exists; choose a new file")
    except UnsafeOutputError:
        return fail("preview", "unsafe output location; use a new file in an existing directory outside --source")
    except (OSError, ValueError):
        return fail("preview", "cannot write output")
    print(json.dumps(summary(result, str(args.output)), indent=2))
    sent = len(result.submitted)
    print(f"crab-risk-scan analysis preview: {sent} finding{'s' * (sent != 1)} to submit, "
          f"{len(result.results)} not submitted; nothing was sent", file=sys.stderr)
    return 0


def add_cli(subparsers):
    """Register the `analysis` subcommand on the top-level parser."""
    analysis = subparsers.add_parser(
        "analysis", help="optional post-scan Report Analysis of saved findings (needs the analysis extra)",
        description="Prepare advisory model review of saved findings. A scan never runs or contacts a model. "
                    "Exit status: 0 success, 2 failure.")
    commands = analysis.add_subparsers(dest="analysis_command", required=True)
    preview = commands.add_parser(
        "preview", help="write the exact redacted payload a provider would receive, and print its digest",
        description="Check the report revision and each flagged span against the checkout, then write every "
                    "request a provider would receive to a new private file. Nothing is sent.")
    preview.add_argument("report", type=Path, metavar="REPORT.json")
    preview.add_argument("--source", type=Path, required=True, metavar="DIR",
                         help="checkout of the scanned revision (read-only; never imported or executed)")
    preview.add_argument("--revision", type=revision, metavar="REV",
                         help="assert the checkout's revision when it has no readable .git/HEAD")
    preview.add_argument("--accept-unknown-revision", action="store_true",
                         help="submit fingerprint-verified findings although the revision cannot be compared")
    preview.add_argument("--provider-config", type=Path, required=True, metavar="FILE",
                         help="provider JSON configuration, outside the checkout")
    preview.add_argument("--finding", type=fingerprint, action="append", default=[], metavar="FINGERPRINT",
                         help="analyse only this finding (repeatable)")
    preview.add_argument("--severity", type=severities, metavar="LIST",
                         help="analyse only these comma-separated severities")
    preview.add_argument("--include-suppressed", action="store_true", help="also analyse suppressed findings")
    preview.add_argument("--max-findings", type=max_findings, default=25, metavar="N",
                         help="submit at most N findings that pass the revision, source and payload checks "
                              "(default 25); further ones stay unreviewed")
    preview.add_argument("--output", type=Path, required=True, metavar="PREVIEW.json",
                         help="new file for the payload (mode 0600); it contains redacted source")
    preview.set_defaults(handler=run_preview)
