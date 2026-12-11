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
WRITES = {"preview": "source excerpts", "run": "model text that may quote source"}
CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]")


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
    shown = {"provider": plan.provider}
    if plan.settings:
        shown["provider_settings"] = plan.settings
    return {**shown, "revision_check": plan.subject["revision_check"],
            "unknown_revision_accepted": plan.subject["unknown_revision_accepted"], "fields": list(prompt.FIELDS),
            "rule_reference_used": sum(1 for row in findings if row["rule_reference"]),
            "selection": plan.selection, "findings": findings,
            "over_limit": [ref["fingerprint"] for ref in plan.over_limit], "payload_sha256": plan.payload_sha256,
            "output": output}


def _missing_extra(command):
    """fail() with the install message when the analysis extra is absent, else None."""
    try:
        from ..validation import report_validator  # noqa: F401
    except ModuleNotFoundError as exc:
        if exc.name not in ("jsonschema", "referencing"):
            raise
        return fail(command, MISSING)
    return None


def _prepare(args, command, *, policy=None):
    """(plan, provider) for preview and run, or an exit status after a fixed error message.

    Both commands apply the same path, report, configuration, selection and revision checks, so `run`
    recomputes exactly the payload that `preview` showed.
    """
    from ..evidence import network_path
    from . import checkout, excerpts, plan as planning, providers

    if any(network_path(str(path)) for path in (args.report, args.source, args.provider_config, args.output)):
        return fail(command, "expected local report, source, provider configuration and output paths")
    source = args.source
    if source.is_symlink() or not source.is_dir():
        return fail(command, "expected a source directory")
    try:
        inside = args.output.resolve().is_relative_to(source.resolve())
    except (OSError, RuntimeError, ValueError):
        inside = True
    if inside:
        return fail(command, f"write the output outside --source; it contains {WRITES[command]}")
    report, error = _load(args.report)
    if error:
        return fail(command, error)
    try:
        provider = providers.load_config(args.provider_config, source, policy=policy, environ=os.environ)
    except providers.ProviderConfigError as exc:
        return fail(command, str(exc))
    try:
        selection = excerpts.select(report, args.finding, args.severity, args.include_suppressed, args.max_findings)
    except ValueError:
        return fail(command, "unknown finding: --finding names no finding of the report")
    try:
        subject = planning.bind(report, source, args.revision, args.accept_unknown_revision)
    except checkout.RevisionConflict:
        return fail(command, "conflicting revisions: the checkout HEAD and --revision differ")
    return planning.prepare(report, source, subject, provider, selection), provider


def _write(command, output, source, data):
    """Write `data` to a new 0600 file; None on success, else the exit status after a fixed message."""
    from ..reports import UnsafeOutputError
    from ..reports.files import exclusive_file
    try:
        with exclusive_file(output, untrusted=(source,)) as stream:
            stream.write(data)
    except FileExistsError:
        return fail(command, "output exists; choose a new file")
    except UnsafeOutputError:
        return fail(command, "unsafe output location; use a new file in an existing directory outside --source")
    except (OSError, ValueError):
        return fail(command, "cannot write output")
    return None


def _available(command, output, source):
    """None when `output` can be created as a new file, else the exit status. Run checks this before sending
    anything, so a provider is never paid for an answer that cannot be written."""
    from ..reports import UnsafeOutputError
    from ..reports.files import checked_parent, normalize
    try:
        target = normalize(output)
        with checked_parent(target, untrusted=(source,), create=False) as parent:
            exists = parent.lstat(target.name) is not None
    except UnsafeOutputError:
        return fail(command, "unsafe output location; use a new file in an existing directory outside --source")
    except (OSError, ValueError):
        return fail(command, "cannot write output")
    return fail(command, "output exists; choose a new file") if exists else None


def run_preview(args):
    if (status := _missing_extra("preview")) is not None:
        return status
    prepared = _prepare(args, "preview")
    if isinstance(prepared, int):
        return prepared
    result, provider = prepared
    data = (json.dumps(result.payload(), indent=2, ensure_ascii=False) + "\n").encode("utf-8", "replace")
    if (status := _write("preview", args.output, args.source, data)) is not None:
        return status
    print(json.dumps(summary(result, str(args.output)), indent=2))
    _provider_lines("preview", provider.notes())
    sent = len(result.submitted)
    print(f"crab-risk-scan analysis preview: {sent} finding{'s' * (sent != 1)} to submit, "
          f"{len(result.results)} not submitted; nothing was sent", file=sys.stderr)
    return 0


def _provider_lines(command, lines):
    """Print a provider's fixed notes or advice to stderr: one line each, without control characters."""
    for line in lines or ():
        if isinstance(line, str) and line.strip():
            print(f"crab-risk-scan analysis {command}: provider: {CONTROL.sub(' ', line.strip())[:400]}",
                  file=sys.stderr)


def run_run(args):
    """Send the consented payload, write the analysis-v1 document and exit 0, or 2 when any result failed.

    The plan is recomputed from the same inputs as the preview, and nothing is sent unless --consent is
    its payload_sha256. The report, exceptions and policy result are never touched.
    """
    if (status := _missing_extra("run")) is not None:
        return status
    from .. import netpolicy
    try:
        policy = netpolicy.load(args.network_policy)
    except netpolicy.PolicyError as exc:
        return fail("run", str(exc))
    prepared = _prepare(args, "run", policy=policy)
    if isinstance(prepared, int):
        return prepared
    result, provider = prepared
    from . import run
    try:
        run.check_policy(provider, policy)
    except run.RemoteRefused as exc:
        return fail("run", str(exc))
    try:
        run.check_consent(result, provider, args.consent)
    except run.ConsentError:
        return fail("run", "--consent does not match the payload digest; run analysis preview again and review it")
    if (status := _available("run", args.output, args.source)) is not None:
        return status
    _provider_lines("run", provider.notes())
    calls = []
    document = run.execute(result, provider, args.consent, timeout=args.timeout, sent=calls)
    from ..validation import analysis_validator
    if not analysis_validator().is_valid(document):
        return fail("run", "internal error: the analysis document does not match analysis-v1; nothing was written")
    data = (json.dumps(document, indent=2, ensure_ascii=False) + "\n").encode("utf-8", "replace")
    if (status := _write("run", args.output, args.source, data)) is not None:
        return status
    totals = run.counts(document)
    print(json.dumps({"provider": document["provider"], "payload_sha256": document["payload_sha256"],
                      "counts": totals, "results": [
                          {"fingerprint": row["finding"]["fingerprint"], "rule": row["finding"]["rule"],
                           "status": row["status"], "verdict": row["verdict"], "reason": row.get("reason")}
                          for row in document["results"]],
                      "output": str(args.output)}, indent=2))
    failed = [row["reason"] for row in document["results"] if row["status"] == "failed"]
    _provider_lines("run", [provider.advice(reason.removeprefix("provider_"))
                            for reason in dict.fromkeys(failed) if reason.startswith("provider_")])
    sent = len(calls)
    print(f"crab-risk-scan analysis run: {sent} finding{'s' * (sent != 1)} sent, {totals['failed']} failed, "
          f"{totals['not_submitted']} not submitted; model-assessed verdicts are advisory", file=sys.stderr)
    return 2 if totals["failed"] else 0


def run_show(args):
    """Print or write the report's findings with the analysis overlaid; the report and policy are not re-run.

    Exit 0 when the view was produced, 2 when an input was refused or the output could not be written.
    """
    if (status := _missing_extra("show")) is not None:
        return status
    from ..evidence import INVALID, load_json, network_path
    if any(network_path(str(path)) for path in (args.report, args.analysis, args.output) if path is not None):
        return fail("show", "expected local report, analysis and output paths")
    report, error = _load(args.report)
    if error:
        return fail("show", error)
    from ..validation import analysis_validator
    try:
        analysis = load_json(args.analysis, REPORT_LIMIT)
    except INVALID:
        return fail("show", "invalid or unreadable analysis-v1 document")
    if not analysis_validator().is_valid(analysis):
        return fail("show", "invalid analysis-v1 document")
    from . import render
    try:
        document = render.view(report, analysis, args.hide_model_false_positives)
    except render.BindingError as exc:
        return fail("show", str(exc))
    content = render.markdown(document) if args.format == "markdown" else json.dumps(document, indent=2) + "\n"
    data = content.encode("utf-8", "replace")
    if args.output is None:
        stream = getattr(sys.stdout, "buffer", None)
        if stream is None:  # a redirected text stream
            sys.stdout.write(data.decode("utf-8"))
        else:
            stream.write(data)
        sys.stdout.flush()
        return 0
    from ..reports import UnsafeOutputError
    from ..reports.files import atomic_write
    try:
        atomic_write(args.output, data, preserve=(args.report, args.analysis))
    except UnsafeOutputError:
        return fail("show", "unsafe output location; choose a regular file that is not the report or the analysis")
    except (OSError, ValueError):
        return fail("show", "cannot write output")
    return 0


def timeout(value):
    try:
        seconds = float(value)
    except ValueError:
        seconds = 0.0
    if not 1 <= seconds <= 600:
        raise argparse.ArgumentTypeError("expected seconds from 1 to 600")
    return seconds


def digest(value):
    if not re.fullmatch(r"[0-9a-f]{64}", value):
        raise argparse.ArgumentTypeError("expected the 64-character lowercase hex payload_sha256 of analysis preview")
    return value


def _selection(parser):
    """Arguments `preview` and `run` share, so both compute the same payload."""
    parser.add_argument("report", type=Path, metavar="REPORT.json")
    parser.add_argument("--source", type=Path, required=True, metavar="DIR",
                        help="checkout of the scanned revision (read-only; never imported or executed)")
    parser.add_argument("--revision", type=revision, metavar="REV",
                        help="assert the checkout's revision when it has no readable .git/HEAD")
    parser.add_argument("--accept-unknown-revision", action="store_true",
                        help="submit fingerprint-verified findings although the revision cannot be compared")
    parser.add_argument("--provider-config", type=Path, required=True, metavar="FILE",
                        help="provider JSON configuration, outside the checkout")
    parser.add_argument("--finding", type=fingerprint, action="append", default=[], metavar="FINGERPRINT",
                        help="analyse only this finding (repeatable)")
    parser.add_argument("--severity", type=severities, metavar="LIST",
                        help="analyse only these comma-separated severities")
    parser.add_argument("--include-suppressed", action="store_true", help="also analyse suppressed findings")
    parser.add_argument("--max-findings", type=max_findings, default=25, metavar="N",
                        help="submit at most N findings that pass the revision, source and payload checks "
                             "(default 25); further ones stay unreviewed")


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
    _selection(preview)
    preview.add_argument("--output", type=Path, required=True, metavar="PREVIEW.json",
                         help="new file for the payload (mode 0600); it contains redacted source")
    preview.set_defaults(handler=run_preview)
    run = commands.add_parser(
        "run", help="send the consented payload to the provider and write an analysis-v1 document",
        description="Recompute the preview payload and send it, one finding per request, only when --consent "
                    "equals its payload_sha256. Writes advisory model-assessed verdicts to a new private file; "
                    "the report, exceptions and policy result are never changed. Exit status: 0 when no result "
                    "failed, 2 otherwise.")
    _selection(run)
    run.add_argument("--consent", type=digest, required=True, metavar="SHA256",
                     help="payload_sha256 printed by analysis preview for the same inputs")
    run.add_argument("--output", type=Path, required=True, metavar="ANALYSIS.json",
                     help="new file for the analysis-v1 document (mode 0600); model text may quote source")
    run.add_argument("--network-policy", type=Path, action="append", default=[], metavar="FILE",
                     help="network policy that restricts provider connections (repeatable); the system policy "
                          "and CRAB_NETWORK_POLICY also apply")
    run.add_argument("--timeout", type=timeout, default=120.0, metavar="SECONDS",
                     help="per-request provider timeout, 1 to 600 seconds (default 120)")
    run.set_defaults(handler=run_run)
    show = commands.add_parser(
        "show", help="list the report's findings with model-assessed verdicts; optionally hide false positives",
        description="Check that the analysis belongs to the report and overlay its advisory verdicts on the "
                    "report's findings, in report order. Severity, suppression, exceptions and the policy result "
                    "are shown as recorded and never re-evaluated. Exit status: 0 success, 2 failure.")
    show.add_argument("report", type=Path, metavar="REPORT.json")
    show.add_argument("analysis", type=Path, metavar="ANALYSIS.json")
    show.add_argument("--hide-model-false-positives", action="store_true",
                      help="leave out findings the model assessed as false positive; omit the flag for the full view")
    show.add_argument("--format", choices=("json", "markdown"), default="json")
    show.add_argument("--output", type=Path, metavar="FILE",
                      help="write the view atomically instead of printing it; it contains model text")
    show.set_defaults(handler=run_show)
    _chatgpt(commands)


def run_chatgpt(args):
    """`analysis chatgpt ...`: the handlers live in the chatgpt package, imported only when such a command runs."""
    from .chatgpt import commands
    return commands.run(args)


def sign_in_timeout(value):
    try:
        seconds = int(value)
    except ValueError:
        seconds = 0
    if not 10 <= seconds <= 3600:
        raise argparse.ArgumentTypeError("expected 10 to 3600 seconds")
    return seconds


def _chatgpt(commands):
    """`analysis chatgpt sign-in|sign-out|status`: the accounts behind the `chatgpt` provider (#66)."""
    chatgpt = commands.add_parser(
        "chatgpt", help="Sign in with ChatGPT to use a ChatGPT plan with the chatgpt analysis provider",
        description="Manage the ChatGPT accounts that the chatgpt analysis provider uses. Eligible ChatGPT plans "
                    "pay for those requests instead of metered API billing.")
    verbs = chatgpt.add_subparsers(dest="chatgpt_command", required=True, metavar="{sign-in,sign-out,status}")
    sign_in = verbs.add_parser(
        "sign-in", help="sign in with ChatGPT in the system browser",
        description="Open the system browser to sign in with ChatGPT and allow CRAB to use your ChatGPT plan. The "
                    "first sign-in registers CRAB for your account; later sign-ins renew the saved account.")
    which = sign_in.add_mutually_exclusive_group()
    which.add_argument("--add-account", action="store_true",
                       help="register another ChatGPT account or workspace instead of renewing the active one")
    which.add_argument("--account", metavar="ACCOUNT",
                       help="sign in again to this saved account (an e-mail or label shown by `status`)")
    sign_in.add_argument("--reconsent", action="store_true",
                         help="ask for consent again, for example to enable ChatGPT plan usage after declining it")
    sign_in.add_argument("--timeout", type=sign_in_timeout, default=300, metavar="SECONDS",
                         help="how long to wait for the browser sign-in (default 300)")
    sign_out = verbs.add_parser(
        "sign-out", help="revoke the saved session and remove its tokens",
        description="Revoke the renewable session with OpenAI and remove the tokens from this computer. The "
                    "registration and this computer's host id are kept for a later sign-in.")
    sign_out.add_argument("--account", metavar="ACCOUNT", help="sign out of this saved account (default: active)")
    status = verbs.add_parser("status", help="show the saved ChatGPT accounts",
                              description="Show the saved ChatGPT accounts, the active one, whether ChatGPT plan "
                                          "usage is enabled and when the access token expires.")
    status.add_argument("--models", action="store_true",
                        help="also list the models available to the active account (contacts OpenAI)")
    for verb in (sign_in, sign_out, status):
        verb.add_argument("--network-policy", type=Path, action="append", default=[], metavar="FILE",
                          help="network policy that restricts the connections to OpenAI (repeatable)")
        verb.set_defaults(handler=run_chatgpt)
