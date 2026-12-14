import argparse
import json
import sys
from pathlib import Path

from . import enginepolicy, engines, integrity, netpolicy, pipeline, profiles, rawreports, runner
from .analysis import cli as analysis_cli
from .evidence import INVALID, LEVELS, array, load_json, mapping, network_path, validate_saved_flow
from .policy import exit_status, reevaluate
from .reports import UnsafeOutputError, atomic_write
from .sbom import SBOM_FORMATS, SbomError, generate
from .triage import validate_image_inventories
from .server import cli as server_cli

REPORT_LIMIT = 64 * 1024 * 1024
STRICT_FAILURES = ("integrity_failed", "manifest_outdated", "manifest_invalid", "version_unknown")
# Statuses of an engine that a managed or strict engine policy refuses; version_mismatch only with a manifest.
POLICY_FAILURES = (enginepolicy.UNAPPROVED, enginepolicy.ESCAPES, enginepolicy.UNPROTECTED,
                   enginepolicy.NOT_APPROVED)


def fail(command, message):
    print(f"crab-risk-scan {command}: error: {message}", file=sys.stderr)
    return 2


def incomplete(command, report):
    """Bounded stderr summary of the report errors behind exit status 2; stdout stays unchanged."""
    errors = report.get("errors")
    if not isinstance(errors, list) or not errors:
        return
    print(f"crab-risk-scan {command}: incomplete: {len(errors)} error{'s' * (len(errors) != 1)}",
          file=sys.stderr)
    for line in runner.error_lines(errors):
        print(line, file=sys.stderr)


def run_rules(args):
    print(engines.RULE_PACK)
    return 0


def run_scan(args):
    try:
        options = pipeline.options_from_args(args)
    except ValueError as exc:
        return fail("scan", exc)
    try:
        result = pipeline.execute(options)
    except (engines.EngineError, OSError, ValueError) as exc:
        # Like `ci`, echo only a fixed message: a plain ValueError's or an engine policy or manifest refusal's.
        # Other errors may carry input or paths, so only their class name is shown.
        fixed = type(exc) is ValueError or isinstance(exc, (enginepolicy.PolicyError, integrity.IntegrityError))
        status = fail("scan", runner.plain(str(exc) if fixed else type(exc).__name__))
        if raw_error := getattr(exc, "raw_error", None):
            # --keep-raw also copies a failed scan's raw reports; report a refused copy as on success.
            fail("scan", f"cannot keep raw reports: {runner.plain(raw_error)}")
        return status
    try:
        pipeline.write_scan_outputs(result, args)
    except (OSError, ValueError) as exc:
        return fail("scan", f"cannot write outputs: {exc}")
    if credential := runner.credential_identity_line(result.report):
        print(f"crab-risk-scan scan: warning: {credential}", file=sys.stderr)
    if result.exit_code == 2:
        incomplete("scan", result.report)
    if result.raw_error:
        return fail("scan", f"cannot keep raw reports: {result.raw_error}")
    return result.exit_code


def check_shape(value, spec, definitions):
    """Check required fields and basic JSON types using the bundled schema, without server extras."""
    if "$ref" in spec:
        target = definitions
        for part in spec["$ref"].removeprefix("#/$defs/").split("/"):
            target = target[part]
        check_shape(value, target, definitions)
    types = spec.get("type")
    kind = {dict: "object", list: "array", str: "string", int: "integer", float: "number",
            bool: "boolean", type(None): "null"}[type(value)]
    if isinstance(types, str):
        types = [types]
    if types and kind not in types and not (kind == "integer" and "number" in types):
        raise ValueError("invalid report field type")
    if ("enum" in spec and value not in spec["enum"]) or ("const" in spec and value != spec["const"]):
        raise ValueError("invalid report field value")
    if isinstance(value, dict):
        if not value.keys() >= set(spec.get("required", ())):
            raise ValueError("missing required report field")
        for key, child in spec.get("properties", {}).items():
            if key in value:
                check_shape(value[key], child, definitions)
    elif isinstance(value, list) and "items" in spec:
        for item in value:
            check_shape(item, spec["items"], definitions)
    for choice in spec.get("anyOf", ()):
        try:
            check_shape(value, choice, definitions)
            break
        except ValueError:
            continue
    else:
        if "anyOf" in spec:
            raise ValueError("invalid report field")


def load_report(path):
    report = load_json(path, REPORT_LIMIT)
    if not isinstance(report, dict) or report.get("schema_version") != 3:
        raise ValueError("expected a schema 3 CRAB report")
    for finding in array(report["findings"]):
        if "data_flow" in mapping(finding):
            validate_saved_flow(finding["data_flow"])
    # Re-evaluation links findings to image inventory rows: refuse rows it could not read.
    validate_image_inventories(report)
    schema = json.loads((Path(__file__).parent / "schemas/report-v3.schema.json").read_text(encoding="utf-8"))
    check_shape(report, schema, schema["$defs"])
    return report


def run_report(args):
    try:
        report = load_report(args.report)
    except INVALID as exc:
        return fail("report", f"cannot read {args.report.name}: {exc}")
    try:
        pipeline.write_report_outputs(report, args)
    except (OSError, ValueError) as exc:
        return fail("report", f"cannot write outputs: {exc}")
    except INVALID:
        return fail("report", "invalid schema-3 report")
    return 0


def run_remediation(args):
    from .reports import remediation
    try:
        from .validation import report_validator
    except ModuleNotFoundError as exc:
        if exc.name != "jsonschema":
            raise
        return fail("remediation", "install the remediation extra: crab-risk-scan[remediation]")

    try:
        if network_path(str(args.report)) or any(network_path(path) for _, path in args.inventory):
            return fail("remediation", "expected local report and inventory files")
        report = load_report(args.report)
        if not report_validator().is_valid(report):
            return fail("remediation", "invalid schema-3 report")
        work = remediation.worklist(report, args.inventory, images=args.images)
        content = remediation.markdown(work) if args.format == "markdown" else json.dumps(work, indent=2) + "\n"
        data = content.encode("utf-8")
    except INVALID:
        return fail("remediation", "invalid or unreadable schema-3 report or manifest-scoped CycloneDX graph")
    try:
        if args.output is None:
            sys.stdout.buffer.write(data)
        else:
            atomic_write(args.output, data, preserve=(args.report, *(path for _, path in args.inventory)))
    except (OSError, ValueError) as exc:
        return fail("remediation", f"cannot write output: {exc}")
    return 0


def run_gate(args):
    try:
        report = load_report(args.report)
    except INVALID as exc:
        return fail("gate", f"cannot read {args.report.name}: {exc}")
    try:
        report = reevaluate(report, policy=args.policy, exceptions=args.exceptions, fail_on=args.fail_on,
                            new_since=args.new_since, epss=args.epss, kev=args.kev, profiles=args.profiles)
    except INVALID:
        return fail("gate", "invalid schema-3 report")
    print(json.dumps(report["policy"], indent=2))
    # stdout stays the policy JSON; one line per evaluated profile goes to stderr.
    for profile in report.get("profiles", ()):
        print(f"crab-risk-scan gate: {profiles.summary_line(profile)}", file=sys.stderr)
    status = exit_status(report)
    if status == 2:
        sys.stdout.flush()
        incomplete("gate", report)
    return status


def run_engines_list(args):
    try:
        paths = dict(args.engine_path)
        policy = enginepolicy.load(args.engine_policy)
        manifest = pipeline.load_engine_manifest(args.engine_manifest, conflicts=bool(paths), policy=policy)
        rows = engines.describe(paths, manifest=manifest, policy=policy)
    except (engines.EngineError, OSError, ValueError) as exc:
        return fail("engines", exc)
    # In strict mode a recorded engine that fails verification or its probe fails the listing, and so does
    # an engine that a managed or strict engine policy refuses.
    failures = set(STRICT_FAILURES if manifest is not None else ())
    if policy.restricts:
        failures.update(POLICY_FAILURES, (enginepolicy.MISMATCH,) if manifest is not None else ())
    failed = any(row["status"] in failures for row in rows)
    if args.json:
        print(json.dumps(rows, indent=2))
        return 2 if failed else 0
    width = max(len(row["name"]) for row in rows)
    for row in rows:
        print(f"{row['name']:<{width}}  pinned {row['pinned'] or '-':<8}  found {row['version'] or '-':<8}  "
              f"{row['status']:<16}  {row['path'] or '-'}")
    return 2 if failed else 0


def run_engines_install(args):
    try:
        policy = netpolicy.load(args.network_policy)
        results = engines.install(args.dest, args.engine or None, args.platform, policy=policy,
                                  manifest=args.manifest, pwsh=args.pwsh)
    except (engines.EngineError, OSError, netpolicy.PolicyError) as exc:
        return fail("engines install", exc)
    return 2 if any(status != "installed" for _, status, _ in results) else 0


def run_db_update(args):
    if args.directory is not None and args.cache_dir is not None and \
            args.cache_dir.resolve().is_relative_to(args.directory.resolve()):
        return fail("db update", "--cache-dir must be outside DIRECTORY")
    try:
        policy = netpolicy.load(args.network_policy)
        engine_policy = enginepolicy.load(args.engine_policy, target=args.directory)
        manifest = pipeline.load_engine_manifest(args.engine_manifest, args.directory,
                                                 conflicts=bool(args.engine_path), policy=engine_policy)
        results = engines.update_databases(args.cache_dir, args.directory, engine_paths=dict(args.engine_path),
                                           policy=policy, manifest=manifest, engine_policy=engine_policy,
                                           untrusted=rawreports.roots(None, runner.detect_platform().workspace))
    except (engines.EngineError, OSError, ValueError) as exc:
        return fail("db update", exc)
    return 2 if any(status != "updated" for _, status, _ in results) else 0


def run_sbom(args):
    fmt = args.format
    if fmt is None and args.output and args.output.name.lower().endswith(".spdx.json"):
        fmt = "spdx-json"
    fmt = fmt or "cyclonedx-json"
    try:
        policy = enginepolicy.load(args.engine_policy, target=args.directory)
        manifest = pipeline.load_engine_manifest(args.engine_manifest, args.directory, conflicts=bool(args.syft),
                                                 policy=policy)
    except ValueError as exc:
        return fail("sbom", exc)
    try:
        document = generate(args.directory, args.syft, [fmt], timeout=args.engine_timeout,
                            manifest=manifest, policy=policy)[fmt]
        data = (json.dumps(document, indent=2) + "\n").encode("utf-8")
        if args.output:
            atomic_write(args.output, data, untrusted=(args.directory,))
        else:
            sys.stdout.buffer.write(data)
    except SbomError as exc:
        return fail("sbom", f"SBOM generation failed: {exc}")
    except UnsafeOutputError as exc:
        return fail("sbom", f"cannot write {args.output.name}: {exc}")
    except OSError as exc:
        return fail("sbom", f"SBOM generation failed: {type(exc).__name__}")
    return 0


def add_policy_arguments(parser):
    parser.add_argument("--policy", type=Path, metavar="FILE", help="policy v1 JSON file")
    parser.add_argument("--exceptions", type=Path, metavar="FILE", help="exceptions v2 JSON file")
    parser.add_argument("--fail-on", choices=LEVELS + ("none",), help="minimum severity that fails the policy")
    parser.add_argument("--new-since", type=Path, metavar="BASE_REPORT.json", help="mark new and fixed findings")
    parser.add_argument("--epss", type=Path, metavar="FILE", help="offline EPSS CSV (optionally .gz)")
    parser.add_argument("--kev", type=Path, metavar="FILE", help="offline CISA KEV JSON")
    parser.add_argument("--profile", dest="profiles", type=pipeline.profile_id, action="append", default=[],
                        metavar="ID", help="evaluate an opt-in control profile (repeatable)")


def build_parser():
    parser = argparse.ArgumentParser(prog="crab-risk-scan", description="CRAB — Code Risk Analysis Bot")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="scan a repository snapshot with built-in rules, engines and imports")
    pipeline.add_scan_arguments(scan)
    scan.set_defaults(handler=run_scan)

    report = sub.add_parser("report", help="re-render a saved schema-3 report")
    report.add_argument("report", type=Path, metavar="REPORT.json")
    pipeline.add_output_arguments(report)
    report.set_defaults(handler=run_report)

    work = sub.add_parser("remediation", help="group saved dependency advisories by manifest and reported fix")
    work.add_argument("report", type=Path, metavar="REPORT.json")
    work.add_argument("--format", choices=("json", "markdown"), default="json")
    work.add_argument("--output", type=Path, help="write the worklist atomically instead of printing it")
    work.add_argument("--inventory", nargs=2, action="append", default=[], metavar=("MANIFEST", "BOM.json"),
                      help="add dependency paths from this manifest's local CycloneDX graph (repeatable)")
    work.add_argument("--images", action="store_true",
                      help="also group image package advisories by package release across images and platforms")
    work.set_defaults(handler=run_remediation)

    gate = sub.add_parser("gate", help="re-evaluate the policy of a saved report; prints the policy result")
    gate.add_argument("report", type=Path, metavar="REPORT.json")
    add_policy_arguments(gate)
    gate.set_defaults(handler=run_gate)

    # Without abbreviations: Python 3.11 matches the install options against these, and `--engine` would be
    # ambiguous between --engine-path and --engine-manifest.
    tools = sub.add_parser("engines", help="list engines, resolved paths, versions and pinned versions",
                           allow_abbrev=False)
    tools.add_argument("--json", action="store_true", help="print JSON")
    tools.add_argument("--engine-path", type=pipeline.engine_path, action="append", default=[],
                       metavar="NAME=/abs/path", help="trusted executable for an engine (repeatable)")
    tools.add_argument("--engine-manifest", type=Path, metavar="FILE",
                       help="verify the recorded engines against this manifest (default: CRAB_ENGINE_MANIFEST); "
                            "exit 2 when one fails")
    tools.add_argument("--engine-policy", type=Path, action="append", default=[], metavar="FILE",
                       help="engine discovery policy (repeatable; added to the system policy and CRAB_ENGINE_POLICY); "
                            "exit 2 when it refuses an engine that is found")
    tools.set_defaults(handler=run_engines_list)
    tool_commands = tools.add_subparsers(dest="engines_command")
    install = tool_commands.add_parser("install", help="download pinned engines with SHA-256 verification")
    install.add_argument("--dest", type=Path, required=True, metavar="DIR", help="installation folder")
    install.add_argument("--engine", action="append", choices=engines.TOOLS, metavar="NAME",
                         help=f"engine to install (repeatable; default all): {', '.join(engines.TOOLS)}")
    install.add_argument("--platform", choices=engines.PLATFORMS, help="target platform (default: this host)")
    install.add_argument("--manifest", type=Path, metavar="FILE",
                         help="record the installed files in this engine manifest for strict mode")
    install.add_argument("--pwsh", type=Path, metavar="PATH",
                         help="absolute path of the PowerShell executable to record with PSScriptAnalyzer")
    install.add_argument("--network-policy", type=Path, action="append", default=[], metavar="FILE",
                         help="network policy that restricts the downloads (repeatable)")
    install.set_defaults(handler=run_engines_install)

    db = sub.add_parser("db", help="manage offline vulnerability databases")
    db_commands = db.add_subparsers(dest="db_command", required=True)
    update = db_commands.add_parser("update", help="download the Trivy and OSV databases (networked)")
    update.add_argument("directory", type=Path, nargs="?", metavar="DIRECTORY",
                        help="download OSV databases only for the ecosystems found here")
    update.add_argument("--cache-dir", type=Path, metavar="DIR",
                        help="database cache (default: CRAB_CACHE_DIR or the user cache dir)")
    update.add_argument("--engine-path", type=pipeline.engine_path, action="append", default=[],
                        metavar="NAME=/abs/path", help="trusted executable for an engine (repeatable)")
    update.add_argument("--engine-manifest", type=Path, metavar="FILE",
                        help="run Trivy only from its verified installation (default: CRAB_ENGINE_MANIFEST)")
    update.add_argument("--engine-policy", type=Path, action="append", default=[], metavar="FILE",
                        help="engine discovery policy (repeatable; added to the system policy and "
                             "CRAB_ENGINE_POLICY)")
    update.add_argument("--network-policy", type=Path, action="append", default=[], metavar="FILE",
                        help="network policy that restricts the downloads (repeatable)")
    update.set_defaults(handler=run_db_update)

    inventory = sub.add_parser("sbom", help="catalog a local repository with Syft")
    inventory.add_argument("directory", type=Path)
    inventory.add_argument("--format", choices=SBOM_FORMATS,
                           help="cyclonedx-json (default) or spdx-json; inferred from a .spdx.json output")
    inventory.add_argument("--output", type=Path, help="write the SBOM atomically to a file")
    inventory.add_argument("--syft", type=Path, help="absolute path to a trusted Syft binary")
    inventory.add_argument("--engine-timeout", type=pipeline.positive_int, default=900, metavar="SECONDS")
    inventory.add_argument("--engine-manifest", type=Path, metavar="FILE",
                           help="run Syft only from its verified installation (default: CRAB_ENGINE_MANIFEST)")
    inventory.add_argument("--engine-policy", type=Path, action="append", default=[], metavar="FILE",
                           help="engine discovery policy (repeatable; added to the system policy and "
                                "CRAB_ENGINE_POLICY)")
    inventory.set_defaults(handler=run_sbom)

    sub.add_parser("rules", help="print the installed Opengrep rule-pack path").set_defaults(handler=run_rules)
    # Optional interfaces register their own subcommands. Their modules import only the
    # standard library at import time; server dependencies load inside the handlers.
    runner.add_cli(sub)
    server_cli.add_cli(sub)
    analysis_cli.add_cli(sub)
    return parser


# Commands that run engines: on SIGTERM or SIGINT, stop the running engine and remove temporary workspaces.
ENGINE_COMMANDS = {"scan", "sbom", "ci", "db", "engines"}


def main(argv=None):
    args = build_parser().parse_args(argv)
    if args.command in ENGINE_COMMANDS:
        with engines.stop_on_signals():
            return args.handler(args)
    return args.handler(args)


if __name__ == "__main__":
    raise SystemExit(main())
