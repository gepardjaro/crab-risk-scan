"""One scan pipeline shared by the CLI, the CI runner and the workers."""
import argparse
import contextlib
import os
import re
import stat
import sys
import tempfile
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

from . import engines, reports
from .compose import inspect_compose, is_compose
from .evidence import LEVELS, token
from .image_archive import ArchiveError, Platform, open_archive
from .image_config import runtime_user
from .jinja import inspect_jinja
from .pinch import html, mojo, postgres
from .policy import exit_status
from .reporting import collect
from .rules import inspect_dockerfile, is_dockerfile, python_tls
from .sbom import SbomError, generate, generate_image

EXCLUDE = {".git", ".venv", "__pycache__", "node_modules"}
LIMIT = 1024 * 1024
IMPORT_PRODUCERS = ("bandit", "opengrep", "gitleaks", "checkov", "shellcheck", "psscriptanalyzer",
                    "trivy", "trivy-image", "osv", "sarif")
DIRECTORY_OUTPUTS = ("report.json", "report.sarif", "report.md", "report.html", "report.csv")
SBOM_OUTPUT = "sbom.cdx.json"
TEMPLATES = ("technical", "executive")
IMAGE_CANDIDATES = 64
_PLATFORM = re.compile(r"[a-z0-9][a-z0-9._-]{0,31}(?:/[a-z0-9][a-z0-9._-]{0,31}){1,2}")


@dataclass
class ScanOptions:
    directory: Path
    engines: str = "auto"
    imports: list[tuple[str, Path]] = field(default_factory=list)
    run_manifest: Path | None = None
    revision: str | None = None
    branch: str | None = None
    repository: str | None = None
    image: str | None = None
    inventory: Path | None = None
    sbom_formats: list[str] = field(default_factory=list)
    policy: Path | None = None
    exceptions: Path | None = None
    fail_on: str | None = None
    new_since: Path | None = None
    epss: Path | None = None
    kev: Path | None = None
    offline: bool = True
    cache_dir: Path | None = None
    engine_paths: dict[str, Path] = field(default_factory=dict)
    engine_timeout: int = 900
    mojo_grammar: Path | None = None
    image_archive: Path | None = None
    image_platform: str | None = None
    image_ref: str | None = None
    image_sboms: list[Path] = field(default_factory=list)


@dataclass
class ScanResult:
    report: dict
    sboms: dict[str, dict]
    exit_code: int
    image_sboms: dict[str, dict] = field(default_factory=dict)


def _scope(reason="not_applicable"):
    return {"status": "skipped", "targets": 0, "findings": 0, "reasons": [reason]}


def _record(scope, findings, reasons, targets=1):
    if scope["status"] == "skipped":
        scope["reasons"] = []
    scope["targets"] += targets
    scope["findings"] += findings
    if reasons:
        scope["reasons"] = sorted(set(scope["reasons"]).union(reasons))
    scope["status"] = "partial" if scope["reasons"] else "complete"


def scan(root, *, grammar=None):
    """Run the trusted built-in rules. Target files are read as text and never executed."""
    findings = []
    errors = []
    scanned = 0
    coverage = {"dockerfile": _scope(), "compose": _scope()}

    def check_mojo(source):
        return mojo(source, grammar)

    text_checks = {".html": html, ".htm": html, ".sql": postgres, ".mojo": check_mojo, ".🔥": check_mojo}

    text_checks.update(dict.fromkeys((".j2", ".jinja", ".jinja2"), inspect_jinja))

    def walk_error(exc):
        errors.append({"path": Path(exc.filename).relative_to(root).as_posix(), "reason": "walk_error"})
        for scope in coverage.values():
            _record(scope, 0, ["walk_error"], targets=0)

    if root.is_symlink() or not root.is_dir():
        errors.append({"path": ".", "reason": "expected_directory"})
        for scope in coverage.values():
            _record(scope, 0, ["expected_directory"], targets=0)
    else:
        for folder, dirs, files in os.walk(root, onerror=walk_error):
            dirs[:] = sorted(d for d in dirs if d not in EXCLUDE and not (Path(folder) / d).is_symlink())
            for name in sorted(files):
                path = Path(folder) / name
                scope = "dockerfile" if is_dockerfile(path) else "compose" if is_compose(path) else None
                if scope is None:
                    check = python_tls if path.suffix == ".py" else text_checks.get(path.suffix.lower())
                    if check is None:
                        continue
                rel = path.relative_to(root).as_posix()
                try:
                    if not stat.S_ISREG(path.lstat().st_mode):
                        continue
                    with path.open("rb") as stream:
                        raw = stream.read(LIMIT + 1)
                    if len(raw) > LIMIT:
                        errors.append({"path": rel, "reason": "size_limit"})
                        if scope:
                            _record(coverage[scope], 0, ["size_limit"])
                        continue
                    source = raw.decode("utf-8-sig")
                    if scope:
                        hits, reasons = (inspect_dockerfile(source) if scope == "dockerfile"
                                         else inspect_compose(source, path))
                        _record(coverage[scope], len(hits), reasons)
                        errors.extend({"path": rel, "reason": reason} for reason in reasons)
                    else:
                        hits = list(check(source))
                    for hit in hits:
                        findings.append(dict(path=rel, **{k: v for k, v in asdict(hit).items() if v is not None}))
                    scanned += 1
                except (SyntaxError, ValueError, RecursionError, OSError, ImportError, AttributeError) as exc:
                    errors.append({"path": rel, "reason": type(exc).__name__})
                    if scope:
                        _record(coverage[scope], 0, [type(exc).__name__])
    findings.sort(key=lambda f: (f["path"], f["line"], f["rule"]))
    coverage["image-config"] = _scope("no_image_archive")
    return {"files_scanned": scanned, "findings": findings, "container_coverage": coverage,
            "errors": sorted(errors, key=lambda e: (e["path"], e["reason"]))}


class _Import(argparse.Action):
    """Keep saved-report imports in command-line order across producers."""

    def __call__(self, parser, namespace, values, option_string=None):
        items = list(getattr(namespace, self.dest) or [])
        items.append((self.metavar_producer, values))
        setattr(namespace, self.dest, items)


def _import_action(producer):
    return type("Import_" + producer.replace("-", "_"), (_Import,), {"metavar_producer": producer})


def repository_url(value):
    parts = urlsplit(value)
    if (parts.scheme not in ("http", "https") or not parts.hostname or parts.username or parts.password
            or len(value) > 2048 or any(ord(c) < 33 for c in value)):
        raise argparse.ArgumentTypeError("expected an http(s) repository URL without credentials")
    return value


def engine_path(value):
    name, sep, location = value.partition("=")
    if not sep or name not in engines.TOOLS:
        raise argparse.ArgumentTypeError(f"expected NAME=PATH with NAME in {', '.join(engines.TOOLS)}")
    path = Path(location)
    if not path.is_absolute():
        raise argparse.ArgumentTypeError("engine paths must be absolute")
    return name, path


def positive_int(value):
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError("expected a positive integer")
    return number


def image_reference(value):
    try:
        token(value)
    except ValueError:
        raise argparse.ArgumentTypeError("invalid image reference") from None
    if value.startswith("-"):
        raise argparse.ArgumentTypeError("invalid image reference")
    return value


def image_platform(value):
    try:
        return str(Platform.parse(value))
    except ValueError:
        raise argparse.ArgumentTypeError("expected OS/ARCH or OS/ARCH/VARIANT, for example linux/arm64") from None


def identifier(value):
    try:
        return token(value)
    except ValueError:
        raise argparse.ArgumentTypeError("invalid identifier") from None


def add_output_arguments(parser):
    parser.add_argument("--output", type=Path, action="append", default=[], metavar="FILE",
                        help="write a report file; the format follows the file name (repeatable)")
    parser.add_argument("--output-dir", type=Path, metavar="DIR",
                        help="write report.json, .sarif, .md, .html and .csv (and sbom.cdx.json with --sbom)")
    parser.add_argument("--format", choices=reports.FORMATS,
                        help="stdout format when no output file is given (default json); also used for "
                             "output files whose name has no known extension")
    parser.add_argument("--template", metavar="technical|executive|PATH.docx",
                        help="DOCX template for docx outputs")


def add_scan_arguments(parser):
    """Register every `scan` flag. The runner and workers reuse this parser surface."""
    parser.add_argument("directory", type=Path, help="local repository snapshot")
    parser.add_argument("--engines", default="auto", metavar="auto|all|none|NAME[,NAME]",
                        help="engines to run (default auto: installed engines whose file types are present)")
    imports = parser.add_argument_group("saved reports")
    for producer in IMPORT_PRODUCERS:
        imports.add_argument("--" + producer, dest="imports", type=Path, action=_import_action(producer),
                             default=[], metavar="REPORT", help=f"import a saved {producer} report (repeatable)")
    imports.add_argument("--run-manifest", type=Path, metavar="FILE", help="versioned scanner inputs and status")
    parser.add_argument("--revision", type=identifier, help="snapshot identity for correlation")
    parser.add_argument("--branch", type=identifier, help="branch name")
    parser.add_argument("--repository", type=repository_url, help="repository URL (http/https)")
    parser.add_argument("--image", type=image_reference, metavar="REF",
                        help="run the trivy-image engine against an image reference")
    image = parser.add_argument_group("image archive")
    image.add_argument("--image-archive", type=Path, metavar="PATH",
                       help="analyze a local image export (docker save tar, OCI layout directory or OCI tar) "
                            "without a daemon, a registry or running the image")
    image.add_argument("--image-platform", type=image_platform, metavar="OS/ARCH[/VARIANT]",
                       help="select this platform of a multi-platform image archive")
    image.add_argument("--image-ref", type=image_reference, metavar="NAME|sha256:DIGEST",
                       help="select the image of the archive with this name or manifest digest")
    image.add_argument("--image-sbom", type=Path, action="append", default=[], metavar="FILE",
                       help="write the selected image's inventory generated by Syft (.cdx.json or .spdx.json; "
                            "repeatable)")
    inventory = parser.add_mutually_exclusive_group()
    inventory.add_argument("--inventory", type=Path, metavar="FILE", help="link an existing CycloneDX JSON SBOM")
    inventory.add_argument("--sbom", action="store_true", help="generate CycloneDX with Syft and link it")
    gate = parser.add_argument_group("policy")
    gate.add_argument("--policy", type=Path, metavar="FILE", help="policy v1 JSON file")
    gate.add_argument("--exceptions", type=Path, metavar="FILE", help="exceptions v2 JSON file")
    gate.add_argument("--fail-on", choices=LEVELS + ("none",), help="minimum severity that fails the policy")
    gate.add_argument("--new-since", type=Path, metavar="BASE_REPORT.json", help="mark new and fixed findings")
    gate.add_argument("--epss", type=Path, metavar="FILE", help="offline EPSS CSV (optionally .gz)")
    gate.add_argument("--kev", type=Path, metavar="FILE", help="offline CISA KEV JSON")
    run = parser.add_argument_group("engine execution")
    network = run.add_mutually_exclusive_group()
    network.add_argument("--offline", dest="offline", action="store_true", default=True,
                         help="run engines with offline flags and local databases (default)")
    network.add_argument("--online", dest="offline", action="store_false",
                         help="let engines update their databases during the scan")
    run.add_argument("--cache-dir", type=Path, metavar="DIR",
                     help="engine database cache (default: CRAB_CACHE_DIR or the user cache dir)")
    run.add_argument("--engine-path", type=engine_path, action="append", default=[], metavar="NAME=/abs/path",
                     help="trusted executable for an engine (repeatable)")
    run.add_argument("--engine-timeout", type=positive_int, default=900, metavar="SECONDS",
                     help="per-engine timeout (default 900)")
    run.add_argument("--mojo-grammar", type=Path, metavar="PATH",
                     help="absolute path to a trusted Mojo grammar library")
    add_output_arguments(parser)


def output_paths(args, sboms=()):
    """Output files requested by --output and --output-dir."""
    paths = list(getattr(args, "output", None) or [])
    folder = getattr(args, "output_dir", None)
    if folder:
        paths.extend(folder / name for name in DIRECTORY_OUTPUTS)
        if "cyclonedx-json" in sboms:
            paths.append(folder / SBOM_OUTPUT)
    return paths


def _sbom_formats(args):
    formats = set()
    if args.sbom:
        formats.add("cyclonedx-json")
    for path in args.output:
        try:
            kind = reports.format_for_path(path)
        except ValueError:
            continue
        if kind.startswith("sbom:"):
            formats.add(kind.removeprefix("sbom:"))
    if formats:
        # The CycloneDX document is always produced because it becomes the linked inventory.
        formats.add("cyclonedx-json")
    return sorted(formats)


def _destination(path):
    # Resolved, so that two spellings of one file (/var and /private/var, 8.3 names) still collide.
    return os.path.normcase(os.path.realpath(path))


def image_sbom_format(path):
    """The Syft format an --image-sbom file name asks for."""
    try:
        kind = reports.format_for_path(path)
    except ValueError:
        kind = ""
    if not kind.startswith("sbom:"):
        raise ValueError("--image-sbom expects a .cdx.json or .spdx.json file")
    return kind.removeprefix("sbom:")


def _image_options(args, reserved=()):
    """Validate the image archive flags. `reserved` lists files that other outputs of the run write."""
    if args.image_archive is None:
        if args.image_platform or args.image_ref or args.image_sbom:
            raise ValueError("--image-platform, --image-ref and --image-sbom require --image-archive")
        return
    taken = {_destination(path) for path in [*output_paths(args, ("cyclonedx-json",)), *reserved]}
    for path in args.image_sbom:
        image_sbom_format(path)
        if _destination(path) in taken:
            raise ValueError(f"--image-sbom {path} is already written by another output")
        taken.add(_destination(path))


def options_from_args(args, *, reserved=()):
    """Convert parsed scan arguments. Raises ValueError for inconsistent options."""
    directory = args.directory
    selection = engines.parse_selection(args.engines, image=args.image or args.image_archive)
    grammar = args.mojo_grammar
    if grammar and (not grammar.is_absolute() or not grammar.is_file()
                    or grammar.resolve().is_relative_to(directory.resolve())):
        raise ValueError("--mojo-grammar requires a trusted library outside the scanned directory")
    paths = dict(args.engine_path)
    if len(paths) != len(args.engine_path):
        raise ValueError("--engine-path lists an engine more than once")
    if args.cache_dir and args.cache_dir.resolve().is_relative_to(directory.resolve()):
        raise ValueError("--cache-dir must be outside the scanned directory")
    _image_options(args, reserved)
    return ScanOptions(
        directory=directory, engines=selection, imports=list(args.imports), run_manifest=args.run_manifest,
        revision=args.revision, branch=args.branch, repository=args.repository, image=args.image,
        image_archive=args.image_archive, image_platform=args.image_platform, image_ref=args.image_ref,
        image_sboms=list(args.image_sbom),
        inventory=args.inventory, sbom_formats=_sbom_formats(args), policy=args.policy,
        exceptions=args.exceptions, fail_on=args.fail_on, new_since=args.new_since, epss=args.epss,
        kev=args.kev, offline=args.offline, cache_dir=args.cache_dir, engine_paths=paths,
        engine_timeout=args.engine_timeout, mojo_grammar=grammar)


def _archive_summary(fmt, archive=None, candidates=()):
    """The report's `image_archive` object: identifiers only, never names, tags or annotations."""
    summary = {"format": fmt}
    if archive is not None:
        identity = archive.identity
        summary.update(image_digest=identity.image_digest, config_digest=identity.config_digest,
                       layers=len(identity.layers))
        if identity.manifest_digest:
            summary["manifest_digest"] = identity.manifest_digest
        if identity.index_digest:
            summary["index_digest"] = identity.index_digest
        if identity.platform and _PLATFORM.fullmatch(str(identity.platform)):
            summary["platform"] = str(identity.platform)
        candidates = archive.candidates
    if candidates:
        rows = []
        for item in candidates[:IMAGE_CANDIDATES]:
            row = {"digest": item.digest, "disposition": item.disposition}
            if item.platform and _PLATFORM.fullmatch(item.platform):
                row["platform"] = item.platform
            rows.append(row)
        summary.update(candidates=rows, candidates_total=len(candidates))
    return summary


def _open_image(options, local):
    """Identify the selected image of --image-archive and record its configured runtime user.
    Returns the open archive, or None when there is none or it cannot be identified."""
    if options.image_archive is None:
        return None
    coverage = local["container_coverage"]
    scope = coverage["image-config"]
    coverage.update({"image-packages": _scope("engine_not_selected"),
                     "image-secrets": _scope("image_secrets_unsupported"), "image-sbom": _scope("not_requested")})
    try:
        archive = open_archive(options.image_archive, platform=options.image_platform, ref=options.image_ref)
    except ArchiveError as exc:
        _record(scope, 0, [exc.reason])
        if "trivy-image" in engines.selected(options.engines):
            _record(coverage["image-packages"], 0, [exc.reason])
        if options.image_sboms:
            _record(coverage["image-sbom"], 0, [exc.reason])
        local["errors"].append({"producer": "crab", "reason": exc.reason})
        if exc.format:
            local["image_archive"] = _archive_summary(exc.format, candidates=exc.candidates)
        return None
    digest = archive.identity.image_digest
    scope["image_digest"] = digest
    try:
        root_user, reason = runtime_user(archive.config)
    except ArchiveError as exc:
        root_user, reason = False, exc.reason
    _record(scope, int(root_user), [reason] if reason else [])
    if reason:
        local["errors"].append({"producer": "crab", "reason": reason})
    elif root_user:
        local["findings"].append({
            "rule": "CRAB-IMG-001", "severity": "medium", "image_digest": digest, "path": None, "line": None,
            "message": "The Linux image configuration selects root. Configure a non-root runtime USER.",
        })
    local["image_archive"] = _archive_summary(archive.format, archive)
    return archive


def _image_sbom(options, local, archive, work, untrusted):
    """Syft over the verified copy of the selected image. Returns {format: document}."""
    scope = local["container_coverage"]["image-sbom"]
    formats = sorted({image_sbom_format(path) for path in options.image_sboms})
    try:
        documents = generate_image(
            lambda: archive.verified(work / "image", deadline=time.monotonic() + options.engine_timeout),
            options.engine_paths.get("syft"), formats, timeout=options.engine_timeout,
            version=archive.identity.image_digest, untrusted=untrusted)
    except (SbomError, ArchiveError) as exc:
        _record(scope, 0, [exc.reason])
        local["errors"].append({"producer": "syft" if isinstance(exc, SbomError) else "crab",
                                "reason": exc.reason})
        return {}
    _record(scope, 0, [])
    return documents


def _image_packages(report, ordinal):
    """Bind the image-packages scope to the final state of the archive's trivy-image input."""
    entry = report["imports"][ordinal - 1]
    scope = report["container_coverage"]["image-packages"]
    if entry["status"] == "skipped":
        scope.update(status="skipped", targets=0, findings=0, reasons=[entry.get("reason") or "not_applicable"])
        return
    reasons = [] if entry["status"] in ("complete", "imported") else [entry.get("reason") or "producer_failed"]
    findings = sum(ordinal in (finding.get("inputs") or ()) for finding in report["findings"])
    scope.update(status="partial" if reasons else "complete", targets=1, findings=findings, reasons=reasons)


def execute(options):
    """Run built-in checks, engines and imports for one snapshot and evaluate the policy."""
    root = options.directory
    local = scan(root, grammar=options.mojo_grammar)
    sboms, image_sboms = {}, {}
    inventory = options.inventory
    with contextlib.ExitStack() as stack:
        archive = _open_image(options, local)
        if archive is not None:
            stack.enter_context(archive)
        # An OCI layout directory is untrusted like the checkout: no engine executable or PATH entry from it.
        untrusted = (Path(options.image_archive),) if archive and archive.format == "oci-layout" else ()
        work = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="crab-run-")))
        inputs, ordinal = [], None
        if not local["errors"] or local["errors"][0]["reason"] != "expected_directory":
            inputs.extend(engines.run_engines(options, work, archive=archive, untrusted=untrusted))
            ordinal = next((n for n, (_, _, meta) in enumerate(inputs, 1) if "image_identity" in meta), None)
            if options.sbom_formats:
                try:
                    sboms = generate(root, options.engine_paths.get("syft"), options.sbom_formats,
                                     timeout=options.engine_timeout, revision=options.revision)
                    inventory = sboms["cyclonedx-json"]
                except SbomError as exc:
                    local["errors"].append({"reason": exc.reason, "producer": "syft"})
            if archive is not None and options.image_sboms:
                image_sboms = _image_sbom(options, local, archive, work, (Path(root), *untrusted))
        inputs.extend((producer, path, {"origin": "report"}) for producer, path in options.imports)
        report = collect(local, root=root, inputs=inputs, run_manifest=options.run_manifest,
                         revision=options.revision, branch=options.branch, repository=options.repository,
                         inventory=inventory, policy=options.policy, exceptions=options.exceptions,
                         fail_on=options.fail_on, new_since=options.new_since, epss=options.epss,
                         kev=options.kev)
    if ordinal is not None:
        _image_packages(report, ordinal)
    return ScanResult(report=report, sboms=sboms, exit_code=exit_status(report), image_sboms=image_sboms)


def _template(value):
    if value is None or value in TEMPLATES:
        return value
    path = Path(value)
    if path.suffix.lower() != ".docx" or not path.is_file():
        raise ValueError("--template expects technical, executive or an existing .docx file")
    return path


def write_report_outputs(report, args, sboms=None):
    """Write --output/--output-dir files, or the --format rendering to stdout. Returns written paths."""
    sboms = sboms or {}
    template = _template(getattr(args, "template", None))
    generated_at = datetime.now(timezone.utc).replace(microsecond=0).isoformat()
    paths = output_paths(args, sboms)
    explicit = getattr(args, "format", None)
    if not paths:
        sys.stdout.buffer.write(reports.render(report, explicit or "json", template=template,
                                               generated_at=generated_at))
        sys.stdout.buffer.flush()
        return []
    known, other = [], []
    for path in paths:
        try:
            reports.format_for_path(path)
            known.append(path)
        except ValueError:
            if explicit is None:
                raise
            other.append(path)
    for path in {path.parent for path in paths}:
        path.mkdir(parents=True, exist_ok=True)
    written = reports.write_outputs(report, known, sboms=sboms, template=template, generated_at=generated_at)
    for path in other:
        reports.atomic_write(path, reports.render(report, explicit, template=template, generated_at=generated_at))
        written.append(path)
    return written


def write_image_sboms(result, paths):
    """Write each --image-sbom file that Syft produced; a missing document is already a report error.
    Returns the written paths."""
    written = []
    for path in paths:
        if image_sbom_format(path) in result.image_sboms:
            path.parent.mkdir(parents=True, exist_ok=True)
            written += reports.write_outputs(result.report, [path], sboms=result.image_sboms)
    return written


def write_scan_outputs(result, args):
    """Honour --output, --output-dir, --format/stdout, --template and --image-sbom for a scan result."""
    written = write_report_outputs(result.report, args, result.sboms)
    return written + write_image_sboms(result, getattr(args, "image_sbom", None) or [])
