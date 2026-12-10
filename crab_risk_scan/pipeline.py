"""One scan pipeline shared by the CLI, the CI runner and the workers."""
import argparse
import importlib.util
import os
import stat
import sys
from contextlib import closing
from dataclasses import asdict, dataclass, field, replace
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

from . import (engines, integrity, netpolicy, ownership, rawreports, reachability, rendered_compose, reports,
               runtime_bench)
from .compose import (DEFAULT_ADMIN_PORTS, ComposeSettings, inspect_compose, is_compose, parse_admin_ports,
                      parse_hardening)
from .evidence import INVALID, LEVELS, flow_path, network_path, token
from .image_config import ImageArchiveError, iter_platforms, prepare_image
from . import image_comparison, image_lifecycle, image_reference_policy, image_secrets
from .image_provenance import DIGEST as IMAGE_DIGEST, base_evidence
from .image_targets import Inventory, parse_platform
from .jinja import inspect_jinja
from .pinch import html, mojo, postgres
from .policy import exit_status
from .reporting import collect
from .reports.remediation_graph import load_graph
from .rules import inspect_dockerfile, is_dockerfile, python_tls
from .sbom import SbomError, generate

EXCLUDE = {".git", ".venv", "__pycache__", "node_modules"}
LIMIT = 1024 * 1024
IMPORT_PRODUCERS = ("bandit", "opengrep", "gitleaks", "checkov", "shellcheck", "psscriptanalyzer",
                    "trivy", "trivy-image", "osv", "sarif")
DIRECTORY_OUTPUTS = ("report.json", "report.sarif", "report.md", "report.html", "report.csv")
SBOM_OUTPUT = "sbom.cdx.json"
TEMPLATES = ("technical", "executive")
# Built-in checks that need an optional parser: family -> (modules, suffixes).
PARSERS = {"sql": (("sqlfluff",), (".sql",)), "mojo": (("tree_sitter",), (".mojo", ".🔥")),
           "jinja": (("jinja2",), (".j2", ".jinja", ".jinja2"))}
FAMILIES = {suffix: family for family, (_, suffixes) in PARSERS.items() for suffix in suffixes}
# Fixed messages raised by CRAB's own parser checks -> detail token. Looked up by exact type, never copied.
PARSER_ERRORS = {(ImportError, "Mojo grammar required"): "mojo_grammar_required",
                 (ValueError, "Mojo syntax unsupported"): "mojo_syntax_unsupported",
                 (ValueError, "invalid template input"): "invalid_template_input",
                 (ValueError, "unsupported template syntax"): "unsupported_template_syntax"}
OPTIONAL_MODULES = frozenset(m for modules, _ in PARSERS.values() for m in modules)
# The `compose` extra; without it Compose files are skipped like a missing parser family.
COMPOSE_PARSER = ("yaml",)
MAX_DEPENDENCY_GRAPHS = 32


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
    image_archive: Path | list[Path] | None = None
    image_select: str | None = None
    # Platforms of each archive's image index to scan: ["all"] or os/arch[/variant] values. Empty: one image.
    image_platforms: list[str] = field(default_factory=list)
    base_image: Path | None = None
    base_image_digest: str | None = None
    discover_images: bool = False
    image_sbom: bool = False
    network_policy: netpolicy.NetworkPolicy | None = None
    compose: ComposeSettings = field(default_factory=ComposeSettings)
    compose_rendered: Path | None = None
    compose_metadata: dict | None = None
    engine_manifest: integrity.Manifest | None = None
    ownership: "ownership.Settings | None" = None  # quoted: the field name shadows the module in the class body
    keep_raw: Path | None = None
    runtime_bench: tuple | None = None
    image_reference_policy: Path | None = None
    image_lifecycle: Path | None = None
    image_secrets: bool = False
    # Manifest -> (DependencyGraph, sha256 of the BOM bytes), loaded and validated before the scan.
    dependency_graphs: dict[str, tuple] = field(default_factory=dict)
    # Advisory-to-symbol metadata for Python reachability evidence, loaded and validated before the scan.
    advisory_symbols: "reachability.Metadata | None" = None


@dataclass
class ScanResult:
    report: dict
    sboms: dict[str, dict]
    exit_code: int
    raw_error: str | None = None
    raw_folder: Path | None = None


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


def parser_error(exc):
    """`<class>` or `<class>.<detail>` for a local parser failure; no text taken from the exception."""
    base = type(exc).__name__
    message = exc.args[0] if len(exc.args) == 1 and type(exc.args[0]) is str else None
    detail = PARSER_ERRORS.get((type(exc), message))
    if detail is None and isinstance(exc, ImportError) and type(exc.name) is str:
        detail = "missing_optional_parser" if exc.name.partition(".")[0] in OPTIONAL_MODULES else None
    if detail is None and isinstance(exc, SyntaxError) and type(exc.lineno) is int and exc.lineno > 0:
        detail = f"line-{exc.lineno}"
    return f"{base}.{detail}" if detail else base


def _not_installed(modules):
    return any(importlib.util.find_spec(module) is None for module in modules)


def missing_parser(family, grammar=None):
    """Why an optional parser family cannot run here, or None. Probes without importing."""
    modules, _ = PARSERS[family]
    if _not_installed(modules):
        return "parser_not_installed"
    if family == "mojo" and grammar is None:
        return "grammar_not_configured"
    return None


def scan(root, *, grammar=None, strict=False, compose=None, images=None, discover_images=False):
    """Run the trusted built-in rules. Target files are read as text and never executed.

    A missing optional parser skips its files and is recorded in `parser_coverage` (or, for
    Compose, in `container_coverage`). With `strict` (`--engines all`) it is also one error per
    parser family, which fails the scan."""
    findings = []
    errors = []
    scanned = 0
    compose = compose or ComposeSettings()
    coverage = {"dockerfile": _scope(), "compose": _scope()}
    parsers = {family: _scope() for family in PARSERS}
    missing = {family: missing_parser(family, grammar) for family in PARSERS}
    skipped = dict.fromkeys(PARSERS, 0)
    compose_missing = "parser_not_installed" if _not_installed(COMPOSE_PARSER) else None
    compose_skipped = 0

    def check_mojo(source):
        return mojo(source, grammar)

    text_checks = {".html": html, ".htm": html, ".sql": postgres, ".mojo": check_mojo, ".🔥": check_mojo}

    text_checks.update(dict.fromkeys((".j2", ".jinja", ".jinja2"), inspect_jinja))

    def walk_error(exc):
        errors.append({"path": Path(exc.filename).relative_to(root).as_posix(), "reason": "walk_error"})
        for scope in (*coverage.values(), *parsers.values()):
            _record(scope, 0, ["walk_error"], targets=0)

    if root.is_symlink() or not root.is_dir():
        errors.append({"path": ".", "reason": "expected_directory"})
        for scope in (*coverage.values(), *parsers.values()):
            _record(scope, 0, ["expected_directory"], targets=0)
    else:
        for folder, dirs, files in os.walk(root, onerror=walk_error):
            dirs[:] = sorted(d for d in dirs if d not in EXCLUDE and not (Path(folder) / d).is_symlink())
            for name in sorted(files):
                path = Path(folder) / name
                scope = "dockerfile" if is_dockerfile(path) else "compose" if is_compose(path) else None
                family = None
                if scope is None:
                    check = python_tls if path.suffix == ".py" else text_checks.get(path.suffix.lower())
                    if check is None:
                        continue
                    family = FAMILIES.get(path.suffix.lower())
                rel = path.relative_to(root).as_posix()
                try:
                    if not stat.S_ISREG(path.lstat().st_mode):
                        continue
                    if family and missing[family]:
                        skipped[family] += 1
                        continue
                    if scope == "compose" and compose_missing:
                        compose_skipped += 1
                        continue
                    with path.open("rb") as stream:
                        raw = stream.read(LIMIT + 1)
                    if len(raw) > LIMIT:
                        errors.append({"path": rel, "reason": "size_limit"})
                        if scope:
                            _record(coverage[scope], 0, ["size_limit"])
                        if family:
                            _record(parsers[family], 0, ["size_limit"])
                        continue
                    source = raw.decode("utf-8-sig")
                    if scope:
                        if scope == "dockerfile":
                            hits, reasons = inspect_dockerfile(source)
                            if images is not None:
                                images.dockerfile(rel, source)
                        else:
                            hits, reasons = inspect_compose(source, rel, compose, inventory=images)
                        _record(coverage[scope], len(hits), reasons)
                        errors.extend({"path": rel, "reason": reason} for reason in reasons)
                    elif check is postgres:
                        # Another dialect is partial coverage, like a missing parser: an error only when strict.
                        hits, problem = postgres(source)
                        reason = None if problem is None else f"ValueError.{problem[0]}"
                        _record(parsers[family], len(hits), [reason] if reason else [])
                        if problem and strict:
                            line = f".line-{problem[1]}" if problem[1] else ""
                            errors.append({"path": rel, "reason": reason + line})
                    else:
                        hits = list(check(source))
                        if family:
                            _record(parsers[family], len(hits), [])
                    for hit in hits:
                        findings.append(dict(path=rel, **{k: v for k, v in asdict(hit).items() if v is not None}))
                    scanned += 1
                except (SyntaxError, ValueError, RecursionError, OSError, ImportError, AttributeError) as exc:
                    reason = parser_error(exc)
                    errors.append({"path": rel, "reason": reason})
                    if scope:
                        _record(coverage[scope], 0, [reason])
                    if family:
                        _record(parsers[family], 0, [reason])
    for family, count in skipped.items():
        if count:
            # Recorded like an engine that `auto` skips: no findings, never a clean result.
            reasons = set(parsers[family]["reasons"]) - {"not_applicable"}
            parsers[family]["reasons"] = sorted(reasons | {missing[family]})
            if strict:
                errors.append({"producer": "crab", "reason": f"{family}_{missing[family]}"})
    if compose_skipped:
        reasons = set(coverage["compose"]["reasons"]) - {"not_applicable"}
        coverage["compose"]["reasons"] = sorted(reasons | {compose_missing})
        # Explicitly requested checks (opt-in hardening, a custom admin-port list) fail closed.
        requested = bool(compose.hardening) or compose.admin_ports not in ((), DEFAULT_ADMIN_PORTS)
        if strict or requested or discover_images:
            errors.append({"producer": "crab", "reason": f"compose_{compose_missing}"})
    findings.sort(key=lambda f: (f["path"], f["line"], f["rule"]))
    coverage["image-config"] = _scope("no_image_archive")
    settings = compose.recorded()
    if settings:
        coverage["compose"]["settings"] = settings
    return {"files_scanned": scanned, "findings": findings, "container_coverage": coverage,
            "parser_coverage": parsers,
            "errors": sorted(errors, key=lambda e: (e.get("path", ""), e["reason"]))}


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
        return parse_platform(value)
    except ValueError:
        raise argparse.ArgumentTypeError("invalid image platform") from None


MAX_IMAGE_PLATFORMS = 16


def image_platforms(values, *, archives, image_sbom=False, base_image=False):
    """Validated, deduplicated platform requests in command-line order. Raises ValueError with a fixed message."""
    requests = []
    for value in values or []:
        try:
            value = parse_platform(value)
        except ValueError:
            raise ValueError("invalid image platform") from None
        if value not in requests:
            requests.append(value)
    if not requests:
        return requests
    if len(requests) > MAX_IMAGE_PLATFORMS:
        raise ValueError(f"at most {MAX_IMAGE_PLATFORMS} image platforms are supported")
    if "all" in requests and len(requests) > 1:
        raise ValueError("--image-platform all cannot be combined with other platforms")
    if not archives:
        raise ValueError("--image-platform requires at least one local image archive")
    single = requests != ["all"] and len(requests) == 1
    if image_sbom and not single:
        raise ValueError("--image-sbom requires one image platform")
    if base_image and not single:
        raise ValueError("--base-image requires one image platform")
    return requests


def identifier(value):
    try:
        return token(value)
    except ValueError:
        raise argparse.ArgumentTypeError("invalid identifier") from None


def compose_hardening(value):
    try:
        return parse_hardening(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from None


def compose_admin_ports(value):
    try:
        return parse_admin_ports(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from None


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
                        help="engines to run (default auto: installed engines whose file types are present); "
                             "osv is accepted for osv-scanner")
    imports = parser.add_argument_group("saved reports")
    for producer in IMPORT_PRODUCERS:
        imports.add_argument("--" + producer, dest="imports", type=Path, action=_import_action(producer),
                             default=[], metavar="REPORT", help=f"import a saved {producer} report (repeatable)")
    imports.add_argument("--docker-bench", type=Path, action="append", default=[], metavar="JSON",
                         help="import saved Docker Bench for Security 1.6.0 evidence (repeatable)")
    imports.add_argument("--docker-bench-target", metavar="host:ID|workload:ID",
                         help="operator-supplied stable, nonsecret assessment identity")
    imports.add_argument("--docker-bench-expect", type=runtime_bench.expected, metavar="CHECKS",
                         help="explicit comma-separated expected check IDs")
    imports.add_argument("--docker-bench-max-age", type=int, default=30, metavar="DAYS",
                         help="maximum assessment age (default 30)")
    imports.add_argument("--run-manifest", type=Path, metavar="FILE", help="versioned scanner inputs and status")
    parser.add_argument("--revision", type=identifier, help="snapshot identity for correlation")
    parser.add_argument("--branch", type=identifier, help="branch name")
    parser.add_argument("--repository", type=repository_url, help="repository URL (http/https)")
    parser.add_argument("--image", type=image_reference, metavar="REF",
                        help="run the trivy-image engine against an image reference")
    parser.add_argument("--image-archive", type=Path, action="append", metavar="PATH",
                        help="local OCI directory, OCI tar or Docker save tar (repeatable)")
    parser.add_argument("--image-select", type=image_reference, metavar="DIGEST",
                        help="select one OCI manifest digest (or, with --image-platform, an index digest) or a "
                             "Docker config digest from an archive")
    parser.add_argument("--image-platform", type=image_platform, action="append", default=[],
                        metavar="OS/ARCH[/VARIANT]|all",
                        help="scan these platforms of each image archive's index (repeatable); all = every Linux "
                             "platform. There is no host default; requests apply to each archive separately")
    parser.add_argument("--base-image", type=Path, metavar="ARCHIVE",
                        help="local trusted base archive for layer attribution (requires --base-image-digest)")
    parser.add_argument("--base-image-digest", metavar="SHA256",
                        help="expected immutable manifest digest or Docker config ID of the base")
    parser.add_argument("--image-secrets", action="store_true",
                        help="inspect verified local image files, configuration, history and removed layers")
    parser.add_argument("--image-lifecycle", type=Path, metavar="FILE",
                        help="trusted offline OS lifecycle snapshot outside the checkout")
    parser.add_argument("--image-reference-policy", type=Path, metavar="FILE",
                        help="trusted offline image reference policy JSON outside the checkout")
    parser.add_argument("--discover-images", action="store_true",
                        help="require local archive coverage for all discovered image references")
    parser.add_argument("--compose-rendered", type=Path, metavar="FILE",
                        help="explicit pre-rendered Compose deployment outside the scanned checkout")
    parser.add_argument("--compose-deployment", metavar="ID", help="stable identity of the rendered deployment")
    parser.add_argument("--compose-profile", action="append", default=[], metavar="NAME",
                        help="record selected profiles (repeatable); no profile resolution is performed")
    parser.add_argument("--compose-provenance", metavar="ID", help="optional nonsecret provenance label")
    parser.add_argument("--compose-hardening", type=compose_hardening, default=frozenset(), metavar="CHECKS",
                        help="also check Compose services for missing hardening: all or a comma list of "
                             "no-new-privileges, read-only, memory-limit, cpu-limit (default: off)")
    parser.add_argument("--compose-admin-ports", type=compose_admin_ports, default=DEFAULT_ADMIN_PORTS, metavar="PORTS",
                        help="container ports that must not be published on all interfaces: comma list of "
                             "ports and LOW-HIGH ranges replacing the built-in list, or none")
    inventory = parser.add_mutually_exclusive_group()
    inventory.add_argument("--inventory", type=Path, metavar="FILE", help="link an existing CycloneDX JSON SBOM")
    inventory.add_argument("--sbom", action="store_true", help="generate CycloneDX with Syft and link it")
    inventory.add_argument("--image-sbom", action="store_true", help="generate an SBOM for one supplied archive")
    parser.add_argument("--dependency-graph", nargs=2, action="append", default=[], metavar=("MANIFEST", "BOM.json"),
                        help="link a local CycloneDX dependency graph for one manifest recorded by dependency "
                             "findings (repeatable); paths describe installed components only")
    parser.add_argument("--advisory-symbols", type=Path, metavar="FILE",
                        help="offline advisory-to-symbol metadata for Python reachability evidence (trusted file "
                             "outside the checkout)")
    gate = parser.add_argument_group("policy")
    gate.add_argument("--policy", type=Path, metavar="FILE", help="policy v1 JSON file")
    gate.add_argument("--exceptions", type=Path, metavar="FILE", help="exceptions v2 JSON file")
    gate.add_argument("--fail-on", choices=LEVELS + ("none",), help="minimum severity that fails the policy")
    gate.add_argument("--new-since", type=Path, metavar="BASE_REPORT.json", help="mark new and fixed findings")
    gate.add_argument("--epss", type=Path, metavar="FILE", help="offline EPSS CSV (optionally .gz)")
    gate.add_argument("--kev", type=Path, metavar="FILE", help="offline CISA KEV JSON")
    owners = parser.add_argument_group("ownership")
    owners.add_argument("--service-map", type=Path, metavar="FILE",
                        help="service map v1 JSON file assigning paths to named services and their owners")
    owners.add_argument("--codeowners", metavar="FILE|auto",
                        help="CODEOWNERS file, or auto to use .github/CODEOWNERS, CODEOWNERS, docs/CODEOWNERS or "
                             ".gitlab/CODEOWNERS under the ownership root")
    owners.add_argument("--ownership-root", type=Path, metavar="DIR",
                        help="checkout root that service map and CODEOWNERS paths are relative to; it must contain "
                             "the scanned directory (default: the scanned directory; ci: the CI workspace when "
                             "it contains the scanned directory)")
    run = parser.add_argument_group("engine execution")
    network = run.add_mutually_exclusive_group()
    network.add_argument("--offline", dest="offline", action="store_true", default=True,
                         help="run engines with offline flags and local databases (default)")
    network.add_argument("--online", dest="offline", action="store_false",
                         help="let engines update their databases during the scan")
    run.add_argument("--network-policy", type=Path, action="append", default=[], metavar="FILE",
                     help="network policy that restricts CRAB's outbound transfers (repeatable); it adds to the "
                          "system policy and CRAB_NETWORK_POLICY and can never widen them")
    run.add_argument("--cache-dir", type=Path, metavar="DIR",
                     help="engine database cache (default: CRAB_CACHE_DIR or the user cache dir)")
    run.add_argument("--engine-path", type=engine_path, action="append", default=[], metavar="NAME=/abs/path",
                     help="trusted executable for an engine (repeatable)")
    run.add_argument("--engine-manifest", type=Path, metavar="FILE",
                     help="strict mode: verify each engine against this manifest before every launch and never "
                          "fall back to another executable (default: CRAB_ENGINE_MANIFEST)")
    run.add_argument("--engine-timeout", type=positive_int, default=900, metavar="SECONDS",
                     help="per-engine timeout (default 900)")
    run.add_argument("--mojo-grammar", type=Path, metavar="PATH",
                     help="absolute path to a trusted Mojo grammar library")
    run.add_argument("--keep-raw", type=Path, metavar="DIR",
                     help="copy each engine's raw report into DIR, a new private directory, for debugging; "
                          "the files can contain source and secret context: never publish them")
    add_output_arguments(parser)


def output_paths(args, sboms=()):
    """Output files requested by --output and --output-dir. SBOM files come last, so a failed inventory
    cannot keep the report itself from being written."""
    paths = list(getattr(args, "output", None) or [])
    folder = getattr(args, "output_dir", None)
    if folder:
        paths.extend(folder / name for name in DIRECTORY_OUTPUTS)
        if "cyclonedx-json" in sboms:
            paths.append(folder / SBOM_OUTPUT)
    return sorted(paths, key=lambda path: path.name.lower().endswith((".cdx.json", ".spdx.json")))


def _sbom_formats(args):
    formats = set()
    if args.sbom or args.image_sbom:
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


def ownership_settings(args):
    """Ownership inputs from --service-map, --codeowners and --ownership-root, or None when not requested."""
    service_map, codeowners, root = args.service_map, args.codeowners, args.ownership_root
    if service_map is None and codeowners is None:
        if root is not None:
            raise ValueError("--ownership-root requires --service-map or --codeowners")
        return None
    directory = args.directory.resolve()
    root = (root or args.directory).resolve()
    try:
        relative = directory.relative_to(root)
    except ValueError:
        raise ValueError("--ownership-root must contain the scanned directory") from None
    prefix = "" if relative == Path(".") else relative.as_posix() + "/"
    return ownership.Settings(root=root, prefix=prefix, service_map=service_map,
                              codeowners=codeowners if codeowners in (None, "auto") else Path(codeowners))


def dependency_graphs(pairs):
    """Load each --dependency-graph pair. Raises ValueError with a fixed message naming only the manifest."""
    if len(pairs) > MAX_DEPENDENCY_GRAPHS:
        raise ValueError(f"--dependency-graph accepts at most {MAX_DEPENDENCY_GRAPHS} manifests")
    graphs = {}
    for manifest, path in pairs:
        try:
            # The same canonical, bounded form a finding's `manifest` and the report schema accept.
            canonical = flow_path(manifest) == manifest
        except ValueError:
            canonical = False
        if not canonical or manifest in graphs:
            raise ValueError("--dependency-graph expects one canonical relative manifest path per graph")
        if network_path(str(path)):
            raise ValueError("--dependency-graph expects a local BOM file")
        graphs[manifest] = path
    for manifest, path in graphs.items():
        try:
            graphs[manifest] = load_graph(path)
        except INVALID:
            raise ValueError(f"--dependency-graph could not read a CycloneDX dependency graph for {manifest}") from None
    return graphs


def options_from_args(args):
    """Convert parsed scan arguments. Raises ValueError for inconsistent options."""
    directory = args.directory
    if args.image_archive and len(args.image_archive) > 16:
        raise ValueError("at most 16 image archives are supported")
    if (args.image_select or args.image_sbom) and len(args.image_archive or []) != 1:
        raise ValueError("--image-select and --image-sbom require exactly one archive")
    if args.base_image is not None or args.base_image_digest is not None:
        if (args.base_image is None or not args.base_image_digest or not IMAGE_DIGEST.fullmatch(args.base_image_digest)
                or len(args.image_archive or []) != 1 or args.image):
            raise ValueError("--base-image and --base-image-digest require each other and exactly one local candidate archive")
    platforms = image_platforms(getattr(args, "image_platform", None), archives=args.image_archive,
                                image_sbom=args.image_sbom, base_image=args.base_image is not None)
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
    graphs = dependency_graphs(getattr(args, "dependency_graph", None) or [])
    symbols = getattr(args, "advisory_symbols", None)
    symbols = reachability.load(symbols, directory) if symbols is not None else None
    keep_raw = getattr(args, "keep_raw", None)
    if keep_raw is not None:
        keep_raw = rawreports.validate(keep_raw, directory, output_dir=getattr(args, "output_dir", None),
                                       cache_dir=args.cache_dir or engines.default_cache_dir(), engines=selection)
    policy = netpolicy.load(args.network_policy)
    if not args.offline:
        policy.require_engine_network("--online")
    return ScanOptions(
        directory=directory, engines=selection, imports=list(args.imports), run_manifest=args.run_manifest,
        revision=args.revision, branch=args.branch, repository=args.repository, image=args.image,
        image_archive=args.image_archive, image_select=args.image_select, image_platforms=platforms,
        base_image=args.base_image, base_image_digest=args.base_image_digest,
        discover_images=args.discover_images, image_sbom=args.image_sbom,
        image_reference_policy=args.image_reference_policy, image_lifecycle=args.image_lifecycle,
        image_secrets=args.image_secrets,
        inventory=args.inventory, sbom_formats=_sbom_formats(args), policy=args.policy,
        exceptions=args.exceptions, fail_on=args.fail_on, new_since=args.new_since, epss=args.epss,
        kev=args.kev, offline=args.offline, cache_dir=args.cache_dir, engine_paths=paths,
        engine_timeout=args.engine_timeout, mojo_grammar=grammar, network_policy=policy,
        compose=ComposeSettings(args.compose_hardening, args.compose_admin_ports),
        compose_rendered=args.compose_rendered,
        compose_metadata=rendered_compose.settings(args.compose_rendered, args.compose_deployment,
                                                   args.compose_profile, args.compose_provenance),
        ownership=ownership_settings(args), keep_raw=keep_raw,
        runtime_bench=runtime_bench.settings(getattr(args, "docker_bench", []),
            getattr(args, "docker_bench_target", None), getattr(args, "docker_bench_expect", None),
            getattr(args, "docker_bench_max_age", 30), directory),
        engine_manifest=load_engine_manifest(args.engine_manifest, directory, conflicts=bool(paths)),
        dependency_graphs=graphs, advisory_symbols=symbols)


def load_engine_manifest(path, directory=None, *, conflicts=False):
    """The strict-mode manifest from the flag or CRAB_ENGINE_MANIFEST, or None. Raises integrity.IntegrityError
    (a ValueError) for an invalid manifest and ValueError when explicit engine paths are also given."""
    path = path or os.environ.get(integrity.ENVIRONMENT) or None
    if path is None:
        return None
    if conflicts:
        raise ValueError("explicit engine paths cannot be combined with an engine manifest, which names every "
                         "executable")
    target = Path(directory).resolve() if directory is not None else None
    return integrity.load(path, platform=engines.current_platform(), target=target)


def _failed_archive(options, local, ordinal, error):
    _record(local["container_coverage"]["image-config"], 0, [error])
    local["errors"].append({"producer": "crab", "reason": error})
    failed = {"input": ordinal, "error": error}
    if options.image_secrets:
        failed["secret_coverage"] = image_secrets.unavailable(error)
    local.setdefault("image_archives", []).append(failed)


# Platform statuses that leave the requested image coverage incomplete (exit 2).
INCOMPLETE_PLATFORMS = frozenset({"missing", "unknown", "unsupported", "unavailable", "ambiguous", "failed"})


def _platform_archive(options, work, local, inputs, ordinal, path, budget, lifecycle, packages, unique, partial):
    """Scan the requested platforms of one input, one private export and set of probes at a time."""
    scope = local["container_coverage"]["image-config"]
    slot = {}

    def child(k):
        slot["output"] = work / f"image-{ordinal}-{k}.tar" if packages or options.image_sbom else None
        slot["probe"] = image_lifecycle.OSProbe() if lifecycle else None
        slot["secret_probe"] = image_secrets.SecretProbe() if options.image_secrets else None
        probes = slot["probe"], slot["secret_probe"]
        return slot["output"], image_secrets.Observers(*probes) if any(probes) else None

    reasons = set()
    try:
        with closing(iter_platforms(path, options.image_platforms, selector=options.image_select, limit=budget,
                                    child=child)) as entries:
            for entry in entries:
                local.setdefault("image_platforms", []).append(entry.as_dict(ordinal))
                if (entry.index_digest and entry.image_digest and entry.status != "scanned"
                        and entry.reason != "attestation" and entry.platform.split("/")[0] in ("linux", "unknown")):
                    # A reference to this index without a platform may run a child that was not scanned.
                    partial.add(entry.index_digest)
                if entry.status == "scanned":
                    _archive_image(options, work, local, inputs, ordinal, entry.image, slot["output"], slot["probe"],
                                   slot["secret_probe"], lifecycle, packages, unique)
                elif entry.status in INCOMPLETE_PLATFORMS:
                    # A request that selects nothing is not an image target of its own.
                    _record(scope, 0, [entry.reason], targets=int(entry.status not in ("unavailable", "ambiguous")))
                    if entry.reason not in reasons:
                        reasons.add(entry.reason)
                        # errors[].input names an imports[] position, so the archive ordinal stays in
                        # image_platforms[].input.
                        local["errors"].append({"producer": "crab", "reason": entry.reason})
    except ImageArchiveError as exc:
        _failed_archive(options, local, ordinal, exc.reason)


def _archive_image(options, work, local, inputs, ordinal, image, output, probe, secret_probe, lifecycle, packages,
                   unique):
    """Record one verified image: configuration, secrets, lifecycle, base and package results."""
    scope = local["container_coverage"]["image-config"]
    key = image.digest, image.platform
    if key in unique:
        unique[key].tags.update(image.tags)
        for previous in local.get("image_archives", []):
            if previous.get("image_digest") == image.digest and previous.get("platform") == image.platform:
                previous["repository_names"] = image_comparison.names(unique[key].tags)
        if output:
            output.unlink()
        return
    unique[key] = image
    row = {"input": ordinal, "image_digest": image.digest, "identity": image.kind, "platform": image.platform,
           "configuration": image.reason or "complete", "packages": "skipped", "secrets": "unsupported",
           "sbom": "skipped"}
    if image.index_digest:
        row["index_digest"] = image.index_digest
    row["repository_names"] = image_comparison.names(image.tags)
    row["layers"] = list(image.layers)
    if secret_probe:
        coverage, findings = secret_probe.finish(image)
        row["secret_coverage"] = coverage
        row["secrets"] = "complete" if all(s["status"] == "complete" for s in coverage.values()) else "partial"
        local["findings"].extend(findings)
        for reason in sorted({reason for scope in coverage.values() for reason in scope["reasons"]}):
            local["errors"].append({"producer": "crab", "reason": reason})
    if lifecycle:
        row["os_lifecycle"] = image_lifecycle.assess(image, probe, lifecycle)
        if row["os_lifecycle"]["status"] == "unknown":
            local["errors"].append({"producer": "crab", "reason": "image_os_lifecycle_unknown"})
    if options.base_image is not None:
        base, base_error = prepare_image(options.base_image, selector=options.base_image_digest)
        row["base"] = base_evidence(image, base, options.base_image_digest)
        if base_error:
            row["base"]["reason"] = base_error
        if row["base"]["status"] != "verified":
            local["errors"].append({"producer": "crab", "reason": "image_base_unverified"})
    local.setdefault("image_archives", []).append(row)
    _record(scope, int(image.root), [image.reason] if image.reason else [])
    if image.reason:
        local["errors"].append({"producer": "crab", "reason": image.reason})
    elif image.root:
        local["findings"].append({
            "rule": "CRAB-IMG-001", "severity": "medium", "image_digest": image.digest, "path": None, "line": None,
            "message": "The Linux image configuration selects root. Configure a non-root runtime USER.",
        })
    if packages and image.reason != "image_platform_unsupported":
        # Never inherit --online or route an archive to a registry or daemon.
        selection = replace(options, engines="trivy-image", image=image.digest, offline=True)
        cache = options.cache_dir or engines.default_cache_dir()
        before = image_comparison.database_identity(cache, options.directory)
        (producer, report, meta), = engines.run_engines(selection, work, archive=image.archive)
        if before and meta.get("status") == "complete" and before == image_comparison.database_identity(cache, options.directory):
            row["advisory_db"] = before
        # Under auto, an engine that is not installed, or not recorded in a strict manifest, is skipped.
        if options.engines == "auto" and meta.get("reason") in ("not_installed", "not_in_manifest"):
            meta["status"] = "skipped"
        inputs.append((producer, report, dict(meta, archive=image)))
        row["package_input"] = len(inputs)
    if output and not options.image_sbom:
        output.unlink()


def _archives(options, work, local, images, inputs):
    scope = local["container_coverage"]["image-config"]
    paths = options.image_archive or []
    if isinstance(paths, Path):
        paths = [paths]
    lifecycle = image_lifecycle.load(options.image_lifecycle, options.directory) if options.image_lifecycle else None
    packages = "trivy-image" in engines.selected(options.engines)
    unique, partial = {}, set()
    if paths and work.resolve().is_relative_to(options.directory.resolve()):
        _record(scope, 0, ["work_dir_inside_target"], targets=len(paths))
        local["errors"].append({"producer": "crab", "reason": "work_dir_inside_target"})
        paths = []
    for ordinal, path in enumerate(paths, 1):
        if options.image_platforms:
            # Later inputs keep at least one image_archives row each.
            budget = 16 - len(local.get("image_archives", [])) - (len(paths) - ordinal)
            _platform_archive(options, work, local, inputs, ordinal, path, budget, lifecycle, packages, unique,
                              partial)
            continue
        output = work / f"image-{ordinal}.tar" if packages or options.image_sbom else None
        probe = image_lifecycle.OSProbe() if lifecycle else None
        secret_probe = image_secrets.SecretProbe() if options.image_secrets else None
        observer = image_secrets.Observers(probe, secret_probe) if probe or secret_probe else None
        image, error = prepare_image(path, selector=options.image_select, output=output, observer=observer)
        if error:
            if output:
                output.unlink(missing_ok=True)
            _failed_archive(options, local, ordinal, error)
            continue
        _archive_image(options, work, local, inputs, ordinal, image, output, probe, secret_probe, lifecycle,
                       packages, unique)
    if scope["targets"] == 1 and unique:
        scope["image_digest"] = next(iter(unique.values())).digest
    targets = images.resolve(unique.values(), partial)
    if targets or options.discover_images:
        local["image_targets"] = targets
    if images.truncated:
        local["errors"].append({"producer": "crab", "reason": "image_discovery_limit"})
    if options.image_reference_policy is not None:
        settings = image_reference_policy.load(options.image_reference_policy, options.directory)
        image_reference_policy.assess(targets, settings, local)
    if options.discover_images:
        for status in sorted({row["status"] for row in targets} - {"matched"}):
            local["errors"].append({"producer": "crab", "reason": "image_" + status})
    return next(iter(unique.values()), None)


def execute(options):
    """Run built-in checks, engines and imports for one snapshot and evaluate the policy.

    Raises netpolicy.PolicyError or PolicyDenied (both ValueError) before any engine starts when
    the network policy is invalid or refuses an online scan. Raises plain ValueError with a fixed message,
    before any engine starts, for --image-secrets, --image-lifecycle or --image-platform without a local
    archive, for inconsistent image platform requests and for an invalid or untrusted lifecycle or image
    reference policy file. Callers show only a plain ValueError's
    message to users."""
    if options.image_secrets and not options.image_archive:
        raise ValueError("--image-secrets requires at least one local image archive")
    if options.image_platforms:
        options = replace(options, image_platforms=image_platforms(
            options.image_platforms, archives=options.image_archive, image_sbom=options.image_sbom,
            base_image=options.base_image is not None))
    if options.image_lifecycle is not None:
        if not options.image_archive:
            raise ValueError("--image-lifecycle requires at least one local image archive")
        image_lifecycle.load(options.image_lifecycle, options.directory)
    if options.image_reference_policy is not None:
        image_reference_policy.load(options.image_reference_policy, options.directory)
    if not options.offline:
        (options.network_policy or netpolicy.load()).require_engine_network("--online")
    root = options.directory
    images = Inventory()
    local = scan(root, grammar=options.mojo_grammar, strict=options.engines == "all",
                 compose=options.compose, images=images, discover_images=options.discover_images)
    if options.compose_rendered is not None:
        metadata = options.compose_metadata or rendered_compose.settings(options.compose_rendered, None, [], None)
        rendered_compose.analyze(options.compose_rendered, root, metadata, options.compose, local)
    if options.runtime_bench:
        runtime_bench.collect(options.runtime_bench, local)
    sboms = {}
    inventory = options.inventory
    raw_error = None
    with engines.temporary_directory("crab-run-") as work:
        work = Path(work)
        inputs = []
        try:
            report = _run(options, root, work, local, images, inputs, inventory, sboms)
        except BaseException as exc:
            if options.keep_raw:
                # A scan that raised is the one worth debugging; the caller reads the token from the exception.
                exc.raw_error = _keep(options, inputs, options.revision)
            raise
        if options.keep_raw:
            raw_error = _keep(options, inputs, report["revision"])
    return ScanResult(report=report, sboms=sboms, exit_code=exit_status(report), raw_error=raw_error,
                      raw_folder=options.keep_raw)


def _keep(options, inputs, revision):
    """rawreports.keep, which must never replace the scan's result or exception."""
    try:
        return rawreports.keep(options.keep_raw, inputs, revision)
    except OSError:
        return "write_failed"


def _run(options, root, work, local, images, inputs, inventory, sboms):
    """Engines, archives, SBOM and collect() inside the private work folder. Appends to `inputs` and `sboms`."""
    if not local["errors"] or local["errors"][0]["reason"] != "expected_directory":
        engines.run_engines(options, work, omit_image=bool(options.image_archive and not options.image), into=inputs)
        archive = _archives(options, work, local, images, inputs)
        if options.sbom_formats and (not options.image_sbom or archive is not None):
            try:
                sboms.update(generate(root, options.engine_paths.get("syft"), options.sbom_formats,
                                      timeout=options.engine_timeout, revision=options.revision,
                                      archive=archive if options.image_sbom else None,
                                      manifest=options.engine_manifest))
                if options.image_sbom:
                    local["sbom_digest"] = archive.digest
                    local["image_archives"][0]["sbom"] = "complete"
                inventory = sboms["cyclonedx-json"]
            except SbomError as exc:
                if options.image_sbom:
                    local["image_archives"][0]["sbom"] = "failed"
                local["errors"].append({"reason": exc.reason, "producer": "syft"})
    inputs.extend((producer, path, {"origin": "report"}) for producer, path in options.imports)
    return collect(local, root=root, inputs=inputs, run_manifest=options.run_manifest,
                   revision=options.revision, branch=options.branch, repository=options.repository,
                   inventory=inventory, policy=options.policy, exceptions=options.exceptions,
                   fail_on=options.fail_on, new_since=options.new_since, epss=options.epss,
                   kev=options.kev, ownership=options.ownership, dependency_graphs=options.dependency_graphs,
                   advisory_symbols=options.advisory_symbols)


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
    # The scanned directory (scan) and the working directory must not redirect an output through a link.
    untrusted = tuple(p for p in (getattr(args, "directory", None),) if p is not None)
    written = reports.write_outputs(report, known, sboms=sboms, template=template, generated_at=generated_at,
                                    untrusted=untrusted)
    for path in other:
        written.append(reports.atomic_write(path, reports.render(report, explicit, template=template,
                                                                 generated_at=generated_at), untrusted=untrusted))
    return written


def write_scan_outputs(result, args):
    """Honour --output, --output-dir, --format/stdout and --template for a scan result."""
    guard_output_dir(getattr(result, "raw_folder", None), getattr(args, "output_dir", None),
                     untrusted=tuple(p for p in (getattr(args, "directory", None),) if p is not None))
    return write_report_outputs(result.report, args, result.sboms)


def guard_output_dir(raw_folder, output_dir, *, untrusted=()):
    """Refuse an output folder that is, or overlaps, the --keep-raw folder: it would publish raw reports.

    The folder is created through the same link checks as the outputs, so the guard never follows a
    link planted in the checkout or the working directory."""
    if raw_folder is None or output_dir is None:
        return
    from .reports.files import checked_parent, normalize

    with checked_parent(normalize(Path(output_dir) / "report.json"), untrusted=untrusted):
        pass
    if rawreports.overlapping(raw_folder, output_dir):
        raise ValueError("--output-dir overlaps the --keep-raw folder")
