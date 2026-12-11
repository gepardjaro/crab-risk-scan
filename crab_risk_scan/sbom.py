"""Generate CycloneDX and SPDX inventories with one run of a separately installed Syft binary."""
import json
from pathlib import Path

from . import enginepolicy, engines, integrity

SBOM_FORMATS = ("cyclonedx-json", "spdx-json")
LIMIT = 32 * 1024 * 1024
FILE_NAMES = {"cyclonedx-json": "inventory.cdx.json", "spdx-json": "inventory.spdx.json"}


class SbomError(Exception):
    """SBOM generation failed. `reason` is a stable identifier safe for reports.

    `setup` marks failures of the installation rather than of one run (Syft missing, refused by the engine
    manifest or changed since it was verified): another run with the same settings must not be tried."""

    def __init__(self, reason, message, *, setup=False):
        super().__init__(message)
        self.reason = reason
        self.setup = setup


def image_file_name(digest, fmt):
    """The output file name of one image's SBOM: sbom-image-<hex>.cdx.json or .spdx.json."""
    return "sbom-image-" + digest.removeprefix("sha256:") + (".cdx.json" if fmt == "cyclonedx-json" else ".spdx.json")


def _validate(fmt, document):
    if fmt == "cyclonedx-json":
        valid = (isinstance(document, dict) and document.get("bomFormat") == "CycloneDX"
                 and isinstance(document.get("specVersion"), str)
                 and isinstance(document.get("components", []), list))
    else:
        valid = (isinstance(document, dict) and isinstance(document.get("spdxVersion"), str)
                 and document["spdxVersion"].startswith("SPDX-")
                 and isinstance(document.get("packages", []), list))
    if not valid:
        raise SbomError("sbom_invalid", f"Syft returned an invalid {fmt} document")
    return document


def relativize(value, target):
    """Replace the scanned directory's absolute path with "/" in every string.

    Syft names file components by their absolute host path. Afterwards they match the
    source-relative `syft:location` values and the host layout stays out of the inventory.
    """
    prefixes = sorted({str(target), Path(target).as_posix()}, key=len, reverse=True)

    def clean(item):
        if isinstance(item, str):
            for prefix in prefixes:
                if item == prefix:
                    return "/"
                for separator in ("/", "\\"):
                    item = item.replace(prefix + separator, "/")
            return item
        if isinstance(item, list):
            return [clean(entry) for entry in item]
        if isinstance(item, dict):
            return {key: clean(entry) for key, entry in item.items()}
        return item

    return clean(value)


def without_labels(document):
    """Drop the `syft:image:labels:*` properties that Syft copies from an image configuration.

    Labels are free-form text from the untrusted image; like tags, they stay out of CRAB's outputs."""
    metadata = document.get("metadata")
    if isinstance(metadata, dict) and isinstance(metadata.get("properties"), list):
        metadata["properties"] = [item for item in metadata["properties"] if not (
            isinstance(item, dict) and str(item.get("name", "")).startswith("syft:image:labels:"))]
    return document


def _target(directory):
    directory = Path(directory)
    if directory.is_symlink() or not directory.is_dir():
        raise SbomError("expected_directory", "expected a repository directory", setup=True)
    return directory.resolve()


def _binary(target, executable=None, manifest=None, policy=enginepolicy.NO_POLICY):
    """(binary, guard) for Syft. With an engine manifest, the guard re-verifies it right before each launch.

    Under a managed or strict engine policy Syft runs only from an approved installation, approved again before
    each launch, and a version restriction is checked with a probe before Syft scans anything."""
    if manifest is not None:
        try:
            trusted, guard = engines.trusted_engine(manifest, "syft", target, policy)
        except integrity.IntegrityError as exc:
            raise SbomError("sbom_" + exc.reason, str(exc), setup=True) from None
        binary = trusted.executable
    elif policy.restricts:
        binary, _, guard, reason = engines.managed_engine("syft", Path(executable) if executable else None, target,
                                                          policy)
        if binary is None:
            raise SbomError("sbom_" + reason, "the engine policy allows no usable Syft installation", setup=True)
    else:
        binary, reason = engines.discover("syft", Path(executable) if executable else None, target)
        if binary is None:
            raise SbomError("sbom_" + reason, "install Syft (crab-risk-scan engines install) or pass a trusted "
                                              "absolute Syft path outside the scanned directory", setup=True)
        return binary, None
    if policy.restricts and (manifest is not None or policy.versions):
        try:
            version = engines.tool_version("syft", binary, target=target, guard=guard)
        except integrity.IntegrityError as exc:
            raise SbomError("sbom_" + exc.reason, str(exc), setup=True) from None
        reason = "version_unknown" if version is None else engines.version_block(policy, "syft", version, manifest)
        if reason:
            raise SbomError("sbom_" + reason, "the engine policy refuses the Syft version", setup=True)
    return binary, guard


def syft_version(directory, executable=None, manifest=None, policy=enginepolicy.NO_POLICY):
    """The version `syft version` reports, or None when the probe gives none.

    Raises SbomError (setup) when Syft cannot be resolved or fails its integrity check, so a guard failure never
    escapes as an IntegrityError."""
    target = _target(directory)
    binary, guard = _binary(target, executable, manifest, policy)
    try:
        return engines.tool_version("syft", binary, target=target, guard=guard)
    except integrity.IntegrityError as exc:
        raise SbomError("sbom_" + exc.reason, "Syft failed its integrity check", setup=True) from None


def generate(directory, executable=None, formats=("cyclonedx-json",), *, timeout=900, revision=None, archive=None,
             manifest=None, policy=enginepolicy.NO_POLICY):
    """Return {format: document} for every requested format from a single Syft run.

    With an engine manifest, Syft runs only from its verified installation, checked right before launch; under
    a managed or strict engine policy only from an approved one (see `_binary`)."""
    formats = sorted(set(formats))
    if not formats or any(fmt not in SBOM_FORMATS for fmt in formats):
        raise SbomError("sbom_format", "unsupported SBOM format", setup=True)
    target = _target(directory)
    binary, guard = _binary(target, executable, manifest, policy)
    with engines.private_workspace(target) as work:
        source = "docker-archive:" + str(archive.archive) if archive else "dir:" + str(target)
        command = [str(binary), "scan", source, "--quiet", "--source-name", archive.digest if archive else target.name]
        if revision:
            command += ["--source-version", revision]
        outputs = {fmt: work.output / FILE_NAMES[fmt] for fmt in formats}
        for fmt, path in outputs.items():
            command += ["-o", f"{fmt}={path}"]
        # The private working directory and HOME keep the target's .syft.yaml out of the run, and the
        # target keeps its folders off Syft's PATH.
        try:
            outcome = engines.run_isolated(command, work, timeout=timeout, target=target,
                                           env={"SYFT_CHECK_FOR_APP_UPDATE": "false"}, guard=guard)
        except integrity.IntegrityError as exc:
            # The installation changed since it was verified: no later run may use it.
            raise SbomError("sbom_" + exc.reason, str(exc), setup=True) from None
        if outcome.timed_out:
            raise SbomError("sbom_timeout", "Syft exceeded the engine timeout")
        if outcome.returncode != 0:
            raise SbomError("sbom_failed", f"Syft exited with status {outcome.returncode}")
        documents = {}
        for fmt, path in outputs.items():
            try:
                with path.open("rb") as stream:
                    data = stream.read(LIMIT + 1)
            except OSError:
                raise SbomError("sbom_failed", f"Syft wrote no {fmt} document") from None
            if len(data) > LIMIT:
                raise SbomError("sbom_size_limit", "SBOM exceeds the 32 MiB output limit")
            try:
                document = relativize(_validate(fmt, json.loads(data)), target)
                documents[fmt] = without_labels(document) if archive else document
            except (ValueError, RecursionError):
                raise SbomError("sbom_invalid", f"Syft returned an invalid {fmt} document") from None
        return documents
