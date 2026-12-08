"""Generate CycloneDX and SPDX inventories with one run of a separately installed Syft binary."""
import functools
import json
from pathlib import Path

from . import engines, integrity

SBOM_FORMATS = ("cyclonedx-json", "spdx-json")
LIMIT = 32 * 1024 * 1024
FILE_NAMES = {"cyclonedx-json": "inventory.cdx.json", "spdx-json": "inventory.spdx.json"}


class SbomError(Exception):
    """SBOM generation failed. `reason` is a stable identifier safe for reports."""

    def __init__(self, reason, message):
        super().__init__(message)
        self.reason = reason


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


def generate(directory, executable=None, formats=("cyclonedx-json",), *, timeout=900, revision=None, archive=None,
             manifest=None):
    """Return {format: document} for every requested format from a single Syft run.

    With an engine manifest, Syft runs only from its verified installation, checked right before launch."""
    formats = sorted(set(formats))
    if not formats or any(fmt not in SBOM_FORMATS for fmt in formats):
        raise SbomError("sbom_format", "unsupported SBOM format")
    directory = Path(directory)
    if directory.is_symlink() or not directory.is_dir():
        raise SbomError("expected_directory", "expected a repository directory")
    target = directory.resolve()
    guard = None
    if manifest is not None:
        try:
            binary = engines.verify_engine(manifest, "syft", target).executable
        except integrity.IntegrityError as exc:
            raise SbomError("sbom_" + exc.reason, str(exc)) from None
        guard = functools.partial(engines.verify_engine, manifest, "syft", target)
    else:
        binary, reason = engines.discover("syft", Path(executable) if executable else None, target)
        if binary is None:
            raise SbomError("sbom_" + reason, "install Syft (crab-risk-scan engines install) or pass a trusted "
                                              "absolute Syft path outside the scanned directory")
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
            raise SbomError("sbom_" + exc.reason, str(exc)) from None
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
