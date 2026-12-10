"""Multi-platform image indexes (#86). Synthetic package metadata only: nothing is installed, pulled or run."""
import argparse
import json
import os
import re
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from test_image_config import _bytes, _digest, _entry, _layer_tar, _layout, _tar, write_image_archive

from crab_risk_scan import engines, image_config, pipeline, reports
from crab_risk_scan.image_config import ImageArchiveError, iter_platforms, prepare_image
from crab_risk_scan.image_targets import Inventory, parse_platform, platform_matches
from crab_risk_scan.pipeline import ScanOptions

try:
    from test_reports import validate
except (ImportError, OSError):
    # The production scanner image omits the development validator, and its
    # test mount has no repository checkout for test_reports to read the schema from.
    def validate(report):
        return report

ROOT = Path(__file__).resolve().parents[1]
OCI = "application/vnd.oci.image."
DOCKER = "application/vnd.docker."
INDEX = {"oci": OCI + "index.v1+json", "docker": DOCKER + "distribution.manifest.list.v2+json"}
MANIFEST = {"oci": OCI + "manifest.v1+json", "docker": DOCKER + "distribution.manifest.v2+json"}
CONFIG = {"oci": OCI + "config.v1+json", "docker": DOCKER + "container.image.v1+json"}
LAYER = {"oci": OCI + "layer.v1.tar", "docker": DOCKER + "image.rootfs.diff.tar"}
ATTESTATION = {"vnd.docker.reference.type": "attestation-manifest"}


def _put(files, media, raw):
    digest = _digest(raw)
    files["blobs/sha256/" + digest[7:]] = raw
    return {"mediaType": media, "digest": digest, "size": len(raw)}


def packages_layer(*packages):
    """A layer holding only Python package METADATA files."""
    entries = []
    for name, version in packages:
        data = f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n\n".encode()
        entries.append(_entry(f"usr/local/lib/python3.11/site-packages/{name}-{version}.dist-info/METADATA", raw=data))
    return _layer_tar(*entries)


def image(files, kind, arch, layers, *, os_name="linux", user="1000", variant=None, platform=None,
          annotations=None):
    """Write one image's blobs; return its descriptor for an index."""
    config = {"architecture": arch, "os": os_name, "rootfs": {"type": "layers", "diff_ids": [_digest(l) for l in layers]}}
    if user is not None:
        config["config"] = {"User": user}
    if variant is not None:
        config["variant"] = variant
    manifest = {"schemaVersion": 2, "mediaType": MANIFEST[kind], "config": _put(files, CONFIG[kind], _bytes(config)),
                "layers": [_put(files, LAYER[kind], layer) for layer in layers]}
    desc = _put(files, MANIFEST[kind], _bytes(manifest))
    if platform is not False:
        desc["platform"] = platform or dict({"architecture": arch, "os": os_name},
                                            **({"variant": variant} if variant else {}))
    if annotations:
        desc["annotations"] = annotations
    return desc


def write_layout(path, files, *, directory=False):
    if directory:
        for name, raw in files.items():
            dest = Path(path) / name
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(raw)
    else:
        _tar(path, files.items())
    return path


def multi_platform_layout(path, *, user="1000", directory=False, index_type="oci", shared_layer=False,
                          real_packages=False, missing=True, arm64_config_variant="v8", extra_children=(),
                          ref_name="app:1"):
    """amd64 and arm64 children with divergent packages, a missing arm/v7 child manifest, a windows/amd64
    child and an attestation entry under one nested index reached from index.json."""
    files = {"oci-layout": _bytes({"imageLayoutVersion": "1.0.0"})}
    if shared_layer:
        shared = packages_layer(*((f"pkg{i}", "1.0.0") for i in range(4)))
        amd64_layers = arm64_layers = [shared]
    else:
        widget = packages_layer(("requests", "2.19.0") if real_packages else ("widget", "1.0.0"))
        amd64_layers = [widget] if real_packages else [widget, packages_layer(("requests", "2.19.0"))]
        arm64_layers = [widget, packages_layer(("urllib3", "1.24.1"))]
    kind = index_type
    digests = {}
    children = [image(files, kind, "amd64", amd64_layers, user=user),
                image(files, kind, "arm64", arm64_layers, user=user, variant=arm64_config_variant,
                      platform={"architecture": "arm64", "os": "linux", "variant": "v8"})]
    if missing:
        absent = image(files, kind, "arm", [packages_layer(("widget", "1.0.0"))], user=user, variant="v7")
        del files["blobs/sha256/" + absent["digest"][7:]]
        children.append(absent)
    children.append(image(files, kind, "amd64", [packages_layer(("widget", "1.0.0"))], os_name="windows", user=None))
    children.append(image(files, kind, "unknown", [b"\0" * 1024], os_name="unknown", user=None,
                          annotations=ATTESTATION))
    children.extend(child(files) if callable(child) else child for child in extra_children)
    for name, child in zip(("amd64", "arm64", *(("arm/v7",) if missing else ()), "windows", "attestation"), children):
        digests[name] = child["digest"]
    index = {"schemaVersion": 2, "mediaType": INDEX[kind], "manifests": children}
    root = _put(files, INDEX[kind], _bytes(index))
    digests["index"] = root["digest"]
    if ref_name:
        root["annotations"] = {"org.opencontainers.image.ref.name": ref_name}
    files["index.json"] = _bytes({"schemaVersion": 2, "manifests": [root]})
    write_layout(path, files, directory=directory)
    digests["files"] = files
    return digests


def entries(path, platforms, **kwargs):
    return [entry.as_dict(1) for entry in iter_platforms(path, platforms, **kwargs)]


def by_status(rows):
    return sorted((row["platform"], row["status"], row.get("reason")) for row in rows)


class Fixture(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.path = self.base / "index.tar"

    def index_layout(self, build, *, kind="oci", directory=False, path=None, root_annotations=None):
        """A nested index of the children `build(files)` returns, reached from index.json."""
        files = {"oci-layout": _bytes({"imageLayoutVersion": "1.0.0"})}
        children = build(files)
        root = _put(files, INDEX[kind], _bytes({"schemaVersion": 2, "mediaType": INDEX[kind], "manifests": children}))
        if root_annotations:
            root["annotations"] = root_annotations
        files["index.json"] = _bytes({"schemaVersion": 2, "manifests": [root]})
        path = path or (self.base / "layout" if directory else self.path)
        write_layout(path, files, directory=directory)
        return path, root["digest"], children

    def exports(self):
        work = self.base / "work"
        work.mkdir(exist_ok=True)
        made = []

        def child(k):
            made.append(work / f"image-1-{k}.tar")
            return made[-1], None
        return work, made, child


class PlatformRequestTests(Fixture):
    def test_parse_platform(self):
        for value in ("linux/amd64", "linux/arm/v7", "all", "windows/amd64", "linux/arm64/v8"):
            self.assertEqual(parse_platform(value), value)
        for value in ("Linux/amd64", "linux", "a/b/c/d", "linux/" + "a" * 33, "linux/amd 64", "linux//amd64",
                      "linux/amd64\n", "ALL", "", None, "linux/PRIVATE_CANARY"):
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, "^invalid image platform$"):
                parse_platform(value)
        parser = argparse.ArgumentParser(prog="crab", exit_on_error=False)
        pipeline.add_scan_arguments(parser)
        with self.assertRaises(argparse.ArgumentError) as caught:
            parser.parse_args([".", "--image-platform", "linux/PRIVATE_CANARY"])
        self.assertNotIn("PRIVATE_CANARY", str(caught.exception))
        run = subprocess.run([sys.executable, "-m", "crab_risk_scan", "scan", ".", "--image-platform",
                              "PRIVATE_CANARY/x/y/z"], capture_output=True, text=True)
        self.assertEqual(run.returncode, 2)
        self.assertIn("invalid image platform", run.stderr)
        self.assertNotIn("PRIVATE_CANARY", run.stderr + run.stdout)

    def test_platform_matches(self):
        self.assertTrue(platform_matches("linux/arm64", "linux/arm64/v8"))
        self.assertTrue(platform_matches("linux/arm64/v8", "linux/arm64"))
        self.assertTrue(platform_matches("linux/arm64", "linux/arm64"))
        self.assertFalse(platform_matches("linux/arm/v7", "linux/arm/v6"))
        self.assertFalse(platform_matches("linux/arm/v8", "linux/arm"))
        self.assertTrue(platform_matches("linux/arm", "linux/arm/v6"))
        self.assertTrue(platform_matches("linux/arm", "linux/arm/v7"))
        self.assertFalse(platform_matches("linux/amd64", "windows/amd64"))
        self.assertFalse(platform_matches("linux/aarch64", "linux/arm64"))  # no host or alias mapping
        self.assertFalse(platform_matches("linux/x86_64", "linux/amd64"))
        self.assertTrue(platform_matches("unsupported", "unsupported"))
        self.assertFalse(platform_matches("linux/amd64", "unsupported"))
        self.assertFalse(platform_matches("unsupported", "linux/amd64"))

    def test_options(self):
        archive = self.base / "a.tar"
        digest = "sha256:" + "a" * 64
        cases = ((["--image-platform", "all"], "--image-platform requires at least one local image archive"),
                 (["--image-archive", archive, "--image-platform", "all", "--image-platform", "linux/amd64"],
                  "--image-platform all cannot be combined with other platforms"),
                 (["--image-archive", archive, *[a for i in range(17) for a in ("--image-platform", f"linux/a{i}")]],
                  "at most 16 image platforms are supported"),
                 (["--image-archive", archive, "--base-image", archive, "--base-image-digest", digest,
                   "--image-platform", "all"], "--base-image requires one image platform"))
        for extra, message in cases:
            parser = argparse.ArgumentParser()
            pipeline.add_scan_arguments(parser)
            args = parser.parse_args([str(self.base), "--engines", "none", *map(str, extra)])
            with self.subTest(message=message), self.assertRaises(ValueError) as caught:
                pipeline.options_from_args(args)
            self.assertEqual(str(caught.exception), message)
        parser = argparse.ArgumentParser()
        pipeline.add_scan_arguments(parser)
        args = parser.parse_args([str(self.base), "--engines", "none", "--image-archive", str(archive),
                                  "--image-sbom", "--base-image", str(archive), "--base-image-digest", digest,
                                  "--image-platform", "linux/arm64", "--image-platform", "linux/arm64"])
        self.assertEqual(pipeline.options_from_args(args).image_platforms, ["linux/arm64"])
        args = parser.parse_args([str(self.base), "--engines", "none", "--image-archive", str(archive),
                                  "--image-platform", "linux/arm64", "--image-platform", "linux/amd64",
                                  "--image-platform", "linux/arm64"])
        self.assertEqual(pipeline.options_from_args(args).image_platforms, ["linux/arm64", "linux/amd64"])
        self.assertEqual(pipeline.options_from_args(parser.parse_args([str(self.base)])).image_platforms, [])
        # --image-sbom with several platforms or all makes one SBOM per scanned image (#87); one platform keeps
        # the single-image SBOM.
        for platforms, per_image in ((["linux/amd64", "linux/arm64"], True), (["all"], True),
                                     (["linux/amd64"], False)):
            args = parser.parse_args([str(self.base), "--engines", "none", "--image-archive", str(archive),
                                      "--image-sbom", *(a for p in platforms for a in ("--image-platform", p))])
            options = pipeline.options_from_args(args)
            with self.subTest(platforms=platforms):
                self.assertEqual((options.image_sbom_formats, options.sbom_formats),
                                 (["cyclonedx-json"], []) if per_image else ([], ["cyclonedx-json"]))
        # API callers get the same checks before any engine starts.
        with mock.patch.object(engines, "run_engines", side_effect=AssertionError("engines started")):
            for options, message in ((ScanOptions(self.base, engines="none", image_platforms=["all"]),
                                      "--image-platform requires at least one local image archive"),
                                     (ScanOptions(self.base, engines="none", image_archive=[archive],
                                                  image_platforms=["PRIVATE_CANARY"]), "invalid image platform"),
                                     # The single-image SBOM of the API still needs one platform.
                                     (ScanOptions(self.base, engines="none", image_archive=[archive],
                                                  image_sbom=True, sbom_formats=["cyclonedx-json"],
                                                  image_platforms=["all"]),
                                      "--image-sbom requires one image platform")):
                with self.assertRaises(ValueError) as caught:
                    pipeline.execute(options)
                self.assertEqual(str(caught.exception), message)
        run = subprocess.run([sys.executable, "-m", "crab_risk_scan", "ci", str(self.base), "--engines", "none",
                              "--image-platform", "all"], capture_output=True, text=True)
        self.assertEqual(run.returncode, 2)
        self.assertIn("--image-platform requires at least one local image archive", run.stderr + run.stdout)


class IndexResolutionTests(Fixture):
    def test_explicit_selection_by_os_architecture_variant(self):
        for variant in ("v8", None):
            with self.subTest(arm64_config_variant=variant):
                digests = multi_platform_layout(self.path, arm64_config_variant=variant)
                rows = entries(self.path, ["linux/amd64", "linux/arm64"])
                arm64 = "linux/arm64/v8" if variant else "linux/arm64"
                self.assertEqual(by_status(rows), sorted([
                    ("linux/amd64", "scanned", None), (arm64, "scanned", None),
                    ("linux/arm/v7", "skipped", "not_requested"), ("windows/amd64", "skipped", "not_requested"),
                    ("unknown/unknown", "skipped", "attestation")]))
                self.assertEqual({row["index_digest"] for row in rows}, {digests["index"]})
                self.assertEqual([row["image_digest"] for row in rows],
                                 [digests[name] for name in ("amd64", "arm64", "arm/v7", "windows", "attestation")])
                self.assertEqual([row.get("requested") for row in rows],
                                 ["linux/amd64", "linux/arm64", None, None, None])
                for request in ("linux/arm64/v8", "linux/arm64"):
                    scanned = [row for row in entries(self.path, [request]) if row["status"] == "scanned"]
                    self.assertEqual([row["image_digest"] for row in scanned], [digests["arm64"]])
        rows = entries(self.path, ["linux/ppc64le"])
        self.assertEqual(rows[-1], {"input": 1, "platform": "linux/ppc64le", "status": "unavailable",
                                    "requested": "linux/ppc64le", "index_digest": digests["index"],
                                    "reason": "image_platform_unavailable"})
        self.assertNotIn("scanned", {row["status"] for row in rows})
        # The requested child itself is absent from the export: missing, never a silent skip.
        rows = entries(self.path, ["linux/arm/v7"])
        self.assertIn(("linux/arm/v7", "missing", "image_platform_missing"), by_status(rows))

    def test_all_means_every_linux_platform(self):
        multi_platform_layout(self.path)
        rows = entries(self.path, ["all"])
        self.assertEqual(by_status(rows), sorted([
            ("linux/amd64", "scanned", None), ("linux/arm64/v8", "scanned", None),
            ("linux/arm/v7", "missing", "image_platform_missing"),
            ("windows/amd64", "skipped", "image_platform_unsupported"),
            ("unknown/unknown", "skipped", "attestation")]))
        rows = entries(self.path, ["windows/amd64"])
        self.assertIn(("windows/amd64", "unsupported", "image_platform_unsupported"), by_status(rows))
        self.assertIn("unsupported", pipeline.INCOMPLETE_PLATFORMS)
        self.assertNotIn("skipped", pipeline.INCOMPLETE_PLATFORMS)
        # An attestation descriptor that also carries artifactType is still an attestation, not unsupported.
        typed = self.base / "typed.tar"
        multi_platform_layout(typed, missing=False, extra_children=[lambda files: dict(
            image(files, "oci", "unknown", [b"\1" * 1024], os_name="unknown", user=None, annotations=ATTESTATION),
            artifactType="application/vnd.docker.attestation.manifest.v1+json")])
        rows = by_status(entries(typed, ["linux/amd64", "linux/arm64"]))
        self.assertEqual(rows.count(("unknown/unknown", "skipped", "attestation")), 2)
        self.assertFalse({row[1] for row in rows} & pipeline.INCOMPLETE_PLATFORMS)
        # Without the annotation, artifactType stays unsupported.
        multi_platform_layout(typed, missing=False, extra_children=[lambda files: dict(
            image(files, "oci", "unknown", [b"\1" * 1024], os_name="unknown", user=None),
            artifactType="application/vnd.example+json")])
        self.assertIn(("unknown/unknown", "unsupported", "image_archive_unsupported"),
                      by_status(entries(typed, ["linux/amd64"])))
        complete = self.base / "complete.tar"
        multi_platform_layout(complete, missing=False)
        result = run_scan(self, [complete], ["all"])
        self.assertEqual(result.report["container_coverage"]["image-config"]["status"], "complete")
        self.assertEqual(result.exit_code, 0)
        self.assertEqual(len(result.report["image_archives"]), 2)
        result = run_scan(self, [complete], ["windows/amd64"])
        self.assertEqual(result.report["container_coverage"]["image-config"]["reasons"],
                         ["image_platform_unsupported"])
        self.assertEqual(result.exit_code, 2)
        self.assertNotIn("image_archives", result.report)

    def test_request_overlap_and_ambiguity(self):
        digests = multi_platform_layout(self.path)
        rows = entries(self.path, ["linux/arm64", "linux/arm64/v8"])
        scanned = [row for row in rows if row["status"] == "scanned"]
        self.assertEqual([(row["image_digest"], row["requested"]) for row in scanned],
                         [(digests["arm64"], "linux/arm64")])
        self.assertNotIn("unavailable", {row["status"] for row in rows})

        def arm(files):
            layer = [packages_layer(("widget", "1.0.0"))]
            return [image(files, "oci", "arm", layer, variant="v6"), image(files, "oci", "arm", layer, variant="v7")]
        path, _, children = self.index_layout(arm)
        rows = entries(path, ["linux/arm", "linux/arm/v7"])
        self.assertEqual([(row["platform"], row["status"], row.get("requested"), row.get("reason")) for row in rows], [
            ("linux/arm/v6", "skipped", None, "not_requested"),
            ("linux/arm/v7", "scanned", "linux/arm/v7", None),
            ("linux/arm", "ambiguous", "linux/arm", "image_platform_ambiguous")])
        self.assertEqual(rows[1]["image_digest"], children[1]["digest"])

        def undeclared(files):
            amd64 = image(files, "oci", "amd64", [packages_layer(("widget", "1.0.0"))])
            lost = image(files, "oci", "arm64", [packages_layer(("urllib3", "1.24.1"))], platform=False)
            manifest = json.loads(files["blobs/sha256/" + lost["digest"][7:]])
            del files["blobs/sha256/" + manifest["config"]["digest"][7:]]
            invalid = image(files, "oci", "s390x", [packages_layer(("widget", "1.0.0"))],
                            platform={"os": "PRIVATE_CANARY", "architecture": "x"})
            return [amd64, lost, invalid]
        path, _, _ = self.index_layout(undeclared)
        rows = entries(path, ["linux/amd64"])
        self.assertEqual(by_status(rows), sorted([("linux/amd64", "scanned", None),
                                                  ("unknown", "missing", "image_platform_missing"),
                                                  ("unknown", "unknown", "image_platform_unknown")]))
        self.assertNotIn("PRIVATE_CANARY", json.dumps(rows))
        result = run_scan(self, [path], ["linux/amd64"])
        self.assertEqual(result.exit_code, 2)
        self.assertEqual(result.report["container_coverage"]["image-config"]["reasons"],
                         ["image_platform_missing", "image_platform_unknown"])
        self.assertEqual(sorted(e["reason"] for e in result.report["errors"]),
                         ["image_platform_missing", "image_platform_unknown"])
        self.assertNotIn("PRIVATE_CANARY", json.dumps(result.report))

    def test_root_index_rules(self):
        files = {"oci-layout": _bytes({"imageLayoutVersion": "1.0.0"})}
        amd64 = image(files, "oci", "amd64", [packages_layer(("widget", "1.0.0"))])
        arm64 = image(files, "oci", "arm64", [packages_layer(("widget", "1.0.0"))], variant="v8")
        files["index.json"] = _bytes({"schemaVersion": 2, "manifests": [amd64, arm64]})
        write_layout(self.path, files)
        rows = entries(self.path, ["all"])
        self.assertEqual([(row["platform"], row["status"]) for row in rows],
                         [("linux/amd64", "scanned"), ("linux/arm64/v8", "scanned")])
        self.assertFalse(any("index_digest" in row for row in rows))
        rows = entries(self.path, ["all"], selector=arm64["digest"])
        self.assertEqual([(row["image_digest"], row["status"]) for row in rows], [(arm64["digest"], "scanned")])
        with self.assertRaises(ImageArchiveError) as caught:
            entries(self.path, ["all"], selector="sha256:" + "0" * 64)
        self.assertEqual(caught.exception.reason, "image_archive_unsupported")
        # The legacy path still refuses several direct manifests without a selector.
        self.assertEqual(prepare_image(self.path), (None, "image_archive_unsupported"))

        digests = multi_platform_layout(self.path)
        rows = entries(self.path, ["all"], selector=digests["index"])
        self.assertEqual(sum(row["status"] == "scanned" for row in rows), 2)
        files = digests["files"]
        root = json.loads(files["index.json"])["manifests"][0]
        for label, manifests in (("index and manifest", [root, amd64]),
                                 ("two indexes", [root, dict(root, digest=digests["arm64"])]), ("empty", [])):
            with self.subTest(label):
                write_layout(self.path, files | {"index.json": _bytes({"schemaVersion": 2, "manifests": manifests})})
                with self.assertRaises(ImageArchiveError) as caught:
                    entries(self.path, ["all"])
                self.assertEqual(caught.exception.reason, "image_archive_unsupported")
        # The same index listed twice under two names is one index with both names.
        twice = [root, dict(root, annotations={"org.opencontainers.image.ref.name": "app:latest"})]
        write_layout(self.path, files | {"index.json": _bytes({"schemaVersion": 2, "manifests": twice})})
        images = [entry.image for entry in iter_platforms(self.path, ["all"]) if entry.status == "scanned"]
        self.assertEqual([found.tags for found in images], [{"app:1", "app:latest"}] * 2)
        conflicting = [root, dict(root, size=root["size"] + 1)]
        write_layout(self.path, files | {"index.json": _bytes({"schemaVersion": 2, "manifests": conflicting})})
        with self.assertRaises(ImageArchiveError):
            entries(self.path, ["all"])
        # A plain single-image layout is its own one-entry index.
        single = write_image_archive(self.base / "single.tar", "1000")
        rows = entries(self.base / "single.tar", ["linux/amd64"])
        self.assertEqual([(row["image_digest"], row["status"]) for row in rows], [(single, "scanned")])

    def test_docker_manifest_list(self):
        digests = multi_platform_layout(self.path, index_type="docker")
        scanned = [entry for entry in iter_platforms(self.path, ["all"]) if entry.status == "scanned"]
        self.assertEqual([(e.platform, e.image_digest, e.index_digest) for e in scanned],
                         [("linux/amd64", digests["amd64"], digests["index"]),
                          ("linux/arm64/v8", digests["arm64"], digests["index"])])
        self.assertEqual({e.image.kind for e in scanned}, {"manifest"})

    def test_docker_save_has_one_platform(self):
        files, manifest_digest = _layout("1000")
        manifest = json.loads(files["blobs/sha256/" + manifest_digest[7:]])
        config = manifest["config"]["digest"][7:]
        layer = manifest["layers"][0]["digest"][7:]
        entry = {"Config": config + ".json", "RepoTags": ["demo:1"], "Layers": ["a/layer.tar"]}
        _tar(self.path, [("manifest.json", _bytes([entry])), (entry["Config"], files["blobs/sha256/" + config]),
                         ("a/layer.tar", files["blobs/sha256/" + layer])])
        rows = entries(self.path, ["linux/amd64"])
        self.assertEqual(rows, [{"input": 1, "platform": "linux/amd64", "status": "scanned",
                                 "requested": "linux/amd64", "image_digest": "sha256:" + config}])
        rows = entries(self.path, ["linux/arm64"])
        self.assertEqual(by_status(rows), [("linux/amd64", "skipped", "not_requested"),
                                           ("linux/arm64", "unavailable", "image_platform_unavailable")])

    def test_no_host_substitution(self):
        multi_platform_layout(self.path)
        seen = []
        for machine, host in (("x86_64", "linux-x86_64"), ("aarch64", "linux-aarch64"), ("arm64", "darwin-arm64")):
            with mock.patch("platform.machine", return_value=machine), \
                    mock.patch.object(engines, "current_platform", return_value=host):
                seen.append((entries(self.path, ["linux/ppc64le"]), entries(self.path, ["all"])))
        self.assertEqual(seen[0], seen[1])
        self.assertEqual(seen[0], seen[2])
        self.assertEqual(seen[0][0][-1]["status"], "unavailable")
        self.assertNotIn("scanned", {row["status"] for row in seen[0][0]})
        for module in ("image_config.py", "image_targets.py"):
            source = (ROOT / "crab_risk_scan" / module).read_text(encoding="utf-8")
            self.assertNotIn("current_platform", source)
            self.assertIsNone(re.search(r"^\s*(?:import platform|from platform )", source, re.M))
        # Without --image-platform the legacy reader still refuses an index.
        self.assertEqual(prepare_image(self.path), (None, "image_archive_unsupported"))

    def test_descriptor_platform_must_match_config(self):
        def liars(files):
            layer = [packages_layer(("widget", "1.0.0"))]
            return [image(files, "oci", "amd64", layer),
                    image(files, "oci", "amd64", layer, user="0", platform={"os": "linux", "architecture": "s390x"}),
                    image(files, "oci", "arm", layer, variant="v6",
                          platform={"os": "linux", "architecture": "arm", "variant": "v7"})]
        path, _, _ = self.index_layout(liars)
        rows = entries(path, ["all"])
        self.assertEqual([(row["platform"], row["status"], row.get("reason")) for row in rows], [
            ("linux/amd64", "scanned", None), ("linux/s390x", "failed", "image_archive_invalid"),
            ("linux/arm/v7", "failed", "image_archive_unsupported")])

        def cased(files):
            return [image(files, "oci", "arm64", [packages_layer(("widget", "1.0.0"))],
                          platform={"os": "linux", "architecture": "arm64", "Variant": "v8"})]
        path, _, _ = self.index_layout(cased)
        self.assertEqual(by_status(entries(path, ["all"])), [("unknown", "unknown", "image_platform_unknown")])
        files, _ = _layout("1000", config_fields={"Variant": "v8"})
        _tar(self.path, files.items())
        self.assertEqual(prepare_image(self.path), (None, "image_archive_invalid"))
        # Legacy relaxation: a descriptor arm64/v8 over a config without a variant is the same platform.
        platform = {"os": "linux", "architecture": "arm64", "variant": "v8"}
        files, digest = _layout("1000", config_fields={"architecture": "arm64"},
                                index_edit=lambda index: index["manifests"][0].update(platform=platform))
        _tar(self.path, files.items())
        found, error = prepare_image(self.path)
        self.assertEqual((error, found.digest, found.platform), (None, digest, "linux/arm64"))
        files, _ = _layout("1000", config_fields={"architecture": "arm64", "variant": "v7"},
                           index_edit=lambda index: index["manifests"][0].update(platform=platform))
        _tar(self.path, files.items())
        self.assertEqual(prepare_image(self.path), (None, "image_archive_unsupported"))

    def test_limits(self):
        def many(files):
            child = image(files, "oci", "amd64", [packages_layer(("widget", "1.0.0"))])
            return [child] * 65
        path, _, _ = self.index_layout(many)
        with self.assertRaises(ImageArchiveError) as caught:
            entries(path, ["all"])
        self.assertEqual(caught.exception.reason, "image_archive_limit")
        multi_platform_layout(self.path, missing=False)
        rows = entries(self.path, ["all"], limit=1)
        self.assertEqual([(row["platform"], row["status"], row.get("reason")) for row in rows[:2]],
                         [("linux/amd64", "scanned", None), ("linux/arm64/v8", "failed", "image_platform_limit")])

        def nested(files):
            inner = _put(files, INDEX["oci"], _bytes({"schemaVersion": 2, "manifests": []}))
            inner["platform"] = {"os": "linux", "architecture": "riscv64"}
            return [image(files, "oci", "amd64", [packages_layer(("widget", "1.0.0"))]), inner]
        path, _, _ = self.index_layout(nested)
        rows = entries(path, ["linux/amd64"])
        self.assertEqual(by_status(rows), [("linux/amd64", "scanned", None),
                                           ("linux/riscv64", "unsupported", "image_index_nested")])

    def test_cumulative_budget(self):
        multi_platform_layout(self.path, shared_layer=True, missing=False)
        shared = packages_layer(*((f"pkg{i}", "1.0.0") for i in range(4)))
        expected = [("linux/amd64", "scanned", None), ("linux/arm64/v8", "failed", "image_platform_limit")]
        # Without a total cap that binds, both children have their own full budget.
        self.assertEqual([(r["platform"], r["status"], r.get("reason")) for r in entries(self.path, ["all"])][:2],
                         [("linux/amd64", "scanned", None), ("linux/arm64/v8", "scanned", None)])
        # Both children read the same layer blob; the input's total stops the second.
        for constant, value in (("_MAX_INDEX_BYTES", len(shared) * 3 // 2), ("_MAX_INDEX_ENTRIES", 6),
                                ("_MAX_INDEX_ENTRIES", 4)):
            with self.subTest(constant=constant, value=value), mock.patch.object(image_config, constant, value):
                rows = entries(self.path, ["all"])
                self.assertEqual([(r["platform"], r["status"], r.get("reason")) for r in rows][:2], expected)

    def test_index_and_child_digests_preserved(self):
        digests = multi_platform_layout(self.path)
        write_layout(self.path, digests["files"] | {"unrelated": b"PRIVATE_CANARY"})
        work, made, child = self.exports()
        checked = []
        for entry in iter_platforms(self.path, ["all"], child=child):
            if entry.status == "scanned":
                found = entry.image
                self.assertEqual(entry.image_digest, found.digest)
                self.assertEqual(found.index_digest, digests["index"])
                self.assertEqual(found.archive, made[-1])
                self.assertEqual(prepare_image(found.archive)[0].digest, found.config_digest)
                self.assertNotIn(b"PRIVATE_CANARY", found.archive.read_bytes())
                with tarfile.open(found.archive) as export:
                    top = sorted(m.name for m in export.getmembers() if "/" not in m.name)
                self.assertEqual(top, sorted(["manifest.json", found.config_digest[7:] + ".json"]))
                checked.append(found.digest)
                found.archive.unlink()
            elif entry.status == "missing":
                self.assertEqual(entry.image_digest, digests["arm/v7"])
        self.assertEqual(checked, [digests["amd64"], digests["arm64"]])

    def test_missing_child_manifest_and_layer(self):
        def absent(files):
            layer = packages_layer(("requests", "2.19.0"))
            amd64 = image(files, "oci", "amd64", [packages_layer(("widget", "1.0.0")), layer])
            del files["blobs/sha256/" + _digest(layer)[7:]]
            arm = image(files, "oci", "arm", [packages_layer(("widget", "1.0.0"))], variant="v7")
            del files["blobs/sha256/" + arm["digest"][7:]]
            return [amd64, arm, image(files, "oci", "arm64", [packages_layer(("urllib3", "1.24.1"))])]
        for directory in (False, True):
            with self.subTest(directory=directory):
                path, _, _ = self.index_layout(absent, directory=directory)
                work, made, child = self.exports()
                rows = []
                for entry in iter_platforms(path, ["all"], child=child):
                    rows.append(entry.as_dict(1))
                    if entry.image:
                        entry.image.archive.unlink()
                self.assertEqual(by_status(rows), [("linux/amd64", "missing", "image_platform_missing"),
                                                   ("linux/arm/v7", "missing", "image_platform_missing"),
                                                   ("linux/arm64", "scanned", None)])
                # Partial exports of the missing children are removed before the next child starts.
                self.assertEqual(list(work.glob("image-*-*.tar")), [])


def run_scan(test, archives, platforms, **options):
    repo = test.base / "repo"
    repo.mkdir(exist_ok=True)
    cache = test.base / "cache"
    cache.mkdir(exist_ok=True)
    options.setdefault("engines", "none")
    return pipeline.execute(ScanOptions(repo, image_archive=list(archives), image_platforms=platforms,
                                        cache_dir=cache, **options))


def fake_trivy(test):
    """Stand-in for the trivy-image engine: one synthetic report per private export, streaming checked."""
    calls = []

    def run(options, work, *, archive=None, omit_image=False, into=None):
        if archive is None:
            return []
        test.assertEqual(sorted(Path(work).glob("image-*.tar")), [archive])  # one export at a time
        with tarfile.open(archive) as export:
            config_name = json.load(export.extractfile("manifest.json"))[0]["Config"]
            arch = json.load(export.extractfile(config_name))["architecture"]
        rows = [{"VulnerabilityID": "CVE-2099-0001", "PkgName": "widget", "InstalledVersion": "1.0.0",
                 "Severity": "HIGH", "PkgIdentifier": {"PURL": "pkg:pypi/widget@1.0.0"}}]
        if arch == "amd64":
            rows.append({"VulnerabilityID": "CVE-2099-0002", "PkgName": "requests", "InstalledVersion": "2.19.0",
                         "Severity": "MEDIUM", "PkgIdentifier": {"PURL": "pkg:pypi/requests@2.19.0"}})
        else:
            rows.append({"VulnerabilityID": "CVE-2099-0003", "PkgName": "urllib3", "InstalledVersion": "1.24.1",
                         "Severity": "LOW", "PkgIdentifier": {"PURL": "pkg:pypi/urllib3@1.24.1"}})
        doc = {"SchemaVersion": 2, "ArtifactType": "container_image", "Trivy": {"Version": "0.72.0"},
               "Metadata": {"ImageID": "sha256:" + config_name.removesuffix(".json")},
               "Results": [{"Class": "lang-pkgs", "Type": "python-pkg", "Target": "Python", "Vulnerabilities": rows}]}
        report = Path(work) / f"trivy-{len(calls)}.json"
        report.write_text(json.dumps(doc), encoding="utf-8")
        calls.append(arch)
        return [("trivy-image", report, {"origin": "engine", "status": "complete", "version": "0.72.0"})]
    run.calls = calls
    return run


class PlatformScanTests(Fixture):
    def test_identical_cve_retains_each_platform(self):
        for directory in (False, True):
            with self.subTest(directory=directory):
                path = self.base / ("layout" if directory else "index.tar")
                digests = multi_platform_layout(path, directory=directory)
                fake = fake_trivy(self)
                with mock.patch.object(engines, "run_engines", fake):
                    result = run_scan(self, [path], ["all"], engines="trivy-image")
                report = validate(result.report)
                self.assertEqual(fake.calls, ["amd64", "arm64"])
                shared = [hit for hit in report["findings"] if hit["rule"] == "CVE-2099-0001"]
                self.assertEqual(sorted(hit["image_digest"] for hit in shared),
                                 sorted([digests["amd64"], digests["arm64"]]))
                self.assertEqual(len({hit["fingerprint"] for hit in shared}), 2)
                self.assertEqual(len({tuple(hit["inputs"]) for hit in shared}), 2)
                groups = [g for g in report["groups"] if set(g["observations"]) & {h["fingerprint"] for h in shared}]
                self.assertEqual(len(groups), 2)
                self.assertEqual({g["image_digest"] for g in groups}, {digests["amd64"], digests["arm64"]})
                rules = {(hit["rule"], hit["image_digest"]) for hit in report["findings"]}
                self.assertIn(("CVE-2099-0002", digests["amd64"]), rules)
                self.assertNotIn(("CVE-2099-0002", digests["arm64"]), rules)
                self.assertIn(("CVE-2099-0003", digests["arm64"]), rules)
                self.assertNotIn(("CVE-2099-0003", digests["amd64"]), rules)
                self.assertEqual([(row["platform"], row["packages"], row["index_digest"])
                                  for row in report["image_archives"]],
                                 [("linux/amd64", "complete", digests["index"]),
                                  ("linux/arm64/v8", "complete", digests["index"])])
                self.assertEqual(by_status(report["image_platforms"]), sorted([
                    ("linux/amd64", "scanned", None), ("linux/arm64/v8", "scanned", None),
                    ("linux/arm/v7", "missing", "image_platform_missing"),
                    ("windows/amd64", "skipped", "image_platform_unsupported"),
                    ("unknown/unknown", "skipped", "attestation")]))
                scope = report["container_coverage"]["image-config"]
                self.assertEqual((scope["status"], scope["reasons"], scope["targets"]),
                                 ("partial", ["image_platform_missing"], 3))
                self.assertIn({"producer": "crab", "reason": "image_platform_missing"}, report["errors"])
                self.assertEqual(result.exit_code, 2)

    def test_all_without_a_linux_child_is_incomplete(self):
        """`all` that selects nothing (no Linux child, or no child at all) must not pass as an empty scan."""
        def windows(files):
            return [image(files, "oci", "amd64", [packages_layer(("widget", "1.0.0"))], os_name="windows", user=None)]

        def attestation(files):
            return [image(files, "oci", "unknown", [b"\0" * 1024], os_name="unknown", user=None,
                          annotations=ATTESTATION)]

        save = self.base / "windows-save.tar"
        files, manifest_digest = _layout(None, "windows")
        manifest = json.loads(files["blobs/sha256/" + manifest_digest[7:]])
        config, layer = manifest["config"]["digest"][7:], manifest["layers"][0]["digest"][7:]
        entry = {"Config": config + ".json", "RepoTags": ["demo:1"], "Layers": ["a/layer.tar"]}
        _tar(save, [("manifest.json", _bytes([entry])), (entry["Config"], files["blobs/sha256/" + config]),
                    ("a/layer.tar", files["blobs/sha256/" + layer])])
        cases = {"empty": lambda files: [], "windows": windows, "attestation": attestation}
        for name, build in cases.items():
            cases[name] = self.index_layout(build, path=self.base / f"{name}.tar")[:2]
        cases["docker-save"] = save, None
        for name, (path, index) in cases.items():
            with self.subTest(case=name):
                rows = entries(path, ["all"])
                expected = {"input": 1, "platform": "all", "status": "unavailable", "requested": "all",
                            "reason": "image_platform_unavailable"}
                if index:
                    expected["index_digest"] = index
                self.assertEqual(rows[-1], expected)
                self.assertNotIn("scanned", {row["status"] for row in rows})
                result = run_scan(self, [path], ["all"])
                report = validate(result.report)
                scope = report["container_coverage"]["image-config"]
                self.assertEqual((scope["status"], scope["reasons"]), ("partial", ["image_platform_unavailable"]))
                self.assertEqual(report["errors"], [{"producer": "crab", "reason": "image_platform_unavailable"}])
                self.assertIn(expected, report["image_platforms"])
                self.assertNotIn("image_archives", report)
                self.assertEqual(result.exit_code, 2)
                # The legacy path refuses the same input, so neither path passes silently.
                self.assertEqual(run_scan(self, [path], []).exit_code, 2)
        # An entry that is already incomplete is reported on its own, with no extra request entry.
        digests = multi_platform_layout(self.path)
        rows = entries(self.path, ["all"], selector=digests["index"])
        self.assertNotIn("all", {row["platform"] for row in rows})

    def test_platform_errors_do_not_name_an_import(self):
        """errors[].input is an imports[] position; the archive ordinal stays in image_platforms[].input."""
        multi_platform_layout(self.path)
        bandit = self.base / "bandit.json"
        bandit.write_text(json.dumps({"results": [], "errors": []}), encoding="utf-8")
        result = run_scan(self, [self.path], ["all"], imports=[("bandit", bandit)])
        report = validate(result.report)
        self.assertEqual([(row["input"], row["producer"]) for row in report["imports"]], [(1, "bandit")])
        crab = [error for error in report["errors"] if error.get("producer") == "crab"]
        self.assertEqual(crab, [{"producer": "crab", "reason": "image_platform_missing"}])
        self.assertEqual({row["input"] for row in report["image_platforms"]}, {1})
        self.assertIn("| image\\_platform\\_missing | crab |  |", reports.render(report, "markdown").decode())
        self.assertEqual(result.exit_code, 2)

    def test_image_select_help_names_the_index_rule(self):
        parser = argparse.ArgumentParser()
        pipeline.add_scan_arguments(parser)
        text, = [action.help for action in parser._actions if "--image-select" in action.option_strings]
        self.assertEqual("select one OCI manifest digest (or, with --image-platform, an index digest) or a Docker "
                      "config digest from an archive", text)

    def test_multi_archive_requests_are_per_input(self):
        paths = []
        for arch in ("amd64", "arm64"):
            files, _ = _layout("1000", config_fields={"architecture": arch})
            paths.append(self.base / f"{arch}.tar")
            _tar(paths[-1], files.items())
        result = run_scan(self, paths, ["linux/amd64", "linux/arm64"])
        report = validate(result.report)
        self.assertEqual([(row["input"], row["platform"], row["status"]) for row in report["image_platforms"]], [
            (1, "linux/amd64", "scanned"), (1, "linux/arm64", "unavailable"),
            (2, "linux/arm64", "scanned"), (2, "linux/amd64", "unavailable")])
        self.assertEqual(result.exit_code, 2)
        self.assertEqual(len(report["image_archives"]), 2)
        result = run_scan(self, paths, [])
        self.assertEqual((result.exit_code, len(result.report["image_archives"])), (0, 2))
        self.assertNotIn("image_platforms", result.report)

    def test_row_budget_keeps_one_row_per_later_input(self):
        multi_platform_layout(self.path, missing=False)
        others = []
        for number in range(15):
            others.append(self.base / f"single-{number}.tar")
            write_image_archive(others[-1], str(1000 + number))
        result = run_scan(self, [self.path, *others], ["all"])
        report = validate(result.report)
        self.assertEqual(len(report["image_archives"]), 16)
        self.assertIn(("linux/arm64/v8", "failed", "image_platform_limit"), by_status(report["image_platforms"]))
        self.assertEqual(result.exit_code, 2)

    def test_image_targets_resolve_index_digests(self):
        for variant in ("v8", None):
            with self.subTest(arm64_config_variant=variant):
                digests = multi_platform_layout(self.path, arm64_config_variant=variant)
                images = [entry.image for entry in iter_platforms(self.path, ["all"]) if entry.status == "scanned"]
                inventory = Inventory()
                index = digests["index"]
                inventory.dockerfile("Dockerfile", f"FROM --platform=linux/arm64 app@{index}\n"
                                                   f"FROM app@{index}\nFROM app:1\nFROM --platform=linux/amd64 app:1\n")
                rows = inventory.resolve(images)
                self.assertEqual([(row["status"], row.get("image_digest")) for row in rows], [
                    ("matched", digests["arm64"]), ("ambiguous", None), ("ambiguous", None),
                    ("matched", digests["amd64"])])
                self.assertEqual(rows[0]["platform"], "linux/arm64/v8" if variant else "linux/arm64")

    def test_reference_without_platform_needs_every_linux_child(self):
        # Only amd64 is scanned: a reference to the index or its tag may run the unscanned arm64 child.
        digests = multi_platform_layout(self.path, missing=False)
        index, amd64 = digests["index"], digests["amd64"]
        dockerfile = self.base / "repo" / "Dockerfile"
        dockerfile.parent.mkdir()
        dockerfile.write_text(
            f"FROM registry.example/app@{index}\nFROM app:1\n"
            f"FROM --platform=linux/amd64 registry.example/app@{index}\nFROM registry.example/app@{amd64}\n")
        result = run_scan(self, [self.path], ["linux/amd64"], discover_images=True)
        rows = validate(result.report)["image_targets"]
        self.assertEqual([(row["status"], row.get("image_digest"), row["platform"]) for row in rows], [
            ("ambiguous", None, None), ("ambiguous", None, None), ("matched", amd64, "linux/amd64"),
            ("matched", amd64, "linux/amd64")])
        self.assertEqual(result.exit_code, 2)
        self.assertIn({"producer": "crab", "reason": "image_ambiguous"}, result.report["errors"])
        # Windows and attestation entries cannot run on a Linux host and do not make the index partial.
        files = {"oci-layout": _bytes({"imageLayoutVersion": "1.0.0"})}
        children = [image(files, "oci", "amd64", [packages_layer(("widget", "1.0.0"))]),
                    image(files, "oci", "amd64", [packages_layer(("widget", "1.0.0"))], os_name="windows", user=None),
                    image(files, "oci", "unknown", [b"\0" * 1024], os_name="unknown", user=None,
                          annotations=ATTESTATION)]
        root = _put(files, INDEX["oci"], _bytes({"schemaVersion": 2, "mediaType": INDEX["oci"], "manifests": children}))
        files["index.json"] = _bytes({"schemaVersion": 2, "manifests": [root]})
        write_layout(self.path, files)
        dockerfile.write_text(f"FROM registry.example/app@{root['digest']}\n")
        result = run_scan(self, [self.path], ["linux/amd64"], discover_images=True)
        self.assertEqual([(row["status"], row.get("image_digest")) for row in result.report["image_targets"]],
                         [("matched", children[0]["digest"])])
        self.assertNotIn({"producer": "crab", "reason": "image_ambiguous"}, result.report["errors"])

class PlatformReportTests(Fixture):
    def test_markdown_and_ci_summary(self):
        from crab_risk_scan import runner
        digests = multi_platform_layout(self.path, user="")
        with mock.patch.object(engines, "run_engines", fake_trivy(self)):
            report = validate(run_scan(self, [self.path], ["all"], engines="trivy-image").report)
        markdown = reports.render(report, "markdown").decode()
        section = markdown.split("## Image platforms\n", 1)[1].split("\n## ", 1)[0]
        self.assertIn(f"| 1 | linux/amd64 | scanned |  | {digests['amd64']} | {digests['index']} | 3 |", section)
        self.assertIn("| 1 | linux/arm/v7 | missing | image\\_platform\\_missing |", section)
        self.assertIn("| 1 | unknown/unknown | skipped | attestation |", section)
        without = {key: value for key, value in report.items() if key != "image_platforms"}
        self.assertEqual(reports.render(without, "markdown").decode(),
                         markdown.replace("## Image platforms\n" + section + "\n", ""))
        lines = runner.summary_lines(report, exit_code=2)
        self.assertIn("Image platforms: 2 scanned, 2 skipped, 1 incomplete", lines)
        self.assertIn(f"Image platform linux/amd64 (input 1): scanned {digests['amd64']} of index {digests['index']}; "
                      "findings 3", lines)
        self.assertIn("Image platform linux/arm/v7 (input 1): missing (image_platform_missing)", lines)
        self.assertIn("Image platform windows/amd64 (input 1): skipped (image_platform_unsupported)", lines)
        self.assertFalse(any(line.startswith("Image platform") for line in runner.summary_lines(without, exit_code=2)))
        # Root configurations: CRAB-IMG-001 survives on each platform next to the package findings.
        self.assertEqual(sorted(hit["image_digest"] for hit in report["findings"] if hit["rule"] == "CRAB-IMG-001"),
                         sorted([digests["amd64"], digests["arm64"]]))

    def test_canaries_stay_out_of_every_format(self):
        def noisy(files):
            child = image(files, "oci", "amd64", [packages_layer(("widget", "1.0.0"))],
                          platform={"os": "linux", "architecture": "amd64", "os.version": "PRIVATE_CANARY",
                                    "os.features": ["PRIVATE_CANARY"]},
                          annotations={"org.example.note": "PRIVATE_CANARY"})
            bad = image(files, "oci", "amd64", [packages_layer(("widget", "1.0.0"))], user="0",
                        platform={"os": "linux", "architecture": "PRIVATE_CANARY/../x"})
            return [child, bad]
        path, _, _ = self.index_layout(noisy, root_annotations={"org.opencontainers.image.ref.name": "app:1",
                                                                "org.example.secret": "PRIVATE_CANARY"})
        repo = self.base / "repo"
        repo.mkdir()
        out = self.base / "out"
        for command in ("scan", "ci"):
            run = subprocess.run([sys.executable, "-m", "crab_risk_scan", command, str(repo), "--engines", "none",
                                  "--offline", "--image-archive", str(path), "--image-platform", "all",
                                  "--output-dir", str(out / command)], capture_output=True, text=True)
            self.assertEqual(run.returncode, 2, run.stderr[-2000:])
            self.assertNotIn("PRIVATE_CANARY", run.stdout + run.stderr)
            for name in pipeline.DIRECTORY_OUTPUTS:
                self.assertNotIn(b"PRIVATE_CANARY", (out / command / name).read_bytes(), name)
            report = validate(json.loads((out / command / "report.json").read_bytes()))
            self.assertIn(("unknown", "unknown", "image_platform_unknown"), by_status(report["image_platforms"]))
            for fmt in ("markdown", "html", "sarif", "csv", "json", "codequality", "vex"):
                self.assertNotIn(b"PRIVATE_CANARY", reports.render(report, fmt), fmt)

    @unittest.skipUnless(os.getenv("CRAB_ENGINE_DIR") and os.getenv("CRAB_CACHE_DIR"), "requires the Trivy DB")
    def test_live_trivy_keeps_each_platform(self):
        digests = multi_platform_layout(self.path, real_packages=True, missing=False)
        repo = self.base / "repo"
        repo.mkdir()
        out = self.base / "out"
        run = subprocess.run([sys.executable, "-m", "crab_risk_scan", "scan", str(repo), "--engines", "trivy-image",
                              "--offline", "--image-archive", str(self.path), "--image-platform", "all",
                              "--output-dir", str(out)], capture_output=True, text=True)
        self.assertEqual(run.returncode, 1, run.stderr[-2000:])
        report = validate(json.loads((out / "report.json").read_bytes()))
        shared = [hit for hit in report["findings"] if hit["rule"] == "CVE-2018-18074"]
        self.assertEqual(sorted(hit["image_digest"] for hit in shared), sorted([digests["amd64"], digests["arm64"]]))
        urllib3 = {hit["image_digest"] for hit in report["findings"] if hit.get("package", {}).get("name") == "urllib3"}
        self.assertEqual(urllib3, {digests["arm64"]})


if __name__ == "__main__":
    unittest.main()
