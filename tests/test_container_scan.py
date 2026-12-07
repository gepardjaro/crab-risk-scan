"""Container evidence through both public commands; also runs in the network-isolated scanner image."""
import json
import os
from importlib.resources import files
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from test_image_config import write_image_archive

try:
    from jsonschema import Draft202012Validator
except ImportError:  # Production scanner image intentionally omits the development validator.
    VALIDATOR = None
else:
    VALIDATOR = Draft202012Validator(json.loads(
        files("crab_risk_scan").joinpath("schemas/report-v3.schema.json").read_bytes()))


class ContainerScanTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name)
        self.repo = self.work / "repo"
        self.repo.mkdir()
        self.archive = self.work / "image.tar"
        self.dockerfile = self.repo / "app.Dockerfile"
        self.compose = self.repo / "compose.yaml"

    def commands(self, expected, *args, engines="none"):
        reports = []
        for command in ("scan", "ci"):
            with self.subTest(command=command, expected=expected):
                out = self.work / command
                run = subprocess.run([sys.executable, "-m", "crab_risk_scan", command, str(self.repo),
                                      "--engines", engines, "--offline", "--output-dir", str(out), *map(str, args)],
                                     capture_output=True, text=True)
                self.assertEqual(run.returncode, expected, (run.stderr + run.stdout)[-2000:])
                report = json.loads((out / "report.json").read_bytes())
                if VALIDATOR is not None:
                    VALIDATOR.validate(report)
                self.assertEqual(bool(report["errors"]), expected == 2)
                if command == "ci":
                    for name, row in report["container_coverage"].items():
                        self.assertIn(f"Native {name}: {row['status']}", run.stdout)
                reports.append(report)
        return reports

    def test_matched_findings_and_corrections(self):
        # The offline deployment harness supplies the pinned engine; unit jobs need no binaries.
        engines = "checkov" if os.environ.get("CRAB_ENGINE_DIR") else "none"
        dockerfile = 'FROM busybox:1.36 AS build\nUSER 0\nFROM busybox:1.36\nUSER {}\nHEALTHCHECK CMD ["true"]\n'
        self.dockerfile.write_text(dockerfile.format("root"))
        self.compose.write_text("services:\n  web:\n    privileged: true\n")
        digest = write_image_archive(self.archive, "0:1000")
        # A complete, clean package scan says nothing about the runtime user.
        package = self.work / "packages.json"
        package.write_text(json.dumps({"SchemaVersion": 2, "ArtifactType": "container_image",
                                      "Metadata": {"RepoDigests": ["example/app@" + digest]}, "Results": []}))
        for report in self.commands(1, "--image-archive", self.archive, "--trivy-image", package, engines=engines):
            hits = {f["rule"]: f for f in report["findings"]}
            expected = {"CRAB-CTR-001", "CRAB-COMPOSE-001", "CRAB-IMG-001"}
            if engines == "checkov":
                expected.add("CKV_DOCKER_8")
                self.assertEqual(hits["CKV_DOCKER_8"]["producer"], "checkov")
            self.assertEqual(set(hits), expected)
            self.assertEqual((hits["CRAB-CTR-001"]["path"], hits["CRAB-CTR-001"]["line"]), ("app.Dockerfile", 4))
            service = hits["CRAB-COMPOSE-001"]
            self.assertEqual((service["path"], service["line"], service["resource"]), ("compose.yaml", 3, "web"))
            image = hits["CRAB-IMG-001"]
            self.assertEqual((image["image_digest"], image["path"], image["line"], image["category"]),
                             (digest, None, None, "container"))
            self.assertEqual(len(report["groups"]), len(expected))
            self.assertFalse(report["policy"]["passed"])
            self.assertEqual(report["container_coverage"]["image-config"]["image_digest"], digest)
            self.assertEqual({(r["status"], r["findings"]) for r in report["container_coverage"].values()},
                             {("complete", 1)})
        self.dockerfile.write_text(dockerfile.format("1000"))
        self.compose.write_text("services:\n  web:\n    privileged: false\n")
        write_image_archive(self.archive, "1000:0")
        for report in self.commands(0, "--image-archive", self.archive, engines=engines):
            self.assertTrue(report["policy"]["passed"])
            self.assertEqual(report["findings"], [])
            self.assertEqual({(r["status"], r["targets"], r["findings"]) for r in report["container_coverage"].values()},
                             {("complete", 1, 0)})
        for report in self.commands(0, "--trivy-image", package):
            self.assertEqual(report["container_coverage"]["image-config"]["status"], "skipped")

    def test_partial_scopes_do_not_discard_known_findings(self):
        self.dockerfile.write_text("FROM example:1\n")
        self.compose.write_text("services:\n  api:\n    pid: host\n    privileged: ${PRIV}\n")
        for report in self.commands(2, "--image-archive", self.archive):
            self.assertEqual([f["rule"] for f in report["findings"]], ["CRAB-COMPOSE-003"])
            self.assertEqual(set(report["container_coverage"]), {"dockerfile", "compose", "image-config"})
            for row in report["container_coverage"].values():
                self.assertEqual(row["status"], "partial")
                self.assertTrue(row["reasons"])

    def test_discovery_pins_sources_and_deduplicates(self):
        digest = write_image_archive(self.archive, "1000")
        ref = "example/app@" + digest
        self.dockerfile.write_text(f"ARG BASE={ref}\nFROM ${{BASE}} AS builder\nFROM builder AS local\n"
                                   "FROM scratch\nCOPY --from=0 /a /b\nCOPY --from=local /c /d\n"
                                   f"COPY --from={ref} /x /y\nUSER 1000\n")
        self.compose.write_text(f"services:\n  app:\n    image: {ref}\n")
        for report in self.commands(0, "--discover-images", "--image-archive", self.archive,
                                    "--image-archive", self.archive):
            target, = report["image_targets"]
            self.assertEqual((target["reference"], target["image_digest"], target["status"]), (ref, digest, "matched"))
            self.assertEqual(target["sources"], [{"path": "app.Dockerfile", "stage": 0, "line": 2},
                                                  {"path": "app.Dockerfile", "stage": 2, "line": 7},
                                                  {"path": "compose.yaml", "service": "app", "line": 3}])
            self.assertEqual(len(report["image_archives"]), 1)
            self.assertEqual(report["container_coverage"]["image-config"]["targets"], 1)

    def test_missing_and_unresolved_images_retain_findings(self):
        self.dockerfile.write_text("FROM $HOME\nFROM acme/app:1\nUSER root\n")
        self.compose.write_text("services:\n  web:\n    image: https://user:PRIVATE_CANARY@example.test/a\n")
        for report in self.commands(2, "--discover-images"):
            self.assertEqual([row["status"] for row in report["image_targets"]],
                             ["unresolved", "unavailable", "unresolved"])
            self.assertNotIn("PRIVATE_CANARY", json.dumps(report))
            self.assertEqual(report["findings"][0]["rule"], "CRAB-CTR-001")
        for report in self.commands(1):
            self.assertEqual(report["image_targets"][1]["reference"], "acme/app:1")

    def test_directory_and_docker_save(self):
        from test_image_config import _layout, _tar, _bytes

        files, digest = _layout("1000")
        directory = self.work / "layout"
        for name, raw in files.items():
            dest = directory / name
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(raw)
        manifest = json.loads(files["blobs/sha256/" + digest[7:]])
        config = manifest["config"]["digest"][7:]
        layer = manifest["layers"][0]["digest"][7:]
        entry = {"Config": config + ".json", "RepoTags": ["docker.io/library/demo:latest"], "Layers": ["a/layer.tar"]}
        _tar(self.archive, [("manifest.json", _bytes([entry])), (entry["Config"], files["blobs/sha256/" + config]),
                            ("a/layer.tar", files["blobs/sha256/" + layer])])
        self.compose.write_text("services:\n  app:\n    image: ${APP:-demo}\n")
        for report in self.commands(0, "--image-archive", directory, "--image-archive", self.archive, "--discover-images"):
            oci, docker = report["image_archives"]
            self.assertEqual((oci["identity"], oci["image_digest"]), ("manifest", digest))
            self.assertEqual((docker["identity"], docker["image_digest"]), ("config", "sha256:" + config))
            self.assertEqual(report["image_targets"][0]["image_digest"], docker["image_digest"])
            self.assertEqual(report["container_coverage"]["image-config"]["targets"], 2)

    def test_missing_archive_engine(self):
        write_image_archive(self.archive, "1000")
        for report in self.commands(2, "--image-archive", self.archive, "--engine-path",
                                    f"trivy={self.work / 'missing'}", engines="trivy-image"):
            self.assertEqual(report["image_archives"][0]["packages"], "failed")
            self.assertEqual(report["image_archives"][0]["configuration"], "complete")

    @unittest.skipUnless(os.getenv("CRAB_ENGINE_DIR") and os.getenv("CRAB_CACHE_DIR"), "requires Trivy DB and Syft")
    def test_offline_archive_engines(self):
        from test_image_config import vulnerable_image

        digest = vulnerable_image(self.archive)
        self.compose.write_text("services:\n  web:\n    image: app:1\n")
        for report in self.commands(1, "--image-archive", self.archive, "--image-sbom", "--discover-images",
                                    engines="trivy-image"):
            self.assertEqual(report["inventory"]["image_digest"], digest)
            hits = [hit for hit in report["findings"] if hit["rule"] == "CVE-2018-18074"]
            self.assertEqual(len(hits), 1)
            self.assertEqual(hits[0]["image_digest"], digest)
            self.assertIsNone(hits[0]["path"])
            self.assertTrue(hits[0]["inventory_components"])
            self.assertEqual(report["image_archives"][0]["packages"], "complete")

    def test_platform_mismatch_and_ambiguous_tags(self):
        from test_image_config import _layout, _tar

        def tag(index):
            index["manifests"][0]["annotations"] = {"org.opencontainers.image.ref.name": "demo:1"}

        other = self.work / "arm.tar"
        for path, arch in ((self.archive, "amd64"), (other, "arm64")):
            files, _ = _layout("1000", config_fields={"architecture": arch}, index_edit=tag)
            _tar(path, files.items())
        self.dockerfile.write_text("FROM --platform=linux/arm64 demo:1\nUSER 1000\n")
        for report in self.commands(2, "--discover-images", "--image-archive", self.archive):
            self.assertEqual(report["image_targets"][0]["status"], "unavailable")
        both = ("--discover-images", "--image-archive", self.archive, "--image-archive", other)
        for report in self.commands(0, *both):
            self.assertEqual(report["image_targets"][0]["image_digest"], report["image_archives"][1]["image_digest"])
        self.dockerfile.write_text("FROM demo:1\nUSER 1000\n")
        for report in self.commands(2, *both):
            self.assertEqual(report["image_targets"][0]["status"], "ambiguous")
