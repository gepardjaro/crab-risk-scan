"""Container evidence through both public commands; also runs in the network-isolated scanner image."""
import json
import os
from importlib.resources import files
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from image_fixtures import Image, docker_dual, docker_legacy, layer_tar, oci_layout, write_dir, write_tar
from test_image_config import write_image_archive

NATIVE = ("dockerfile", "compose", "image-config")
# Without an engine selection the image capabilities are skipped, never reported as clean.
NOT_RUN = {"image-packages": ("skipped", ["engine_not_selected"]),
           "image-secrets": ("skipped", ["image_secrets_unsupported"]),
           "image-sbom": ("skipped", ["not_requested"])}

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
            native = [row for name, row in report["container_coverage"].items() if name in NATIVE]
            self.assertEqual({(r["status"], r["findings"]) for r in native}, {("complete", 1)})
            self.assertEqual({name: (row["status"], row["reasons"]) for name, row in
                              report["container_coverage"].items() if name not in NATIVE}, NOT_RUN)
        self.dockerfile.write_text(dockerfile.format("1000"))
        self.compose.write_text("services:\n  web:\n    privileged: false\n")
        write_image_archive(self.archive, "1000:0")
        for report in self.commands(0, "--image-archive", self.archive, engines=engines):
            self.assertTrue(report["policy"]["passed"])
            self.assertEqual(report["findings"], [])
            native = [row for name, row in report["container_coverage"].items() if name in NATIVE]
            self.assertEqual({(r["status"], r["targets"], r["findings"]) for r in native}, {("complete", 1, 0)})
        for report in self.commands(0, "--trivy-image", package):
            self.assertEqual(report["container_coverage"]["image-config"]["status"], "skipped")

    def test_partial_scopes_do_not_discard_known_findings(self):
        self.dockerfile.write_text("FROM example:1\n")
        self.compose.write_text("services:\n  api:\n    pid: host\n    privileged: ${PRIV}\n")
        for report in self.commands(2, "--image-archive", self.archive):
            self.assertEqual([f["rule"] for f in report["findings"]], ["CRAB-COMPOSE-003"])
            self.assertEqual(set(report["container_coverage"]), {*NATIVE, *NOT_RUN})
            for name in NATIVE:
                self.assertEqual(report["container_coverage"][name]["status"], "partial")
                self.assertTrue(report["container_coverage"][name]["reasons"])
            self.assertNotIn("image_archive", report)   # nothing was recognized

    def test_docker_and_oci_exports_and_platform_selection(self):
        amd64, arm64 = Image("1000"), Image("0", arch="arm64", variant="v8")
        exports = {"legacy": write_tar(self.work / "legacy.tar", docker_legacy((amd64, ["app:1"]))),
                   "layout": write_dir(self.work / "layout", oci_layout(amd64))}
        for name, path in exports.items():
            with self.subTest(export=name):
                for report in self.commands(0, "--image-archive", path):
                    archive = report["image_archive"]
                    self.assertEqual(archive["config_digest"], amd64.config_digest)
                    self.assertEqual(archive["platform"], "linux/amd64")
                    self.assertEqual(report["container_coverage"]["image-config"]["image_digest"],
                                     archive["image_digest"])
        multi = write_tar(self.work / "multi.tar", oci_layout(amd64, arm64))
        for report in self.commands(2, "--image-archive", multi):
            self.assertEqual(report["errors"], [{"producer": "crab", "reason": "image_selection_ambiguous"}])
            self.assertEqual({(c["platform"], c["disposition"]) for c in report["image_archive"]["candidates"]},
                             {("linux/amd64", "not_selected"), ("linux/arm64/v8", "not_selected")})
        for report in self.commands(1, "--image-archive", multi, "--image-platform", "linux/arm64"):
            self.assertEqual(report["image_archive"]["manifest_digest"], arm64.manifest_digest)
            self.assertEqual([f["rule"] for f in report["findings"]], ["CRAB-IMG-001"])
            self.assertEqual(report["image_archive"]["candidates_total"], 2)

    def test_image_names_labels_and_files_stay_out_of_outputs(self):
        canary = "SYNTHETIC_CANARY_IMAGE"
        image = Image("0", labels={"note": canary}, layers=[layer_tar([(canary + ".txt", canary.encode())])])
        files = docker_dual(image, tags=(f"registry.example/{canary.lower()}:1",))
        archive = write_tar(self.work / "named.tar", files)
        for command in ("scan", "ci"):
            with self.subTest(command=command):
                out = self.work / command
                run = subprocess.run([sys.executable, "-m", "crab_risk_scan", command, str(self.repo), "--engines",
                                      "none", "--image-archive", str(archive), "--output-dir", str(out)],
                                     capture_output=True, text=True)
                self.assertEqual(run.returncode, 1, run.stderr)
                texts = [run.stdout, run.stderr] + [path.read_text(encoding="utf-8", errors="replace")
                                                    for path in out.iterdir() if path.is_file()]
                for text in texts:
                    self.assertNotIn(canary, text)
                    self.assertNotIn(canary.lower(), text)

    def test_image_flags_are_validated(self):
        write_image_archive(self.archive, "1000")
        for args in (["--image-platform", "linux/amd64"], ["--image-sbom", "x.cdx.json"],
                     ["--image-archive", self.archive, "--image-platform", "linux"],
                     ["--image-archive", self.archive, "--image-sbom", "image.json"],
                     ["--image-archive", self.archive, "--image-sbom", self.work / "out" / "sbom.cdx.json",
                      "--output-dir", self.work / "out", "--sbom"],
                     ["--image-archive", self.archive, "--image-sbom", "a.cdx.json", "--image-sbom", "a.cdx.json"]):
            for command in ("scan", "ci"):
                with self.subTest(args=args, command=command):
                    run = subprocess.run([sys.executable, "-m", "crab_risk_scan", command, str(self.repo),
                                          "--engines", "none", *map(str, args)], capture_output=True, text=True,
                                         cwd=self.work)
                    self.assertEqual(run.returncode, 2, run.stderr)
                    self.assertIn("error:", run.stderr)
        # The artifact folder's own files are reserved too, whether or not this run writes them.
        run = subprocess.run([sys.executable, "-m", "crab_risk_scan", "ci", str(self.repo), "--engines", "none",
                              "--image-archive", str(self.archive), "--image-sbom",
                              str(self.work / "crab-results" / "sbom.cdx.json")], capture_output=True, text=True,
                             cwd=self.work)
        self.assertEqual(run.returncode, 2, run.stderr)
        self.assertIn("already written by another output", run.stderr)
