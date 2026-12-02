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
