"""Effective Compose is a separate, bounded offline assessment."""
import json
import tempfile
import unittest
from pathlib import Path

from test_reports import cli, validate

try:
    import yaml
except ImportError:
    yaml = None


@unittest.skipIf(yaml is None, "Compose extra required")
class RenderedComposeTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.repo = self.root / "repo"
        self.repo.mkdir()
        (self.repo / "compose.yaml").write_text(
            "services:\n  web: {privileged: true}\n  debug: {privileged: true, profiles: [debug]}\n")
        self.rendered = self.root / "deployment.yaml"
        self.mapping = self.root / "service-map.json"
        self.mapping.write_text(json.dumps({"version": 1, "services": [
            {"name": "web", "paths": ["web/"], "owners": ["@team/web"]}]}))

    def scan(self, command, expected, *args):
        folder = self.root / (command + "-out")
        run = cli(command, self.repo, "--engines", "none", "--offline", "--repository", "https://git.example/team/app",
                  "--output-dir", folder, "--compose-rendered", self.rendered, "--compose-deployment", "prod",
                  "--compose-profile", "production", "--compose-provenance", "build-123", "--service-map", self.mapping,
                  *args)
        self.assertEqual(run.returncode, expected, run.stderr + run.stdout)
        return validate(json.loads((folder / "report.json").read_bytes())), folder

    def test_source_and_effective_service_evidence_distinct_and_redacted(self):
        self.rendered.write_text("services:\n  web:\n    privileged: true\n    environment:\n      KEY: SYNTHETIC_RENDERED_CANARY\n")
        for command in ("scan", "ci"):
            report, folder = self.scan(command, 1)
            source = [f for f in report["findings"] if f.get("framework") == "compose"]
            effective = [f for f in report["findings"] if f.get("framework") == "compose-rendered"]
            self.assertEqual({f["resource"] for f in source}, {"web", "debug"})
            self.assertEqual(len(effective), 1)
            hit = effective[0]
            self.assertEqual((hit["resource"], hit["path"], hit["line"]), ("web", None, None))
            self.assertEqual(hit["rendered_compose"], {"deployment": "prod", "line": 3})
            self.assertEqual(hit["ownership"]["owners"], ["@team/web"])
            self.assertNotIn(hit["fingerprint"], {f["fingerprint"] for f in source})
            self.assertEqual(report["container_coverage"]["compose-rendered"]["status"], "complete")
            self.assertEqual(report["rendered_compose"]["profiles"], ["production"])
            for name in ("report.json", "report.md", "report.html", "report.sarif", "report.csv"):
                self.assertNotIn("SYNTHETIC_RENDERED_CANARY", (folder / name).read_text(encoding="utf-8"))

    def test_partial_does_not_discard_other_findings(self):
        self.rendered.write_text("include: [not-read.yaml]\nservices:\n  web: {privileged: true}\n  other: {pid: '$" + "{UNRESOLVED}'}\n")
        report, _ = self.scan("scan", 2)
        self.assertEqual(report["container_coverage"]["compose-rendered"]["status"], "partial")
        self.assertTrue(any(f.get("framework") == "compose-rendered" for f in report["findings"]))
        self.assertTrue(any(f.get("framework") == "compose" for f in report["findings"]))

    def test_corrected_rendered_baseline_never_marks_source_fixed(self):
        self.rendered.write_text("services: {web: {privileged: true}}")
        report, _ = self.scan("scan", 1)
        baseline = self.root / "base.json"
        baseline.write_text(json.dumps(report))
        self.rendered.write_text("services: {web: {privileged: false}}")
        report, _ = self.scan("ci", 1, "--new-since", baseline)
        self.assertEqual(report["comparison"]["rendered_compose"], "comparable")
        fixed, = report["comparison"]["fixed"]
        self.assertEqual(fixed["framework"], "compose-rendered")
        self.assertEqual(report["comparison"]["unchanged"], 2)

    def test_inside_checkout_input_refused(self):
        self.rendered = self.repo / "rendered.yaml"
        self.rendered.write_text("services: {web: {privileged: true}}")
        report, _ = self.scan("scan", 2)
        self.assertIn("rendered_compose_inside_target", report["container_coverage"]["compose-rendered"]["reasons"])
