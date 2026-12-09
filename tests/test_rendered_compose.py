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
        folder = Path(tempfile.mkdtemp(prefix=command + "-out-", dir=self.root))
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

    def test_sarif_distinguishes_rendered_services(self):
        self.rendered.write_text("services:\n  web: {privileged: true}\n  debug: {privileged: true}\n")
        report, folder = self.scan("scan", 1)
        sarif = json.loads((folder / "report.sarif").read_bytes())
        expected = {f["fingerprint"]: f for f in report["findings"] if f.get("rendered_compose")}
        rows = [r for r in sarif["runs"][0]["results"] if r["partialFingerprints"]["crab/v2"] in expected]
        self.assertEqual(len(rows), 2)
        uris = set()
        for row in rows:
            hit = expected[row["partialFingerprints"]["crab/v2"]]
            service = hit["resource"]
            location, = row["locations"]
            physical = location["physicalLocation"]
            uri = physical["artifactLocation"]["uri"]
            uris.add(uri)
            self.assertEqual(uri, "crab-compose-rendered/prod/" + service)
            self.assertEqual(physical["region"]["startLine"], 1)
            self.assertEqual(location["logicalLocations"][0]["fullyQualifiedName"], "prod/" + service)
            self.assertTrue(row["properties"]["syntheticLocation"])
            self.assertEqual(row["properties"]["renderedDeployment"], "prod")
            self.assertEqual(row["properties"]["renderedService"], service)
            self.assertEqual(row["properties"]["renderedLine"], hit["rendered_compose"]["line"])
            self.assertIn("service " + service, row["message"]["text"])
        self.assertEqual(len(uris), 2)

    def test_malformed_rendered_baseline_fails_closed(self):
        import copy
        self.rendered.write_text("services: {web: {privileged: true}}")
        report, _ = self.scan("scan", 1)
        self.rendered.write_text("services: {web: {privileged: false}}")
        policy = self.root / "policy.json"
        policy.write_text(json.dumps({"version": 1, "new_only": True}))
        baseline = self.root / "base.json"
        for value in (None, [], "bad", {"status": "complete"}, {"status": "complete", "targets": True,
                                                               "findings": 0, "reasons": []}):
            with self.subTest(value=value):
                malformed = copy.deepcopy(report)
                malformed["container_coverage"]["compose-rendered"] = value
                baseline.write_text(json.dumps(malformed))
                candidate, _ = self.scan("ci", 2, "--new-since", baseline, "--policy", policy)
                self.assertEqual(candidate["comparison"]["rendered_compose"], "unverified")
                self.assertIn({"reason": "rendered_compose_baseline_unverified"}, candidate["errors"])
                self.assertEqual(candidate["comparison"]["fixed"], [])
                self.assertTrue(candidate["comparison"]["unverified"])

    def test_inside_checkout_input_refused(self):
        self.rendered = self.repo / "rendered.yaml"
        self.rendered.write_text("services: {web: {privileged: true}}")
        report, _ = self.scan("scan", 2)
        self.assertIn("rendered_compose_inside_target", report["container_coverage"]["compose-rendered"]["reasons"])

    def test_changed_profile_is_not_a_comparable_deployment(self):
        self.rendered.write_text("services: {web: {privileged: true}}")
        report, _ = self.scan("scan", 1)
        report["rendered_compose"]["profiles"] = ["debug"]
        baseline = self.root / "different-profile.json"
        baseline.write_text(json.dumps(report))
        self.rendered.write_text("services: {web: {privileged: false}}")
        policy = self.root / "new-only.json"
        policy.write_text(json.dumps({"version": 1, "new_only": True}))
        candidate, _ = self.scan("ci", 2, "--new-since", baseline, "--policy", policy)
        self.assertEqual(candidate["comparison"]["rendered_compose"], "unverified")
        self.assertEqual(candidate["comparison"]["fixed"], [])

    def test_effective_override_and_interpolation_are_not_source_edits(self):
        (self.repo / "compose.yaml").write_text(
            "services:\n  web: {privileged: true}\n  debug: {privileged: true, profiles: [debug]}\n")
        # This is the operator-supplied output after applying a production override
        # and resolving an environment default. The disabled debug service is absent.
        self.rendered.write_text("services:\n  web:\n    privileged: false\n    environment:\n"
                                 "      TOKEN: SYNTHETIC_OVERRIDE_CANARY\n")
        report, folder = self.scan("scan", 1)
        self.assertEqual({f["resource"] for f in report["findings"] if f.get("framework") == "compose"},
                         {"web", "debug"})
        self.assertFalse(any(f.get("framework") == "compose-rendered" for f in report["findings"]))
        self.assertEqual(report["container_coverage"]["compose-rendered"]["status"], "complete")
        for name in ("report.json", "report.md", "report.html", "report.sarif", "report.csv"):
            self.assertNotIn("SYNTHETIC_OVERRIDE_CANARY", (folder / name).read_text(encoding="utf-8"))
