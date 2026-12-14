import tempfile
import unittest
from pathlib import Path

from crab_risk_scan.adapters import trivy, trivy_fixed_version
from crab_risk_scan.pipeline import scan
from crab_risk_scan.reporting import collect
from crab_risk_scan.reports import render
from test_reports import save, trivy_doc, trivy_row, validate


class TrivyFixes(unittest.TestCase):
    def test_release_lines(self):
        cases = [
            ("3.2.6", "2.2.25, 3.1.23, 3.2.8", "3.2.8"),
            ("8.0.4", "8.1.4.1, 8.0.5.2", "8.0.5.2"),
            ("1.2.3", "2.0.0, 1.3.1, 1.3.0", "1.3.0"),
            ("1.2.3", "1.2.3, 0.9.0", None),
            ("1.2.3", "1.2.2", None),
            ("1.0.0-rc.2", "1.0.0, 1.0.0-rc.10", "1.0.0-rc.10"),
            ("1.0.0", "1.0.1, invalid", None),
            ("1:1.0", "1:1.0-1", "1:1.0-1"),
        ]
        for installed, versions, expected in cases:
            with self.subTest(installed=installed, versions=versions):
                self.assertEqual(trivy_fixed_version(versions, installed), expected)
                self.assertEqual(trivy_fixed_version(",".join(reversed(versions.split(","))), installed), expected)

    def test_alpine_image_revisions_are_not_semver_prereleases(self):
        for fixes, expected in (("1.2.3-r10", "1.2.3-r10"), ("1.2.3-r10, 1.2.4-r0", None)):
            doc = trivy_doc([trivy_row(InstalledVersion="1.2.3-r9", FixedVersion=fixes)], image="a")
            doc["Results"][0].update(Class="os-pkgs", Type="alpine")
            hit, = trivy(doc, Path.cwd(), image=True).findings
            self.assertEqual(hit.get("fixed_version"), expected)

    def test_advisory_uses_newer_release(self):
        row = trivy_row(InstalledVersion="3.2.6", FixedVersion="2.2.25, 3.1.23, 3.2.8")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = save(root, "trivy.json", trivy_doc([row]))
            report = validate(collect(scan(root), root=root, inputs=[("trivy", path, {"origin": "report"})]))
            self.assertEqual(report["findings"][0]["fixed_version"], "3.2.8")
            for fmt in ("markdown", "vex"):
                output = render(report, fmt)
                self.assertIn(b"3.2.8", output)
                self.assertNotIn(b"2.2.25", output)
