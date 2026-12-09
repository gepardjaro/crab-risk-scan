import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from crab_risk_scan.reports.remediation import worklist
from crab_risk_scan.reports.remediation_graph import DependencyGraph
from test_reports import cli, cyclonedx, osv_doc, save


MANIFEST = "requirements.txt"
BASE = "pkg:pypi/demo-lib@1.2.3"
A = {"name": "Demo_Lib", "ecosystem": "pip", "version": "1.2.3",
     "purl": "pkg:PyPI/Demo_Lib@1.2.3?OS=linux&arch=x#src/lib"}
B = {"name": "demo-lib", "ecosystem": "PyPI", "version": "1.2.3",
     "purl": BASE + "?arch=x&os=linux#src/lib"}


def report_with(folder, packages):
    vulnerabilities = [{"id": f"TEST-{i}", "database_specific": {"severity": "HIGH"}}
                       for i in range(len(packages))]
    path = save(folder, "input.json", osv_doc(MANIFEST, vulnerabilities))
    result = cli("scan", folder, "--engines", "none", "--osv", path)
    if result.returncode not in (0, 1):
        raise AssertionError(result.stderr)
    report = json.loads(result.stdout)
    for hit in report["findings"]:
        hit["package"] = packages[int(hit["rule"].split("-")[1])]
    return report


class RemediationIdentityTests(unittest.TestCase):
    def test_equivalent_spellings_merge_without_losing_observations(self):
        distinct = [dict(B, purl=BASE + "?arch=y&os=linux#src/lib"),
                    dict(B, purl=BASE + "?arch=x&os=linux#src/other"),
                    dict(A, purl=None), dict(B, purl=None), dict(B, purl=BASE)]
        with tempfile.TemporaryDirectory() as folder:
            report = report_with(folder, [A, B, *distinct])
        entries = worklist(report, [])["packages"]
        report["findings"].reverse()
        self.assertEqual(entries, worklist(report, [])["packages"])
        grouped = {frozenset(f["rule"] for c in e["changes"] for a in c["advisories"] for f in a["findings"]): e
                   for e in entries}
        merged = grouped.pop(frozenset(("TEST-0", "TEST-1")))
        self.assertIn(merged["package"], [A, B])
        observed = {f["rule"]: f["package"] for c in merged["changes"] for a in c["advisories"] for f in a["findings"]}
        self.assertEqual(observed, {"TEST-0": A, "TEST-1": B})
        self.assertEqual({i: e["package"] for i, e in grouped.items()},
                         {frozenset([f"TEST-{i}"]): p for i, p in enumerate(distinct, 2)})

    def test_metadata_components_require_explicit_edges_and_share_limits(self):
        child = {"bom-ref": "lib", "name": B["name"], "version": B["version"], "purl": B["purl"]}
        bom = cyclonedx([], [{"ref": "app", "dependsOn": ["lib"]}])
        bom["metadata"]["component"]["components"] = [child]
        path, = DependencyGraph(bom).paths(A)["paths"]
        self.assertEqual([n["ref"] for n in path], ["app", "lib"])
        for p in (dict(A, purl=None), dict(A, purl=BASE), dict(A, name="different")):
            self.assertEqual(DependencyGraph(bom).paths(p)["status"], "unmatched_component")
        bom["dependencies"] = []
        self.assertEqual(DependencyGraph(bom).paths(A)["status"], "no_path")
        bom["components"] = [child]
        with self.assertRaisesRegex(ValueError, "duplicate component"):
            DependencyGraph(bom)
        bom["components"] = [{"bom-ref": "another", "name": "other"}]
        with patch("crab_risk_scan.reports.remediation_graph.MAX_NODES", 1), self.assertRaisesRegex(ValueError, "limit"):
            DependencyGraph(bom)

    def test_manifest_validation_precedes_loading_and_uses_all_findings(self):
        with tempfile.TemporaryDirectory() as folder:
            report = report_with(folder, [A])
            report["findings"][0]["risk_type"] = "license"
            missing = Path(folder) / "unavailable.json"
            with self.assertRaisesRegex(ValueError, "manifest is not recorded"):
                worklist(report, [(MANIFEST, missing), ("other.txt", missing)])
            inventory = save(folder, "bom.json", cyclonedx([]))
            self.assertEqual(worklist(report, [(MANIFEST, inventory)])["packages"], [])
