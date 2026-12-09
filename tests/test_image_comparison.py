"""Offline synthetic coverage and image lineage comparison regressions."""
import copy
import hashlib
import tempfile
import unittest
from pathlib import Path

from crab_risk_scan import image_comparison
from crab_risk_scan.policy import evaluate, exit_status, reevaluate
from test_reports import validate


def digest(value):
    return "sha256:" + value * 64


def image_report(value="a", *, name="docker.io/example/app", platform="linux/amd64", package="1.0", root=True):
    identity = digest(value)
    report = {
        "schema_version": 3, "tool": {"name": "crab-risk-scan", "version": "0.3.2"},
        "target": "repo", "revision": value, "branch": "main", "repository": "https://git.example/team/app",
        "files_scanned": 0, "groups": [], "errors": [], "findings": [],
        "imports": [{"input": 1, "producer": "trivy-image", "origin": "engine", "status": "complete",
                     "producer_version": "0.69.0", "rule_pack": "trivy-db", "targets": 1}],
        "image_archives": [{"input": 1, "image_digest": identity, "identity": "manifest",
                            "platform": platform, "configuration": "complete", "packages": "complete",
                            "secrets": "unsupported", "sbom": "skipped", "package_input": 1,
                            "repository_names": [name], "advisory_db": digest("d")}],
    }
    def hit(producer, rule, kind="review", **extra):
        fp = hashlib.sha256(repr((identity, producer, rule, extra)).encode()).hexdigest()
        report["findings"].append({"fingerprint": fp, "producer": producer, "producer_version": "0.3.2",
                                   "rule_pack": "pinch-v1", "module": "Exoskeleton", "category": "container",
                                   "kind": kind, "rule": rule, "severity": "medium", "original_severity": "medium",
                                   "message": "Synthetic finding.", "path": None, "line": None,
                                   "image_digest": identity, **extra})
    if root:
        hit("crab", "CRAB-IMG-001")
    if package:
        hit("trivy", "CVE-2025-1234", "vulnerability", risk_type="vulnerability", inputs=[1],
            package={"ecosystem": "apk", "name": "demo", "version": package, "purl": None})
    return report


class ImageComparisonTests(unittest.TestCase):
    def compare(self, base, head, new_only=True):
        return validate(evaluate(head, new_since=evaluate(base), policy={"version": 1, "new_only": new_only}))

    def test_rebuild_keeps_fingerprints_and_marks_existing_risks_unchanged(self):
        base, head = image_report(), image_report("b")
        before = {f["fingerprint"] for f in head["findings"]}
        report = self.compare(base, head)
        self.assertEqual(report["comparison"]["unchanged"], 2)
        self.assertEqual(report["comparison"]["new"], 0)
        self.assertEqual({f["fingerprint"] for f in report["findings"]}, before)
        self.assertEqual(exit_status(report), 0)
        self.assertEqual(report["comparison"]["images"]["base"]["image_digest"], digest("a"))

    def test_upgrade_still_vulnerable_and_removed_config(self):
        report = self.compare(image_report(), image_report("b", package="1.1", root=False))
        self.assertEqual(report["comparison"]["new"], 1)
        self.assertEqual(len(report["comparison"]["fixed"]), 1)
        self.assertEqual(len(report["comparison"]["unverified"]), 1)
        self.assertEqual(exit_status(report), 1)

    def test_clean_candidate_can_verify_fix(self):
        report = self.compare(image_report(), image_report("b", package=None, root=False))
        self.assertEqual(len(report["comparison"]["fixed"]), 2)
        self.assertEqual(exit_status(report), 0)

    def test_unrelated_or_incomplete_baseline_never_passes_new_only_even_when_clean(self):
        for case in ("name", "platform", "database", "partial", "errors", "repository", "version", "multiple"):
            with self.subTest(case=case):
                base, head = image_report(), image_report("b", package=None, root=False)
                row = head["image_archives"][0]
                if case == "name":
                    row["repository_names"] = ["docker.io/other/app"]
                elif case == "platform":
                    row["platform"] = "linux/arm64"
                elif case == "database":
                    row["advisory_db"] = digest("e")
                elif case == "partial":
                    base["image_archives"][0]["packages"] = "partial"
                elif case == "errors":
                    base["errors"] = [{"reason": "synthetic_error"}]
                elif case == "repository":
                    head["repository"] = "https://git.example/team/other"
                elif case == "version":
                    head["imports"][0]["producer_version"] = "0.70.0"
                else:
                    head["image_archives"].append(copy.deepcopy(row))
                report = self.compare(base, head)
                self.assertEqual(exit_status(report), 2)
                self.assertIn({"reason": "image_baseline_unverified"}, report["errors"])
                self.assertTrue(report["comparison"]["unverified"])

    def test_changed_db_keeps_advisory_actionable(self):
        base, head = image_report(), image_report("b")
        head["image_archives"][0]["advisory_db"] = digest("e")
        report = self.compare(base, head, new_only=False)
        self.assertEqual(report["comparison"]["new"], 1)
        self.assertEqual(report["comparison"]["unchanged"], 1)
        self.assertEqual(len(report["comparison"]["unverified"]), 1)

    def test_ambiguous_package_coverage_does_not_verify_absence(self):
        base, head = image_report(), image_report("b")
        head["findings"][-1]["inputs"] = [1, 2]
        report = self.compare(base, head)
        self.assertEqual(exit_status(report), 2)
        self.assertEqual(report["comparison"]["images"]["packages"], "unverified")
        self.assertEqual(len(report["comparison"]["unverified"]), 1)

    def test_reevaluation_recomputes_gate_derived_error(self):
        base = image_report()
        bad = image_report()
        bad["image_archives"][0]["advisory_db"] = digest("e")
        report = self.compare(bad, image_report("b", package=None, root=False))
        error = {"reason": "image_baseline_unverified"}
        self.assertEqual(report["errors"], [error])
        policy = {"version": 1, "new_only": True}
        repeated = validate(reevaluate(report, policy=policy))
        self.assertEqual(repeated["errors"], [error])
        self.assertEqual(exit_status(repeated), 2)
        ordinary = validate(reevaluate(report, policy={"version": 1, "new_only": False}))
        self.assertEqual(ordinary["errors"], [])
        self.assertEqual(exit_status(ordinary), 0)
        corrected = validate(reevaluate(report, policy=policy, new_since=evaluate(base)))
        self.assertEqual(corrected["errors"], [])
        self.assertEqual(exit_status(corrected), 0)
        self.assertEqual(len(corrected["comparison"]["fixed"]), 2)
        # Re-evaluation must not erase genuine scan failures or mutate the saved report.
        broken = copy.deepcopy(report)
        actual = {"reason": "producer_failed", "producer": "trivy-image"}
        broken["errors"].append(actual)
        self.assertIn(actual, validate(reevaluate(broken, policy=policy,
                                                new_since=evaluate(base)))["errors"])
        self.assertEqual(report["errors"], [error])

    def test_gate_error_on_baseline_is_not_scan_failure(self):
        # Different tags/names alone do not make an identical immutable image unrelated.
        unrelated = image_report("c", name="docker.io/other/app")
        base = self.compare(unrelated, image_report("a"))
        self.assertEqual(exit_status(base), 2)
        self.assertEqual(base["errors"], [{"reason": "image_baseline_unverified"}])
        report = validate(evaluate(image_report("b", package=None, root=False), new_since=base,
                                   policy={"version": 1, "new_only": True}))
        self.assertEqual(exit_status(report), 0)
        self.assertEqual(len(report["comparison"]["fixed"]), 2)

    def test_name_normalization(self):
        self.assertEqual(image_comparison.names(["app:1", "docker.io/library/app:2"]), ["docker.io/library/app"])
        self.assertEqual(image_comparison.names(["registry.example:5000/team/app:1"]), ["registry.example:5000/team/app"])

    def test_database_identity_records_bytes_and_refuses_checkout(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            cache = root / "cache"
            target = root / "repo"
            target.mkdir()
            db = cache / "trivy/db/trivy.db"
            db.parent.mkdir(parents=True)
            self.assertIsNone(image_comparison.database_identity(cache, target))
            db.write_bytes(b"synthetic database")
            before = image_comparison.database_identity(cache, target)
            self.assertIsNotNone(before)
            db.write_bytes(b"changed")
            self.assertNotEqual(before, image_comparison.database_identity(cache, target))
            self.assertIsNone(image_comparison.database_identity(cache, root))

    def test_reused_tag_does_not_hide_new_advisory(self):
        base, head = image_report(name="example/app:latest"), image_report("b", name="example/app:latest")
        head["findings"][-1]["rule"] = "CVE-2025-9999"
        report = self.compare(base, head)
        self.assertEqual(report["comparison"]["new"], 1)
        self.assertEqual(report["comparison"]["unchanged"], 1)
        self.assertEqual(exit_status(report), 1)
