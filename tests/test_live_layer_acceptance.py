"""Acceptance tests using the pinned Trivy and offline DB, without executing image contents."""
import json
import os
import tempfile
import unittest
from pathlib import Path

from test_image_config import _digest, _entry, _layer_tar
from test_image_provenance import image
from test_reports import cli, validate

SITE = "usr/local/lib/python3.11/site-packages/"
CVE = "CVE-2018-18074"


def metadata(version):
    return _entry(SITE + "requests-" + version + ".dist-info/METADATA",
                  raw=("Metadata-Version: 2.1\nName: requests\nVersion: " + version + "\n\n").encode())


@unittest.skipUnless(os.getenv("CRAB_ENGINE_DIR") and os.getenv("CRAB_CACHE_DIR"),
                     "requires pinned Trivy and offline advisory database")
class LiveLayerAcceptanceTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.target = self.root / "checkout"
        self.target.mkdir()
        self.base = self.root / "base.tar"
        self.initial = _layer_tar(metadata("2.18.0"))
        self.digest = image(self.base, [self.initial], [{}])
        self.counter = 0

    def scan(self, layers, history, *, base=True, policy=None, status=1):
        self.counter += 1
        path = self.root / ("candidate-%d.tar" % self.counter)
        digest = image(path, layers, history)
        folder = self.root / ("report-%d" % self.counter)
        args = ["scan", self.target, "--engines", "trivy-image", "--offline",
                "--image-archive", path, "--output-dir", folder]
        if base:
            args += ["--base-image", self.base, "--base-image-digest", self.digest]
        if policy:
            args += ["--policy", policy]
        result = cli(*args)
        self.assertEqual(result.returncode, status, result.stderr + result.stdout)
        report = validate(json.loads((folder / "report.json").read_bytes()))
        archive, = report["image_archives"]
        self.assertEqual(archive["image_digest"], digest)
        self.assertEqual(archive["packages"], "complete")
        self.assertEqual(archive["platform"], "linux/amd64")
        return report, folder

    def advisory(self, report, version, origin, layer, index):
        hit, = [f for f in report["findings"] if f["rule"] == CVE
                and f.get("package", {}).get("name") == "requests"]
        self.assertEqual(hit["package"]["version"], version)
        self.assertEqual((hit["path"], hit["line"]), (None, None))
        self.assertEqual(hit["image_origin"]["status"], origin)
        self.assertEqual(hit["image_layer"]["status"], "matched")
        self.assertEqual(hit["image_layer"]["diff_id"], _digest(layer))
        self.assertEqual(hit["image_layer"]["index"], index)
        self.assertNotEqual(hit["image_layer"]["stored_digest"], _digest(layer))
        return hit

    def test_inheritance_upgrade_whiteout_and_reports(self):
        extra = _layer_tar(_entry("app/marker", raw=b"fixture"))
        report, folder = self.scan([self.initial, extra], [{}, {"empty_layer": True}, {}])
        hit = self.advisory(report, "2.18.0", "inherited", self.initial, 0)
        self.assertEqual(hit["image_layer"]["history_index"], 0)
        for name in ("report.md", "report.html"):
            output = (folder / name).read_text(encoding="utf-8")
            self.assertIn(hit["image_layer"]["diff_id"], output)
            self.assertIn("inherited", output)
        upgrade = _layer_tar(_entry(SITE + ".wh.requests-2.18.0.dist-info"), metadata("2.19.0"))
        report, _ = self.scan([self.initial, upgrade], [{}, {"empty_layer": True}, {}])
        hit = self.advisory(report, "2.19.0", "application", upgrade, 1)
        self.assertEqual(hit["image_layer"]["history_index"], 2)
        removed = _layer_tar(_entry(SITE + ".wh.requests-2.19.0.dist-info"))
        report, _ = self.scan([self.initial, upgrade, removed], [{}, {}, {}], status=0)
        self.assertFalse(any(f.get("package", {}).get("name") == "requests" for f in report["findings"]))

    def test_unverified_origin_is_actionable(self):
        policy = self.root / "policy.json"
        policy.write_text(json.dumps({"version": 1, "fail_on": "none",
                                      "gates": {"image_origin": {"unknown": "low"}}}))
        report, _ = self.scan([self.initial], None, base=False, policy=policy)
        hit = self.advisory(report, "2.18.0", "unknown", self.initial, 0)
        self.assertNotIn("history_index", hit["image_layer"])
        self.assertIn("image_origin:unknown", [v["gate"] for v in report["policy"]["violations"]])
