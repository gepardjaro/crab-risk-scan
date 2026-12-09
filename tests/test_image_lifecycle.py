import json
import tempfile
import unittest
from datetime import date
from pathlib import Path

from crab_risk_scan.image_lifecycle import OSProbe, assess, parse
from crab_risk_scan.image_config import prepare_image
from crab_risk_scan.pipeline import ScanOptions, execute
from test_image_config import _entry, _layer_tar
from test_image_provenance import image
from test_reports import validate


class ImageLifecycleTests(unittest.TestCase):
    def test_verified_identity_boundary_stale_and_whiteout(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            path = root / "image.tar"
            layer = _layer_tar(_entry("etc/os-release", raw=b'ID=example\nVERSION_ID="1"\n'))
            image(path, [layer], None)
            probe = OSProbe()
            candidate, error = prepare_image(path, observer=probe)
            self.assertIsNone(error)
            data = parse({"version": 1, "source": "synthetic", "as_of": "2026-01-01",
                          "releases": [{"family": "example", "version": "1", "end_of_support": "2026-02-01"}]})
            for day, expected, remaining in ((date(2026, 1, 31), "supported", 1),
                                             (date(2026, 2, 1), "supported", 0),
                                             (date(2026, 2, 2), "eol", -1)):
                row = assess(candidate, probe, data, today=day)
                self.assertEqual((row["status"], row["days_remaining"]), (expected, remaining))
            self.assertEqual(assess(candidate, probe, data, today=date(2026, 8, 1))["status"], "unknown")
            removed = root / "removed.tar"
            image(removed, [layer, _layer_tar(_entry("etc/.wh.os-release"))], None)
            probe = OSProbe()
            candidate, error = prepare_image(removed, observer=probe)
            self.assertIsNone(error)
            self.assertEqual(assess(candidate, probe, data, today=date(2026, 2, 2))["status"], "unknown")

    def test_eol_gate_without_cves(self):
        from datetime import timedelta
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder) / "repo"
            root.mkdir()
            path = root.parent / "image.tar"
            image(path, [_layer_tar(_entry("etc/os-release", raw=b"ID=example\nVERSION_ID=1\n"))], None)
            data = root.parent / "lifecycle.json"
            data.write_text(json.dumps({"version": 1, "source": "synthetic", "as_of": date.today().isoformat(),
                "releases": [{"family": "example", "version": "1", "end_of_support": (date.today()-timedelta(days=1)).isoformat()}]}))
            policy = root.parent / "policy.json"
            policy.write_text(json.dumps({"version": 1, "fail_on": "none", "gates": {"image_eol": True}}))
            result = execute(ScanOptions(root, engines="none", image_archive=path, image_lifecycle=data, policy=policy))
            report = validate(result.report)
            self.assertEqual(report["findings"], [])
            self.assertEqual(report["image_archives"][0]["os_lifecycle"]["status"], "eol")
            self.assertEqual(report["policy"]["violations"], [{"gate": "image_eol", "count": 1}])
            self.assertEqual(result.exit_code, 1)
