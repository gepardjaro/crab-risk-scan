import json
import tempfile
import unittest

from pathlib import Path

from crab_risk_scan.pipeline import scan
from crab_risk_scan.policy import exit_status
from crab_risk_scan.reporting import collect, missing_lockfiles
from test_reports import validate


class MissingLockfiles(unittest.TestCase):
    def test_unreported_live_lockfile_is_partial(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "trivy.json"
            source.write_text(json.dumps({"SchemaVersion": 2, "ArtifactType": "filesystem", "Results": []}))
            meta = {"origin": "engine", "status": "complete", "expected_lockfiles": ["uv.lock"]}
            result = validate(collect(scan(root), root=root, inputs=[("trivy", source, meta)]))
            self.assertEqual(exit_status(result), 2)
            self.assertEqual(result["imports"][0]["status"], "partial")
            self.assertEqual([e["path"] for e in result["errors"]], ["uv.lock"])

    def test_retains_unreported_nested_lockfile(self):
        for name, doc in (("trivy", {"Results": [{"Target": "uv.lock"}]}),
                          ("osv", {"results": [{"source": {"type": "lockfile", "path": "uv.lock"}}]})):
            self.assertEqual(missing_lockfiles(name, doc, Path.cwd(), ["uv.lock", "sub/uv.lock"]), ["sub/uv.lock"])
