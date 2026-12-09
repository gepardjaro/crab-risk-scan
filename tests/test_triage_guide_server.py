"""Server claims of the security-team triage guide (#50), checked with the reports its CLI flow produces."""
import json
import tempfile
import unittest
from pathlib import Path

from test_triage_guide import scan_credential, scan_r1, scan_r2

try:
    from test_server import ServerCase
except ImportError as exc:  # the server extra is optional
    raise unittest.SkipTest(f"server extra not installed: {exc.name}")


class TriageGuideServerTests(ServerCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        work = Path(temp.name)
        runs = [scan_r1(work), scan_r2(work)]
        credential, path = scan_credential(work, "keyless")
        runs.append(credential)
        for run in runs:
            if run.returncode != 1:
                raise AssertionError(f"scan exit {run.returncode}: {run.stderr}")
        cls.r1 = json.loads((work / "r1" / "report.json").read_text(encoding="utf-8"))
        cls.r2 = json.loads((work / "r2" / "report.json").read_text(encoding="utf-8"))
        cls.keyless = json.loads(path.read_text(encoding="utf-8"))

    def setUp(self):
        super().setUp()
        self.project()

    def test_server_compare_matches_cli(self):
        base = self.upload(report=self.r1)["id"]
        head = self.upload(report=self.r2)["id"]
        result = self.ok("GET", f"/scans/{head}/compare?base={base}")
        comparison = self.r2["comparison"]
        self.assertEqual(result["unchanged"], comparison["unchanged"])
        self.assertEqual(len(result["new"]), comparison["new"])
        for key in ("fixed", "unverified"):
            with self.subTest(key=key):
                self.assertEqual(sorted(f["fingerprint"] for f in result[key]),
                                 sorted(f["fingerprint"] for f in comparison[key]))
        self.assertEqual([f["rule"] for f in result["fixed"]], ["CRAB-PY-001"])

    def test_keyless_credential_not_exception_eligible(self):
        scan = self.upload(report=self.keyless)["id"]
        fingerprint = self.keyless["findings"][0]["fingerprint"]
        # The API accepts the exception, which still never applies to a finding without a credential identity.
        item = self.ok("PUT", f"/projects/demo/exceptions/{fingerprint}",
                       json={"status": "accepted", "reason": "Synthetic example: placeholder value.",
                             "expires": "2099-12-31"})
        # The server records the signed-in maintainer as the reviewer.
        self.assertEqual((item["fingerprint"], item["reviewer"]), (fingerprint, "admin"))
        stored = self.ok("GET", "/projects/demo/exceptions")["items"]
        self.assertEqual([e["fingerprint"] for e in stored], [fingerprint])
        rows = self.ok("GET", f"/scans/{scan}/findings?category=secrets")["items"]
        self.assertEqual([(r["fingerprint"], r["exception_eligible"], r["suppressed"]) for r in rows],
                         [(fingerprint, False, False)])
        # Known issue #104: the scan summary still counts the finding as suppressed. The guide warns about this;
        # when #104 is fixed, update the guide's caveat together with this assertion.
        summary = self.ok("GET", f"/scans/{scan}")
        self.assertEqual((summary["suppressed"], sum(summary["counts"].values())), (1, 0))
        self.assertEqual((summary["policy"]["actionable"], summary["policy"]["suppressed"]), (1, 0))


if __name__ == "__main__":
    unittest.main()
