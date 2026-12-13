"""Server claims of the security-team triage guide (#50), checked with the reports its CLI flow produces."""
import copy
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

from test_triage_guide import cli, scan_credential, scan_r1, scan_r2

try:
    from test_server import ServerCase
except ImportError as exc:  # the server extra is optional
    raise unittest.SkipTest(f"server extra not installed: {exc.name}")


class TriageGuideServerTests(ServerCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.work = work = Path(temp.name)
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

    def test_server_compare_needs_no_repository_url(self):
        # Known difference: the server matches two scans without a repository URL, the CLI does not (step 9).
        # When the server starts to require one, update the guide's "Compare scans" caveat with this test.
        base, head = copy.deepcopy(self.r1), copy.deepcopy(self.r2)
        for report in (base, head):
            report["repository"] = None
        base_id = self.upload(report=base)["id"]
        head_id = self.upload(report=head)["id"]
        result = self.ok("GET", f"/scans/{head_id}/compare?base={base_id}")
        self.assertEqual((len(result["new"]), result["unchanged"]), (0, 3))
        self.assertEqual([f["rule"] for f in result["fixed"]], ["CRAB-PY-001"])
        self.assertEqual(sorted(f["rule"] for f in result["unverified"]), ["B323", "CRAB-DEMO-001"])

    def test_exception_api_needs_signed_in_user(self):
        fingerprint = self.r2["findings"][0]["fingerprint"]
        body = {"status": "accepted", "reason": "Synthetic example."}
        for scopes in (["read"], ["scan:upload"]):
            with self.subTest(scopes=scopes):
                response = self.call("PUT", f"/projects/demo/exceptions/{fingerprint}", self.token(scopes, "demo"),
                                     json=body)
                self.assertEqual(response.status_code, 403, response.text)
                self.assertIn("signed-in user", response.text)

    def test_exported_justification_breaks_the_gate(self):
        """Known issue: the API accepts a justification for accepted; the CLI rejects the exported file."""
        report = self.work / "r2" / "report.json"
        fingerprint = next(f["fingerprint"] for f in self.r2["findings"] if f["rule"] == "CVE-2099-0001")
        path = f"/projects/demo/exceptions/{fingerprint}"
        exported = self.work / "server-exceptions.json"
        self.ok("PUT", path, json={"status": "accepted", "reason": "Synthetic example.",
                                   "justification": "code_not_reachable", "expires": "2099-12-31"})
        document = self.ok("GET", "/projects/demo/exceptions/export")
        self.assertEqual(document["version"], 2)
        self.assertEqual([(e["fingerprint"], e["status"], e.get("justification")) for e in document["exceptions"]],
                         [(fingerprint, "accepted", "code_not_reachable")])
        exported.write_text(json.dumps(document), encoding="utf-8")
        gate = cli("gate", report, "--exceptions", exported)
        self.assertEqual(gate.returncode, 2, gate.stdout)
        self.assertIn("invalid_exceptions", gate.stderr)
        # The guide's remedy: save the exception again without a justification, then export again.
        self.ok("PUT", path, json={"status": "accepted", "reason": "Synthetic example.", "expires": "2099-12-31"})
        document = self.ok("GET", "/projects/demo/exceptions/export")
        self.assertNotIn("justification", document["exceptions"][0])
        exported.write_text(json.dumps(document), encoding="utf-8")
        gate = cli("gate", report, "--exceptions", exported)
        self.assertEqual(gate.returncode, 1, gate.stderr)
        self.assertEqual(json.loads(gate.stdout)["suppressed"], 1)

    def test_downloads_use_current_exceptions_but_stored_policy_stays(self):
        scan = self.upload(report=self.r2)["id"]
        fingerprint = next(f["fingerprint"] for f in self.r2["findings"] if f["rule"] == "CVE-2099-0001")
        item = self.ok("PUT", f"/projects/demo/exceptions/{fingerprint}",
                       json={"status": "not_affected", "justification": "code_not_reachable",
                             "reason": "Synthetic example.", "expires": "2099-12-31"})
        # The server records the signed-in maintainer as the reviewer.
        self.assertEqual((item["fingerprint"], item["reviewer"]), (fingerprint, "admin"))
        # The server never re-gates the stored policy.
        self.assertEqual(self.ok("GET", f"/scans/{scan}")["policy"]["actionable"], 3)
        summary = self.ok("GET", f"/scans/{scan}/report?format=markdown&template=executive").text
        self.assertTrue(summary.startswith("# Security summary: app\n"), summary[:80])
        self.assertIn("| Open findings | 2 |", summary)
        self.assertIn("| Suppressed by exception | 1 |", summary)
        if importlib.util.find_spec("docx") is not None:
            response = self.call("GET", f"/scans/{scan}/report?format=docx&template=executive")
            self.assertEqual(response.status_code, 200, response.text[:200])
            self.assertTrue(response.content.startswith(b"PK"))

    def test_keyless_credential_not_exception_eligible(self):
        fingerprint = self.keyless["findings"][0]["fingerprint"]
        path = f"/projects/demo/exceptions/{fingerprint}"
        body = {"status": "accepted", "reason": "Synthetic example: placeholder value.", "expires": "2099-12-31"}
        # Recorded before any scan carries the fingerprint, the exception is stored but never applies to the finding.
        self.ok("PUT", path, json=body)
        scan = self.upload(report=self.keyless)["id"]
        rows = self.ok("GET", f"/scans/{scan}/findings?category=secrets")["items"]
        self.assertEqual([(r["fingerprint"], r["exception_eligible"], r["suppressed"]) for r in rows],
                         [(fingerprint, False, False)])
        summary = self.ok("GET", f"/scans/{scan}")
        self.assertEqual((summary["suppressed"], summary["total"]), (0, 1))
        self.assertEqual((summary["policy"]["actionable"], summary["policy"]["suppressed"]), (1, 0))
        # The only stored finding with this fingerprint has no credential identity, so the API now rejects changes.
        response = self.call("PUT", path, json=body)
        self.assertEqual(response.status_code, 422, response.text)
        self.assertEqual(response.json()["detail"],
                         "exceptions do not apply to credential findings without a credential identity")


if __name__ == "__main__":
    unittest.main()
