"""Posture scan (#162): a narrower or failed scan must not replace the figures of a project's dashboard."""
import unittest
from types import SimpleNamespace
from unittest import mock

try:
    from sqlalchemy import select, update

    from crab_risk_scan.server import posture
    from crab_risk_scan.server.db import Scan
    from crab_risk_scan.server.history import coverage_subset
    from test_server import ServerCase, fixture
except ImportError as exc:  # the server extra is optional
    raise unittest.SkipTest(f"server extra not installed: {exc.name}")

ENGINES = {"bandit", "opengrep", "gitleaks", "trivy", "osv", "checkov", "shellcheck"}


def engine(index, producer, status, reason=None):
    entry = {"input": index, "producer": producer, "origin": "engine", "status": status,
             "producer_version": None, "rule_pack": None, "targets": None}
    if reason:
        entry["reason"] = reason
    return entry


def narrow(status="failed", reason="database_missing", branch="main"):
    """A `--engines trivy,osv-scanner` job: built-in rules plus two dependency engines, no findings."""
    document = fixture()
    document["branch"] = branch
    document["imports"] = [engine(1, "trivy", status, reason), engine(2, "osv", status, reason)]
    document["findings"], document["groups"] = [], []
    document["errors"] = ([{"input": 1, "producer": "trivy", "reason": "producer_failed"},
                           {"input": 2, "producer": "osv", "reason": "producer_failed"}] if status == "failed" else [])
    return document


def full(branch="main", errors=None):
    document = fixture()
    document["branch"] = branch
    document["errors"] = errors or []
    return document


def signature(document):
    evaluated, neutral, files = posture.signature(coverage_subset(document))
    return set(evaluated), set(neutral), files


class SignatureTests(unittest.TestCase):
    def test_engine_imports_of_known_producers_only(self):
        evaluated, neutral, files = signature(full())
        self.assertEqual(evaluated, ENGINES | {"crab"})
        self.assertEqual((neutral, files), (set(), 42))
        document = full()
        document["imports"] += [engine(20 + i, f"spoof-{i}", "complete") for i in range(50)]
        document["imports"].append({**engine(90, "made-up", "complete"), "origin": "report", "status": "imported"})
        self.assertEqual(signature(document)[0], ENGINES | {"crab"})

    def test_statuses(self):
        for status, reason, evaluated, neutral in (("complete", None, True, False),
                                                   ("partial", "producer_partial", True, False),
                                                   ("failed", "database_missing", False, False),
                                                   ("skipped", "not_installed", False, False),
                                                   ("skipped", "not_applicable", False, True),
                                                   ("skipped", "no_packages", False, True)):
            with self.subTest(status=status, reason=reason):
                document = full()
                document["imports"] = [engine(1, "trivy", status, reason)]
                result = signature(document)
                self.assertEqual("trivy" in result[0], evaluated)
                self.assertEqual("trivy" in result[1], neutral)
        document = full()
        document["imports"] = [engine(1, "trivy", "complete"), engine(2, "trivy", "failed", "producer_failed")]
        self.assertNotIn("trivy", signature(document)[0])

    def test_builtin_rules(self):
        self.assertIn("crab", signature(full(errors=[{"path": "a.py", "reason": "parse_error"},
                                                     {"reason": "invalid_policy"}]))[0])
        self.assertNotIn("crab", signature(full(errors=[{"producer": "crab", "reason": "python_parser_missing"}]))[0])
        document = full()
        document["container_coverage"] = {"compose": {"status": "skipped", "reasons": ["parser_not_installed"]}}
        self.assertNotIn("crab", signature(document)[0])
        document = full()
        document["parser_coverage"] = {"sql": {"status": "partial", "reasons": ["dialect"]}}
        self.assertNotIn("crab", signature(document)[0])

    def test_zero_files_evaluates_nothing(self):
        document = full()
        document["files_scanned"] = 0
        self.assertEqual(signature(document), (set(), set(), 0))
        self.assertEqual(posture.signature(None), (frozenset(), frozenset(), None))

    def test_qualifies(self):
        def row(document, branch="main", scan_root=""):
            return SimpleNamespace(coverage=coverage_subset(document), branch=branch, target=document["target"],
                                   repository=document["repository"], scan_root=scan_root)
        current = row(full())
        self.assertTrue(posture.qualifies(row(narrow()), None, "main"))
        self.assertFalse(posture.qualifies(row(narrow()), current, "main"))
        self.assertFalse(posture.qualifies(row(narrow("complete", None)), current, "main"))
        self.assertTrue(posture.qualifies(row(full()), current, "main"))
        self.assertFalse(posture.qualifies(row(full(), branch="feature"), current, "main"))
        self.assertTrue(posture.qualifies(row(full(), branch=None), current, "main"))
        self.assertTrue(posture.qualifies(row(full(), branch="feature"), current, None))
        self.assertTrue(posture.qualifies(row(narrow()), row(full(), branch="feature"), "main"))
        dropped = full()
        dropped["imports"] = [i for i in dropped["imports"] if i["producer"] != "checkov"]
        dropped["imports"].append(engine(30, "checkov", "skipped", "not_applicable"))
        self.assertTrue(posture.qualifies(row(dropped), current, "main"))
        self.assertFalse(posture.qualifies(row(dropped, scan_root="path:/elsewhere"), current, "main"))
        moved = dict(dropped, target="other-service")
        self.assertFalse(posture.qualifies(row(moved), current, "main"))
        legacy = row(dropped)
        legacy.coverage = {key: value for key, value in legacy.coverage.items() if key != "files_scanned"}
        self.assertFalse(posture.qualifies(legacy, current, "main"))
        no_sarif = full()
        no_sarif["imports"] = [i for i in no_sarif["imports"] if i["origin"] == "engine"]
        self.assertTrue(posture.qualifies(row(no_sarif), current, "main"))


class PostureApiTests(ServerCase):
    def setUp(self):
        super().setUp()
        self.project()

    def choose(self, scan_id, token):
        return self.call("PUT", "/projects/demo/posture", token, json={"scan_id": scan_id})

    def flags(self):
        with self.app.state.sessions() as db:
            return dict(db.execute(select(Scan.id, Scan.posture).order_by(Scan.id)).all())

    def test_narrow_failed_job_keeps_dashboard_on_full_scan(self):
        first = self.upload(report=full(errors=[{"path": "broken.py", "reason": "parse_error"}]))
        self.assertEqual(first["status"], "incomplete")
        second = self.upload(report=narrow())
        dashboard = self.ok("GET", "/projects/demo/dashboard")
        self.assertEqual(dashboard["latest_scan"]["id"], second["id"])
        self.assertEqual(dashboard["posture_scan"]["id"], first["id"])
        self.assertEqual(dashboard["counts"], first["counts"])
        self.assertGreater(sum(dashboard["counts"].values()), 0)
        self.assertEqual(dashboard["policy"], {"passed": 0, "failed": 0, "incomplete": 1})
        self.assertEqual(dashboard["posture_gap"]["reasons"], ["missing_producers"])
        self.assertEqual(set(dashboard["posture_gap"]["missing_producers"]), ENGINES)
        self.assertEqual(dashboard["trend"][-1]["counts"], first["counts"])
        self.assertEqual(dashboard["top_rules"], self.ok("GET", "/dashboard")["top_rules"])
        self.assertTrue(dashboard["top_rules"])
        org = self.ok("GET", "/dashboard")
        self.assertEqual(org["counts"], first["counts"])
        summary = org["projects_summary"][0]
        self.assertEqual((summary["latest_scan"]["id"], summary["posture_scan"]["id"]), (second["id"], first["id"]))
        item = self.ok("GET", "/projects")["items"][0]
        self.assertEqual((item["latest_scan"]["id"], item["posture_scan"]["id"]), (second["id"], first["id"]))
        self.assertEqual(self.ok("GET", "/projects/demo")["posture_scan"]["id"], first["id"])
        self.assertEqual(self.flags(), {first["id"]: True, second["id"]: False})

    def test_posture_scan_carries_coverage_flag(self):
        first = self.upload(report=full())
        self.upload(report=narrow())
        expected = self.ok("GET", f"/scans/{first['id']}")["coverage_complete"]
        self.assertIsInstance(expected, bool)
        dashboard = self.ok("GET", "/projects/demo/dashboard")
        self.assertEqual(dashboard["posture_scan"]["id"], first["id"])
        self.assertIs(dashboard["posture_scan"]["coverage_complete"], expected)
        org = self.ok("GET", "/dashboard")["projects_summary"][0]["posture_scan"]
        self.assertIs(org["coverage_complete"], expected)
        self.assertIs(self.ok("GET", "/projects")["items"][0]["posture_scan"]["coverage_complete"], expected)
        self.assertIs(self.ok("GET", "/projects/demo")["posture_scan"]["coverage_complete"], expected)

    def test_complete_narrow_job_and_equal_scan(self):
        first = self.upload(report=full())["id"]
        self.upload(report=narrow("complete", None))
        self.assertEqual(self.ok("GET", "/projects/demo/dashboard")["posture_scan"]["id"], first)
        third = self.upload(report=full())["id"]
        dashboard = self.ok("GET", "/projects/demo/dashboard")
        self.assertEqual((dashboard["posture_scan"]["id"], dashboard["latest_scan"]["id"]), (third, third))
        self.assertIsNone(dashboard["posture_gap"])

    def test_default_branch(self):
        self.ok("PATCH", "/projects/demo", json={"default_branch": "main"})
        first = self.upload(report=full())["id"]
        self.upload(report=full(branch="feature"))
        dashboard = self.ok("GET", "/projects/demo/dashboard")
        self.assertEqual(dashboard["posture_scan"]["id"], first)
        self.assertEqual(dashboard["posture_gap"], {"reasons": ["branch"], "missing_producers": []})
        # After a default branch change, the next scan of the new branch replaces the old posture.
        self.ok("PATCH", "/projects/demo", json={"default_branch": "release"})
        self.upload(report=full(branch="main"))
        release = self.upload(report=narrow(branch="release"))["id"]
        self.assertEqual(self.ok("GET", "/projects/demo/dashboard")["posture_scan"]["id"], release)
        unnamed = self.upload(report=narrow(branch=None))["id"]
        self.assertEqual(self.ok("GET", "/projects/demo/dashboard")["posture_scan"]["id"], unnamed)

    def test_retried_upload_changes_no_decision(self):
        headers = {"Authorization": f"Bearer {self.admin}", "X-Crab-Upload-Id": "retry-1"}
        self.upload(report=full())
        body = {"report": narrow()}
        first = self.client.post("/api/v1/projects/demo/scans", json=body, headers=headers)
        before = self.flags()
        with self.app.state.sessions() as db:
            db.execute(update(Scan).where(Scan.id == first.json()["id"]).values(posture=None))
            db.commit()
        again = self.client.post("/api/v1/projects/demo/scans", json=body, headers=headers)
        self.assertEqual(again.json()["id"], first.json()["id"])
        self.assertIsNone(self.flags()[first.json()["id"]])
        self.assertEqual(before[first.json()["id"]], False)

    def test_job_scan(self):
        first = self.upload(report=full())["id"]
        worker = self.token(["worker"])
        source = {"type": "path", "path": str(self.repos / "demo")}
        self.ok("POST", "/projects/demo/jobs", status=201, json={"source": source, "options": {"engines": "none"}})
        job = self.ok("POST", "/workers/claim", worker, json={"worker": "w1"})["job"]
        self.ok("POST", f"/jobs/{job['id']}/complete", worker, json={"report": narrow()})
        dashboard = self.ok("GET", "/projects/demo/dashboard")
        self.assertEqual(dashboard["posture_scan"]["id"], first)
        self.assertNotEqual(dashboard["latest_scan"]["id"], first)

    def test_upgraded_scans_are_decided_from_stored_coverage(self):
        first = self.upload(report=full())["id"]
        second = self.upload(report=narrow())["id"]
        with self.app.state.sessions() as db:
            db.execute(update(Scan).values(posture=None))
            db.commit()
        # Undecided: the dashboard shows the newest scan, as before the upgrade, and says why.
        dashboard = self.ok("GET", "/projects/demo/dashboard")
        self.assertEqual(dashboard["posture_scan"]["id"], second)
        self.assertIsNone(dashboard["posture_gap"])
        with self.app.state.sessions() as db:
            self.assertEqual(posture.process_pending(db), 2)
            self.assertEqual(posture.process_pending(db), 0)
        self.assertEqual(self.flags(), {first: True, second: False})
        self.assertEqual(self.ok("GET", "/projects/demo/dashboard")["posture_scan"]["id"], first)
        # The next upload also decides undecided scans, oldest first.
        with self.app.state.sessions() as db:
            db.execute(update(Scan).values(posture=None))
            db.commit()
        third = self.upload(report=narrow())["id"]
        self.assertEqual(self.flags(), {first: True, second: False, third: False})

    def test_schema_3_scans_lack_file_count(self):
        """Scans stored at schema 3 have no files_scanned: a producer they skipped as not applicable
        counts as missing, while the same scan stored after the upgrade replaces the posture."""
        def dropped():
            document = full()
            document["imports"] = [entry if entry["producer"] != "checkov" else
                                   engine(entry["input"], "checkov", "skipped", "not_applicable")
                                   for entry in document["imports"]]
            return document
        first = self.upload(report=full())["id"]
        second = self.upload(report=dropped())["id"]
        self.assertEqual(self.flags(), {first: True, second: True})
        with self.app.state.sessions() as db:
            stored = db.scalar(select(Scan.coverage).where(Scan.id == second))
            stored = {key: value for key, value in stored.items() if key != "files_scanned"}
            db.execute(update(Scan).values(posture=None))
            db.execute(update(Scan).where(Scan.id == second).values(coverage=stored))
            db.commit()
            self.assertEqual(posture.process_pending(db), 2)
        self.assertEqual(self.flags(), {first: True, second: False})
        self.assertEqual(self.ok("GET", "/projects/demo/dashboard")["posture_gap"]["missing_producers"], ["checkov"])
        third = self.upload(report=dropped())["id"]
        self.assertEqual(self.flags()[third], True)

    def test_pending_scan_behind_undecided_rows(self):
        first = self.upload(report=full())["id"]
        with self.app.state.sessions() as db:
            db.execute(update(Scan).values(posture=None, coverage=None))
            db.commit()
        second = self.upload(report=narrow())["id"]
        self.assertEqual(self.flags(), {first: None, second: None})
        dashboard = self.ok("GET", "/projects/demo/dashboard")
        self.assertEqual(dashboard["posture_scan"]["id"], second)
        self.assertEqual(dashboard["posture_gap"], None)

    def test_maintainer_chooses_posture(self):
        first = self.upload(report=full())["id"]
        second = self.upload(report=narrow())["id"]
        third = self.upload(report=narrow())["id"]
        viewer_id, viewer = self.user("viewer")
        self.member("demo", viewer_id, "viewer")
        maintainer_id, maintainer = self.user("maint")
        self.member("demo", maintainer_id, "maintainer")
        upload = self.token(["scan:upload"], "demo")
        for token in (viewer, upload):
            self.assertEqual(self.choose(second, token).status_code, 403)
        self.ok("POST", "/projects", json={"key": "other", "name": "Other"}, status=201)
        foreign = self.upload("other")["id"]
        self.assertEqual(self.choose(foreign, maintainer).status_code, 404)
        item = self.ok("PUT", "/projects/demo/posture", maintainer, json={"scan_id": second})
        # The chosen scan holds posture; the later equal scan replaces it.
        self.assertEqual(item["posture_scan"]["id"], third)
        self.assertEqual(self.flags()[first], True)
        self.assertEqual((self.flags()[second], self.flags()[third]), (True, True))
        later = self.upload(report=narrow())["id"]
        self.assertEqual(self.ok("GET", "/projects/demo/dashboard")["posture_scan"]["id"], later)
        self.ok("PUT", "/projects/demo/posture", maintainer, json={"scan_id": first})
        self.assertEqual(self.ok("GET", "/projects/demo/dashboard")["posture_scan"]["id"], first)

    def test_choice_waits_for_older_undecided_scans(self):
        first = self.upload(report=full())["id"]
        second = self.upload(report=narrow())["id"]
        with self.app.state.sessions() as db:
            db.execute(update(Scan).values(posture=None, coverage=None))
            db.commit()
        self.assertEqual(self.choose(second, self.admin).status_code, 409)
        self.assertEqual(self.choose(0, self.admin).status_code, 422)
        self.assertEqual(self.flags(), {first: None, second: None})

    def test_choice_waits_for_later_unprepared_scans(self):
        first = self.upload(report=full())["id"]
        second = self.upload(report=narrow())["id"]
        with self.app.state.sessions() as db:
            db.execute(update(Scan).where(Scan.id == second).values(posture=None, coverage=None))
            db.commit()
        self.assertEqual(self.choose(first, self.admin).status_code, 409)
        self.assertEqual(self.flags(), {first: True, second: None})

    def test_choice_decides_every_later_scan(self):
        first = self.upload(report=full())["id"]
        later = [self.upload(report=narrow())["id"] for _ in range(4)]
        self.assertEqual(self.ok("GET", "/projects/demo/dashboard")["posture_scan"]["id"], first)
        with mock.patch.object(posture, "BATCH", 2):
            item = self.ok("PUT", "/projects/demo/posture", json={"scan_id": later[0]})
            self.assertEqual(item["posture_scan"]["id"], later[-1])
            self.assertEqual(set(self.flags().values()), {True})
            # Back to the full scan: the narrow scans after it are all rejected, beyond one batch.
            item = self.ok("PUT", "/projects/demo/posture", json={"scan_id": first})
        self.assertEqual(item["posture_scan"]["id"], first)
        self.assertEqual(self.flags(), {first: True, **{scan: False for scan in later}})

    def test_trend_keeps_posture_scan_per_day(self):
        first = self.upload(report=full())
        second = self.upload(report=narrow())["id"]
        with self.app.state.sessions() as db:
            db.execute(update(Scan).where(Scan.id == second).values(posture=None))
            db.commit()
        # An undecided newest scan counts until decided; then the posture scan counts again.
        self.assertEqual(self.ok("GET", "/projects/demo/dashboard?days=7")["trend"][-1]["counts"],
                         {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0, "unknown": 0})
        with self.app.state.sessions() as db:
            posture.process_pending(db)
        self.assertEqual(self.ok("GET", "/projects/demo/dashboard?days=7")["trend"][-1]["counts"], first["counts"])


if __name__ == "__main__":
    unittest.main()
