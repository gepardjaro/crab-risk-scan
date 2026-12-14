"""Server-side finding history (#40) and ownership filters (#39)."""
import unittest
from datetime import timedelta
from urllib.parse import quote

try:
    from sqlalchemy import inspect, select, update

    from crab_risk_scan.ownership import summarize
    from crab_risk_scan.server import history, posture
    from crab_risk_scan.server.db import (Finding, FindingHistory, HistoryStream, Job, Scan, initialize,
                                          schema_version, utcnow)
    from test_server import BUILD_FINGERPRINT, ServerCase, fixture, with_dockerfile_build
except ImportError as exc:  # the server extra is optional
    raise unittest.SkipTest(f"server extra not installed: {exc.name}")

ALL = "?status=open,unverified,resolved&page_size=500"


def rule_fingerprint(rule):
    return next(f["fingerprint"] for f in fixture()["findings"] if f["rule"] == rule)


B323 = rule_fingerprint("B323")
CRAB_PY = rule_fingerprint("CRAB-PY-001")
SECRET = rule_fingerprint("aws-access-token")


def report(revision="r1", drop=(), errors=None, branch="main"):
    document = fixture()
    document["revision"] = revision
    document["branch"] = branch
    document["findings"] = [f for f in document["findings"] if f["rule"] not in drop]
    document["errors"] = errors or []
    return document


def moment(minutes):
    return (utcnow() - timedelta(days=1) + timedelta(minutes=minutes)).isoformat(timespec="seconds") + "Z"


class HistoryCase(ServerCase):
    def setUp(self):
        super().setUp()
        self.project()

    def send(self, document, *, at=None, upload_id=None, root=None, status=201, key="demo", token=None):
        headers = {"Authorization": f"Bearer {token or self.admin}"}
        if at is not None:
            headers["X-Crab-Scanned-At"] = at
        if upload_id is not None:
            headers["X-Crab-Upload-Id"] = upload_id
        if root is not None:
            headers["X-Crab-Scan-Root"] = root
        response = self.client.post(f"/api/v1/projects/{key}/scans", json={"report": document}, headers=headers)
        self.assertEqual(response.status_code, status, response.text)
        return response.json()

    def entries(self, key="demo", query=ALL):
        return self.ok("GET", f"/projects/{key}/findings{query}")["items"]

    def entry(self, fingerprint, key="demo"):
        streams = self.ok("GET", f"/projects/{key}/findings/{fingerprint}")["streams"]
        self.assertEqual(len(streams), 1)
        return streams[0]

    def rows(self):
        with self.app.state.sessions() as db:
            rows = db.scalars(select(FindingHistory).order_by(FindingHistory.stream_id,
                                                              FindingHistory.fingerprint)).all()
            return [{column.name: getattr(row, column.name) for column in FindingHistory.__table__.columns
                     if column.name != "id"} for row in rows]


class LifecycleTests(HistoryCase):
    def test_detected_missing_resolved_reopened(self):
        first = self.send(report("r1"), at=moment(1))["id"]
        entry = self.entry(B323)
        self.assertEqual((entry["status"], entry["identity"], entry["first_seen"]["scan_id"]),
                         ("open", "stable", first))
        self.assertEqual(entry["stream"]["branch"], "main")
        self.assertIsNone(entry["stream"]["scan_root"])
        # Another producer failed: nothing about the head's absences is verified.
        incomplete = self.send(report("r2", drop={"B323"}, errors=[{"reason": "timeout", "producer": "opengrep"}]),
                               at=moment(2))["id"]
        entry = self.entry(B323)
        self.assertEqual(entry["status"], "unverified")
        self.assertEqual(entry["absent_since"]["scan_id"], incomplete)
        self.assertEqual(entry["last_seen"]["scan_id"], first)
        self.assertNotIn(B323, [item["fingerprint"] for item in self.entries(query="")])
        complete = self.send(report("r3", drop={"B323"}), at=moment(3))["id"]
        entry = self.entry(B323)
        self.assertEqual((entry["status"], entry["resolved"]["scan_id"], entry["absent_since"]),
                         ("resolved", complete, None))
        resolved = self.entries(query="?status=resolved")
        self.assertEqual([item["fingerprint"] for item in resolved], [B323])
        back = self.send(report("r4"), at=moment(4))["id"]
        entry = self.entry(B323)
        self.assertEqual((entry["status"], entry["reopened"], entry["resolved"]), ("open", 1, None))
        self.assertEqual([(e["event"], e["scan_id"]) for e in entry["events"]],
                         [("detected", first), ("missing", incomplete), ("resolved", complete), ("reopened", back)])
        self.assertFalse(entry["events_truncated"])
        listed = self.ok("GET", "/projects/demo/findings")
        self.assertFalse(listed["pending"])
        self.assertIn(B323, [item["fingerprint"] for item in listed["items"]])
        self.assertTrue(all(item["status"] == "open" for item in listed["items"]))
        detail = self.ok("GET", f"/scans/{back}")
        self.assertEqual(detail["stream_id"], entry["stream"]["id"])
        self.assertIsNone(detail["ownership"])

    def test_absence_is_verified_against_the_latest_complete_scan_with_the_finding(self):
        self.send(report("r1"), at=moment(1))
        partial = report("r2", errors=[{"reason": "timeout", "producer": "bandit"}])
        next(i for i in partial["imports"] if i["producer"] == "bandit")["status"] = "partial"
        partial_id = self.send(partial, at=moment(2))["id"]
        head = self.send(report("r3", drop={"B323"}), at=moment(3))["id"]
        # The partial scan alone could not verify the fix; the complete baseline does.
        compared = self.ok("GET", f"/scans/{head}/compare?base={partial_id}")
        self.assertIn(B323, [f["fingerprint"] for f in compared["unverified"]])
        entry = self.entry(B323)
        self.assertEqual((entry["status"], entry["last_seen"]["scan_id"], entry["resolved"]["scan_id"]),
                         ("resolved", partial_id, head))

    def test_tracking_identity_is_never_resolved(self):
        tracking = report("r1")
        next(f for f in tracking["findings"] if f["fingerprint"] == SECRET).pop("credential_identity")
        self.send(tracking, at=moment(1))
        self.send(report("r2", drop={"aws-access-token"}), at=moment(2))
        self.send(report("r3", drop={"aws-access-token"}), at=moment(3))
        entry = self.entry(SECRET)
        self.assertEqual((entry["identity"], entry["status"]), ("tracking", "unverified"))
        self.assertEqual([e["event"] for e in entry["events"]], ["detected", "missing"])

    def test_opt_in_dockerfile_build_finding_needs_the_check_in_the_head(self):
        self.send(with_dockerfile_build(report("r1"), finding=True, ran=True), at=moment(1))
        self.send(with_dockerfile_build(report("r2"), finding=False, ran=False), at=moment(2))
        self.assertEqual(self.entry(BUILD_FINGERPRINT)["status"], "unverified")
        resolved = self.send(with_dockerfile_build(report("r3"), finding=False, ran=True), at=moment(3))["id"]
        entry = self.entry(BUILD_FINGERPRINT)
        self.assertEqual((entry["status"], entry["resolved"]["scan_id"]), ("resolved", resolved))

    def test_root_user_finding_stays_unverified_while_the_head_inherits_its_user(self):
        # Issue #108: without a final USER the base image's user, often root, applies.
        root = rule_fingerprint("CRAB-CTR-001")

        def head(revision, **dockerfile):
            document = with_dockerfile_build(report(revision, drop={"CRAB-CTR-001"}), finding=False, ran=False)
            document["container_coverage"]["dockerfile"].update(dockerfile)
            return document

        self.send(report("r1"), at=moment(1))
        self.send(head("r2", status="partial", reasons=["dockerfile_user_inherited"]), at=moment(2))
        self.assertEqual(self.entry(root)["status"], "unverified")
        resolved = self.send(head("r3"), at=moment(3))["id"]
        entry = self.entry(root)
        self.assertEqual((entry["status"], entry["resolved"]["scan_id"]), ("resolved", resolved))

    def test_rotated_credentials_are_unverified(self):
        base = dict(report("r1"), credential_key_id="a" * 64)
        base_id = self.send(base, at=moment(1))["id"]
        head = dict(report("r2"), credential_key_id="b" * 64)
        next(f for f in head["findings"] if f["fingerprint"] == SECRET)["fingerprint"] = "c" * 64
        head_id = self.send(head, at=moment(2))["id"]
        compared = self.ok("GET", f"/scans/{head_id}/compare?base={base_id}")
        self.assertIn(SECRET, [f["fingerprint"] for f in compared["unverified"]])
        self.assertEqual(self.entry(SECRET)["status"], "unverified")

    def test_stable_credential_resolves(self):
        self.send(report("r1"), at=moment(1))
        self.send(report("r2", drop={"aws-access-token"}), at=moment(2))
        self.assertEqual(self.entry(SECRET)["status"], "resolved")


class ReplayTests(unittest.TestCase):
    def test_events_keep_the_latest_200(self):
        replay = history.Replay({}, {}.get, 1, 1)
        meta = {"stable": True, "verifiable": True, "producer": "bandit", "rule": "B101", "category": "sast",
                "framework": None, "severity": "low", "path": "a.py"}
        incomplete = {"errors": [{"reason": "timeout"}], "imports": [], "policy": {}}
        at = utcnow()
        for index in range(1, 152):
            replay.apply(history.Head(2 * index - 1, at, incomplete), {"f" * 64: meta})
            replay.apply(history.Head(2 * index, at, incomplete), {})
        row = replay.rows["f" * 64]
        self.assertEqual((len(row["events"]), row["events_truncated"], row["status"]), (200, True, "unverified"))
        self.assertEqual(row["events"][-1]["scan_id"], 302)
        self.assertEqual(row["first_seen_scan_id"], 1)


class OrderingTests(HistoryCase):
    SEQUENCE = [("r1", (), None), ("r2", ("B323",), None), ("r3", (), None),
                ("r4", ("CRAB-PY-001",), [{"reason": "timeout", "producer": "opengrep"}]),
                ("r5", ("CRAB-PY-001",), None)]

    def normalized(self, key, labels):
        return sorted((item["fingerprint"], item["status"], item["reopened"],
                       tuple((e["event"], labels[e["scan_id"]]) for e in item["events"]))
                      for item in self.entries(key))

    def test_out_of_order_upload_equals_in_order(self):
        self.project("other", "Other")
        labels = {}
        for minute, (revision, drop, errors) in enumerate(self.SEQUENCE):
            labels[self.send(report(revision, drop, errors), at=moment(minute))["id"]] = revision
        for minute in (3, 0, 4, 2, 1):
            revision, drop, errors = self.SEQUENCE[minute]
            labels[self.send(report(revision, drop, errors), at=moment(minute), key="other")["id"]] = revision
        with self.app.state.sessions() as db:  # late uploads rebuild their stream during ingestion
            self.assertEqual(db.scalars(select(HistoryStream.stale)).all(), [False, False])
        expected = self.normalized("demo", labels)
        self.assertEqual(self.normalized("other", labels), expected)
        self.assertIn((B323, "open", 1, (("detected", "r1"), ("resolved", "r2"), ("reopened", "r3"))), expected)

    def test_rerun_of_an_old_revision_does_not_reopen(self):
        first = self.send(report("r1"), at=moment(1))["id"]
        self.send(report("r2", drop={"B323"}), at=moment(2))
        self.send(report("r1"), at=moment(3))
        entry = self.entry(B323)
        self.assertEqual((entry["status"], entry["reopened"]), ("resolved", 0))
        self.assertEqual([e["event"] for e in entry["events"]], ["detected", "resolved"])
        self.assertEqual(entry["last_seen"]["scan_id"], first)

    def test_rerun_of_a_revision_first_scanned_in_the_same_second_does_not_reopen(self):
        # Regression: equal first-scan times tied the revision epochs, so the re-run sorted after r2.
        self.send(report("r1"), at=moment(1))
        self.send(report("r2", drop={"B323"}), at=moment(1))
        self.send(report("r1"), at=moment(3))
        entry = self.entry(B323)
        self.assertEqual((entry["status"], entry["reopened"]), ("resolved", 0))
        ingested = self.rows()
        with self.app.state.sessions() as db:
            history.rebuild(db, db.scalar(select(HistoryStream)))
            db.commit()
        self.assertEqual(self.rows(), ingested)

    def test_rerun_of_an_old_revision_with_a_new_engine_keeps_the_resolution(self):
        # Regression: the re-run became the baseline, so the newer revision's scan no longer verified the fix.
        self.send(report("r1"), at=moment(1))
        resolving = self.send(report("r2", drop={"B323"}), at=moment(2))["id"]
        upgraded = report("r1")
        next(i for i in upgraded["imports"] if i["producer"] == "bandit")["producer_version"] = "99.0.0"
        self.send(upgraded, at=moment(3))
        entry = self.entry(B323)
        self.assertEqual((entry["status"], entry["resolved"]["scan_id"]), ("resolved", resolving))
        self.assertEqual([e["event"] for e in entry["events"]], ["detected", "resolved"])
        ingested = self.rows()
        with self.app.state.sessions() as db:
            history.rebuild(db, db.scalar(select(HistoryStream)))
            db.commit()
        self.assertEqual(self.rows(), ingested)

    def test_rerun_before_a_late_newer_revision_equals_a_rebuild(self):
        # The newer revision ran before the re-run but arrives after it: the re-run must not drive the state.
        self.send(report("r1"), at=moment(1))
        upgraded = report("r1", drop={"B323"})
        next(i for i in upgraded["imports"] if i["producer"] == "bandit")["producer_version"] = "99.0.0"
        self.send(upgraded, at=moment(3))
        self.send(report("r2"), at=moment(2))
        ingested = self.rows()
        with self.app.state.sessions() as db:
            history.rebuild(db, db.scalar(select(HistoryStream)))
            db.commit()
        self.assertEqual(self.rows(), ingested)
        self.assertEqual(self.entry(B323)["status"], "open")

    def test_incremental_steps_equal_a_full_rebuild(self):
        for minute, (revision, drop, errors) in enumerate(self.SEQUENCE):
            self.send(report(revision, drop, errors), at=moment(minute))
        self.send(report("r6", ("B323", "CRAB-PY-001")), at=moment(9))
        with self.app.state.sessions() as db:
            self.assertFalse(db.scalar(select(HistoryStream.stale)))
        incremental = self.rows()
        with self.app.state.sessions() as db:
            for stream in db.scalars(select(HistoryStream)).all():
                history.rebuild(db, stream)
            db.commit()
        self.assertEqual(self.rows(), incremental)
        self.assertTrue(incremental)

    def test_branch_and_scan_root_isolation(self):
        self.send(report("r1"), at=moment(1), root="a/")
        self.send(report("r1", drop={"B323"}), at=moment(2), root="b/")
        self.send(report("r2", drop={"B323"}, branch="dev"), at=moment(3), root="a/")
        self.send(report("r3", drop={"B323"}), at=moment(4))
        entry = self.entry(B323)
        self.assertEqual((entry["status"], entry["stream"]["branch"], entry["stream"]["scan_root"]),
                         ("open", "main", "a/"))
        self.assertEqual(len({item["stream"]["id"] for item in self.entries()}), 4)
        dev = self.entries(query=ALL + "&branch=dev")
        self.assertTrue(dev and all(item["stream"]["branch"] == "dev" for item in dev))


class UploadMetadataTests(HistoryCase):
    def test_upload_id_retry_returns_the_stored_scan(self):
        first = self.send(report("r1"), upload_id="run-1.a_b", at=moment(1))
        again = self.send(report("r1"), upload_id="run-1.a_b", at=moment(1), status=200)
        self.assertEqual(again["id"], first["id"])
        self.send(report("r2"), upload_id="run-1.a_b", status=409)
        self.assertEqual(self.ok("GET", "/projects/demo/scans")["total"], 1)
        self.send(report("r2"), upload_id="run-2", status=201)

    def test_header_validation_and_clamping(self):
        for headers in ({"upload_id": "bad id"}, {"upload_id": "x" * 65}, {"at": "2026-01-01 00:00:00"},
                        {"at": "2026-02-30T00:00:00Z"}, {"root": "../up/"}, {"root": "/abs/"}, {"root": "a//b"},
                        {"root": "c:/x"}, {"root": "a\\b"}, {"root": "x" * 1025}, {"root": "a%zz/"},
                        {"root": "a%2/"}, {"root": "%ff/"}, {"root": "%2e%2e/"}, {"root": "a%0a/"}):
            with self.subTest(headers=headers):
                self.send(report(), status=422, **headers)
        scan = self.send(report(), at="2999-01-01T00:00:00Z", root="services/api/")
        detail = self.ok("GET", f"/scans/{scan['id']}")
        self.assertLessEqual(detail["scanned_at"], utcnow().isoformat(timespec="seconds") + "Z")
        self.assertEqual(self.entry(B323)["stream"]["scan_root"], "services/api/")
        self.send(report(), root="")

    def test_encoded_scan_roots(self):
        # Leading spaces and non-ASCII roots survive transit percent-encoded and keep separate streams.
        roots = (" team-one/app/", " team-two/app/", "équipe/app/")
        for index, root in enumerate(roots):
            self.send(report(f"r{index}"), at=moment(index), root=quote(root, safe="/"))
        streams = {item["stream"]["scan_root"]: item["stream"]["id"] for item in self.entries()}
        self.assertEqual(set(streams), set(roots))
        self.assertEqual(len(set(streams.values())), 3)


class JobHistoryTests(HistoryCase):
    def test_job_retry_uses_the_attempt_start_and_path_root(self):
        worker = self.token(["worker"])
        source = str(self.repos / "demo")
        job = self.ok("POST", "/projects/demo/jobs", status=201, json={"source": {"type": "path", "path": source}})
        self.ok("POST", "/workers/claim", worker, json={"worker": "w1"})
        with self.app.state.sessions() as db:
            db.execute(update(Job).where(Job.id == job["id"]).values(lease_expires_at=utcnow() - timedelta(seconds=1)))
            db.commit()
        claimed = self.ok("POST", "/workers/claim", worker, json={"worker": "w1"})["job"]
        self.assertEqual(claimed["attempts"], 2)
        self.assertEqual(self.call("POST", f"/jobs/{job['id']}/complete", worker,
                                   json={"report": fixture(), "worker": "w1", "attempt": 1}).status_code, 409)
        body = {"report": fixture(), "worker": "w1", "attempt": 2}
        done = self.ok("POST", f"/jobs/{job['id']}/complete", worker, json=body)
        self.assertEqual(self.ok("POST", f"/jobs/{job['id']}/complete", worker, json=body), done)
        started = self.ok("GET", f"/jobs/{job['id']}")["started_at"]
        self.assertEqual(self.ok("GET", f"/scans/{done['scan_id']}")["scanned_at"], started)
        entry = self.entry(B323)
        self.assertEqual(entry["stream"]["scan_root"], "path:" + source)
        self.assertEqual([e["event"] for e in entry["events"]], ["detected"])


class MigrationTests(HistoryCase):
    def downgrade(self):
        with self.app.state.engine.begin() as conn:
            for table in ("finding_history", "history_coverage", "history_revisions", "history_streams",
                          "crab_sequences"):
                conn.exec_driver_sql(f"DROP TABLE {table}")
            conn.exec_driver_sql("DROP INDEX uq_scans_upload")
            conn.exec_driver_sql("DROP INDEX ix_scans_stream_id")
            conn.exec_driver_sql("DROP INDEX ix_scans_project_posture")
            conn.exec_driver_sql("DROP INDEX ix_scans_project_branch")
            for table, columns in (("scans", ("scanned_at", "upload_id", "report_sha256", "scan_root", "repository",
                                              "stream_id", "coverage", "posture")),
                                   ("findings", ("ownership", "services", "owners", "framework", "image_digest")),
                                   ("schedules", ("skipped_runs", "last_skipped_at"))):
                for column in columns:
                    conn.exec_driver_sql(f"ALTER TABLE {table} DROP COLUMN {column}")
            conn.exec_driver_sql("UPDATE crab_schema SET version=2")

    def test_v2_database_upgrades_and_processes_pending_scans(self):
        legacy = report("r1")
        for name in ("parser_coverage", "container_coverage"):
            legacy.pop(name, None)
        first = self.send(legacy)["id"]
        second = self.send(report("r2", drop={"B323"}))["id"]
        self.downgrade()
        sessions = initialize(self.app.state.engine)
        self.assertEqual(schema_version(sessions), 5)
        self.assertEqual(schema_version(initialize(self.app.state.engine)), 5)
        indexes = {index["name"]: index["column_names"] for index in inspect(self.app.state.engine).get_indexes("scans")}
        self.assertEqual(indexes["ix_scans_project_posture"], ["project_id", "posture", "id"])
        self.assertEqual(indexes["ix_scans_project_branch"], ["project_id", "branch", "created_at", "id"])
        with sessions() as db:
            scans = db.execute(select(Scan.id, Scan.stream_id, Scan.scanned_at, Scan.created_at, Scan.posture)).all()
            self.assertEqual(len(scans), 2)
            self.assertTrue(all(s.stream_id is None and s.scanned_at == s.created_at and s.posture is None
                                for s in scans))
            # Posture waits until history has prepared the coverage of pre-schema-3 scans.
            self.assertEqual(posture.process_pending(db), 0)
            self.assertEqual(history.process_pending(db, budget=1), 1)
            self.assertTrue(history.has_pending(db, 1))
        listed = self.ok("GET", "/projects/demo/findings" + ALL)
        self.assertFalse(listed["pending"])
        entry = self.entry(B323)
        self.assertEqual((entry["status"], entry["first_seen"]["scan_id"], entry["resolved"]["scan_id"]),
                         ("resolved", first, second))
        self.assertIsNone(entry["stream"]["scan_root"])
        with sessions() as db:
            self.assertEqual(db.scalar(select(Finding.framework).where(Finding.scan_id == second,
                                                                       Finding.rule == "CKV_AWS_24")), "terraform")
            self.assertFalse(history.has_pending(db, 1))
            self.assertEqual(posture.process_pending(db), 2)
            self.assertEqual(db.execute(select(Scan.id, Scan.posture).order_by(Scan.id)).all(),
                             [(first, True), (second, True)])
        self.assertEqual(self.ok("GET", f"/scans/{second}")["stream_id"], entry["stream"]["id"])


def owned_report():
    document = report("r1")
    for finding in document["findings"]:
        path = finding.get("path")
        if path is None or "image_digest" in finding:
            value = {"service": "no_path", "services": [], "owners": [], "owner_source": None}
        elif path.startswith("src/"):
            value = {"service": "matched", "services": ["api"], "owners": ["@Org/API-Team"],
                     "owner_source": "service_map"}
        elif path.startswith("web/"):
            value = {"service": "shared", "services": ["api", "web_ui"], "owners": ["@org/api-team", "@alice"],
                     "owner_source": "codeowners"}
        else:
            value = {"service": "unmatched", "services": [], "owners": [], "owner_source": None}
        finding["ownership"] = value
    document["ownership"] = {"root_prefix": "", "service_map": {"version": 1, "sha256": "0" * 64, "services": 2},
                             "codeowners": None, "services": [], "owners": [], "counts": {}}
    return summarize(document)


class OwnershipTests(HistoryCase):
    def setUp(self):
        super().setUp()
        self.document = owned_report()
        self.scan = self.send(self.document)["id"]

    def count(self, query, token=None):
        return self.ok("GET", f"/scans/{self.scan}/findings{query}", token)["total"]

    def expected(self, predicate):
        return sum(1 for finding in self.document["findings"] if predicate(finding["ownership"]))

    def test_filters_and_facets(self):
        self.assertEqual(self.count("?service=api"), self.expected(lambda o: "api" in o["services"]))
        self.assertEqual(self.count("?service=API"), self.count("?service=api"))
        self.assertEqual(self.count("?service=web_ui"), 1)
        self.assertEqual(self.count("?service=web%25"), 0)
        self.assertEqual(self.count("?service=web_"), 0)
        self.assertEqual(self.count("?service=ap"), 0)
        self.assertEqual(self.count("?owner=@org/api-team"), self.count("?service=api"))
        self.assertEqual(self.count("?owner=@ALICE"), 1)
        unowned = self.expected(lambda o: not o["owners"])
        self.assertEqual(self.count("?owner=none"), unowned)
        self.assertEqual(self.count("?ownership=shared"), 1)
        self.assertEqual(self.count("?ownership=no_path,unmatched"), unowned)
        self.assertEqual(self.count("?ownership=matched&owner=none"), 0)
        self.assertEqual(self.call("GET", f"/scans/{self.scan}/findings?ownership=bogus").status_code, 422)
        detail = self.ok("GET", f"/scans/{self.scan}")
        self.assertEqual(detail["ownership"], {
            "root_prefix": "", "service_map": self.document["ownership"]["service_map"], "codeowners": None,
            "services": ["api", "web_ui"], "owners": ["@alice", "@org/api-team"]})
        plain = self.send(report("r2"))["id"]
        self.assertIsNone(self.ok("GET", f"/scans/{plain}")["ownership"])
        self.assertEqual(self.ok("GET", f"/scans/{plain}/findings?owner=none")["total"], 0)

    def test_report_download_recounts_ownership_after_exceptions(self):
        target = next(f for f in self.document["findings"] if f.get("path") == "web/app.ts")
        before = {row["name"]: row["findings"] for row in self.document["ownership"]["services"]}
        self.ok("PUT", f"/projects/demo/exceptions/{target['fingerprint']}",
                json={"status": "accepted", "reason": "Synthetic review"})
        downloaded = self.ok("GET", f"/scans/{self.scan}/report?format=json")
        after = {row["name"]: row["findings"] for row in downloaded["ownership"]["services"]}
        self.assertEqual(after["web_ui"], before["web_ui"] - 1)
        self.assertEqual(after["api"], before["api"] - 1)
        entry = self.entry(target["fingerprint"])
        self.assertEqual(entry["review"]["status"], "accepted")

    def test_codeowners_listed_non_member_gets_404(self):
        _, alice = self.user("alice")
        for path in (f"/scans/{self.scan}", f"/scans/{self.scan}/findings?owner=@alice", "/projects/demo/findings",
                     f"/projects/demo/findings/{B323}"):
            with self.subTest(path=path):
                self.assertEqual(self.call("GET", path, alice).status_code, 404)
        user_id, bob = self.user("bob")
        self.member("demo", user_id, "viewer")
        self.assertEqual(self.ok("GET", f"/projects/demo/findings/{B323}", bob)["fingerprint"], B323)
        self.assertEqual(self.call("GET", f"/projects/demo/findings/{'0' * 64}", bob).status_code, 404)
        self.assertEqual(self.call("GET", "/projects/demo/findings/not-a-fingerprint", bob).status_code, 404)


if __name__ == "__main__":
    unittest.main()


class RemediationApiTests(HistoryCase):
    def test_policy_and_project_isolation(self):
        path = "/projects/demo/remediation-policy"
        self.assertEqual(self.ok("GET", path), {"windows": {}})
        self.ok("PUT", path, json={"windows": {"high": 1, "medium": 1, "low": 1}})
        self.assertEqual(self.ok("GET", path)["windows"]["high"], 1)
        self.project("other", "Other")
        self.assertEqual(self.ok("GET", "/projects/other/remediation-policy"), {"windows": {}})
        _, alice = self.user("alice")
        self.ok("GET", path, alice, status=404)
        self.ok("GET", "/projects/demo/remediation", alice, status=404)
        self.ok("PUT", path, alice, status=404, json={"windows": {}})
        self.ok("PUT", path, status=422, json={"windows": {"high": True}})

    def test_owner_filter_and_incomplete_scan(self):
        self.ok("PUT", "/projects/demo/remediation-policy",
                json={"windows": {level: 1 for level in ("critical", "high", "medium", "low", "info", "unknown")}})
        self.send(owned_report(), at=moment(-60))
        result = self.ok("GET", "/projects/demo/remediation?page_size=500")
        self.assertGreater(result["total"], 0)
        owned = next(item for item in result["items"] if item["owners"])
        from urllib.parse import quote
        filtered = self.ok("GET", "/projects/demo/remediation?owner=" + quote(owned["owners"][0]))
        self.assertGreater(filtered["total"], 0)
        self.assertTrue(all(owned["owners"][0] in item["owners"] for item in filtered["items"]))
        unowned = self.ok("GET", "/projects/demo/remediation?owner=none")
        self.assertTrue(all(not item["owners"] for item in unowned["items"]))
        self.send(report("r2", drop={"B323"}, errors=[{"reason": "timeout", "producer": "bandit"}]), at=moment(1))
        missing = self.ok("GET", "/projects/demo/remediation?page_size=500")
        row = next(item for item in missing["items"] if item["fingerprint"] == B323)
        self.assertEqual(row["status"], "unverified")
        self.assertTrue(row["remediation"]["overdue"])
