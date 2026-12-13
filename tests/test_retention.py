"""Deletion and retention of scans, findings and jobs (#112)."""
import dataclasses
import unittest
from datetime import timedelta
from unittest import mock
from urllib.parse import quote

try:
    from sqlalchemy import delete, select, update

    from crab_risk_scan.server import api_scans, history, retention, service
    from crab_risk_scan.server.config import Settings
    from crab_risk_scan.server.db import (Finding, FindingHistory, HistoryCoverage, HistoryStream, IdSequence, Job,
                                          Project, Scan, Schedule, Worker, initialize, new_id, schema_version,
                                          utcnow)
    from crab_risk_scan.server.scheduler import Scheduler
    from test_history import B323, HistoryCase, moment, owned_report, report
    from test_posture import full, narrow
except ImportError as exc:  # the server extra is optional
    raise unittest.SkipTest(f"server extra not installed: {exc.name}")

INCOMPLETE = [{"reason": "timeout", "producer": "opengrep"}]


class RetentionCase(HistoryCase):
    def setUp(self):
        super().setUp()
        self.labels = {}

    def both(self, label, document, minute):
        """Upload to demo and to the control project `other`, which retention never touches."""
        for key in ("demo", "other"):
            self.labels[self.send(document, at=moment(minute), key=key)["id"]] = label

    def history_of(self, key):
        """A project's finding history with scan ids replaced by labels, comparable across projects."""
        def at(point):
            return None if point is None else self.labels[point["scan_id"]]
        return sorted((item["fingerprint"], item["status"], item["reopened"], at(item["first_seen"]),
                       at(item["last_seen"]), at(item["absent_since"]), at(item["resolved"]),
                       tuple((event["event"], self.labels[event["scan_id"]]) for event in item["events"]))
                      for item in self.entries(key))

    def prune(self, keep, key="demo"):
        with self.app.state.sessions() as db:
            project_id = db.scalar(select(Project.id).where(Project.key == key))
            service.lock_project(db, project_id)
            deleted = retention.remove_scans(db, project_id, retention.expired_scans(db, project_id, keep, 100))
            db.commit()
            return deleted

    def scan_ids(self):
        with self.app.state.sessions() as db:
            return set(db.scalars(select(Scan.id)))

    def posture_of(self, scan_id):
        with self.app.state.sessions() as db:
            return db.scalar(select(Scan.posture).where(Scan.id == scan_id))

    def archived(self):
        with self.app.state.sessions() as db:
            return set(db.scalars(select(HistoryCoverage.scan_id)))


class DeleteScanTests(RetentionCase):
    def test_history_is_as_if_the_scan_was_never_uploaded(self):
        self.project("other", "Other")
        self.both("r1", report("r1"), 1)
        doomed = self.send(report("r2", drop={"B323"}), at=moment(2))["id"]
        self.labels[doomed] = "r2"
        self.both("r3", report("r3"), 3)
        self.assertEqual(self.entry(B323)["reopened"], 1)
        self.ok("DELETE", f"/scans/{doomed}", status=204)
        self.assertEqual(self.history_of("demo"), self.history_of("other"))
        self.ok("GET", f"/scans/{doomed}", status=404)
        with self.app.state.sessions() as db:
            self.assertEqual(db.scalars(select(Finding.id).where(Finding.scan_id == doomed)).all(), [])

    def test_only_administrators_delete_scans(self):
        scan = self.send(report("r1"))["id"]
        user_id, maintainer = self.user("lead")
        self.member("demo", user_id, "maintainer")
        self.ok("DELETE", f"/scans/{scan}", maintainer, status=403)
        self.ok("DELETE", f"/scans/{scan}", self.token(["scan:upload"], project="demo"), status=403)
        self.ok("DELETE", "/scans/999999", status=404)
        self.ok("GET", f"/scans/{scan}")

    def test_deleting_the_only_scan_of_a_stream_removes_its_history(self):
        dev = self.send(report("r1", branch="dev"))["id"]
        self.send(report("r1"))
        self.ok("DELETE", f"/scans/{dev}", status=204)
        self.assertEqual({item["stream"]["branch"] for item in self.entries()}, {"main"})
        with self.app.state.sessions() as db:
            self.assertEqual(db.scalars(select(HistoryStream.branch)).all(), ["main"])

    def test_the_job_of_a_deleted_scan_keeps_no_link(self):
        scan = self.send(report("r1"))["id"]
        job = self.ok("POST", "/projects/demo/jobs", status=201,
                      json={"source": {"type": "path", "path": str(self.repos / "demo")}})["id"]
        with self.app.state.sessions() as db:
            db.execute(update(Job).where(Job.id == job).values(status="succeeded", scan_id=scan))
            db.execute(update(Scan).where(Scan.id == scan).values(job_id=job))
            db.commit()
        self.ok("DELETE", f"/scans/{scan}", status=204)
        self.assertIsNone(self.ok("GET", f"/jobs/{job}")["scan_id"])

    def test_ids_of_deleted_scans_are_not_reused(self):
        newest = self.send(report("r2"), at=moment(2))["id"]
        self.ok("DELETE", f"/scans/{newest}", status=204)
        self.assertGreater(self.send(report("r3"), at=moment(3))["id"], newest)

    def test_deleting_the_posture_scan_decides_the_remaining_scans_again(self):
        first = self.send(full())["id"]
        rejected = self.send(narrow())["id"]
        current = self.send(full())["id"]
        self.assertEqual([self.posture_of(scan) for scan in (first, rejected, current)], [True, False, True])
        self.assertEqual(self.prune(2), 1)  # the older posture scan
        self.ok("DELETE", f"/scans/{current}", status=204)
        # Without any accepted scan left, the narrow scan is decided again and holds posture.
        self.assertTrue(self.posture_of(rejected))
        self.assertEqual(self.ok("GET", "/projects/demo")["posture_scan"]["id"], rejected)

    def test_deleting_the_posture_scan_keeps_a_maintainers_earlier_choice(self):
        first = self.send(full())["id"]
        chosen = self.send(narrow())["id"]
        self.ok("PUT", "/projects/demo/posture", json={"scan_id": chosen})
        later = self.send(full())["id"]
        self.assertEqual([self.posture_of(scan) for scan in (first, chosen, later)], [True, True, True])
        self.ok("DELETE", f"/scans/{later}", status=204)
        self.assertEqual(self.ok("GET", "/projects/demo")["posture_scan"]["id"], chosen)

    def test_deleting_a_scan_that_is_not_the_posture_scan_decides_nothing_again(self):
        accepted = self.send(full())["id"]
        later = self.send(narrow())["id"]
        newest = self.send(narrow())["id"]
        self.ok("DELETE", f"/scans/{later}", status=204)
        self.assertEqual((self.posture_of(accepted), self.posture_of(newest)), (True, False))

    def test_a_scan_deleted_while_a_request_reads_it_answers_404(self):
        scan = self.send(report("r1"))["id"]
        load = api_scans.load_scan

        def deleted_meanwhile(db, principal, scan_id):
            loaded = load(db, principal, scan_id)
            # What PostgreSQL shows a request after retention committed between two of its statements: the
            # session still holds the scan, whose row is gone.
            db.execute(delete(Scan).where(Scan.id == scan_id).execution_options(synchronize_session=False))
            db.expire(loaded[0])
            return loaded

        with mock.patch.object(api_scans, "load_scan", deleted_meanwhile):
            for path in (f"/scans/{scan}", f"/scans/{scan}/report", f"/scans/{scan}/sbom"):
                with self.subTest(path=path):
                    self.ok("GET", path, status=404)
        self.ok("GET", f"/scans/{scan}")


class ScanRetentionTests(RetentionCase):
    def test_newest_scans_of_each_branch_stay_and_history_rows_are_kept(self):
        main = [self.send(report(f"r{i}"), at=moment(i))["id"] for i in range(1, 5)]
        dev = [self.send(report(f"d{i}", branch="dev"), at=moment(10 + i))["id"] for i in range(1, 3)]
        before = self.rows()
        self.assertEqual(self.prune(2), 2)
        self.assertEqual(self.scan_ids(), set(main[2:] + dev))
        self.assertEqual(self.rows(), before)
        with self.app.state.sessions() as db:
            self.assertEqual(dict(db.execute(select(HistoryStream.branch, HistoryStream.truncated)).all()),
                             {"main": True, "dev": False})

    def test_the_newest_scan_posture_scan_and_undecided_scans_stay(self):
        accepted = self.send(full())["id"]
        rejected = self.send(narrow())["id"]
        undecided = self.send(narrow())["id"]
        newest = self.send(narrow())["id"]
        with self.app.state.sessions() as db:
            db.execute(update(Scan).where(Scan.id.in_((undecided, newest))).values(posture=None))
            db.commit()
        self.assertEqual(self.prune(1), 1)
        self.assertEqual(self.scan_ids(), {accepted, undecided, newest})
        self.assertNotIn(rejected, self.scan_ids())

    def test_scans_that_ran_before_the_newest_state_of_a_truncated_stream_change_nothing(self):
        self.project("other", "Other")
        self.both("r1", report("r1"), 1)
        self.both("r2", report("r2", drop={"B323"}), 2)
        self.both("r3", report("r3"), 3)
        self.assertEqual(self.prune(1), 2)
        late = self.send(report("r0", drop={"CRAB-PY-001"}), at=moment(0))["id"]
        self.labels[late] = "late"
        self.both("r4", report("r4", drop={"CRAB-PY-001"}), 4)
        self.assertEqual(self.history_of("demo"), self.history_of("other"))
        self.ok("GET", f"/scans/{late}")
        with self.app.state.sessions() as db:
            self.assertEqual(db.execute(select(HistoryStream.stale, HistoryStream.truncated)
                                        .where(HistoryStream.project_id == 1)).one(), (False, True))

    def test_a_reopened_finding_is_verified_against_the_coverage_of_its_deleted_baseline(self):
        self.project("other", "Other")
        self.both("A", report("A"), 1)
        self.both("B", report("B", drop={"B323"}), 2)
        baseline = next(scan for scan, label in self.labels.items() if label == "A")
        self.assertEqual(self.prune(1), 1)
        with self.app.state.sessions() as db:
            self.assertEqual(db.scalars(select(HistoryCoverage.scan_id)).all(), [baseline])
        self.both("C", report("C", errors=INCOMPLETE), 3)  # reopens B323 without a new baseline
        self.both("D", report("D", drop={"B323"}), 4)  # verifies the absence against A's coverage
        self.assertEqual(self.history_of("demo"), self.history_of("other"))
        self.assertEqual(self.entry(B323)["status"], "resolved")

    def test_reruns_of_one_revision_are_deleted_and_later_reruns_still_apply(self):
        self.project("other", "Other")
        for minute in range(1, 6):
            self.both(f"r1@{minute}", report("r1"), minute)
        self.assertEqual(self.prune(2), 3)
        self.both("r1@6", report("r1", drop={"B323"}), 6)
        self.assertEqual(self.history_of("demo"), self.history_of("other"))
        self.assertEqual(self.entry(B323)["status"], "resolved")

    def test_a_late_rerun_does_not_hold_back_later_reruns_of_its_revision(self):
        self.project("other", "Other")
        self.both("A", report("A"), 1)
        self.both("B@3", report("B"), 3)
        self.assertEqual(self.prune(1), 1)
        late = self.send(report("B", drop={"CRAB-PY-001"}), at=moment(2))["id"]
        self.labels[late] = "late"
        self.both("B@4", report("B", drop={"B323"}), 4)
        self.assertEqual(self.history_of("demo"), self.history_of("other"))
        self.assertEqual(self.entry(B323)["status"], "resolved")

    def test_a_rerun_of_a_deleted_revision_does_not_reopen(self):
        self.project("other", "Other")
        self.both("A@1", report("A"), 1)
        self.both("B", report("B", drop={"B323"}), 2)
        self.assertEqual(self.prune(1), 1)
        self.both("A@3", report("A"), 3)
        self.assertEqual(self.history_of("demo"), self.history_of("other"))
        self.assertEqual(self.entry(B323)["status"], "resolved")

    def superseded_rerun_then_later_revision(self, prune_first):
        """A@1 has B323, B@2 resolves it, A@4 re-runs A after B (superseded), then C@3 reports B323 again."""
        self.project("other", "Other")
        self.both("A@1", report("A"), 1)
        self.both("B@2", report("B", drop={"B323"}), 2)
        if prune_first:
            self.assertEqual(self.prune(1), 1)
        self.both("A@4", report("A"), 4)
        if not prune_first:
            self.assertEqual(self.prune(1), 2)
        self.both("C@3", report("C"), 3)
        self.assertEqual(self.history_of("demo"), self.history_of("other"))
        entry = self.entry(B323)
        self.assertEqual((entry["status"], entry["reopened"]), ("open", 1))

    def test_a_superseded_rerun_kept_at_truncation_does_not_hold_back_a_later_revision(self):
        self.superseded_rerun_then_later_revision(prune_first=False)

    def test_a_superseded_rerun_after_truncation_does_not_hold_back_a_later_revision(self):
        self.superseded_rerun_then_later_revision(prune_first=True)

    def test_kept_coverage_goes_once_no_history_row_verifies_against_it(self):
        a1 = self.send(report("a1"), at=moment(1), root="a/")["id"]
        b1 = self.send(report("b1"), at=moment(2), root="b/")["id"]
        self.assertEqual(self.prune(1), 1)
        self.assertEqual(self.archived(), {a1})
        self.send(report("a2"), at=moment(3), root="a/")  # stream a now verifies against a2
        self.assertEqual(self.prune(1), 1)  # b1, of the other stream
        self.assertEqual(self.archived(), {b1})

    def test_history_names_deleted_scans_and_keeps_their_owners(self):
        self.ok("PUT", "/projects/demo/remediation-policy",
                json={"windows": {level: 1 for level in service.SEVERITIES}})
        owned_at = moment(-60)
        owned = self.send(owned_report(), at=owned_at)["id"]
        self.send(report("r2", drop={"B323"}, errors=[{"reason": "timeout", "producer": "bandit"}]), at=moment(1))
        self.assertEqual(self.prune(1), 1)
        entry = self.entry(B323)
        self.assertEqual((entry["status"], entry["last_seen"]), ("unverified", {
            "scan_id": owned, "at": owned_at, "available": False}))
        self.assertTrue(entry["stream"]["truncated"])
        self.assertTrue(entry["absent_since"]["available"])
        self.assertEqual([event["available"] for event in entry["events"]], [False, True])
        owner = next(f["ownership"]["owners"][0] for f in owned_report()["findings"] if f["rule"] == "B323").lower()
        listed = self.ok("GET", "/projects/demo/remediation?page_size=500&owner=" + quote(owner))["items"]
        item = next(item for item in listed if item["fingerprint"] == B323)
        self.assertEqual((item["owners"], item["remediation"]["overdue"]), ([owner], True))

    def test_the_schedule_loop_prunes_within_its_budget_once_history_is_current(self):
        for minute in range(4):
            self.send(report(f"r{minute}"), at=moment(minute))
        with self.app.state.sessions() as db:
            db.execute(update(HistoryStream).values(stale=True))
            db.commit()
            self.assertEqual(retention.prune_scans(db, 1), 0)
            self.assertEqual(history.process_pending(db), 4)
            self.assertEqual(retention.prune_scans(db, 1, budget=2), 2)
        settings = dataclasses.replace(self.settings, retain_scans=1)
        Scheduler(self.app.state.sessions, settings).tick()
        self.assertEqual(len(self.scan_ids()), 1)


class JobRetentionTests(RetentionCase):
    def job(self, db, status, finished_at):
        job = Job(id=new_id(db, Job), project_id=1, status=status, options={}, max_attempts=3,
                  source={"type": "admin_path", "path": str(self.repos / "demo")},
                  created_at=utcnow() - timedelta(days=40), finished_at=finished_at)
        db.add(job)
        db.flush()
        return job.id

    def test_jobs_that_finished_before_the_limit_are_deleted(self):
        scan = self.send(report("r1"))["id"]
        old, now = utcnow() - timedelta(days=31), utcnow()
        with self.app.state.sessions() as db:
            kept = [self.job(db, "succeeded", now), self.job(db, "queued", None), self.job(db, "running", None),
                    self.job(db, "failed", None), self.job(db, "failed", old)]
            # The expired jobs hold the highest ids, which SQLite would give out again without crab_sequences.
            expired = [self.job(db, status, old) for status in ("succeeded", "failed", "cancelled")]
            source = {"type": "path", "path": str(self.repos / "demo")}
            db.add(Schedule(project_id=1, cron="0 3 * * *", source=source, options={}, admin_source=True,
                            enabled=False, last_job_id=kept[-1]))
            db.add(Worker(name="w1", capabilities={"git": False}, current_job_id=expired[1]))
            db.execute(update(Scan).where(Scan.id == scan).values(job_id=expired[0]))
            db.commit()
        with self.app.state.sessions() as db, mock.patch.object(retention, "JOB_BATCH", 2):
            self.assertEqual(retention.prune_jobs(db, 30, batches=1), 2)
            self.assertEqual(retention.prune_jobs(db, 30), 1)
            self.assertEqual(set(db.scalars(select(Job.id))), set(kept))
            self.assertIsNone(db.scalar(select(Scan.job_id).where(Scan.id == scan)))
            self.assertIsNone(db.scalar(select(Worker.current_job_id)))
            db.execute(update(Schedule).values(enabled=True, next_run_at=utcnow() - timedelta(minutes=1)))
            db.commit()
            scheduled = service.enqueue_due(db, self.settings)
        manual = self.ok("POST", "/projects/demo/jobs", status=201,
                         json={"source": {"type": "path", "path": str(self.repos / "demo")}})["id"]
        self.assertEqual(len(scheduled), 1)
        self.assertGreater(min(scheduled[0], manual), max(expired))


class SettingsTests(unittest.TestCase):
    def test_retention_settings_come_from_the_environment(self):
        settings = Settings.from_env(environ={"CRAB_RETAIN_SCANS": "20", "CRAB_RETAIN_JOB_DAYS": "30"})
        self.assertEqual((settings.retain_scans, settings.retain_job_days), (20, 30))
        self.assertEqual((Settings.from_env(environ={}).retain_scans, Settings.from_env(environ={}).retain_job_days),
                         (None, None))
        for name in ("CRAB_RETAIN_SCANS", "CRAB_RETAIN_JOB_DAYS"):
            for value in ("0", "1.5", "all"):
                with self.subTest(name=name, value=value), self.assertRaises(ValueError):
                    Settings.from_env(environ={name: value})
        # A longer period would put the deletion horizon before the first representable date.
        self.assertEqual(Settings.from_env(environ={"CRAB_RETAIN_JOB_DAYS": "36500"}).retain_job_days, 36500)
        with self.assertRaises(ValueError):
            Settings.from_env(environ={"CRAB_RETAIN_JOB_DAYS": "1000000"})


class MigrationTests(RetentionCase):
    def test_v4_database_upgrades_with_owner_snapshots(self):
        scan = self.send(owned_report())["id"]
        with self.app.state.sessions() as db:
            expected = {}
            for fingerprint, owners in db.execute(select(Finding.fingerprint, Finding.owners)
                                                  .where(Finding.scan_id == scan).order_by(Finding.position)):
                expected.setdefault(fingerprint, owners)
        self.assertTrue(any(expected.values()))
        with self.app.state.engine.begin() as conn:
            for table in ("history_coverage", "history_revisions", "crab_sequences"):
                conn.exec_driver_sql(f"DROP TABLE {table}")
            conn.exec_driver_sql("DROP INDEX ix_scans_project_branch")
            for table, column in (("schedules", "skipped_runs"), ("schedules", "last_skipped_at"),
                                  ("history_streams", "truncated"), ("history_streams", "applied_run"),
                                  ("finding_history", "owners")):
                conn.exec_driver_sql(f"ALTER TABLE {table} DROP COLUMN {column}")
            conn.exec_driver_sql("UPDATE crab_schema SET version=4")
        sessions = initialize(self.app.state.engine)
        self.assertEqual(schema_version(sessions), 5)
        with sessions() as db:
            self.assertEqual(dict(db.execute(select(FindingHistory.fingerprint, FindingHistory.owners)).all()),
                             expected)
            self.assertEqual(db.scalar(select(IdSequence.last_id).where(IdSequence.name == "scans")), scan)
            self.assertEqual(db.scalar(select(HistoryStream.truncated)), False)


if __name__ == "__main__":
    unittest.main()
