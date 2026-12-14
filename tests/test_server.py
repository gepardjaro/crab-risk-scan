import asyncio
import copy
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "tests" / "fixtures" / "report-v3.json"
CANARY = "SYNTHETIC_CANARY_7f3a"
BODY_UNICODE = "request body contains a lone surrogate escape, which is not valid Unicode"
ADMIN_PASSWORD = "admin-password-1"
PASSWORD = "member-password-1"

try:
    from fastapi.exceptions import RequestValidationError
    from fastapi.testclient import TestClient
    from sqlalchemy import select, update

    from crab_risk_scan.server import api_auth, api_projects, cli, safety, service
    from crab_risk_scan.server.app import bootstrap_admin, create_app
    from crab_risk_scan.server.config import UPLOAD_LIMIT, Settings, parse_git_hosts
    from crab_risk_scan.server.db import ApiToken, Job, LoginFailure, Schedule, SessionToken, utcnow
except ImportError as exc:  # the server extra is optional
    raise unittest.SkipTest(f"server extra not installed: {exc.name}")


def fixture():
    return json.loads(FIXTURE.read_text(encoding="utf-8"))


def fingerprint(rule):
    return next(f["fingerprint"] for f in fixture()["findings"] if f["rule"] == rule)


BUILD_FINGERPRINT = "b" * 64


def with_dockerfile_build(document, *, finding, ran):
    """A report with a CRAB-BUILD-004 finding and/or a `dockerfile-build` scope (#88)."""
    def scope(status="complete", findings=0, reasons=()):
        return {"status": status, "targets": int(status != "skipped"), "findings": findings, "reasons": list(reasons)}
    document["container_coverage"] = {"dockerfile": scope(), "compose": scope("skipped", reasons=["not_applicable"]),
                                      "image-config": scope("skipped", reasons=["no_image_archive"])}
    if ran:
        document["container_coverage"]["dockerfile-build"] = scope(findings=int(finding))
    if finding:
        document["findings"].append({
            "fingerprint": BUILD_FINGERPRINT, "producer": "crab", "producer_version": "0.3.0",
            "rule_pack": "pinch-v1", "module": "Burrow", "category": "iac", "kind": "review",
            "rule": "CRAB-BUILD-004", "severity": "low", "original_severity": "low",
            "message": "Verify the remote input with ADD --checksum, a commit pin, or a checksum/signature check "
                       "in the same RUN.", "path": "Dockerfile", "line": 7, "cwe": ["CWE-494"],
            "suppressed": False, "new": False,
            "dockerfile_build": {"signal": "remote_add", "instruction": "ADD", "stage": 0, "source": "https"}})
    return document


class ServerCase(unittest.TestCase):
    """A fresh SQLite-backed app per test with a signed-in administrator."""

    settings_overrides = {}

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.base = Path(self.temp.name)
        self.repos = self.base / "repos"
        (self.repos / "demo").mkdir(parents=True)
        values = dict(database_url=f"sqlite:///{(self.base / 'crab.db').as_posix()}", data_dir=self.base,
                      scan_roots=(self.repos,), admin_password=ADMIN_PASSWORD,
                      scheduler=False, static_dir=self.base / "static", lease_seconds=30)
        values.update(self.settings_overrides)
        self.settings = Settings(**values)
        self.app = create_app(self.settings)
        self.client = TestClient(self.app)
        self.admin = self.login("admin", ADMIN_PASSWORD)

    def tearDown(self):
        self.client.close()
        self.app.state.engine.dispose()
        self.temp.cleanup()

    def login(self, username, password):
        response = self.client.post("/api/v1/auth/login", json={"username": username, "password": password})
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()["token"]

    def call(self, method, path, token=None, **kwargs):
        token = self.admin if token is None else token
        headers = {"Authorization": f"Bearer {token}"} if token else {}
        return self.client.request(method, "/api/v1" + path, headers=headers, **kwargs)

    def raw(self, method, path, body, token=None, auth=True):
        """Send `body` as ASCII JSON, so lone surrogates travel as \\udXXX escapes; httpx's json= cannot."""
        headers = {"content-type": "application/json"}
        if auth:
            headers["Authorization"] = f"Bearer {token or self.admin}"
        return self.client.request(method, "/api/v1" + path, content=json.dumps(body).encode("ascii"),
                                   headers=headers)

    def raw_post(self, path, body, token=None):
        return self.raw("POST", path, body, token)

    def ok(self, method, path, token=None, status=200, **kwargs):
        response = self.call(method, path, token, **kwargs)
        self.assertEqual(response.status_code, status, response.text)
        return response.json() if response.content and "json" in response.headers.get("content-type", "") else response

    def user(self, username, role="member"):
        created = self.ok("POST", "/users", json={"username": username, "password": PASSWORD, "role": role},
                          status=201)
        return created["id"], self.login(username, PASSWORD)

    def project(self, key="demo", name="Demo"):
        return self.ok("POST", "/projects", json={"key": key, "name": name,
                                                  "repository_url": "https://example.com/demo"}, status=201)

    def member(self, key, user_id, role):
        return self.ok("PUT", f"/projects/{key}/members/{user_id}", json={"role": role})

    def upload(self, key="demo", report=None, token=None, status=201, **extra):
        body = {"report": fixture() if report is None else report, **extra}
        return self.ok("POST", f"/projects/{key}/scans", token, status=status, json=body)

    def token(self, scopes, project=None, token=None):
        body = {"name": "test", "scopes": scopes}
        if project:
            body["project"] = project
        return self.ok("POST", "/tokens", token, status=201, json=body)["token"]


class HealthAndAuthTests(ServerCase):
    def test_health_needs_no_credentials(self):
        response = self.client.get("/api/v1/health")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["status"], "ok")
        self.assertEqual(response.headers["x-content-type-options"], "nosniff")

    def test_missing_and_invalid_credentials(self):
        response = self.client.get("/api/v1/auth/me")
        self.assertEqual(response.status_code, 401)
        self.assertEqual(response.headers["www-authenticate"], "Bearer")
        self.assertEqual(self.call("GET", "/auth/me", "not-a-session").status_code, 401)
        bad = self.client.post("/api/v1/auth/login", json={"username": "admin", "password": "wrong-password"})
        self.assertEqual(bad.status_code, 401)

    def test_login_me_logout(self):
        user_id, token = self.user("alice")
        self.project()
        self.member("demo", user_id, "viewer")
        me = self.ok("GET", "/auth/me", token)
        self.assertEqual(me["username"], "alice")
        self.assertEqual(me["role"], "member")
        self.assertEqual(me["memberships"], [{"project": "demo", "role": "viewer"}])
        self.assertEqual(self.call("POST", "/auth/logout", token).status_code, 204)
        self.assertEqual(self.call("GET", "/auth/me", token).status_code, 401)

    def test_expired_session_is_rejected(self):
        _, token = self.user("bob")
        with self.app.state.sessions() as db:
            db.execute(update(SessionToken).values(expires_at=utcnow() - timedelta(minutes=1)))
            db.commit()
        self.assertEqual(self.call("GET", "/auth/me", token).status_code, 401)

    def test_login_throttling_after_repeated_failures(self):
        self.user("carol")
        for _ in range(self.settings.login_max_failures):
            response = self.client.post("/api/v1/auth/login", json={"username": "carol", "password": "nope-nope-1"})
            self.assertEqual(response.status_code, 401)
        locked = self.client.post("/api/v1/auth/login", json={"username": "carol", "password": PASSWORD})
        self.assertEqual(locked.status_code, 429)
        self.assertGreater(int(locked.headers["retry-after"]), 0)

    def test_bootstrap_keeps_generated_password_out_of_diagnostics(self):
        settings = Settings(database_url=f"sqlite:///{(self.base / 'boot.db').as_posix()}", data_dir=self.base,
                            scheduler=False, static_dir=self.base / "static")
        from crab_risk_scan.server.db import initialize, make_engine
        engine = make_engine(settings.database_url)
        try:
            sessions = initialize(engine)
            stream = io.StringIO()
            password = "generated-bootstrap-test-secret"
            with mock.patch("crab_risk_scan.server.app.generated_password", return_value=password):
                self.assertEqual(bootstrap_admin(sessions, settings, stream), "admin")
            self.assertNotIn(password, stream.getvalue())
            self.assertIn("admin set-password admin", stream.getvalue())
            again = io.StringIO()
            self.assertIsNone(bootstrap_admin(sessions, settings, again))
            self.assertEqual(again.getvalue(), "")
            from crab_risk_scan.server.db import User
            from crab_risk_scan.server.security import verify_password
            with sessions() as db:
                stored = db.query(User).one()
                self.assertNotIn(password, stored.password_hash)
                self.assertTrue(verify_password(password, stored.password_hash))
        finally:
            engine.dispose()

    def test_user_administration(self):
        user_id, token = self.user("dave")
        self.assertEqual(self.call("POST", "/users", json={"username": "dave", "password": PASSWORD}).status_code,
                         409)
        self.assertEqual(self.call("POST", "/users", json={"username": "erin", "password": "short"}).status_code, 422)
        listed = self.ok("GET", "/users")
        self.assertEqual({u["username"] for u in listed["items"]}, {"admin", "dave"})
        self.ok("PATCH", f"/users/{user_id}", json={"active": False})
        self.assertEqual(self.call("GET", "/auth/me", token).status_code, 401)
        admin_id = self.ok("GET", "/auth/me")["id"]
        self.assertEqual(self.call("DELETE", f"/users/{admin_id}").status_code, 409)
        self.assertEqual(self.call("PATCH", f"/users/{admin_id}", json={"role": "member"}).status_code, 409)
        self.assertEqual(self.call("DELETE", f"/users/{user_id}").status_code, 204)


class RbacTests(ServerCase):
    def setUp(self):
        super().setUp()
        self.project("demo")
        self.project("other", "Other")
        self.viewer_id, self.viewer = self.user("viewer")
        self.maintainer_id, self.maintainer = self.user("maintainer")
        self.outsider_id, self.outsider = self.user("outsider")
        self.member("demo", self.viewer_id, "viewer")
        self.member("demo", self.maintainer_id, "maintainer")

    def test_members_see_only_their_projects(self):
        self.assertEqual([p["key"] for p in self.ok("GET", "/projects", self.viewer)["items"]], ["demo"])
        self.assertEqual(self.ok("GET", "/projects", self.outsider)["items"], [])
        self.assertEqual(self.call("GET", "/projects/demo", self.outsider).status_code, 404)
        self.assertEqual(self.ok("GET", "/projects/demo", self.viewer)["role"], "viewer")

    def test_viewer_cannot_write(self):
        fp = fingerprint("aws-access-token")
        denied = [
            self.call("POST", "/projects/demo/scans", self.viewer, json={"report": fixture()}),
            self.call("PUT", f"/projects/demo/exceptions/{fp}", self.viewer,
                      json={"status": "accepted", "reason": "x"}),
            self.call("POST", "/projects/demo/jobs", self.viewer,
                      json={"source": {"type": "path", "path": str(self.repos / "demo")}}),
            self.call("PATCH", "/projects/demo", self.viewer, json={"name": "Renamed"}),
            self.call("GET", "/projects/demo/members", self.viewer),
            self.call("GET", "/projects/demo/schedules", self.viewer),
        ]
        self.assertEqual([r.status_code for r in denied], [403] * len(denied))

    def test_member_cannot_administer(self):
        self.assertEqual(self.call("POST", "/projects", self.maintainer, json={"key": "x", "name": "X"}).status_code,
                         403)
        self.assertEqual(self.call("DELETE", "/projects/demo", self.maintainer).status_code, 403)
        self.assertEqual(self.call("GET", "/users", self.maintainer).status_code, 403)
        self.assertEqual(self.call("GET", "/jobs", self.maintainer).status_code, 403)
        self.assertEqual(self.call("GET", "/workers", self.maintainer).status_code, 403)
        self.assertEqual(self.call("POST", "/workers/claim", self.maintainer, json={"worker": "w"}).status_code, 403)

    def test_maintainer_powers(self):
        self.upload(token=self.maintainer)
        self.ok("PATCH", "/projects/demo", self.maintainer, json={"name": "Renamed"})
        members = self.ok("GET", "/projects/demo/members", self.maintainer)["items"]
        self.assertEqual({m["username"]: m["role"] for m in members}, {"viewer": "viewer", "maintainer": "maintainer"})
        candidates = self.ok("GET", "/projects/demo/candidates?q=OUT", self.maintainer)["items"]
        self.assertEqual(candidates, [{"id": self.outsider_id, "username": "outsider"}])
        self.assertEqual(len(self.ok("GET", "/projects/demo/candidates", self.maintainer)["items"]), 4)
        self.assertEqual(self.call("GET", "/projects/demo/candidates?q=o", self.viewer).status_code, 403)
        self.member("demo", self.outsider_id, "viewer")
        self.ok("PUT", f"/projects/demo/members/{self.outsider_id}", self.maintainer, json={"role": "viewer"})
        self.assertEqual(self.call("DELETE", f"/projects/demo/members/{self.outsider_id}",
                                   self.maintainer).status_code, 204)
        self.assertEqual(self.call("POST", "/projects/other/scans", self.maintainer,
                                   json={"report": fixture()}).status_code, 404)

    def test_token_scopes(self):
        self.assertEqual(self.call("POST", "/tokens", self.maintainer,
                                   json={"name": "w", "scopes": ["worker"]}).status_code, 403)
        self.assertEqual(self.call("POST", "/tokens", self.maintainer,
                                   json={"name": "g", "scopes": ["read"]}).status_code, 403)
        upload = self.token(["scan:upload"], "demo", self.maintainer)
        listed = self.ok("GET", "/tokens", self.maintainer)["items"]
        self.assertEqual(len(listed), 1)
        self.assertNotIn("token", listed[0])
        self.assertEqual(listed[0]["project"], "demo")
        self.upload(token=upload, source="runner", ci={"platform": "github", "run_url": "https://ci.example/1"})
        self.assertEqual(self.call("POST", "/projects/other/scans", upload, json={"report": fixture()}).status_code,
                         404)
        self.assertEqual(self.call("GET", "/projects/demo", upload).status_code, 404)
        self.assertEqual(self.call("GET", "/auth/me", upload).status_code, 403)
        read = self.token(["read"], "demo")
        self.assertEqual(self.ok("GET", "/projects", read)["total"], 1)
        self.assertEqual(self.call("GET", "/projects/other", read).status_code, 404)
        self.assertEqual(self.call("PUT", f"/projects/demo/exceptions/{'a' * 64}", read,
                                   json={"status": "accepted", "reason": "x"}).status_code, 403)
        self.assertEqual(self.call("POST", "/tokens", json={"name": "w", "scopes": ["worker"],
                                                            "project": "demo"}).status_code, 422)
        token_id = listed[0]["id"]
        self.assertEqual(self.call("DELETE", f"/tokens/{token_id}", self.outsider).status_code, 404)
        self.assertEqual(self.call("DELETE", f"/tokens/{token_id}", self.maintainer).status_code, 204)
        self.assertEqual(self.call("POST", "/projects/demo/scans", upload, json={"report": fixture()}).status_code,
                         401)


class UploadTests(ServerCase):
    def setUp(self):
        super().setUp()
        self.project()

    def test_detail_returns_container_coverage(self):
        # A scan without PyYAML can pass policy; the detail must still show that Compose was not read.
        report = fixture()
        compose = {"status": "skipped", "targets": 0, "findings": 0, "reasons": ["parser_not_installed"]}
        report["container_coverage"] = {
            "dockerfile": {"status": "complete", "targets": 1, "findings": 0, "reasons": []},
            "compose": compose,
            "image-config": {"status": "skipped", "targets": 0, "findings": 0, "reasons": ["no_image_archive"]}}
        scan = self.upload(report=report)
        detail = self.ok("GET", f"/scans/{scan['id']}")
        self.assertEqual(detail["container_coverage"], report["container_coverage"])
        self.assertEqual(detail["container_coverage"]["compose"], compose)

    def complete_report(self, parser_coverage=None, container_coverage=None):
        """The fixture with every engine complete; given built-in scopes override "not applicable" ones."""
        report = fixture()
        for entry in report["imports"]:
            if entry["status"] == "skipped":
                entry.pop("reason", None)
                entry.update(status="complete", producer_version="0.0.0", rule_pack="synthetic")
        for field, names, overrides in (("parser_coverage", ("sql", "mojo", "jinja"), parser_coverage),
                                        ("container_coverage", ("dockerfile", "compose", "image-config"),
                                         container_coverage)):
            if overrides is not None:
                report[field] = {name: {"status": "skipped", "targets": 0, "findings": 0,
                                        "reasons": ["not_applicable"]} for name in names}
                report[field].update(overrides)
        return report

    def assert_flag(self, report, expected, status=None):
        """Upload, then check `coverage_complete` on every summary surface and the detail."""
        scan = self.upload(report=report)
        self.assertIs(scan["coverage_complete"], expected)
        if status:
            self.assertEqual(scan["status"], status)
        listed = {item["id"]: item for item in self.ok("GET", "/projects/demo/scans")["items"]}
        self.assertIs(listed[scan["id"]]["coverage_complete"], expected)
        self.assertIs(self.ok("GET", "/projects/demo")["latest_scan"]["coverage_complete"], expected)
        latest = {item["key"]: item["latest_scan"] for item in self.ok("GET", "/projects")["items"]}
        self.assertIs(latest["demo"]["coverage_complete"], expected)
        dashboard = self.ok("GET", "/projects/demo/dashboard")
        self.assertIs(dashboard["latest_scan"]["coverage_complete"], expected)
        self.assertIs(dashboard["recent_scans"][0]["coverage_complete"], expected)
        self.assertIs(self.ok("GET", f"/scans/{scan['id']}")["coverage_complete"], expected)
        return scan

    def test_coverage_subset_keeps_the_coverage_complete_inputs(self):
        from crab_risk_scan.reports.summary import coverage_complete
        from crab_risk_scan.server.history import coverage_subset
        skipped = {"status": "skipped", "targets": 0, "findings": 0, "reasons": ["parser_not_installed"]}
        absent = {"status": "skipped", "targets": 0, "findings": 0, "reasons": ["not_applicable"]}
        cases = []
        report = self.complete_report()
        report["errors"] = [{"reason": "timeout", "producer": "bandit"}]
        cases.append(("errors", report, False))
        report = self.complete_report()
        report["errors"] = [{"message": "synthetic"}]  # projected to {} in the subset; still an error
        cases.append(("projected error", report, False))
        cases.append(("not installed", fixture(), False))
        report = self.complete_report()
        next(entry for entry in report["imports"] if entry["producer"] == "checkov")["frameworks"] = []
        cases.append(("checkov without frameworks", report, False))
        cases.append(("partial sql", self.complete_report(parser_coverage={
            "sql": {"status": "partial", "targets": 2, "findings": 0, "reasons": ["parser_not_installed"]}}), False))
        cases.append(("compose without parser", self.complete_report(container_coverage={"compose": skipped}), False))
        cases.append(("no image archive", self.complete_report(container_coverage={"image-config": {
            "status": "skipped", "targets": 0, "findings": 0, "reasons": ["no_image_archive"]}}), True))
        cases.append(("nothing applicable", self.complete_report(
            parser_coverage={name: absent for name in ("sql", "mojo", "jinja")},
            container_coverage={name: absent for name in ("dockerfile", "compose", "image-config")}), True))
        for name, report, expected in cases:
            with self.subTest(name):
                self.assertIs(coverage_complete(report), expected)
                self.assertIs(coverage_complete(coverage_subset(report)), expected)

    def test_summary_flags_skipped_parser_family(self):
        # Issue #171: a scan that skipped a parser family still passes or fails policy, but lists must say so.
        report = self.complete_report(parser_coverage={
            "sql": {"status": "skipped", "targets": 0, "findings": 0, "reasons": ["parser_not_installed"]}})
        self.assert_flag(report, False, status="failed")

    def test_summary_flags_skipped_compose(self):
        report = self.complete_report(container_coverage={
            "compose": {"status": "skipped", "targets": 0, "findings": 0, "reasons": ["parser_not_installed"]}})
        self.assert_flag(report, False, status="failed")

    def test_summary_complete_when_nothing_applicable(self):
        absent = {"status": "skipped", "targets": 0, "findings": 0, "reasons": ["not_applicable"]}
        report = self.complete_report(parser_coverage={}, container_coverage={"compose": absent})
        self.assert_flag(report, True, status="failed")

    def test_errors_keep_incomplete_status(self):
        report = self.complete_report()
        report["errors"] = [{"reason": "timeout", "producer": "bandit"}]
        self.assert_flag(report, False, status="incomplete")

    def test_coverage_unknown_for_pending_rows(self):
        from crab_risk_scan.server.db import Scan
        scan_id = self.upload(report=self.complete_report())["id"]
        with self.app.state.sessions() as db:
            db.execute(update(Scan).where(Scan.id == scan_id).values(coverage=None, stream_id=None))
            db.commit()
        # None of these routes attaches pending scans; only the findings history route does.
        self.assertIsNone(self.ok("GET", "/projects/demo/scans")["items"][0]["coverage_complete"])
        self.assertIsNone(self.ok("GET", "/projects/demo")["latest_scan"]["coverage_complete"])
        self.assertIs(self.ok("GET", f"/scans/{scan_id}")["coverage_complete"], True)
        with self.app.state.sessions() as db:
            self.assertIsNone(db.scalar(select(Scan.coverage).where(Scan.id == scan_id)))

    def test_summary_counts_only_unsuppressed(self):
        scan = self.upload()
        self.assertEqual(scan["counts"], {"critical": 3, "high": 3, "medium": 3, "low": 0, "info": 0, "unknown": 1})
        self.assertEqual(scan["categories"], {"sast": 4, "secrets": 1, "iac": 1, "sca": 3, "container": 1})
        self.assertEqual((scan["total"], scan["suppressed"], scan["new"]), (10, 2, 4))
        self.assertEqual(scan["status"], "failed")
        self.assertFalse(scan["policy"]["passed"])
        self.assertTrue(scan["url"].endswith(f"/scans/{scan['id']}"))
        detail = self.ok("GET", f"/scans/{scan['id']}")
        self.assertEqual(detail["target"], "demo-service")
        self.assertEqual(len(detail["imports"]), 10)
        self.assertEqual(detail["parser_coverage"], fixture().get("parser_coverage", {}))
        self.assertEqual(detail["container_coverage"], fixture().get("container_coverage", {}))
        self.assertEqual(detail["producers"], sorted({f["producer"] for f in fixture()["findings"]}))
        self.assertFalse(detail["has_sbom"])
        self.assertEqual(detail["comparison"]["new"], 4)
        self.assertEqual(detail["policy"]["minimum_severity"], "high")
        history = self.ok("GET", "/projects/demo/scans")
        self.assertEqual(history["total"], 1)
        self.assertEqual(self.ok("GET", "/projects/demo")["latest_scan"]["id"], scan["id"])

    def test_schema_one_upgrade_preserves_duplicate_job_scans(self):
        from crab_risk_scan.server.db import initialize, schema_version
        first, second = self.upload()["id"], self.upload()["id"]
        job_id = self.ok("POST", "/projects/demo/jobs", status=201, json={
            "source": {"type": "path", "path": str(self.repos / "demo")}})["id"]
        with self.app.state.engine.begin() as conn:
            conn.exec_driver_sql("DROP INDEX uq_scans_job")
            conn.exec_driver_sql("ALTER TABLE findings DROP COLUMN credential_match")
            conn.exec_driver_sql("UPDATE crab_schema SET version=1")
            conn.exec_driver_sql("UPDATE scans SET job_id=?", (job_id,))
            conn.exec_driver_sql("UPDATE jobs SET scan_id=? WHERE id=?", (second, job_id))
        self.assertEqual(schema_version(initialize(self.app.state.engine)), 5)
        self.assertIsNone(self.ok("GET", f"/scans/{first}")["job_id"])
        self.assertEqual(self.ok("GET", f"/scans/{second}")["job_id"], job_id)

    def test_incomplete_status_when_report_has_errors(self):
        report = fixture()
        report["errors"] = [{"reason": "timeout", "producer": "bandit"}]
        self.assertEqual(self.upload(report=report)["status"], "incomplete")

    def test_history_and_dashboard_load_only_summary_columns(self):
        from sqlalchemy import event
        scan_id = self.upload()["id"]
        statements = []
        def capture(conn, cursor, statement, parameters, context, executemany):
            statements.append(statement.lower())
        event.listen(self.app.state.engine, "before_cursor_execute", capture)
        try:
            for route in ("/projects/demo/scans", "/projects/demo/dashboard", "/dashboard", "/projects"):
                del statements[:]
                self.ok("GET", route)
                self.assertFalse(any("report_gz" in sql or "sbom_gz" in sql for sql in statements), route)
                # coverage_complete reads the stored subset in one batched select per summaries() call.
                coverage = [sql for sql in statements if "scans.coverage" in sql]
                self.assertLessEqual(len(coverage), 2 if route == "/projects/demo/dashboard" else 1, route)
            self.assertEqual(self.call("GET", f"/scans/{scan_id}/findings?page=100001").status_code, 422)
            self.assertEqual(self.ok("GET", f"/scans/{scan_id}/findings?page=100000")["items"], [])
        finally:
            event.remove(self.app.state.engine, "before_cursor_execute", capture)

    def test_schema_validation_does_not_echo_values(self):
        report = fixture()
        report["findings"][0]["severity"] = CANARY
        response = self.call("POST", "/projects/demo/scans", json={"report": report})
        self.assertEqual(response.status_code, 422)
        self.assertIn("schema 3", response.json()["detail"])
        self.assertIn("/findings/0/severity", response.json()["detail"])
        self.assertNotIn(CANARY, response.text)
        old = fixture()
        old["schema_version"] = 2
        self.assertEqual(self.call("POST", "/projects/demo/scans", json={"report": old}).status_code, 422)
        self.assertEqual(self.call("POST", "/projects/demo/scans", json={"report": fixture(), "extra": 1}).status_code,
                         422)
        self.assertEqual(self.call("POST", "/projects/demo/scans", json={"report": fixture(),
                                                                         "sbom": {"x": 1}}).status_code, 422)
        self.assertEqual(self.call("POST", "/projects/demo/scans", json={"report": fixture(),
                                                                         "source": "worker"}).status_code, 422)
        raw = self.client.post("/api/v1/projects/demo/scans", content=b"{not json",
                               headers={"Authorization": f"Bearer {self.admin}"})
        self.assertEqual(raw.status_code, 400)
        self.assertEqual(self.ok("GET", "/projects/demo/scans")["total"], 0)

    def test_lone_surrogates_are_rejected_without_echo(self):
        # JSON's \ud800 escape decodes to a lone surrogate that UTF-8 cannot encode.
        report_detail = "report contains a lone surrogate escape, which is not valid Unicode"

        def report_with(change):
            report = fixture()
            change(report)
            return {"report": report}

        cases = {
            "high surrogate": (report_with(lambda r: r["findings"][0].update(message=CANARY + "\ud800")),
                               report_detail),
            "low surrogate": (report_with(lambda r: r["findings"][0].update(path=CANARY + "\udc80")), report_detail),
            "nested key": (report_with(lambda r: r["findings"][0].update({CANARY + "\ud800": 1})), report_detail),
            "sbom": ({"report": fixture(), "sbom": {
                "bomFormat": "CycloneDX", "specVersion": "1.5",
                "components": [{"type": "library", "name": CANARY + "\udfff"}]}},
                "sbom contains a lone surrogate escape, which is not valid Unicode"),
            "ci platform": ({"report": fixture(), "ci": {"platform": CANARY + "\ud800"}},
                            "ci.platform must be valid Unicode"),
            "ci run url": ({"report": fixture(), "ci": {"run_url": "https://example.com/run\ud800" + CANARY}},
                           "ci.run_url must be valid Unicode"),
            "body key": ({"report": fixture(), CANARY + "\ud800": 1},
                         "request body field names must be valid Unicode"),
        }
        for name, (body, detail) in cases.items():
            with self.subTest(name):
                response = self.raw_post("/projects/demo/scans", body)
                self.assertEqual((response.status_code, response.json()), (422, {"detail": detail}))
                self.assertNotIn(CANARY, response.text)
        self.assertEqual(self.ok("GET", "/projects/demo/scans")["total"], 0)

    def test_escaped_surrogate_pair_is_accepted(self):
        report = fixture()
        report["findings"][0]["message"] = "x\U0001F600y"
        response = self.raw_post("/projects/demo/scans", {"report": report})
        self.assertIn("\\ud83d\\ude00", json.dumps(report))
        self.assertEqual(response.status_code, 201, response.text)
        findings = self.ok("GET", f"/scans/{response.json()['id']}/findings")["items"]
        self.assertIn("x\U0001F600y", [finding["message"] for finding in findings])

    def test_lone_surrogate_helpers(self):
        with self.assertRaises(service.ApiError) as raised:
            service.check_document_size("report", {"a": "\ud800"}, 10 ** 6)
        self.assertEqual(raised.exception.status, 422)
        self.assertEqual(service.bounded_log("a\udc80"), "a?")

    def test_report_larger_than_32_mib_is_rejected(self):
        self.assertEqual(self.settings.upload_limit, 32 * 1024 * 1024)
        report = fixture()
        report["target"] = "x" * (UPLOAD_LIMIT + 1)
        response = self.call("POST", "/projects/demo/scans", json={"report": report})
        self.assertEqual(response.status_code, 413)
        self.assertIn("32 MiB", response.json()["detail"])

    def test_sbom_storage(self):
        sbom = {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": []}
        with_sbom = self.upload(sbom=sbom)
        without = self.upload()
        response = self.call("GET", f"/scans/{with_sbom['id']}/sbom")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json(), sbom)
        self.assertIn("sbom.cdx.json", response.headers["content-disposition"])
        self.assertEqual(self.call("GET", f"/scans/{without['id']}/sbom").status_code, 404)


class SmallLimitTests(ServerCase):
    settings_overrides = {"upload_limit": 64 * 1024}

    def test_request_body_over_the_limit_stops_early(self):
        self.project()
        payload = b'{"report": "' + b"x" * (3 * 64 * 1024) + b'"}'
        response = self.client.post("/api/v1/projects/demo/scans", content=payload,
                                    headers={"Authorization": f"Bearer {self.admin}",
                                             "content-type": "application/json"})
        self.assertEqual(response.status_code, 413)
        report = fixture()
        report["groups"] = report["groups"] * 200
        self.assertEqual(self.call("POST", "/projects/demo/scans", json={"report": report}).status_code, 413)


class FindingTests(ServerCase):
    def setUp(self):
        super().setUp()
        self.project()
        self.scan = self.upload()["id"]

    def findings(self, query="", token=None):
        return self.ok("GET", f"/scans/{self.scan}/findings{query}", token)

    def test_filters(self):
        self.assertEqual(self.findings()["total"], 12)
        self.assertEqual(self.findings("?severity=critical")["total"], 3)
        self.assertEqual(self.findings("?severity=critical,high")["total"], 6)
        self.assertEqual(self.findings("?category=sast")["total"], 5)
        self.assertEqual(self.findings("?status=suppressed")["total"], 2)
        self.assertEqual(self.findings("?status=open")["total"], 10)
        self.assertEqual(self.findings("?producer=trivy")["total"], 2)
        self.assertEqual(self.findings("?kind=review")["total"], 3)
        self.assertEqual(self.findings("?new=true")["total"], 4)
        self.assertEqual(self.findings("?new=false")["total"], 8)
        widget = self.findings("?q=WIDGET")
        self.assertEqual([f["rule"] for f in widget["items"]], ["CVE-2099-0001"])
        self.assertEqual(self.findings("?q=src/client")["total"], 2)
        self.assertEqual(self.findings("?q=%25")["total"], 0)
        page = self.findings("?page=2&page_size=5")
        self.assertEqual((len(page["items"]), page["total"]), (5, 12))
        self.assertEqual(page["items"][0]["fingerprint"], fixture()["findings"][5]["fingerprint"])
        self.assertEqual(self.call("GET", f"/scans/{self.scan}/findings?severity=severe").status_code, 422)
        self.assertEqual(self.call("GET", f"/scans/{self.scan}/findings?status=closed").status_code, 422)
        suppressed = self.findings("?status=suppressed")["items"]
        self.assertTrue(all(f["status"] == "suppressed" and f["exception"] for f in suppressed))
        opened = self.findings("?status=open&page_size=1")["items"][0]
        self.assertEqual((opened["status"], opened["exception"]), ("open", None))

    def test_compare(self):
        base = fixture()
        head = fixture()
        removed = head["findings"].pop(0)
        added = copy.deepcopy(head["findings"][0])
        added["fingerprint"] = "a" * 64
        head["findings"].append(added)
        base_id = self.upload(report=base)["id"]
        head_id = self.upload(report=head)["id"]
        result = self.ok("GET", f"/scans/{head_id}/compare?base={base_id}")
        self.assertEqual(result["base"]["id"], base_id)
        self.assertEqual(result["head"]["id"], head_id)
        # The fixture skips an engine, so both summaries carry the coverage gap.
        self.assertIs(result["base"]["coverage_complete"], False)
        self.assertIs(result["head"]["coverage_complete"], False)
        self.assertEqual([f["fingerprint"] for f in result["new"]], ["a" * 64])
        self.assertEqual([f["fingerprint"] for f in result["fixed"]], [removed["fingerprint"]])
        self.assertEqual(result["unchanged"], 11)
        for entry in head["imports"]:
            if entry["producer"] == removed["producer"]:
                entry.update(status="failed", reason="timeout")
        partial = self.upload(report=head)["id"]
        result = self.ok("GET", f"/scans/{partial}/compare?base={base_id}")
        self.assertFalse(result["fixed"])
        self.assertEqual([f["fingerprint"] for f in result["unverified"]], [removed["fingerprint"]])
        self.project("other", "Other")
        foreign = self.upload("other")["id"]
        self.assertEqual(self.call("GET", f"/scans/{head_id}/compare?base={foreign}").status_code, 422)

    def test_compare_requires_the_head_to_run_dockerfile_build_checks(self):
        base_id = self.upload(report=with_dockerfile_build(fixture(), finding=True, ran=True))["id"]
        unflagged = self.upload(report=with_dockerfile_build(fixture(), finding=False, ran=False))["id"]
        result = self.ok("GET", f"/scans/{unflagged}/compare?base={base_id}")
        self.assertEqual(([f["fingerprint"] for f in result["unverified"]], result["fixed"]), ([BUILD_FINGERPRINT], []))
        flagged = self.upload(report=with_dockerfile_build(fixture(), finding=False, ran=True))["id"]
        result = self.ok("GET", f"/scans/{flagged}/compare?base={base_id}")
        self.assertEqual(([f["fingerprint"] for f in result["fixed"]], result["unverified"]), ([BUILD_FINGERPRINT], []))

    def test_compare_keeps_a_root_user_fix_unverified_while_the_head_inherits_its_user(self):
        # Issue #108: without a final USER the base image's user, often root, applies.
        root = fingerprint("CRAB-CTR-001")
        base_id = self.upload()["id"]

        def head(**dockerfile):
            document = with_dockerfile_build(fixture(), finding=False, ran=False)
            document["findings"] = [f for f in document["findings"] if f["fingerprint"] != root]
            document["container_coverage"]["dockerfile"].update(dockerfile)
            return document

        inherited = self.upload(report=head(status="partial", reasons=["dockerfile_user_inherited"]))["id"]
        result = self.ok("GET", f"/scans/{inherited}/compare?base={base_id}")
        self.assertEqual(([f["fingerprint"] for f in result["unverified"]], result["fixed"]), ([root], []))
        complete = self.upload(report=head())["id"]
        result = self.ok("GET", f"/scans/{complete}/compare?base={base_id}")
        self.assertEqual(([f["fingerprint"] for f in result["fixed"]], result["unverified"]), ([root], []))

    def test_compare_requires_the_same_target_and_repository(self):
        base_id = self.upload()["id"]
        count = len(fixture()["findings"])
        for field, value in (("target", "another-checkout"), ("repository", "https://example.com/other")):
            head = fixture()
            head[field] = value
            result = self.ok("GET", f"/scans/{self.upload(report=head)['id']}/compare?base={base_id}")
            self.assertEqual((result["unchanged"], len(result["new"]), result["fixed"]), (0, count, []))
            self.assertEqual(len(result["unverified"]), count)

    def test_old_report_credentials_ignore_cross_scan_exceptions(self):
        report = fixture()
        secret = next(f for f in report["findings"] if f["category"] == "secrets")
        secret.pop("credential_identity", None)
        scan = self.upload(report=report)["id"]
        self.ok("PUT", f"/projects/demo/exceptions/{secret['fingerprint']}",
                json={"status": "accepted", "reason": "Reviewed in a different scan"})
        rows = self.ok("GET", f"/scans/{scan}/findings?category=secrets&status=open")["items"]
        self.assertEqual([row["fingerprint"] for row in rows], [secret["fingerprint"]])
        self.assertFalse(rows[0]["suppressed"])

    def test_findings_report_exception_eligibility(self):
        items = {f["rule"]: f for f in self.findings()["items"]}
        self.assertIs(items["aws-access-token"]["exception_eligible"], True)
        self.assertIs(items["G204"]["exception_eligible"], True)
        base_id = self.upload()["id"]
        report = fixture()
        secret = next(f for f in report["findings"] if f["category"] == "secrets")
        secret.pop("credential_identity")
        secret["fingerprint"] = "c" * 64
        # A Bandit hard-coded password rule is a credential finding outside the secrets category.
        password = dict(next(f for f in report["findings"] if f["producer"] == "bandit"),
                        rule="B105", cwe=["CWE-259"], fingerprint="d" * 64)
        password.pop("help_uri", None)
        report["findings"].append(password)
        head = self.upload(report=report)["id"]
        rows = self.ok("GET", f"/scans/{head}/findings?category=secrets")["items"]
        self.assertEqual([(r["fingerprint"], r["exception_eligible"]) for r in rows], [("c" * 64, False)])
        rows = {r["rule"]: r["exception_eligible"] for r in self.ok("GET", f"/scans/{head}/findings?category=sast")["items"]
                if r["producer"] == "bandit"}
        self.assertEqual(rows, {"B323": True, "B105": False})
        expected = [("c" * 64, False), ("d" * 64, False)]
        result = self.ok("GET", f"/scans/{head}/compare?base={base_id}")
        self.assertEqual(sorted((f["fingerprint"], f["exception_eligible"]) for f in result["new"]), expected)
        result = self.ok("GET", f"/scans/{base_id}/compare?base={head}")
        self.assertEqual(sorted((f["fingerprint"], f["exception_eligible"]) for f in result["unverified"]), expected)

    def test_dependency_paths_pass_through_unchanged(self):
        self.assertFalse(any("dependency_paths" in f for f in self.findings("?page_size=100")["items"]))
        report = fixture()
        widget = next(f for f in report["findings"] if f["rule"] == "CVE-2099-0001")
        paths = {"status": "truncated", "paths": [[{"ref": "app", "name": "app", "version": None},
                                                    {"ref": "w", "name": "widget", "version": "1.0.0"}]]}
        widget["dependency_paths"] = paths
        report["dependency_graphs"] = [{"manifest": widget["manifest"], "sha256": "a" * 64, "findings": 1}]
        scan = self.upload(report=report)["id"]
        item, = self.ok("GET", f"/scans/{scan}/findings?q=WIDGET")["items"]
        self.assertEqual(item["dependency_paths"], paths)
        others = self.ok("GET", f"/scans/{scan}/findings?page_size=100")["items"]
        self.assertEqual(sum("dependency_paths" in f for f in others), 1)
        report["findings"][0]["dependency_paths"] = {"status": "available", "paths": []}
        self.upload(report=report, status=422)

    def test_lockfile_derived_paths_pass_through_unchanged(self):
        report = fixture()
        widget = next(f for f in report["findings"] if f["rule"] == "CVE-2099-0001")
        widget["dependency_paths"] = {"status": "unreadable_manifest", "paths": []}
        report["dependency_graphs"] = [{"manifest": "other/package-lock.json", "sha256": "b" * 64, "findings": 0,
                                        "source": "lockfile"}]
        scan = self.upload(report=report)["id"]
        item, = self.ok("GET", f"/scans/{scan}/findings?q=WIDGET")["items"]
        self.assertEqual(item["dependency_paths"], {"status": "unreadable_manifest", "paths": []})
        self.assertEqual(item["fingerprint"], widget["fingerprint"])
        report["dependency_graphs"][0]["source"] = "syft"
        self.upload(report=report, status=422)

    def test_exceptions_round_trip_and_export(self):
        secret = fingerprint("aws-access-token")
        body = {"status": "accepted", "reason": "Rotated", "expires": "2999-01-01", "ticket": "SEC-1"}
        created = self.ok("PUT", f"/projects/demo/exceptions/{secret}", json=body)
        self.assertEqual((created["reviewer"], created["status"], created["justification"]), ("admin", "accepted", None))
        summary = self.ok("GET", f"/scans/{self.scan}")
        self.assertEqual((summary["counts"]["critical"], summary["suppressed"]), (2, 3))
        item = self.findings("?q=config/app.env")["items"][0]
        self.assertEqual(item["status"], "suppressed")
        self.assertEqual(item["exception"]["reviewer"], "admin")

        # A project exception overrides the report's own exception; an expired one does not suppress.
        embedded = fingerprint("SC2086")
        self.ok("PUT", f"/projects/demo/exceptions/{embedded}",
                json={"status": "false_positive", "reason": "Old", "expires": "2000-01-01"})
        self.assertEqual(self.findings("?q=deploy.sh")["items"][0]["status"], "open")
        self.assertEqual(self.ok("GET", f"/scans/{self.scan}")["counts"]["info"], 1)

        invalid = [
            self.call("PUT", f"/projects/demo/exceptions/{secret}", json={"status": "not_affected", "reason": "x"}),
            self.call("PUT", "/projects/demo/exceptions/XYZ", json={"status": "accepted", "reason": "x"}),
            self.call("PUT", f"/projects/demo/exceptions/{secret}", json={"status": "accepted", "reason": ""}),
            self.call("PUT", f"/projects/demo/exceptions/{secret}",
                      json={"status": "accepted", "reason": "x", "expires": "2027-02-30"}),
        ]
        self.assertEqual([r.status_code for r in invalid], [422] * 4)
        self.ok("PUT", f"/projects/demo/exceptions/{'b' * 64}",
                json={"status": "not_affected", "justification": "code_not_reachable", "reason": "Dead code"})
        listed = self.ok("GET", "/projects/demo/exceptions")
        self.assertEqual(listed["total"], 3)
        export = self.call("GET", "/projects/demo/exceptions/export")
        self.assertIn("attachment", export.headers["content-disposition"])
        document = export.json()
        self.assertEqual(document["version"], 2)
        by_fp = {e["fingerprint"]: e for e in document["exceptions"]}
        self.assertEqual(by_fp[secret], {"fingerprint": secret, "status": "accepted", "reason": "Rotated",
                                         "reviewer": "admin", "expires": "2999-01-01", "ticket": "SEC-1"})
        self.assertEqual(by_fp["b" * 64]["justification"], "code_not_reachable")
        self.assertEqual(self.call("DELETE", f"/projects/demo/exceptions/{secret}").status_code, 204)
        self.assertEqual(self.call("DELETE", f"/projects/demo/exceptions/{secret}").status_code, 404)
        self.assertEqual(self.ok("GET", f"/scans/{self.scan}")["counts"]["critical"], 3)

    def test_report_download_applies_current_exceptions(self):
        secret = fingerprint("aws-access-token")
        self.ok("PUT", f"/projects/demo/exceptions/{secret}", json={"status": "false_positive", "reason": "Test"})
        response = self.call("GET", f"/scans/{self.scan}/report?format=json")
        self.assertEqual(response.status_code, 200)
        self.assertIn("attachment", response.headers["content-disposition"])
        finding = next(f for f in response.json()["findings"] if f["fingerprint"] == secret)
        self.assertTrue(finding["suppressed"])
        self.assertEqual(finding["exception"], {"status": "false_positive", "reason": "Test", "reviewer": "admin"})
        sarif = self.call("GET", f"/scans/{self.scan}/report?format=sarif")
        self.assertEqual(sarif.status_code, 200)
        self.assertEqual(sarif.json()["version"], "2.1.0")
        for fmt in ("markdown", "csv", "codequality", "vex"):
            self.assertEqual(self.call("GET", f"/scans/{self.scan}/report?format={fmt}").status_code, 200, fmt)
        html = self.call("GET", f"/scans/{self.scan}/report?format=html")
        self.assertEqual(html.status_code, 200)
        scanned_at = self.ok("GET", f"/scans/{self.scan}")["scanned_at"]
        self.assertIn(scanned_at, html.text)
        self.assertTrue(html.headers["content-security-policy"].startswith("sandbox"))
        docx = self.call("GET", f"/scans/{self.scan}/report?format=docx&template=executive")
        self.assertEqual(docx.status_code, 200, docx.text[:200])
        self.assertTrue(docx.content.startswith(b"PK"))
        self.assertEqual(self.call("GET", f"/scans/{self.scan}/report?format=pdf").status_code, 422)
        self.assertEqual(self.call("GET", f"/scans/{self.scan}/report?format=docx&template=../x.docx").status_code, 422)


class JobTests(ServerCase):
    settings_overrides = {"git_hosts": (("example.com", None),)}

    def setUp(self):
        super().setUp()
        self.project()
        self.worker = self.token(["worker"])
        self.worker2 = self.token(["worker"])

    def job(self, source=None, status=201):
        source = source or {"type": "path", "path": str(self.repos / "demo")}
        return self.ok("POST", "/projects/demo/jobs", status=status, json={"source": source,
                                                                            "options": {"engines": "none"}})

    def claim(self, token=None, name="w1", git=False):
        response = self.call("POST", "/workers/claim", token or self.worker,
                             json={"worker": name, "capabilities": {"git": git}})
        self.assertIn(response.status_code, (200, 204), response.text)
        return response.json() if response.status_code == 200 else None

    def expire(self, job_id):
        with self.app.state.sessions() as db:
            db.execute(update(Job).where(Job.id == job_id).values(lease_expires_at=utcnow() - timedelta(seconds=1)))
            db.commit()

    def test_source_validation(self):
        outside = self.base / "elsewhere"
        outside.mkdir()
        self.assertEqual(self.call("POST", "/projects/demo/jobs", json={
            "source": {"type": "path", "path": str(outside)}}).status_code, 422)
        self.assertEqual(self.call("POST", "/projects/demo/jobs", json={
            "source": {"type": "path", "path": str(self.repos / "demo" / ".." / ".." / "elsewhere")}}).status_code, 422)
        self.assertEqual(self.call("POST", "/projects/demo/jobs", json={
            "source": {"type": "path", "path": "relative/dir"}}).status_code, 422)
        self.assertEqual(self.call("POST", "/projects/demo/jobs", json={
            "source": {"type": "git", "url": "file:///etc"}}).status_code, 422)
        self.assertEqual(self.call("POST", "/projects/demo/jobs", json={
            "source": {"type": "git", "url": "https://user:pw@example.com/r.git"}}).status_code, 422)
        self.assertEqual(self.call("POST", "/projects/demo/jobs", json={
            "source": {"type": "git", "url": "https://example.com/r.git", "ref": "--upload-pack=x"}}).status_code, 422)
        self.assertEqual(self.call("POST", "/projects/demo/jobs", json={
            "source": {"type": "path", "path": str(self.repos / "demo")},
            "options": {"engines": "auto; rm"}}).status_code, 422)

    def test_claim_heartbeat_complete(self):
        job = self.job()
        self.assertEqual(job["status"], "queued")
        claimed = self.claim()
        self.assertEqual(claimed["job"]["id"], job["id"])
        self.assertEqual(claimed["job"]["repository_url"], "https://example.com/demo")
        self.assertEqual(claimed["lease_seconds"], 30)
        self.assertIsNone(self.claim(name="w2"))
        beat = self.ok("POST", f"/jobs/{job['id']}/heartbeat", self.worker, json={"worker": "w1"})
        self.assertEqual(beat, {"lease_seconds": 30, "cancelled": False})
        self.assertEqual(self.call("POST", f"/jobs/{job['id']}/heartbeat", self.worker2).status_code, 409)
        self.assertEqual(self.call("POST", f"/jobs/{job['id']}/heartbeat", self.worker,
                                   json={"worker": "w2"}).status_code, 409)
        done = self.ok("POST", f"/jobs/{job['id']}/complete", self.worker,
                       json={"report": fixture(), "log": "scan finished", "worker": "w1"})
        scan = self.ok("GET", f"/scans/{done['scan_id']}")
        self.assertEqual(scan["source"], "job")
        detail = self.ok("GET", f"/jobs/{job['id']}")
        self.assertEqual((detail["status"], detail["scan_id"], detail["attempts"], detail["log"]),
                         ("succeeded", done["scan_id"], 1, "scan finished"))
        self.assertEqual(self.ok("POST", f"/jobs/{job['id']}/complete", self.worker,
                                 json={"report": fixture(), "worker": "w1", "attempt": 1}), done)
        self.assertEqual(self.ok("GET", "/projects/demo/scans")["total"], 1)
        self.assertEqual(self.call("POST", f"/jobs/{job['id']}/complete", self.worker,
                                   json={"report": fixture()}).status_code, 409)
        workers = self.ok("GET", "/workers")
        self.assertEqual([(w["name"], w["active"], w["current_job"]) for w in workers["items"]],
                         [("w1", True, None), ("w2", True, None)])

    def test_expiry_and_reassignment_to_same_worker_reject_old_claim(self):
        job = self.job()
        self.claim()
        self.expire(job["id"])
        path = f"/jobs/{job['id']}/complete"
        body = {"worker": "w1", "attempt": 1, "report": fixture()}
        self.assertEqual(self.call("POST", path, self.worker, json=body).status_code, 409)
        self.claim()
        self.assertEqual(self.call("POST", path, self.worker, json=body).status_code, 409)
        self.ok("POST", path, self.worker, json={**body, "attempt": 2})
        self.assertEqual(self.ok("GET", "/projects/demo/scans")["total"], 1)

    def test_git_jobs_go_only_to_git_workers(self):
        git_job = self.job({"type": "git", "url": "https://example.com/r.git", "ref": "main"})
        self.assertIsNone(self.claim(git=False))
        self.assertEqual(self.claim(git=True)["job"]["id"], git_job["id"])

    def test_lease_expiry_requeues_until_attempts_run_out(self):
        job = self.job()
        for attempt in range(1, self.settings.max_attempts + 1):
            claimed = self.claim(name=f"w{attempt}")
            self.assertEqual((claimed["job"]["id"], claimed["job"]["attempts"]), (job["id"], attempt))
            self.expire(job["id"])
            self.assertEqual(self.call("POST", f"/jobs/{job['id']}/complete", self.worker2,
                                       json={"report": fixture()}).status_code, 409)
        self.assertIsNone(self.claim(name="late"))
        detail = self.ok("GET", f"/jobs/{job['id']}")
        self.assertEqual(detail["status"], "failed")
        self.assertIn("lease expired", detail["error"])

    def test_cancel_and_fail(self):
        queued = self.job()
        cancelled = self.ok("POST", f"/jobs/{queued['id']}/cancel")
        self.assertEqual(cancelled["status"], "cancelled")
        self.assertEqual(self.call("POST", f"/jobs/{queued['id']}/cancel").status_code, 409)
        running = self.job()
        self.claim()
        self.ok("POST", f"/jobs/{running['id']}/cancel")
        self.assertEqual(self.ok("POST", f"/jobs/{running['id']}/heartbeat", self.worker),
                         {"lease_seconds": 0, "cancelled": True})
        self.assertEqual(self.call("POST", f"/jobs/{running['id']}/complete", self.worker,
                                   json={"report": fixture()}).status_code, 409)
        failing = self.job()
        self.claim()
        self.ok("POST", f"/jobs/{failing['id']}/fail", self.worker,
                json={"error": "scan timed out", "log": "x" * 100000})
        detail = self.ok("GET", f"/jobs/{failing['id']}")
        self.assertEqual((detail["status"], detail["error"], len(detail["log"])), ("failed", "scan timed out", 65536))
        queue = self.ok("GET", "/jobs?status=cancelled")
        self.assertEqual(queue["total"], 2)
        self.assertEqual(self.ok("GET", "/projects/demo/jobs")["total"], 3)
        self.assertEqual(self.call("GET", "/jobs?status=bogus").status_code, 422)

    def test_complete_rejects_lone_surrogates_and_fails_the_job(self):
        report = fixture()
        report["findings"][0]["message"] = CANARY + "\ud800"
        sbom = {"bomFormat": "CycloneDX", "specVersion": "1.5",
                "components": [{"type": "library", "name": CANARY + "\udfff"}]}
        cases = {"report": ({"report": report}, "report"),
                 "sbom": ({"report": fixture(), "sbom": sbom}, "sbom")}
        for name, (body, document) in cases.items():
            with self.subTest(name):
                job = self.job()
                self.assertEqual(self.claim()["job"]["id"], job["id"])
                detail = f"{document} contains a lone surrogate escape, which is not valid Unicode"
                response = self.raw_post(f"/jobs/{job['id']}/complete", {**body, "worker": "w1"}, self.worker)
                self.assertEqual((response.status_code, response.json()), (422, {"detail": detail}))
                self.assertNotIn(CANARY, response.text)
                stored = self.ok("GET", f"/jobs/{job['id']}")
                self.assertEqual((stored["status"], stored["error"]),
                                 ("failed", f"worker returned an unusable report: {detail}"))
                self.assertNotIn(CANARY, stored["error"])
                self.assertNotIn(CANARY, stored.get("log") or "")
        self.assertEqual(self.ok("GET", "/projects/demo/scans")["total"], 0)

    def test_complete_replaces_lone_surrogates_in_the_log(self):
        job = self.job()
        self.claim()
        response = self.raw_post(f"/jobs/{job['id']}/complete",
                                 {"report": fixture(), "log": "done\ud800", "worker": "w1"}, self.worker)
        self.assertEqual(response.status_code, 200, response.text)
        self.assertIsInstance(response.json()["scan_id"], int)
        stored = self.ok("GET", f"/jobs/{job['id']}")
        self.assertEqual((stored["status"], stored["log"]), ("succeeded", "done?"))

    def test_lone_surrogates_in_request_bodies_answer_422_without_echo(self):
        # Bodies travel as ASCII JSON, so "\ud800" arrives as an escape that decodes to a lone surrogate.
        running = self.job()
        self.claim()
        dave, _ = self.user("dave")
        schedule = self.ok("POST", "/projects/demo/schedules", status=201, json={
            "cron": "0 3 * * *", "source": {"type": "path", "path": str(self.repos / "demo")}})
        nested = os.path.join(str(self.repos / "demo"), "sub")  # a string only; never created on disk
        for bad in (CANARY + "\ud800", CANARY + "\udc80"):
            git = {"type": "git", "url": "https://example.com/r" + bad}
            cases = {
                "fail log": ("POST", f"/jobs/{running['id']}/fail",
                             {"error": "boom", "log": bad, "worker": "w1"}, self.worker),
                "fail error": ("POST", f"/jobs/{running['id']}/fail", {"error": bad, "worker": "w1"}, self.worker),
                "heartbeat worker": ("POST", f"/jobs/{running['id']}/heartbeat", {"worker": bad}, self.worker),
                "claim worker": ("POST", "/workers/claim", {"worker": bad, "capabilities": {"git": True}},
                                 self.worker2),
                "project create name": ("POST", "/projects", {"key": "p2", "name": bad}, None),
                "project create url": ("POST", "/projects", {"key": "p2", "name": "P2", "repository_url": bad},
                                       None),
                "project patch name": ("PATCH", "/projects/demo", {"name": bad}, None),
                "project patch url": ("PATCH", "/projects/demo", {"repository_url": bad}, None),
                "user create password": ("POST", "/users", {"username": "erin", "password": bad}, None),
                "user patch password": ("PATCH", f"/users/{dave}", {"password": bad}, None),
                "token project": ("POST", "/tokens", {"name": "t", "scopes": ["read"], "project": bad}, None),
                "exception reason": ("PUT", f"/projects/demo/exceptions/{'a' * 64}",
                                     {"status": "accepted", "reason": bad}, None),
                "git job": ("POST", "/projects/demo/jobs", {"source": git}, None),
                "path job": ("POST", "/projects/demo/jobs",
                             {"source": {"type": "path", "path": nested + bad}}, None),
                "git schedule": ("POST", "/projects/demo/schedules", {"cron": "0 3 * * *", "source": git}, None),
                "schedule patch": ("PATCH", f"/schedules/{schedule['id']}", {"source": git}, None),
                "field name": ("PATCH", "/projects/demo", {bad: "x"}, None),
            }
            for name, (method, path, body, token) in cases.items():
                with self.subTest(name, bad=ascii(bad)):
                    response = self.raw(method, path, body, token)
                    self.assertEqual((response.status_code, response.json()), (422, {"detail": BODY_UNICODE}))
                    self.assertNotIn(CANARY, response.text)
            for name, body in {"login username": {"username": bad, "password": "x"},
                               "login password": {"username": "admin", "password": bad}}.items():
                with self.subTest(name, bad=ascii(bad)):
                    response = self.raw("POST", "/auth/login", body, auth=False)
                    self.assertEqual((response.status_code, response.json()), (422, {"detail": BODY_UNICODE}))
                    self.assertNotIn(CANARY, response.text)
        self.assertEqual(self.ok("GET", f"/jobs/{running['id']}")["status"], "running")
        self.assertEqual(self.ok("GET", "/projects/demo/jobs")["total"], 1)
        self.assertEqual(self.ok("GET", "/projects/demo/schedules")["items"][0]["source"]["type"], "path")
        self.assertEqual(self.ok("GET", "/projects/demo")["name"], "Demo")
        self.assertEqual(self.ok("GET", "/projects")["total"], 1)
        self.assertIsNone(self.claim(self.worker2, name="w2", git=True))
        git_job = self.job({"type": "git", "url": "https://example.com/r.git"})
        self.assertEqual(self.claim(self.worker2, name="w2", git=True)["job"]["id"], git_job["id"])
        self.ok("POST", f"/jobs/{running['id']}/fail", self.worker, json={"error": "boom", "worker": "w1"})

    def test_validation_errors_do_not_echo_the_submitted_value(self):
        def assert_quiet(response):
            self.assertEqual(response.status_code, 422, response.text)
            self.assertNotIn(CANARY, response.text)
            detail = response.json()["detail"]
            self.assertIsInstance(detail, list)
            for entry in detail:
                self.assertEqual(set(entry), {"type", "loc", "msg"})

        def send_bytes(method, path, content, content_type):
            return self.client.request(method, "/api/v1" + path, content=content, headers={
                "Authorization": f"Bearer {self.admin}", "content-type": content_type})

        cases = {
            "long password": lambda: self.client.post("/api/v1/auth/login",
                                                      json={"username": "admin", "password": CANARY * 1000}),
            "wrong type": lambda: self.call("POST", "/projects", json={"key": "p2", "name": [CANARY]}),
            # A JSON string where the route expects an object: its surrogate used to break the 422 itself.
            "string body": lambda: self.raw("PUT", "/projects/demo/remediation-policy", CANARY + "\ud800"),
            "posture id": lambda: self.call("PUT", "/projects/demo/posture", json={"scan_id": CANARY}),
            # Not JSON, so the raw bytes become the input, and they are not UTF-8.
            "raw bytes": lambda: send_bytes("POST", "/projects", b'{"key":"p2","name":"' + CANARY.encode() + b'\xff"}',
                                            "text/plain"),
            "nan": lambda: send_bytes("PUT", "/projects/demo/posture", b'{"scan_id":NaN}', "application/json"),
        }
        for name, send in cases.items():
            with self.subTest(name):
                assert_quiet(send())

    def test_validation_error_handler_replaces_unencodable_locations(self):
        handler = self.app.exception_handlers[RequestValidationError]
        error = RequestValidationError([{"type": "extra_forbidden", "loc": ("body", "k\ud800"),
                                         "msg": "Extra inputs are not permitted", "input": CANARY}])
        response = asyncio.run(handler(None, error))
        self.assertEqual(response.status_code, 422)
        self.assertEqual(json.loads(response.body), {"detail": [
            {"type": "extra_forbidden", "loc": ["body", "?"], "msg": "Extra inputs are not permitted"}]})

    def test_sources_with_lone_surrogates_are_rejected(self):
        demo = str(self.repos / "demo")
        cases = {
            "source.url must be valid Unicode": {"type": "git", "url": "https://example.com/r\ud800"},
            "source.ref must be a branch, tag or commit name": {"type": "git", "url": "https://example.com/r.git",
                                                                "ref": "main\udc80"},
            "source.path must be valid Unicode": {"type": "path", "path": os.path.join(demo, "x\udc80")},
        }
        for detail, source in cases.items():
            with self.subTest(detail):
                with self.assertRaises(service.ApiError) as raised:
                    service.validate_source(source, self.settings)
                self.assertEqual((raised.exception.status, raised.exception.detail), (422, detail))
        self.assertFalse(service.http_url("https://example.com/\ud800"))
        with self.assertRaises(service.ApiError) as raised:
            service.validate_scan_path(os.path.join(demo, "x\ud800"), self.settings.scan_roots)
        self.assertEqual((raised.exception.status, raised.exception.detail), (422, "scan_path must be valid Unicode"))
        self.assertTrue(service.unicode_data({"a": ["b", {"c": 1}], "d\U0001F600": None}))
        for value in ("\ud800", ["ok", "\udfff"], {"k\ud800": 1}, {"k": {"n": ["\udc80"]}}):
            with self.subTest(value=ascii(value)):
                self.assertFalse(service.unicode_data(value))

    def test_results_for_a_cancelled_job_are_refused_as_cancelled(self):
        job = self.job()
        self.claim()
        self.ok("POST", f"/jobs/{job['id']}/cancel")
        claim = {"worker": "w1", "attempt": 1}
        calls = [("complete", {"report": fixture()}), ("fail", {"error": "scan timed out"})]
        for route, body in calls:
            for fields in ({}, claim):
                with self.subTest(route=route, fields=fields):
                    holder = self.call("POST", f"/jobs/{job['id']}/{route}", self.worker, json={**body, **fields})
                    self.assertEqual((holder.status_code, holder.json()), (409, {"detail": "job was cancelled"}))
                    other = self.call("POST", f"/jobs/{job['id']}/{route}", self.worker2, json={**body, **fields})
                    self.assertEqual((other.status_code, other.json()),
                                     (409, {"detail": "job lease is not held by this worker"}))
        self.assertEqual(self.ok("POST", f"/jobs/{job['id']}/heartbeat", self.worker, json=claim),
                         {"lease_seconds": 0, "cancelled": True})
        detail = self.ok("GET", f"/jobs/{job['id']}")
        self.assertEqual((detail["status"], detail["scan_id"], detail["error"]), ("cancelled", None, None))
        self.assertEqual(self.ok("GET", "/projects/demo/scans")["total"], 0)

    def test_heartbeat_reports_a_cancel_only_to_the_cancelled_attempt(self):
        job = self.job()
        self.claim(name="w1")
        self.expire(job["id"])
        self.assertEqual(self.claim(self.worker2, name="w2")["job"]["attempts"], 2)
        self.ok("POST", f"/jobs/{job['id']}/cancel")
        for fields in ({"worker": "w1", "attempt": 1}, {"worker": "w1"}, {}):
            with self.subTest(fields=fields):
                stale = self.call("POST", f"/jobs/{job['id']}/heartbeat", self.worker, json=fields)
                self.assertEqual((stale.status_code, stale.json()),
                                 (409, {"detail": "job lease is not held by this worker"}))
        other = self.call("POST", f"/jobs/{job['id']}/heartbeat", self.worker, json={"worker": "w2", "attempt": 2})
        self.assertEqual(other.status_code, 409)
        self.assertEqual(self.ok("POST", f"/jobs/{job['id']}/heartbeat", self.worker2,
                                 json={"worker": "w2", "attempt": 2}),
                         {"lease_seconds": 0, "cancelled": True})

    def test_cancel_while_complete_stores_the_scan_discards_it(self):
        job = self.job()
        self.claim()
        store_scan = service.store_scan

        def cancel_then_store(db, *args, **kwargs):
            # The request holds SQLite's write lock (BEGIN IMMEDIATE) from its first held_job
            # check, so a second session could not commit a cancel here. The request has only
            # read so far: end its transaction, cancel from another session, then store.
            self.assertFalse(db.new or db.dirty or db.deleted)
            db.commit()
            with self.app.state.sessions() as other:
                service.cancel_job(other, other.get(Job, job["id"]))
                other.commit()
            return store_scan(db, *args, **kwargs)

        with mock.patch.object(service, "store_scan", side_effect=cancel_then_store) as patched:
            response = self.call("POST", f"/jobs/{job['id']}/complete", self.worker,
                                 json={"report": fixture(), "worker": "w1", "attempt": 1})
        self.assertEqual(patched.call_count, 1)
        self.assertEqual((response.status_code, response.json()), (409, {"detail": "job was cancelled"}))
        detail = self.ok("GET", f"/jobs/{job['id']}")
        self.assertEqual((detail["status"], detail["scan_id"]), ("cancelled", None))
        self.assertEqual(self.ok("GET", "/projects/demo/scans")["total"], 0)

    def test_invalid_report_fails_the_job(self):
        job = self.job()
        self.claim()
        bad = fixture()
        bad["schema_version"] = 2
        self.assertEqual(self.call("POST", f"/jobs/{job['id']}/complete", self.worker,
                                   json={"report": bad}).status_code, 422)
        self.assertEqual(self.ok("GET", f"/jobs/{job['id']}")["status"], "failed")

    def test_viewer_reads_single_job_only(self):
        job = self.job()
        viewer_id, viewer = self.user("viewer")
        self.member("demo", viewer_id, "viewer")
        self.assertEqual(self.ok("GET", f"/jobs/{job['id']}", viewer)["id"], job["id"])
        self.assertEqual(self.call("POST", f"/jobs/{job['id']}/cancel", viewer).status_code, 403)
        self.assertEqual(self.call("GET", "/projects/demo/jobs", viewer).status_code, 403)
        _, outsider = self.user("outsider")
        self.assertEqual(self.call("GET", f"/jobs/{job['id']}", outsider).status_code, 404)


class ScheduleApiTests(ServerCase):
    def test_schedule_crud(self):
        self.project()
        source = {"type": "path", "path": str(self.repos / "demo")}
        self.assertEqual(self.call("POST", "/projects/demo/schedules",
                                   json={"cron": "61 * * * *", "source": source}).status_code, 422)
        created = self.ok("POST", "/projects/demo/schedules", status=201,
                          json={"cron": "0 3 * * mon-fri", "source": source, "options": {"sbom": True}})
        self.assertTrue(created["next_run_at"].endswith("T03:00:00Z"))
        self.assertIsNone(created["last_run_at"])
        listed = self.ok("GET", "/projects/demo/schedules")
        self.assertEqual(listed["total"], 1)
        disabled = self.ok("PATCH", f"/schedules/{created['id']}", json={"enabled": False})
        self.assertIsNone(disabled["next_run_at"])
        enabled = self.ok("PATCH", f"/schedules/{created['id']}", json={"enabled": True, "cron": "*/15 * * * *"})
        self.assertEqual(enabled["cron"], "*/15 * * * *")
        self.assertIsNotNone(enabled["next_run_at"])
        viewer_id, viewer = self.user("viewer")
        self.member("demo", viewer_id, "viewer")
        self.assertEqual(self.call("PATCH", f"/schedules/{created['id']}", viewer, json={"enabled": False}).status_code,
                         403)
        self.assertEqual(self.call("DELETE", f"/schedules/{created['id']}").status_code, 204)
        self.assertEqual(self.call("DELETE", f"/schedules/{created['id']}").status_code, 404)


class EngineOptionTests(ServerCase):
    def setUp(self):
        super().setUp()
        self.created = self.project()
        self.source = {"type": "path", "path": str(self.repos / "demo")}

    def job(self, engines, status):
        return self.ok("POST", "/projects/demo/jobs", status=status,
                       json={"source": self.source, "options": {"engines": engines}})

    def test_job_engines_are_checked_against_the_registry(self):
        detail = self.job("trivy,nosuch", 422)["detail"]
        self.assertIn("nosuch", detail)
        self.assertIn("osv-scanner", detail)
        self.assertIn("cannot be combined", self.job("auto,trivy", 422)["detail"])
        self.assertIn("jobs do not accept", self.job("trivy-image", 422)["detail"])
        self.assertEqual(self.job("trivy,osv", 201)["options"]["engines"], "trivy,osv-scanner")
        self.assertEqual(self.job("bandit,bandit", 201)["options"]["engines"], "bandit")
        for value in ("auto", "all", "none"):
            with self.subTest(value=value):
                self.assertEqual(self.job(value, 201)["options"]["engines"], value)

    def test_schedule_engines_are_checked(self):
        self.assertEqual(self.call("POST", "/projects/demo/schedules", json={
            "cron": "0 3 * * *", "source": self.source, "options": {"engines": "nosuch"}}).status_code, 422)
        created = self.ok("POST", "/projects/demo/schedules", status=201, json={
            "cron": "0 3 * * *", "source": self.source, "options": {"engines": "osv"}})
        self.assertEqual(created["options"]["engines"], "osv-scanner")
        self.assertEqual(self.call("PATCH", f"/schedules/{created['id']}",
                                   json={"options": {"engines": "nosuch"}}).status_code, 422)

    def legacy(self, options, source=None):
        with self.app.state.sessions() as db:
            schedule = Schedule(project_id=self.created["id"], cron="0 3 * * *", source=source or self.source,
                                options=options, enabled=True, admin_source=True,
                                next_run_at=utcnow() - timedelta(minutes=1))
            db.add(schedule)
            db.commit()
            return schedule.id

    def fire(self):
        with self.app.state.sessions() as db:
            created = service.enqueue_due(db, self.settings)
            return [db.get(Job, job_id) for job_id in created]

    def test_legacy_schedule_with_unknown_engine(self):
        schedule_id = self.legacy({"engines": "nosuch"})
        self.assertEqual(self.call("PATCH", f"/schedules/{schedule_id}",
                                   json={"options": {"engines": "nosuch"}}).status_code, 422)
        job, = self.fire()
        self.assertEqual(job.status, "failed")
        self.assertTrue(job.error.startswith("schedule options rejected: options.engines: unknown engine"), job.error)
        self.assertIn("nosuch", job.error)
        self.assertIsNone(self.ok("PATCH", f"/schedules/{schedule_id}", json={"enabled": False})["next_run_at"])

    def test_legacy_schedule_alias_and_source_errors(self):
        self.legacy({"engines": "osv"})
        job, = self.fire()
        self.assertEqual(job.status, "queued")
        self.assertEqual(job.options, {"engines": "osv-scanner"})
        self.legacy({"engines": "none"}, source={"type": "path", "path": str(self.base / "elsewhere")})
        job, = self.fire()
        self.assertEqual(job.status, "failed")
        self.assertTrue(job.error.startswith("schedule source rejected:"), job.error)


class DashboardTests(ServerCase):
    def test_organization_and_project_dashboards(self):
        self.project("demo")
        self.project("other", "Other")
        self.upload("demo")
        self.upload("other")
        latest = self.upload("other")
        member_id, member = self.user("member")
        self.member("demo", member_id, "viewer")

        org = self.ok("GET", "/dashboard")
        self.assertEqual((org["projects"], org["scans"]), (2, 3))
        self.assertEqual(org["counts"], {"critical": 6, "high": 6, "medium": 6, "low": 0, "info": 0, "unknown": 2})
        self.assertEqual(org["categories"]["sast"], 8)
        self.assertEqual(org["policy"], {"passed": 0, "failed": 2, "incomplete": 0})
        self.assertEqual([p["key"] for p in org["projects_summary"]], ["demo", "other"])
        self.assertEqual(org["projects_summary"][1]["latest_scan"]["id"], latest["id"])
        self.assertEqual(len(org["trend"]), 30)
        self.assertEqual(org["trend"][-1]["counts"]["critical"], 6)
        self.assertEqual(org["trend"][0]["counts"]["critical"], 0)
        self.assertTrue(all(rule["count"] == 2 for rule in org["top_rules"]))
        self.assertEqual(len(org["top_rules"]), 10)
        packages = {p["name"]: p["count"] for p in org["top_packages"]}
        self.assertEqual(packages["widget"], 2)

        scoped = self.ok("GET", "/dashboard?days=7", member)
        self.assertEqual((scoped["projects"], scoped["scans"], len(scoped["trend"])), (1, 1, 7))
        self.assertEqual(scoped["counts"]["critical"], 3)

        self.ok("PUT", f"/projects/demo/exceptions/{fingerprint('aws-access-token')}",
                json={"status": "accepted", "reason": "Rotated"})
        project = self.ok("GET", "/projects/other/dashboard")
        self.assertEqual(project["project"], "other")
        self.assertEqual(project["latest_scan"]["id"], latest["id"])
        self.assertEqual(len(project["recent_scans"]), 2)
        self.assertEqual(project["policy"], {"passed": 0, "failed": 1, "incomplete": 0})
        self.assertEqual(self.ok("GET", "/projects/demo/dashboard")["counts"]["critical"], 2)
        self.assertEqual(self.call("GET", "/projects/other/dashboard", member).status_code, 404)


class WebUiTests(ServerCase):
    def test_rejects_unsafe_route_paths_before_filesystem_access(self):
        with mock.patch("starlette.staticfiles.StaticFiles.lookup_path",
                        side_effect=AssertionError("filesystem lookup")):
            for path in ("%2F%2Fexample.invalid/share", "%5C%5Cexample.invalid%5Cshare",
                         "%2Fabsolute", "C%3Arelative", "assets/%2E%2E/other", "assets/NUL.txt",
                         "assets/file%20", "assets/file."):
                with self.subTest(path=path):
                    self.assertEqual(self.client.get("/" + path).status_code, 404)

    def test_static_symlinks_stay_inside_web_root(self):
        static = self.settings.static_dir
        (static / "assets").mkdir(parents=True)
        index = static / "index.html"
        outside = self.base / "outside.txt"
        outside.write_text(CANARY, encoding="utf-8")
        try:
            index.symlink_to(outside)
        except OSError as error:
            self.skipTest(f"symlink creation unavailable: {error}")
        self.assertNotIn(CANARY, self.client.get("/").text)
        self.assertEqual(self.client.get("/projects/demo").status_code, 404)
        index.unlink()
        index.write_text("SPA", encoding="utf-8")
        (static / "assets" / "link.txt").symlink_to(outside)
        self.assertEqual(self.client.get("/assets/link.txt").status_code, 404)
        self.assertEqual(self.client.get("/projects/demo").text, "SPA")

    def test_placeholder_without_assets(self):
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        self.assertIn("npm run build", response.text)
        self.assertEqual(self.client.get("/projects/demo").status_code, 404)
        self.assertEqual(self.client.get("/api/v1/nothing").json(), {"detail": "Not Found"})

    def test_spa_fallback(self):
        static = self.settings.static_dir
        (static / "assets").mkdir(parents=True)
        (static / "index.html").write_text("<!doctype html><div id=root></div>", encoding="utf-8")
        (static / "assets" / "app.js").write_text("console.log(1)", encoding="utf-8")
        (self.base / "secret.txt").write_text(CANARY, encoding="utf-8")
        self.assertIn("id=root", self.client.get("/").text)
        self.assertIn("id=root", self.client.get("/projects/demo/findings").text)
        asset = self.client.get("/assets/app.js")
        self.assertEqual(asset.text, "console.log(1)")
        self.assertIn("immutable", asset.headers["cache-control"])
        self.assertEqual(self.client.get("/assets/missing.js").status_code, 404)
        self.assertNotIn(CANARY, self.client.get("/..%2fsecret.txt").text)
        self.assertEqual(self.client.get("/api/v1/unknown").status_code, 404)


UNC_PATHS = ("\\\\attacker.example\\share\\repo", "//attacker.example/share/repo", "\\\\?\\UNC\\attacker\\share",
             "\\\\.\\pipe\\crab", "\\\\?\\C:\\repos", "/\\attacker\\share")


def realpath_guard():
    """Patch os.path.realpath so that resolving a UNC or device path fails the test."""
    original = os.path.realpath

    def guarded(path, *args, **kwargs):
        text = os.fspath(path)
        if len(text) >= 2 and text[0] in "\\/" and text[1] in "\\/":
            raise AssertionError(f"realpath called for {text!r}")
        return original(path, *args, **kwargs)
    return mock.patch("os.path.realpath", side_effect=guarded)


class UploadAuthorizationTests(ServerCase):
    """F7 and F5: authorize before reading, parse off the event loop, reject NaN and Infinity."""
    settings_overrides = {"upload_limit": 64 * 1024}

    def test_outsider_is_rejected_before_the_body_is_read(self):
        self.project()
        _, outsider = self.user("outsider")
        payload = b'{"report": "' + b"x" * (3 * 64 * 1024) + b'"}'
        response = self.client.post("/api/v1/projects/demo/scans", content=payload,
                                    headers={"Authorization": f"Bearer {outsider}",
                                             "content-type": "application/json"})
        self.assertEqual(response.status_code, 404)
        with mock.patch.object(api_projects, "read_json", side_effect=AssertionError("body read")):
            denied = self.call("POST", "/projects/demo/scans", outsider, json={"report": fixture()})
        self.assertEqual(denied.status_code, 404)

    def test_body_is_parsed_in_the_threadpool(self):
        self.project()
        seen = []
        original = api_projects.parse_json

        def parse(body):
            import asyncio
            try:
                asyncio.get_running_loop()
                seen.append("event loop")
            except RuntimeError:
                seen.append("thread")
            return original(body)
        with mock.patch.object(api_projects, "parse_json", side_effect=parse):
            self.upload()
        self.assertEqual(seen, ["thread"])
        self.assertEqual(self.app.state.body_slots.value, 2)

    def test_schema_validation_stops_at_the_first_error(self):
        from jsonschema import ValidationError
        def errors():
            yield ValidationError("invalid", validator="type")
            self.fail("validation continued after the first error")
        with mock.patch.object(service, "report_validator") as validator:
            validator.return_value.iter_errors.return_value = errors()
            with self.assertRaises(service.ApiError):
                service.validate_report({})

    def test_slot_is_held_during_storage(self):
        self.project()
        worker = self.token(["worker"])
        self.ok("POST", "/projects/demo/jobs", status=201,
                json={"source": {"type": "path", "path": str(self.repos / "demo")}})
        job = self.ok("POST", "/workers/claim", worker, json={"worker": "w1"})["job"]
        original = service.store_scan
        def check(*args, **kwargs):
            self.assertEqual(self.app.state.body_slots.value, 1)
            return original(*args, **kwargs)
        with mock.patch.object(service, "store_scan", side_effect=check):
            self.upload()
            self.ok("POST", f"/jobs/{job['id']}/complete", worker, json={"report": fixture()})
        self.assertEqual(self.app.state.body_slots.value, 2)

    def test_nan_and_infinity_are_rejected(self):
        self.project()
        for constant in ("NaN", "Infinity", "-Infinity"):
            with self.subTest(constant=constant):
                body = json.dumps({"report": fixture()})[:-1] + f', "ci": {{"platform": {constant}}}}}'
                response = self.client.post("/api/v1/projects/demo/scans", content=body.encode(),
                                            headers={"Authorization": f"Bearer {self.admin}",
                                                     "content-type": "application/json"})
                self.assertEqual(response.status_code, 400, response.text)
        worker = self.token(["worker"])
        self.ok("POST", "/projects/demo/jobs", status=201,
                json={"source": {"type": "path", "path": str(self.repos / "demo")}})
        job = self.ok("POST", "/workers/claim", worker, json={"worker": "w1"})["job"]
        body = json.dumps({"report": fixture()})[:-1] + ', "log": NaN}'
        response = self.client.post(f"/api/v1/jobs/{job['id']}/complete", content=body.encode(),
                                    headers={"Authorization": f"Bearer {worker}", "content-type": "application/json"})
        self.assertEqual(response.status_code, 400)


class LoginThrottleTests(ServerCase):
    """F8: atomic reservation, per-client bucket, bounded hashing, admin recovery."""

    def wrong(self, username, password="wrong-password-1"):
        return self.client.post("/api/v1/auth/login", json={"username": username, "password": password})

    def test_concurrent_failures_never_exceed_the_limit(self):
        self.user("grace")
        attempts = 12
        barrier = threading.Barrier(attempts)
        codes = []

        def attempt():
            barrier.wait()
            codes.append(self.wrong("grace").status_code)
        threads = [threading.Thread(target=attempt) for _ in range(attempts)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(120)
        self.assertEqual(sorted(codes), [401] * self.settings.login_max_failures +
                         [429] * (attempts - self.settings.login_max_failures))
        self.assertEqual(self.wrong("grace", PASSWORD).status_code, 429)

    def test_username_bucket_cannot_collide_with_the_client_bucket(self):
        self.user("testclient")
        for _ in range(self.settings.login_max_failures):
            self.assertEqual(self.wrong("testclient").status_code, 401)
        self.assertEqual(self.wrong("testclient", PASSWORD).status_code, 429)
        self.login("admin", ADMIN_PASSWORD)
        with self.app.state.sessions() as db:
            rows = {(row.kind, row.key): row.failures for row in db.scalars(select(LoginFailure))}
        self.assertEqual(rows, {("user", "testclient"): 5, ("pair", service.pair_key("testclient", "testclient")): 5,
                                ("client", "testclient"): 5})

    def test_admin_update_clears_the_lockout(self):
        user_id, _ = self.user("heidi")
        for _ in range(self.settings.login_max_failures):
            self.wrong("heidi")
        self.assertEqual(self.wrong("heidi", PASSWORD).status_code, 429)
        self.ok("PATCH", f"/users/{user_id}", json={})
        self.login("heidi", PASSWORD)

    def test_busy_hashing_answers_503_and_releases_the_reservation(self):
        self.app.state.hash_slots = threading.BoundedSemaphore(1)
        self.app.state.hash_slots.acquire()
        with mock.patch.object(api_auth, "HASH_WAIT_SECONDS", 0.05):
            busy = self.wrong("admin", ADMIN_PASSWORD)
            created = self.call("POST", "/users", json={"username": "ivan", "password": PASSWORD})
        self.assertEqual((busy.status_code, busy.headers["retry-after"]), (503, "0.05"))
        self.assertEqual(created.status_code, 503)
        with self.app.state.sessions() as db:
            self.assertEqual(db.scalars(select(LoginFailure)).all(), [])
        self.app.state.hash_slots.release()
        self.login("admin", ADMIN_PASSWORD)


class ClientBucketTests(ServerCase):
    settings_overrides = {"login_max_failures_per_client": 3}

    def test_one_client_is_throttled_across_usernames(self):
        for name in ("u1", "u2", "u3"):
            response = self.client.post("/api/v1/auth/login", json={"username": name, "password": "nope-nope-1"})
            self.assertEqual(response.status_code, 401)
        locked = self.client.post("/api/v1/auth/login", json={"username": "admin", "password": ADMIN_PASSWORD})
        self.assertEqual(locked.status_code, 429)
        self.assertGreater(int(locked.headers["retry-after"]), 0)
        with self.app.state.sessions() as db:  # the refused attempt is not counted for the account either
            self.assertIsNone(db.get(LoginFailure, ("user", "admin")))
            self.assertIsNone(db.get(LoginFailure, ("pair", service.pair_key("admin", "testclient"))))

    def test_zero_disables_the_client_bucket(self):
        self.settings.login_max_failures_per_client = 0
        for name in ("u1", "u2", "u3", "u4"):
            response = self.client.post("/api/v1/auth/login", json={"username": name, "password": "nope-nope-1"})
            self.assertEqual(response.status_code, 401)
        self.login("admin", ADMIN_PASSWORD)
        for _ in range(self.settings.login_max_failures):  # the account's limit at this address still applies
            response = self.client.post("/api/v1/auth/login", json={"username": "admin", "password": "nope-nope-1"})
            self.assertEqual(response.status_code, 401)
        locked = self.client.post("/api/v1/auth/login", json={"username": "admin", "password": ADMIN_PASSWORD})
        self.assertEqual(locked.status_code, 429)


class AddressThrottleTests(ServerCase):
    """#111: failures lock an account for the client address they come from, and the account-wide limit counts every
    address. User names and bucket keys are unique per test and addresses are random per test, so the PostgreSQL
    subclass can share one database."""

    def setUp(self):
        super().setUp()
        unique = uuid.uuid4().bytes
        self.net, self.net6 = f"10.{unique[0]}.{unique[1]}", f"2001:db8:{unique[2]:02x}{unique[3]:02x}"

    def address(self, host):
        return f"{self.net}.{host}"

    def attempt(self, address, username, password="wrong-password-1"):
        client = TestClient(self.app, client=(address, 50000))
        try:
            return client.post("/api/v1/auth/login", json={"username": username, "password": password})
        finally:
            client.close()

    def fresh_user(self):
        name = f"user-{uuid.uuid4().hex[:12]}"
        return self.user(name)[0], name

    def lock(self, address, username):
        for _ in range(self.settings.login_max_failures):
            self.assertEqual(self.attempt(address, username).status_code, 401)

    def test_failures_from_one_address_do_not_lock_out_another(self):
        _, name = self.fresh_user()
        self.lock(self.address(1), name)
        self.assertEqual(self.attempt(self.address(1), name).status_code, 429)
        self.assertEqual(self.attempt(self.address(1), name, PASSWORD).status_code, 429)
        self.assertEqual(self.attempt(self.address(2), name, PASSWORD).status_code, 200)

    def test_account_limit_counts_failures_from_every_address(self):
        self.settings.login_max_failures, self.settings.login_max_failures_per_account = 2, 6
        _, name = self.fresh_user()
        first, second = self.address(1), self.address(2)
        self.assertEqual([self.attempt(first, name).status_code for _ in range(4)], [401, 401, 429, 429])
        self.assertEqual(self.attempt(second, name).status_code, 401)
        self.assertEqual(self.attempt(second, name, PASSWORD).status_code, 200)
        # The success started its own address afresh, but neither the other address nor the account.
        self.assertEqual([self.attempt(second, name).status_code for _ in range(3)], [401, 401, 429])
        self.assertEqual(self.attempt(first, name, PASSWORD).status_code, 429)
        self.assertEqual(self.attempt(self.address(3), name).status_code, 401)  # the account's sixth failure
        locked = self.attempt(self.address(4), name, PASSWORD)
        self.assertEqual(locked.status_code, 429)
        self.assertGreater(int(locked.headers["retry-after"]), 0)

    def test_concurrent_failures_from_many_addresses_never_exceed_the_account_limit(self):
        self.settings.login_max_failures_per_account = 4
        _, name = self.fresh_user()
        addresses = [self.address(host) for host in range(10, 14)] * 2
        barrier = threading.Barrier(len(addresses), timeout=60)

        def attempt(address):
            barrier.wait()
            return self.attempt(address, name).status_code
        with ThreadPoolExecutor(len(addresses)) as pool:
            codes = list(pool.map(attempt, addresses, timeout=120))
        self.assertEqual(sorted(codes), [401] * 4 + [429] * 4)
        self.assertEqual(self.attempt(self.address(20), name, PASSWORD).status_code, 429)

    def test_ipv6_addresses_count_per_64_network(self):
        _, name = self.fresh_user()
        self.lock(f"{self.net6}:1::1", name)
        self.assertEqual(self.attempt(f"{self.net6}:1::ffff:2", name, PASSWORD).status_code, 429)
        self.assertEqual(self.attempt(f"{self.net6}:2::1", name, PASSWORD).status_code, 200)
        _, other = self.fresh_user()
        self.lock(self.address(7), other)
        self.assertEqual(self.attempt(f"::ffff:{self.address(7)}", other, PASSWORD).status_code, 429)
        forms = ("fe80::%eth0", "fe80::1%eth0", "fe80::2%" + "x" * 80, "FE80:0:0:0:0:0:0:3")
        self.assertEqual({api_auth.client_key(form) for form in forms}, {api_auth.client_key("fe80::")})

    def test_recovery_clears_every_address_of_the_account_only(self):
        user_id, name = self.fresh_user()
        _, other = self.fresh_user()
        for host in (1, 2):
            self.lock(self.address(host), name)
        self.lock(self.address(1), other)
        self.ok("PATCH", f"/users/{user_id}", json={})
        for host in (1, 2):
            self.assertEqual(self.attempt(self.address(host), name, PASSWORD).status_code, 200, host)
        self.assertEqual(self.attempt(self.address(1), other, PASSWORD).status_code, 429)
        renamed = f"renamed-{uuid.uuid4().hex[:12]}"
        self.lock(self.address(3), name)
        self.lock(self.address(3), renamed)  # failures for a name before anyone holds it
        self.ok("PATCH", f"/users/{user_id}", json={"username": renamed})
        self.assertEqual(self.attempt(self.address(3), renamed, PASSWORD).status_code, 200)
        self.assertEqual(self.attempt(self.address(3), name).status_code, 401)  # the old name's lock is gone too

    def test_a_check_in_flight_cannot_leave_a_lock_behind(self):
        """Counts include checks in flight. When one of them succeeds or is released, a lock that another failure
        reached with its help is lifted, and that failure stays counted."""
        window = timedelta(minutes=15)
        for outcome in ("success", "release"):
            with self.subTest(outcome=outcome), self.app.state.sessions() as db:
                key = uuid.uuid4().hex
                buckets = [("user", key, 2), ("pair", key, 2), ("client", key, 2)]
                failing = api_auth.reserve_attempt(db, buckets, utcnow(), window)
                passing = api_auth.reserve_attempt(db, buckets, utcnow(), window)
                api_auth.settle_attempt(db, buckets, failing, utcnow(), window, "failure")
                db.commit()
                self.assertTrue(all(db.get(LoginFailure, (kind, key)).locked_until for kind, _, _ in buckets))
                api_auth.settle_attempt(db, buckets, passing, utcnow(), window, outcome)
                db.commit()
                states = {kind: db.execute(select(LoginFailure.failures, LoginFailure.locked_until)
                                           .where(LoginFailure.kind == kind, LoginFailure.key == key)).one_or_none()
                          for kind, _, _ in buckets}
                self.assertEqual({kind: state and tuple(state) for kind, state in states.items()},
                                 {"user": (1, None), "pair": None if outcome == "success" else (1, None),
                                  "client": (1, None)})
                api_auth.reserve_attempt(db, buckets, utcnow(), window)  # refused if a lock had stayed
                with self.assertRaises(service.ApiError) as refused:
                    api_auth.reserve_attempt(db, buckets, utcnow(), window)
                self.assertEqual(refused.exception.status, 429)

    def test_a_settlement_finds_its_bucket_whatever_the_instance_clock(self):
        """API instances can have skewed clocks: a check counted in a bucket that an instance with a clock ahead
        started still returns its reservation."""
        window, name = timedelta(minutes=15), uuid.uuid4().hex
        buckets = [("user", name, 5)]
        with self.app.state.sessions() as db:
            api_auth.reserve_attempt(db, buckets, utcnow(), window)
            behind = api_auth.reserve_attempt(db, buckets, utcnow() - timedelta(seconds=5), window)
            api_auth.settle_attempt(db, buckets, behind, utcnow(), window, "release")
            db.commit()
            self.assertEqual(db.scalar(select(LoginFailure.failures).where(LoginFailure.key == name)), 1)

    def test_a_settlement_leaves_a_bucket_started_again_within_the_second_alone(self):
        """Buckets keep the microseconds of their start, so one deleted by recovery and started again within the same
        second is a new generation for every check counted in the old one."""
        window, name = timedelta(minutes=15), uuid.uuid4().hex
        buckets = [("user", name, 2)]
        started = api_auth.bucket_clock().replace(microsecond=100)
        again = started.replace(microsecond=200)
        with self.app.state.sessions() as checking:
            stale = [api_auth.reserve_attempt(checking, buckets, started, window) for _ in range(2)]
            with self.app.state.sessions() as db:
                service.clear_login_failures(db, name)
                db.commit()
                for _ in range(2):  # the new bucket reaches its limit and locks
                    generations = api_auth.reserve_attempt(db, buckets, again, window)
                    api_auth.settle_attempt(db, buckets, generations, again, window, "failure")
                    db.commit()
            for generations, outcome in zip(stale, ("release", "failure")):
                api_auth.settle_attempt(checking, buckets, generations, utcnow(), window, outcome)
                checking.commit()
            state = checking.execute(select(LoginFailure.failures, LoginFailure.locked_until)
                                     .where(LoginFailure.key == name)).one()
            self.assertEqual(tuple(state), (2, again + window))

    def test_a_settlement_leaves_a_later_bucket_alone(self):
        """A bucket reset for a new window, or deleted by recovery and started again, is not the one a check still
        running was counted in."""
        window = timedelta(minutes=15)
        for change, started in (("new window", utcnow() - window - timedelta(seconds=5)),
                                ("recovery", utcnow() - timedelta(seconds=5))):
            with self.subTest(change=change), self.app.state.sessions() as checking:
                name = uuid.uuid4().hex
                buckets = [("user", name, 5)]
                generations = api_auth.reserve_attempt(checking, buckets, started, window)
                with self.app.state.sessions() as db:
                    if change == "recovery":
                        service.clear_login_failures(db, name)
                        db.commit()
                    api_auth.reserve_attempt(db, buckets, utcnow(), window)
                api_auth.settle_attempt(checking, buckets, generations, utcnow(), window, "release")
                checking.commit()
                self.assertEqual(checking.scalar(select(LoginFailure.failures).where(LoginFailure.key == name)), 1)


@unittest.skipUnless(os.environ.get("CRAB_TEST_POSTGRES"), "requires a disposable PostgreSQL database")
class PostgresAddressThrottleTests(AddressThrottleTests):
    settings_overrides = {"database_url": os.environ.get("CRAB_TEST_POSTGRES")}


class GitHostPolicyTests(ServerCase):
    """F9: git sources are default-deny."""

    def setUp(self):
        super().setUp()
        self.project()

    def git(self, url):
        return self.call("POST", "/projects/demo/jobs", json={"source": {"type": "git", "url": url}})

    def test_git_sources_are_rejected_without_an_allow_list(self):
        response = self.git("https://example.com/r.git")
        self.assertEqual(response.status_code, 422)
        self.assertIn("CRAB_GIT_HOSTS", response.json()["detail"])

    def test_allow_list_matches_host_and_port_exactly(self):
        self.settings.git_hosts = parse_git_hosts("Git.Example.com, mirror.example:8443, 127.0.0.1, "
                                                  "169.254.169.254, [::1], 224.0.0.1, 0.0.0.0")
        self.assertEqual(self.git("https://GIT.example.com/r.git").status_code, 201)
        self.assertEqual(self.git("https://git.example.com:443/r.git").status_code, 201)
        self.assertEqual(self.git("https://mirror.example:8443/r.git").status_code, 201)
        for url in ("https://git.example.com:8443/r.git", "https://mirror.example/r.git",
                    "https://evil.git.example.com/r.git", "https://127.0.0.1/r.git", "http://169.254.169.254/r",
                    "https://[::1]/r.git", "https://[::ffff:127.0.0.1]/r.git", "https://224.0.0.1/r",
                    "https://0.0.0.0/r"):
            with self.subTest(url=url):
                self.assertEqual(self.git(url).status_code, 422)

    def test_invalid_allow_list_entries_are_refused(self):
        for value in ("https://git.example.com", "host:0", "host:99999", "a b"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                parse_git_hosts(value)
        self.assertEqual(Settings.from_env(data_dir=self.base, environ={"CRAB_GIT_HOSTS": "git.example.com:22"})
                         .git_hosts, (("git.example.com", 22),))


class PathSourceTests(ServerCase):
    """F10 and the server part of F1."""

    def setUp(self):
        super().setUp()
        (self.repos / "other").mkdir()
        self.project()
        self.maintainer_id, self.maintainer = self.user("lead")
        self.member("demo", self.maintainer_id, "maintainer")

    def path_job(self, path, token=None):
        return self.call("POST", "/projects/demo/jobs", token, json={"source": {"type": "path", "path": str(path)}})

    def due_jobs(self):
        """Make every schedule due, run enqueue_due once and return the jobs that call created, by schedule."""
        with self.app.state.sessions() as db:
            db.execute(update(Schedule).values(next_run_at=utcnow() - timedelta(minutes=1)))
            db.commit()
            created = service.enqueue_due(db, self.settings)
            jobs = db.scalars(select(Job).where(Job.id.in_(created)))
            return {job.schedule_id: (job.status, job.source, job.error) for job in jobs}

    def admin_source(self, schedule_id):
        with self.app.state.sessions() as db:
            return db.get(Schedule, schedule_id).admin_source

    def test_scan_path_is_admin_only(self):
        demo = str(self.repos / "demo")
        self.assertEqual(self.ok("PATCH", "/projects/demo", json={"scan_path": demo})["scan_path"],
                         os.path.realpath(demo))
        self.assertEqual(self.ok("GET", "/projects/demo", self.maintainer)["scan_path"], os.path.realpath(demo))
        self.assertEqual(self.call("PATCH", "/projects/demo", self.maintainer,
                                   json={"scan_path": str(self.repos)}).status_code, 403)
        self.ok("PATCH", "/projects/demo", self.maintainer, json={"name": "Renamed"})
        self.assertEqual(self.call("PATCH", "/projects/demo", json={"scan_path": str(self.base)}).status_code, 422)
        self.assertEqual(self.call("PATCH", "/projects/demo", json={"scan_path": "relative"}).status_code, 422)
        created = self.ok("POST", "/projects", status=201,
                          json={"key": "scoped", "name": "Scoped", "scan_path": str(self.repos / "other")})
        self.assertEqual(created["scan_path"], os.path.realpath(self.repos / "other"))
        self.assertIsNone(self.ok("PATCH", "/projects/demo", json={"scan_path": None})["scan_path"])

    def test_maintainer_path_jobs_stay_inside_the_scan_path(self):
        response = self.path_job(self.repos / "demo", self.maintainer)
        self.assertEqual(response.status_code, 422)
        self.assertIn("scan_path", response.json()["detail"])
        self.ok("PATCH", "/projects/demo", json={"scan_path": str(self.repos / "demo")})
        self.assertEqual(self.path_job(self.repos / "demo", self.maintainer).status_code, 201)
        self.assertEqual(self.path_job(self.repos / "other", self.maintainer).status_code, 422)
        self.assertEqual(self.path_job(self.repos / "demo" / ".." / "other", self.maintainer).status_code, 422)
        self.assertEqual(self.path_job(self.repos / "other").status_code, 201)

    def test_source_below_configured_root_alias_accepts_old_and_canonical_grants(self):
        alias = self.base / "repos-alias"
        try:
            alias.symlink_to(self.repos, target_is_directory=True)
        except OSError as exc:
            self.skipTest(f"symlinks unavailable: {exc}")
        source = {"type": "path", "path": str(alias / "demo")}
        canonical = os.path.realpath(self.repos / "demo")
        settings = mock.Mock(scan_roots=(alias,))
        for grant in (str(alias / "demo"), canonical):
            with self.subTest(grant=grant):
                self.assertEqual(service.validate_source(source, settings, scan_path=grant, confined=True), source)
                self.assertEqual(service.leased_source(source, grant, (alias,))["root"], canonical)

    def test_maintainer_schedules_are_confined_at_creation_and_at_run_time(self):
        source = {"type": "path", "path": str(self.repos / "demo")}
        self.assertEqual(self.call("POST", "/projects/demo/schedules", self.maintainer,
                                   json={"cron": "0 3 * * *", "source": source}).status_code, 422)
        self.ok("PATCH", "/projects/demo", json={"scan_path": str(self.repos / "demo")})
        mine = self.ok("POST", "/projects/demo/schedules", self.maintainer, status=201,
                       json={"cron": "0 3 * * *", "source": source})
        admins = self.ok("POST", "/projects/demo/schedules", status=201,
                         json={"cron": "0 3 * * *", "source": {"type": "path", "path": str(self.repos / "other")}})
        self.assertEqual(self.call("PATCH", f"/schedules/{mine['id']}", self.maintainer, json={
            "source": {"type": "path", "path": str(self.repos / "other")}}).status_code, 422)
        self.ok("PATCH", "/projects/demo", json={"scan_path": str(self.repos / "other")})
        jobs = self.due_jobs()
        status, _, error = jobs[mine["id"]]
        self.assertEqual(status, "failed")
        self.assertIn("scan_path", error)
        status, source, _ = jobs[admins["id"]]
        self.assertEqual(status, "queued")
        self.assertEqual(source["type"], "admin_path")

    def test_maintainer_can_edit_cron_of_admin_path_schedule(self):
        """#114: echoing an unchanged source is not re-validated under the editor's role."""
        self.ok("PATCH", "/projects/demo", json={"scan_path": str(self.repos / "demo")})
        created = self.ok("POST", "/projects/demo/schedules", status=201, json={
            "cron": "0 3 * * *", "source": {"type": "path", "path": str(self.repos / "other")}})
        edited = self.ok("PATCH", f"/schedules/{created['id']}", self.maintainer, json={
            "cron": "0 4 * * *", "source": created["source"], "options": created["options"], "enabled": True})
        self.assertEqual(edited["cron"], "0 4 * * *")
        self.assertEqual(edited["source"], created["source"])
        self.assertTrue(self.admin_source(created["id"]))
        status, source, _ = self.due_jobs()[created["id"]]
        self.assertEqual(status, "queued")
        self.assertEqual(source["type"], "admin_path")
        response = self.call("PATCH", f"/schedules/{created['id']}", self.maintainer, json={
            "source": {"type": "path", "path": str(self.repos / "other" / ".." / "other")}})
        self.assertEqual(response.status_code, 422)
        self.assertIn("scan_path", response.json()["detail"])
        self.assertTrue(self.admin_source(created["id"]))
        inside = {"type": "path", "path": str(self.repos / "demo")}
        edited = self.ok("PATCH", f"/schedules/{created['id']}", self.maintainer, json={"source": inside})
        self.assertEqual(edited["source"], inside)
        self.assertFalse(self.admin_source(created["id"]))
        status, source, _ = self.due_jobs()[created["id"]]
        self.assertEqual(status, "queued")
        self.assertEqual(source["type"], "path")

    def test_path_source_echo_with_a_ref_is_rejected(self):
        """Only an empty git ref is ignored; a path source with any ref is validated as at creation."""
        self.ok("PATCH", "/projects/demo", json={"scan_path": str(self.repos / "demo")})
        created = self.ok("POST", "/projects/demo/schedules", self.maintainer, status=201, json={
            "cron": "0 3 * * *", "source": {"type": "path", "path": str(self.repos / "demo")}})
        for ref in ("", None, 0, False):
            with self.subTest(ref=ref):
                source = {**created["source"], "ref": ref}
                self.assertEqual(self.call("POST", "/projects/demo/schedules", self.maintainer, json={
                    "cron": "0 3 * * *", "source": source}).status_code, 422)
                response = self.call("PATCH", f"/schedules/{created['id']}", self.maintainer, json={
                    "cron": "0 4 * * *", "source": source})
                self.assertEqual(response.status_code, 422)
                self.assertIn("only type and path", response.json()["detail"])

    def test_admin_cron_edit_keeps_maintainer_source_scope(self):
        """#114: an admin editing only the cron does not take over a maintainer's source."""
        self.ok("PATCH", "/projects/demo", json={"scan_path": str(self.repos / "demo")})
        created = self.ok("POST", "/projects/demo/schedules", self.maintainer, status=201, json={
            "cron": "0 3 * * *", "source": {"type": "path", "path": str(self.repos / "demo")}})
        self.ok("PATCH", f"/schedules/{created['id']}", json={"cron": "0 4 * * *", "source": created["source"]})
        self.assertFalse(self.admin_source(created["id"]))
        self.ok("PATCH", "/projects/demo", json={"scan_path": str(self.repos / "other")})
        status, _, error = self.due_jobs()[created["id"]]
        self.assertEqual(status, "failed")
        self.assertIn("scan_path", error)
        self.ok("PATCH", f"/schedules/{created['id']}", json={
            "source": {"type": "path", "path": str(self.repos / "other")}})
        self.assertTrue(self.admin_source(created["id"]))

    def test_maintainer_echo_without_project_scan_path_is_accepted(self):
        created = self.ok("POST", "/projects/demo/schedules", status=201, json={
            "cron": "0 3 * * *", "source": {"type": "path", "path": str(self.repos / "demo")}})
        self.ok("PATCH", f"/schedules/{created['id']}", self.maintainer, json={
            "cron": "0 5 * * *", "source": created["source"], "options": created["options"]})
        self.assertTrue(self.admin_source(created["id"]))
        self.assertEqual(self.call("PATCH", f"/schedules/{created['id']}", self.maintainer, json={
            "source": {"type": "path", "path": str(self.repos / "other")}}).status_code, 422)

    def test_git_source_echo_with_empty_ref_is_unchanged(self):
        self.settings.git_hosts = parse_git_hosts("git.example.com")
        created = self.ok("POST", "/projects/demo/schedules", self.maintainer, status=201, json={
            "cron": "0 3 * * *", "source": {"type": "git", "url": "https://git.example.com/r.git"}})
        for ref in ("", None, 0, False):
            with self.subTest(ref=ref):
                source = {**created["source"], "ref": ref}
                edited = self.ok("PATCH", f"/schedules/{created['id']}", json={"cron": "0 4 * * *", "source": source})
                self.assertEqual(edited["source"], created["source"])
                self.assertFalse(self.admin_source(created["id"]))

    def test_same_source_ignores_only_an_empty_ref(self):
        path = {"type": "path", "path": "/srv/repos/demo"}
        git = {"type": "git", "url": "https://git.example.com/r.git"}
        self.assertTrue(service.same_source(dict(path), path))
        self.assertTrue(service.same_source({**git, "ref": ""}, git))
        self.assertTrue(service.same_source({**git, "ref": None}, git))
        self.assertTrue(service.same_source({**git, "ref": 0}, git))
        self.assertTrue(service.same_source({**git, "ref": False}, git))
        self.assertTrue(service.same_source({**git, "ref": "main"}, {**git, "ref": "main"}))
        self.assertFalse(service.same_source({**git, "ref": "main"}, git))
        self.assertFalse(service.same_source({**path, "path": "/srv/repos/other"}, path))
        self.assertFalse(service.same_source({**path, "path": "/srv/repos/demo/"}, path))
        self.assertFalse(service.same_source({**path, "extra": 1}, path))
        for ref in ("", None, 0, False):
            with self.subTest(path_ref=ref):
                self.assertFalse(service.same_source({**path, "ref": ref}, path))
                self.assertFalse(service.same_source(path, {**path, "ref": ref}))
        for value in (None, "path", [path], 1):
            with self.subTest(value=value):
                self.assertFalse(service.same_source(value, path))
                self.assertFalse(service.same_source(path, value))

    def test_claim_binds_maintainer_jobs_to_current_and_original_project_grants(self):
        path = str(self.repos / "demo")
        token = self.token(["worker"])
        def claim():
            return self.ok("POST", "/workers/claim", token, json={"worker": "w"})["job"]["source"]

        self.ok("PATCH", "/projects/demo", json={"scan_path": path})
        public = {"type": "path", "path": path}
        self.assertEqual(self.path_job(path, self.maintainer).json()["source"], public)
        self.assertEqual(self.path_job(path, self.maintainer).status_code, 201)
        self.ok("PATCH", "/projects/demo", json={"scan_path": str(self.repos)})
        self.assertEqual(claim(), {"type": "project_path", "path": path, "root": os.path.realpath(path)})
        self.ok("PATCH", "/projects/demo", json={"scan_path": str(self.repos / "other")})
        self.assertIsNone(claim()["root"])
        self.assertEqual(self.path_job(path).json()["source"], public)
        self.assertEqual(claim(), {**public, "scope": "worker"})

    def test_legacy_path_jobs_require_a_current_project_grant(self):
        project = self.ok("GET", "/projects/demo")
        source = {"type": "path", "path": str(self.repos / "demo")}
        with self.app.state.sessions() as db:
            db.add(service.new_job(project["id"], source, {}, self.settings))
            db.commit()
        worker = self.token(["worker"])
        claim = self.ok("POST", "/workers/claim", worker, json={"worker": "w"})
        self.assertEqual(claim["job"]["source"], {**source, "type": "project_path", "root": None})

    def test_unc_and_device_paths_are_rejected_without_resolving_them(self):
        with realpath_guard():
            for path in UNC_PATHS:
                with self.subTest(path=path):
                    self.assertEqual(self.path_job(path).status_code, 422)
                    self.assertEqual(self.call("PATCH", "/projects/demo", json={"scan_path": path}).status_code, 422)
                    self.assertEqual(self.call("POST", "/projects/demo/schedules", json={
                        "cron": "0 3 * * *", "source": {"type": "path", "path": path}}).status_code, 422)
                    with self.assertRaises(service.ApiError):
                        service.validate_source({"type": "path", "path": path}, self.settings)

    def test_outside_paths_are_rejected_before_resolving(self):
        outside = str(self.base / "elsewhere")
        original = os.path.realpath

        def guarded(path, *args, **kwargs):
            if os.fspath(path).startswith(outside):
                raise AssertionError("realpath called for the job path")
            return original(path, *args, **kwargs)
        with mock.patch("os.path.realpath", side_effect=guarded):
            self.assertEqual(self.path_job(outside).status_code, 422)

    def test_containment_accepts_root_aliases_and_catches_symlink_escapes(self):
        # macOS reaches /var through /private/var and Windows temp folders appear as 8.3 short
        # names, so paths may arrive in the configured or the resolved form of a root.
        alias, real = os.path.normpath("/alias/scan"), os.path.normpath("/real/scan")
        links = {alias: real, os.path.join(alias, "demo"): os.path.join(real, "demo"),
                 os.path.join(real, "demo"): os.path.join(real, "demo"),
                 os.path.join(alias, "escape"): os.path.normpath("/etc")}

        def resolve(path, *args, **kwargs):
            path = os.path.normpath(os.fspath(path))
            if path not in links:
                raise AssertionError(f"realpath called for {path!r}")
            return links[path]
        with mock.patch("os.path.realpath", side_effect=resolve):
            self.assertTrue(safety.contained(os.path.join(alias, "demo"), [alias]))
            self.assertTrue(safety.contained(os.path.join(real, "demo"), [alias]))
            self.assertFalse(safety.contained(os.path.join(alias, "escape"), [alias]))
            self.assertFalse(safety.contained(os.path.normpath("/elsewhere/demo"), [alias]))


class UnidentifiedCredentialTests(ServerCase):
    """#104: no exception applies to a credential finding without a credential identity, so every summary counts it
    as open, as the findings list and report downloads do. Project keys are unique per test, so the PostgreSQL
    subclass can share one database."""

    def setUp(self):
        super().setUp()
        self.key = self.unique_project("other")

    def unique_project(self, prefix):
        key = f"{prefix}-{uuid.uuid4().hex[:12]}"
        self.project(key, prefix.title())
        return key

    @staticmethod
    def keyless(branch="main"):
        """The fixture with the credential identity of its Gitleaks finding removed, and that finding's fingerprint."""
        report = fixture()
        report["branch"] = branch
        secret = next(f for f in report["findings"] if f["category"] == "secrets")
        secret.pop("credential_identity")
        return report, secret["fingerprint"]

    def tallies(self, scan):
        """Counts, categories, open total and suppressed total of a scan, taken from its findings list."""
        listed = self.ok("GET", f"/scans/{scan}/findings?status=open&page_size=100")
        counts, categories = service.zero_counts()
        for item in listed["items"]:
            counts[item["severity"]] += 1
            categories[item["category"]] += 1
        suppressed = self.ok("GET", f"/scans/{scan}/findings?status=suppressed")["total"]
        return counts, categories, listed["total"], suppressed

    @staticmethod
    def summary(item):
        return item["counts"], item["categories"], item["total"], item["suppressed"]

    def test_summaries_count_unidentified_credentials_as_open(self):
        report, secret = self.keyless()
        bandit = next(f for f in report["findings"] if f["producer"] == "bandit")
        embedded = {"status": "accepted", "reason": "Synthetic placeholder.", "reviewer": "dev"}
        for fp, identity in (("d" * 64, {}), ("e" * 64, {"credential_identity": "hmac-sha256-v1"})):
            # Bandit B105 is a credential rule outside `secrets`; the report embeds its own exception.
            password = dict(bandit, rule="B105", cwe=["CWE-259"], fingerprint=fp, suppressed=True,
                            exception=embedded, **identity)
            password.pop("help_uri", None)
            report["findings"].append(password)
        # Recorded before any scan of the project carried the fingerprint, so the API accepted it.
        self.ok("PUT", f"/projects/{self.key}/exceptions/{secret}", json={"status": "accepted", "reason": "Rotated"})
        self.ok("PATCH", f"/projects/{self.key}", json={"default_branch": "main"})
        main = self.upload(self.key, report=report)
        listed = {item["fingerprint"]: item for item in self.ok("GET", f"/scans/{main['id']}/findings")["items"]}
        self.assertEqual([(listed[fp]["suppressed"], listed[fp]["exception"]) for fp in (secret, "d" * 64)],
                         [(False, None)] * 2)
        downloaded = self.call("GET", f"/scans/{main['id']}/report?format=json").json()
        flags = {f["fingerprint"]: f["suppressed"] for f in downloaded["findings"]}
        self.assertEqual([flags[fp] for fp in (secret, "d" * 64, "e" * 64)], [False, False, True])
        # A later scan of another branch, without one critical finding, is the latest scan but not the posture scan.
        cve = next(f["fingerprint"] for f in report["findings"] if f["rule"] == "CVE-2099-0001")
        feature = self.upload(self.key, report=dict(report, branch="feature",
                                                    findings=[f for f in report["findings"] if f["fingerprint"] != cve]))
        expected = {scan["id"]: self.tallies(scan["id"]) for scan in (main, feature)}
        self.assertEqual([expected[scan["id"]][0]["critical"] for scan in (main, feature)], [3, 2])
        for scan in (main, feature):
            self.assertEqual(self.summary(scan), expected[scan["id"]])
            self.assertEqual(self.summary(self.ok("GET", f"/scans/{scan['id']}")), expected[scan["id"]])
        dashboard = self.ok("GET", f"/projects/{self.key}/dashboard")
        for view in (self.ok("GET", f"/projects/{self.key}"), dashboard):
            self.assertEqual((view["latest_scan"]["id"], view["posture_scan"]["id"]), (feature["id"], main["id"]))
            self.assertEqual((self.summary(view["latest_scan"]), self.summary(view["posture_scan"])),
                             (expected[feature["id"]], expected[main["id"]]))
        # Dashboard counts and the trend follow the posture scan.
        counts, categories = expected[main["id"]][:2]
        self.assertEqual((dashboard["counts"], dashboard["categories"], dashboard["trend"][-1]["counts"]),
                         (counts, categories, counts))
        self.assertEqual({scan["id"]: self.summary(scan) for scan in dashboard["recent_scans"]}, expected)
        compared = self.ok("GET", f"/scans/{feature['id']}/compare?base={main['id']}")
        self.assertEqual((self.summary(compared["base"]), self.summary(compared["head"])),
                         (expected[main["id"]], expected[feature["id"]]))

    def test_exception_put_rejects_unidentified_credentials(self):
        # The keyed fixture in another project does not let the exception apply here.
        self.upload(self.unique_project("demo"))
        report, secret = self.keyless()
        path, body = f"/projects/{self.key}/exceptions/{secret}", {"status": "accepted", "reason": "Rotated"}
        self.ok("PUT", path, json=body)
        self.upload(self.key, report=report)
        # Every finding of the project with the fingerprint lacks an identity.
        # The stored exception can no longer be changed, but stays listed, exported and deletable.
        response = self.call("PUT", path, json=dict(body, expires="2999-01-01"))
        self.assertEqual(response.status_code, 422, response.text)
        self.assertEqual(response.json()["detail"],
                         "exceptions do not apply to credential findings without a credential identity")
        listed = self.ok("GET", f"/projects/{self.key}/exceptions")["items"]
        self.assertEqual([(e["fingerprint"], e["expires"]) for e in listed], [(secret, None)])
        exported = self.ok("GET", f"/projects/{self.key}/exceptions/export")["exceptions"]
        self.assertEqual([e["fingerprint"] for e in exported], [secret])
        self.assertEqual(self.call("DELETE", path).status_code, 204)
        self.assertEqual(self.call("PUT", path, json=body).status_code, 422)
        self.assertEqual(self.ok("GET", f"/projects/{self.key}/exceptions")["total"], 0)
        # One keyed occurrence in any scan of the project, here on another branch, lets the exception apply.
        keyed = fixture()
        keyed["branch"] = "feature"
        self.upload(self.key, report=keyed)
        self.assertEqual(self.ok("PUT", path, json=body)["fingerprint"], secret)

    def test_history_review_is_the_project_exception_on_tracking_entries(self):
        # Normal scans derive keyed and keyless fingerprints differently; reusing an uploaded fingerprint stores both
        # identities under one, keyed on `main` and keyless on `feature`.
        keyed = self.upload(self.key)["id"]
        report, secret = self.keyless(branch="feature")
        keyless = self.upload(self.key, report=report)["id"]
        self.ok("PUT", f"/projects/{self.key}/remediation-policy", json={"windows": {"critical": 30}})
        self.ok("PUT", f"/projects/{self.key}/exceptions/{secret}", json={"status": "accepted", "reason": "Rotated"})
        history = self.ok("GET", f"/projects/{self.key}/findings/{secret}")
        review = history["review"]
        self.assertEqual((review["status"], review["reason"]), ("accepted", "Rotated"))
        # Both entries show the project exception, but only the stable one is suppressed and counts as reviewed.
        self.assertEqual(sorted((e["stream"]["branch"], e["identity"], e["review"]) for e in history["streams"]),
                         [("feature", "tracking", review), ("main", "stable", review)])
        items = [self.ok("GET", f"/scans/{scan}/findings?category=secrets")["items"] for scan in (keyed, keyless)]
        self.assertEqual([[(i["fingerprint"], i["status"], i["exception"] is not None) for i in rows] for rows in items],
                         [[(secret, "suppressed", True)], [(secret, "open", False)]])
        deadlines = {row["stream"]["branch"]: row["remediation"]["state"]
                     for row in self.ok("GET", f"/projects/{self.key}/remediation")["items"] if row["fingerprint"] == secret}
        self.assertEqual(deadlines, {"main": "reviewed", "feature": "insufficient_history"})


@unittest.skipUnless(os.environ.get("CRAB_TEST_POSTGRES"), "requires a disposable PostgreSQL database")
class PostgresUnidentifiedCredentialTests(UnidentifiedCredentialTests):
    settings_overrides = {"database_url": os.environ.get("CRAB_TEST_POSTGRES")}


@unittest.skipUnless(os.environ.get("CRAB_TEST_POSTGRES"), "requires a disposable PostgreSQL database")
class ConcurrentCompletionTests(ServerCase):
    settings_overrides = {"database_url": os.environ.get("CRAB_TEST_POSTGRES")}

    def test_simultaneous_retries_store_one_scan(self):
        import asyncio
        import httpx
        self.project()
        token = self.token(["worker"])
        self.ok("POST", "/projects/demo/jobs", status=201, json={
            "source": {"type": "path", "path": str(self.repos / "demo")}})
        job = self.ok("POST", "/workers/claim", token, json={"worker": "pg-worker"})["job"]
        async def complete_twice():
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=self.app), base_url="http://test") as client:
                payload = {"worker": "pg-worker", "attempt": job["attempts"], "report": fixture()}
                return await asyncio.gather(*(client.post(f"/api/v1/jobs/{job['id']}/complete", json=payload,
                                               headers={"Authorization": f"Bearer {token}"}) for _ in range(2)))
        first, second = asyncio.run(complete_twice())
        self.assertEqual((first.status_code, second.status_code), (200, 200), (first.text, second.text))
        self.assertEqual(first.json(), second.json())
        self.assertEqual(self.ok("GET", "/projects/demo/scans")["total"], 1)


class TokenLifecycleTests(ServerCase):
    """F11: API tokens follow their creator's current rights."""

    def setUp(self):
        super().setUp()
        self.project()
        self.lead_id, self.lead = self.user("lead")
        self.member("demo", self.lead_id, "maintainer")
        self.secret = self.token(["read"], "demo", self.lead)

    def reads(self, secret=None):
        return self.call("GET", "/projects/demo", secret or self.secret).status_code

    def test_downgrade_and_removal_invalidate_project_tokens(self):
        self.assertEqual(self.reads(), 200)
        self.member("demo", self.lead_id, "viewer")
        self.assertEqual(self.reads(), 401)
        self.member("demo", self.lead_id, "maintainer")
        self.assertEqual(self.reads(), 200)
        self.assertEqual(self.call("DELETE", f"/projects/demo/members/{self.lead_id}").status_code, 204)
        self.assertEqual(self.reads(), 401)

    def test_deactivation_and_deletion_invalidate_tokens(self):
        self.ok("PATCH", f"/users/{self.lead_id}", json={"active": False})
        self.assertEqual(self.reads(), 401)
        self.ok("PATCH", f"/users/{self.lead_id}", json={"active": True})
        self.assertEqual(self.reads(), 200)
        self.assertEqual(self.call("DELETE", f"/users/{self.lead_id}").status_code, 204)
        self.assertEqual(self.reads(), 401)
        with self.app.state.sessions() as db:
            self.assertEqual(db.scalars(select(ApiToken)).all(), [])

    def test_global_tokens_need_an_admin_creator(self):
        admin_id, admin = self.user("second-admin", "admin")
        worker = self.token(["worker"], token=admin)
        claim = self.call("POST", "/workers/claim", worker, json={"worker": "w"})
        self.assertEqual(claim.status_code, 204)
        self.ok("PATCH", f"/users/{admin_id}", json={"role": "member"})
        self.assertEqual(self.call("POST", "/workers/claim", worker, json={"worker": "w"}).status_code, 401)


class HardeningTests(ServerCase):
    def test_api_docs_are_disabled_by_default(self):
        self.assertEqual(self.client.get("/api/docs").status_code, 404)
        self.assertEqual(self.client.get("/api/openapi.json").status_code, 404)
        self.assertFalse(Settings.from_env(data_dir=self.base, environ={}).api_docs)
        self.assertTrue(Settings.from_env(data_dir=self.base, environ={"CRAB_API_DOCS": "1"}).api_docs)

    def test_huge_page_numbers_are_rejected(self):
        self.assertEqual(self.call("GET", "/projects?page=100000").status_code, 200)
        for page in ("100001", "9" * 40):
            with self.subTest(page=page):
                self.assertEqual(self.call("GET", f"/projects?page={page}").status_code, 422)

    def test_per_project_caps(self):
        project = self.project()
        source = {"type": "path", "path": str(self.repos / "demo")}
        with self.app.state.sessions() as db:
            for _ in range(service.MAX_QUEUED_JOBS):
                db.add(service.new_job(project["id"], source, {}, self.settings))
            for _ in range(service.MAX_SCHEDULES):
                db.add(Schedule(project_id=project["id"], cron="0 3 * * *", source=source, options={},
                                enabled=False, admin_source=True))
            db.commit()
        job = self.call("POST", "/projects/demo/jobs", json={"source": source})
        self.assertEqual(job.status_code, 422)
        self.assertIn("queued jobs", job.json()["detail"])
        schedule = self.call("POST", "/projects/demo/schedules", json={"cron": "0 3 * * *", "source": source})
        self.assertEqual(schedule.status_code, 422)
        self.assertIn("schedules", schedule.json()["detail"])
        # A due run that finds the queue full creates no job; the schedule counts it (#112).
        for _ in range(2):
            with self.app.state.sessions() as db:
                db.execute(update(Schedule).where(Schedule.id == 1).values(
                    enabled=True, next_run_at=utcnow() - timedelta(minutes=1)))
                db.commit()
                self.assertEqual(service.enqueue_due(db, self.settings), [])
        with self.app.state.sessions() as db:
            self.assertEqual(len(db.scalars(select(Job.id)).all()), service.MAX_QUEUED_JOBS)
        listed = next(item for item in self.ok("GET", "/projects/demo/schedules?page_size=100")["items"]
                      if item["id"] == 1)
        self.assertEqual((listed["skipped_runs"], listed["last_job_id"]), (2, None))
        self.assertIsNotNone(listed["last_skipped_at"])


class ApiDocsEnabledTests(ServerCase):
    settings_overrides = {"api_docs": True}

    def test_docs_can_be_enabled(self):
        self.assertEqual(self.client.get("/api/openapi.json").status_code, 200)
        self.assertEqual(self.client.get("/api/docs").status_code, 200)


class CliTests(unittest.TestCase):
    def run_cli(self, *args, stdin=None, env=None):
        return subprocess.run([sys.executable, "-m", "crab_risk_scan", *args], cwd=ROOT, input=stdin,
                              capture_output=True, text=True, timeout=120, env=env)

    @staticmethod
    def admin_env():
        """The environment of admin commands on a temporary data directory, which an inherited CRAB_DATABASE_URL
        would override."""
        env = dict(os.environ, CRAB_ADMIN_PASSWORD=ADMIN_PASSWORD)
        env.pop("CRAB_DATABASE_URL", None)
        return env

    def test_cli_import_loads_only_the_standard_library(self):
        code = ("import sys, crab_risk_scan.__main__ as m; m.build_parser(); "
                "print(sorted(n for n in ('fastapi', 'sqlalchemy', 'uvicorn', 'jsonschema') if n in sys.modules))")
        result = subprocess.run([sys.executable, "-c", code], cwd=ROOT, capture_output=True, text=True, timeout=60)
        self.assertEqual(result.stdout.strip(), "[]", result.stderr)

    def test_admin_commands(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as temp:
            env = self.admin_env()
            common = ("--data-dir", temp)
            created = self.run_cli("admin", "create-user", "frank", "--role", "admin", "--password-stdin", *common,
                                   stdin=PASSWORD + "\n", env=env)
            self.assertEqual(created.returncode, 0, created.stderr)
            duplicate = self.run_cli("admin", "create-user", "frank", "--password-stdin", *common,
                                     stdin=PASSWORD + "\n", env=env)
            self.assertEqual(duplicate.returncode, 2)
            changed = self.run_cli("admin", "set-password", "frank", "--password-stdin", *common,
                                   stdin="another-password-1\n", env=env)
            self.assertEqual(changed.returncode, 0, changed.stderr)
            token_file = Path(temp) / "worker.token"
            command = ("admin", "create-token", "ci-worker", "--scope", "worker", "--output-file", str(token_file))
            token = self.run_cli(*command, *common, env=env)
            self.assertEqual(token.returncode, 0, token.stderr)
            secret = token_file.read_text(encoding="ascii").strip()
            self.assertEqual(token.stdout, "")
            self.assertNotIn(secret, token.stderr)
            if os.name == "posix":
                self.assertEqual(token_file.stat().st_mode & 0o077, 0)
            self.assertEqual(self.run_cli(*command, *common, env=env).returncode, 2)
            self.assertEqual(token_file.read_text(encoding="ascii").strip(), secret)
            self.assertTrue(secret.startswith("crab_"))
            listed = self.run_cli("admin", "list-tokens", *common, env=env)
            self.assertEqual(listed.stdout.count("ci-worker"), 1)
            self.assertIn(secret[:12], listed.stdout)
            self.assertNotIn(secret, listed.stdout)
            settings = Settings.from_env(data_dir=temp, environ={})
            app = create_app(settings)
            try:
                with TestClient(app) as client:
                    login = client.post("/api/v1/auth/login",
                                        json={"username": "frank", "password": "another-password-1"})
                    self.assertEqual(login.status_code, 200)
                    claim = client.post("/api/v1/workers/claim", json={"worker": "w"},
                                        headers={"Authorization": f"Bearer {secret}"})
                    self.assertEqual(claim.status_code, 204)
            finally:
                app.state.engine.dispose()

    def test_admin_unlock_and_set_password_clear_the_lockout(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as temp:
            env = self.admin_env()
            settings = Settings.from_env(data_dir=temp, environ={"CRAB_ADMIN_PASSWORD": ADMIN_PASSWORD})
            app = create_app(settings)
            try:
                elsewhere = service.pair_key("other", "198.51.100.1")
                with app.state.sessions() as db:
                    db.add(LoginFailure(kind="user", key="admin", failures=5, first_failure_at=utcnow(),
                                        locked_until=utcnow() + timedelta(minutes=15)))
                    db.add(LoginFailure(kind="client", key="admin", failures=5, first_failure_at=utcnow()))
                    for address in ("198.51.100.1", "2001:db8::/64"):
                        db.add(LoginFailure(kind="pair", key=service.pair_key("admin", address), failures=5,
                                            first_failure_at=utcnow(), locked_until=utcnow() + timedelta(minutes=15)))
                    db.add(LoginFailure(kind="pair", key=elsewhere, failures=5, first_failure_at=utcnow()))
                    db.commit()
                unlocked = self.run_cli("admin", "unlock", "Admin", "--data-dir", temp, env=env)
                self.assertEqual(unlocked.returncode, 0, unlocked.stderr)
                self.assertIn("cleared for admin", unlocked.stdout)
                with app.state.sessions() as db:
                    self.assertEqual(sorted((row.kind, row.key) for row in db.scalars(select(LoginFailure))),
                                     [("client", "admin"), ("pair", elsewhere)])
                again = self.run_cli("admin", "unlock", "admin", "--data-dir", temp, env=env)
                self.assertIn("no recorded", again.stdout)
                with app.state.sessions() as db:
                    db.add(LoginFailure(kind="pair", key=service.pair_key("admin", "198.51.100.1"), failures=5,
                                        first_failure_at=utcnow(), locked_until=utcnow() + timedelta(minutes=15)))
                    db.commit()
                changed = self.run_cli("admin", "set-password", "admin", "--password-stdin", "--data-dir", temp,
                                       stdin="another-password-1\n", env=env)
                self.assertEqual(changed.returncode, 0, changed.stderr)
                with app.state.sessions() as db:
                    self.assertEqual(sorted((row.kind, row.key) for row in db.scalars(select(LoginFailure))),
                                     [("client", "admin"), ("pair", elsewhere)])
            finally:
                app.state.engine.dispose()

    def test_serve_passes_forwarded_allow_ips_to_uvicorn(self):
        from crab_risk_scan.__main__ import build_parser
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as temp:
            args = build_parser().parse_args(["serve", "--data-dir", temp, "--no-scheduler",
                                              "--forwarded-allow-ips", "10.0.0.5,10.0.0.6"])
            with mock.patch.dict(os.environ, {"CRAB_ADMIN_PASSWORD": ADMIN_PASSWORD}), \
                    mock.patch("uvicorn.run") as run:
                self.assertEqual(cli.run_serve(args), 0)
            run.call_args.args[0].state.engine.dispose()
            self.assertEqual(run.call_args.kwargs["forwarded_allow_ips"], "10.0.0.5,10.0.0.6")
            default = build_parser().parse_args(["serve"])
            self.assertIsNone(default.forwarded_allow_ips)



class TokenFileTests(ServerCase):
    """A token is delivered only to a checked, new file and is never saved without it."""

    def token_names(self):
        from crab_risk_scan.server import admin

        return [row["name"] for row in admin.list_tokens(self.settings)]

    def test_token_file_is_not_written_through_a_link_or_left_after_a_failure(self):
        from crab_risk_scan.server import admin

        outside, work = self.base / "outside", self.base / "work"
        outside.mkdir()
        work.mkdir()
        try:
            os.symlink(outside, work / "secrets", target_is_directory=True)
        except OSError:
            if os.name != "nt":
                self.skipTest("cannot create symbolic links here")
            import _winapi

            _winapi.CreateJunction(str(outside), str(work / "secrets"))
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(work)
        with self.assertRaisesRegex(admin.AdminError, "link"):
            admin.create_token(self.settings, "linked", ["worker"], output_file=Path("secrets") / "token")
        self.assertEqual(list(outside.iterdir()), [])

        target = self.base / "token"
        original = os.fdopen

        class Failing:
            def __init__(self, stream):
                self.stream = stream

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                self.stream.close()
                return False

            def write(self, data):
                raise OSError(28, "No space left on device")

        with mock.patch.object(os, "fdopen", lambda fd, *a, **k: Failing(original(fd, *a, **k))), \
                self.assertRaisesRegex(admin.AdminError, "No space left"):
            admin.create_token(self.settings, "unwritten", ["worker"], output_file=target)
        self.assertFalse(target.exists())
        with mock.patch("sqlalchemy.orm.Session.commit", side_effect=RuntimeError("database unavailable")), \
                self.assertRaises(RuntimeError):
            admin.create_token(self.settings, "uncommitted", ["worker"], output_file=target)
        self.assertFalse(target.exists())
        self.assertEqual([name for name in self.token_names() if name in {"linked", "unwritten", "uncommitted"}], [])


class SqliteStorageTests(unittest.TestCase):
    """The SQLite data directory and database files are private and are not reached through planted links."""

    def setUp(self):
        temp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(temp.cleanup)
        # The real path, so that a symbolic link in the temporary directory's own ancestors does not count.
        self.base = Path(os.path.realpath(temp.name))
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(self.base)

    def open_database(self, url):
        from crab_risk_scan.server.db import initialize, make_engine

        engine = make_engine(url)
        self.addCleanup(engine.dispose)
        initialize(engine)
        return engine

    def outside(self):
        """A directory beside the working directory: the test that plants a link must not write into it."""
        outside = self.base.parent / f"{self.base.name}-outside"
        outside.mkdir()
        self.addCleanup(shutil.rmtree, outside, ignore_errors=True)
        return outside

    def link(self, target, link):
        try:
            os.symlink(target, link, target_is_directory=True)
        except OSError:
            self.skipTest("cannot create symbolic links here")

    @unittest.skipIf(os.name == "nt", "POSIX permissions")
    def test_new_data_directory_and_database_files_are_private(self):
        previous = os.umask(0o022)
        self.addCleanup(os.umask, previous)
        (self.base / "d").mkdir(mode=0o755)
        os.chmod(self.base / "d", 0o755)
        engine = self.open_database("sqlite:///d/sub/crab.db")
        with engine.begin() as connection:
            connection.exec_driver_sql("SELECT COUNT(*) FROM users")
        modes = {name: os.stat(self.base / name).st_mode & 0o777
                 for name in ("d", "d/sub", "d/sub/crab.db", "d/sub/crab.db-wal", "d/sub/crab.db-shm")}
        self.assertEqual(modes, {"d": 0o755, "d/sub": 0o700, "d/sub/crab.db": 0o600,
                                 "d/sub/crab.db-wal": 0o600, "d/sub/crab.db-shm": 0o600})

    @unittest.skipIf(os.name == "nt", "POSIX permissions")
    def test_existing_database_keeps_its_permissions(self):
        database = self.base / "crab.db"
        database.touch()
        os.chmod(database, 0o640)
        with self.assertLogs("crab_risk_scan.server", "WARNING") as logs:
            self.open_database(f"sqlite:///{database.as_posix()}")
        self.assertEqual(os.stat(database).st_mode & 0o777, 0o640)
        self.assertIn("accessible to other accounts: crab.db", logs.output[0])
        self.assertIn("chmod 600", logs.output[0])

    @unittest.skipIf(os.name == "nt", "POSIX permissions")
    def test_private_database_starts_without_a_warning(self):
        database = self.base / "crab.db"
        database.touch()
        os.chmod(database, 0o600)
        with self.assertNoLogs("crab_risk_scan.server", "WARNING"):
            self.open_database(f"sqlite:///{database.as_posix()}")

    @unittest.skipUnless(hasattr(os, "O_PATH"), "parents need read permission without O_PATH")
    def test_parents_need_only_search_permission(self):
        # Meaningful only for a non-root account: root bypasses directory permissions.
        locked = self.base / "locked"
        (locked / "open").mkdir(parents=True)
        os.chmod(locked, 0o300)
        self.addCleanup(os.chmod, locked, 0o700)
        self.open_database("sqlite:///locked/open/data/crab.db")
        self.assertTrue((locked / "open" / "data" / "crab.db").exists())

    def test_links_and_non_files_are_refused(self):
        outside = self.outside()
        self.link(outside, self.base / "data")
        (self.base / "real").mkdir()
        (self.base / "real" / "crab.db").mkdir()
        for url in ("sqlite:///data/crab.db", "sqlite:///data/sub/crab.db", "sqlite:///real/crab.db"):
            with self.subTest(url=url), self.assertRaisesRegex(RuntimeError, "cannot prepare the SQLite database"):
                self.open_database(url)
        with self.assertRaisesRegex(RuntimeError, "inside the working directory"):
            self.open_database("sqlite:///data/crab.db")
        if os.name != "nt":
            os.symlink(outside / "crab.db", self.base / "real" / "linked.db")
            with self.assertRaisesRegex(RuntimeError, "not a regular file"):
                self.open_database("sqlite:///real/linked.db")
            for suffix in ("-wal", "-shm", "-journal"):
                with self.subTest(suffix=suffix):
                    os.symlink(outside / "victim", self.base / "real" / f"companion.db{suffix}")
                    with self.assertRaisesRegex(RuntimeError, f"companion.db{suffix}: exists and is not a regular"):
                        self.open_database("sqlite:///real/companion.db")
                    os.unlink(self.base / "real" / f"companion.db{suffix}")
        self.assertEqual(list(outside.iterdir()), [])

    def test_companions_without_their_database_are_refused(self):
        (self.base / "data").mkdir()
        (self.base / "data" / "crab.db-wal").write_bytes(b"stale")
        with self.assertRaisesRegex(RuntimeError, "crab.db-wal exist without crab.db; remove them"):
            self.open_database("sqlite:///data/crab.db")
        self.assertFalse((self.base / "data" / "crab.db").exists())
        (self.base / "data" / "crab.db-wal").unlink()
        self.open_database("sqlite:///data/crab.db")

    def test_uri_databases_are_left_to_sqlite(self):
        from crab_risk_scan.server import db

        for value, expected in ((None, False), ("0", False), ("false", False), ("t", True), ("Y", True),
                                ("1", True), (("0", "1"), True), ("maybe", True)):
            with self.subTest(value=value):
                self.assertIs(db._uri_mode(value), expected)
        target = self.base / "uri" / "crab.db"
        target.parent.mkdir()
        self.open_database(f"sqlite:///file:{target.as_posix()}?uri=t")
        self.assertTrue(target.exists())
        self.assertEqual(sorted(path.name for path in self.base.iterdir()), ["uri"])

    def test_database_locations(self):
        from crab_risk_scan.reports.files import UnsafeOutputError
        from crab_risk_scan.server.db import _sqlite_location

        cases = [("//srv/crab/crab.db", False, ("/srv/crab/crab.db", True)),
                 ("data/crab.db", False, ("data/crab.db", True)),
                 ("C:/crab/crab.db", True, ("C:\\crab\\crab.db", True)),
                 ("\\\\?\\C:\\crab\\crab.db", True, ("C:\\crab\\crab.db", True)),
                 ("\\\\?\\UNC\\nas\\share\\crab.db", True, ("\\\\nas\\share\\crab.db", False)),
                 ("//nas/share/crab.db", True, ("\\\\nas\\share\\crab.db", False))]
        for database, windows, expected in cases:
            with self.subTest(database=database):
                self.assertEqual(_sqlite_location(database, windows), expected)
        for database in ("\\\\.\\pipe\\crab.db", "\\\\?\\Volume{0}\\crab.db"):
            with self.subTest(database=database), self.assertRaisesRegex(UnsafeOutputError, "device path"):
                _sqlite_location(database, True)

    def test_network_data_directory_is_created_without_link_checks(self):
        from crab_risk_scan.server import db

        target = self.base / "share" / "crab" / "crab.db"
        with mock.patch.object(db, "_sqlite_location", return_value=(str(target), False)), \
                mock.patch.object(db, "checked_parent", side_effect=AssertionError("link checks ran")):
            self.open_database(f"sqlite:///{target.as_posix()}")
        self.assertTrue(target.exists())
        if os.name != "nt":
            self.assertEqual(os.stat(target.parent).st_mode & 0o777, 0o700)
        (self.base / "other").mkdir()
        (self.base / "other" / "crab.db").mkdir()
        other = self.base / "other" / "crab.db"
        with mock.patch.object(db, "_sqlite_location", return_value=(str(other), False)), \
                self.assertRaisesRegex(RuntimeError, "not a regular file"):
            self.open_database(f"sqlite:///{other.as_posix()}")

    def test_admin_reports_an_unsafe_database_path(self):
        from crab_risk_scan.server import admin

        outside = self.outside()
        self.link(outside, self.base / "data")
        settings = Settings(database_url="sqlite:///data/x/crab.db", data_dir=Path("data/x"))
        with self.assertRaisesRegex(admin.AdminError, "link"):
            admin.list_tokens(settings)
        self.assertEqual(list(outside.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
