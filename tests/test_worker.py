import argparse
import contextlib
import io
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.request
from email.message import Message
from pathlib import Path
from types import SimpleNamespace
from unittest import mock
from urllib.response import addinfourl

from crab_risk_scan import worker as worker_module
from crab_risk_scan.worker import Client, Heartbeat, JobError, Worker
from test_engines import gone_within, kill_quietly

ROOT = Path(__file__).resolve().parents[1]
ADMIN_PASSWORD = "admin-password-1"

try:
    import uvicorn

    from crab_risk_scan.server.app import create_app
    from crab_risk_scan.server.config import Settings
    SERVER = True
except ImportError:  # the server extra is optional
    SERVER = False


class WorkerUnitTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.root = Path(os.path.realpath(self.temp.name)) / "repos"
        (self.root / "demo").mkdir(parents=True)
        self.worker = Worker(Client("http://127.0.0.1:9", "crab_x"), "unit", scan_roots=[self.root],
                             stream=io.StringIO())

    def tearDown(self):
        self.temp.cleanup()

    def test_path_sources_are_confined(self):
        self.assertEqual(self.worker.resolve_path(str(self.root / "demo")), self.root / "demo")
        for path in (str(self.root / "demo" / ".." / ".."), "relative", str(self.root / "missing")):
            with self.subTest(path=path), self.assertRaises(JobError):
                self.worker.resolve_path(path)
        closed = Worker(Client("http://127.0.0.1:9", "crab_x"), "unit", stream=io.StringIO())
        with self.assertRaisesRegex(JobError, "disabled"):
            closed.resolve_path(str(self.root / "demo"))

    def test_git_requires_opt_in_and_safe_inputs(self):
        beat = Heartbeat(None, 1, "unit", 30, io.StringIO())
        with self.assertRaisesRegex(JobError, "--allow-git"):
            self.worker.checkout("https://example.com/r.git", None, self.root / "c", beat)
        git = Worker(Client("http://127.0.0.1:9", "crab_x"), "unit", allow_git=True, stream=io.StringIO())
        for url, ref in (("file:///etc", None), ("https://u:p@example.com/r.git", None),
                         ("https://example.com/r.git", "--upload-pack=x"), ("https://example.com/r.git", "a/../b")):
            with self.subTest(url=url, ref=ref), self.assertRaises(JobError):
                git.checkout(url, ref, self.root / "c", beat)

    def test_execute_rechecks_the_project_root_before_scanning(self):
        project = self.root / "demo"
        other = self.root / "sibling"
        other.mkdir()
        work = Path(self.temp.name)
        def execute(source):
            return self.worker.execute({"source": source}, work, None)

        with mock.patch.object(self.worker, "run_scan") as scan:
            for source in (
                {"type": "project_path", "path": str(other), "root": str(project)},
                {"type": "project_path", "path": str(project), "root": None},
                {"type": "path", "path": str(project)},  # legacy lease lacks scope
            ):
                with self.subTest(source=source), self.assertRaises(JobError):
                    execute(source)
            # Model a mount or symlink change on the worker after claim, including a
            # retargeted project root. Global containment alone still succeeds.
            original = os.path.realpath
            with mock.patch("os.path.realpath", side_effect=lambda p: str(other) if Path(p) == project else original(p)):
                with self.assertRaisesRegex(JobError, "scan_path"):
                    execute({"type": "project_path", "path": str(project), "root": str(project)})
            scan.assert_not_called()
            scan.side_effect = JobError("reached scanner")
            with self.assertRaisesRegex(JobError, "reached scanner"):
                execute({"type": "project_path", "path": str(project), "root": str(project)})
            self.assertIn(str(project), scan.call_args.args[0])

    def test_authenticated_worker_request_stops_at_redirect(self):
        headers = Message()
        headers["Location"] = "http://second.invalid/redirected"
        response = addinfourl(io.BytesIO(b""), headers, "http://first.invalid/", 302)
        response.msg = "Found"
        client = Client("http://first.invalid", "synthetic-worker-token")
        with mock.patch.object(urllib.request.HTTPHandler, "http_open", side_effect=[response]) as transport:
            with self.assertRaises(worker_module.ServerError) as caught:
                client.request("POST", "/workers/claim", {"worker": "test"})
        self.assertEqual(caught.exception.status, 302)
        transport.assert_called_once()
        self.assertEqual(transport.call_args.args[0].get_header("Authorization"), "Bearer synthetic-worker-token")

    def test_scan_command(self):
        output = Path(self.temp.name) / "out"
        command = self.worker.command(self.root / "demo", output, {"engines": "none", "sbom": True, "fail_on": "high"},
                                      revision="a" * 40, branch="main", repository="https://example.com/r")
        self.assertEqual(command[:5], [sys.executable, "-m", "crab_risk_scan", "scan", str(self.root / "demo")])
        self.assertEqual(command[5:], ["--output", str(output / "report.json"), "--sbom", "--output",
                                       str(output / "sbom.cdx.json"), "--engines", "none", "--fail-on", "high",
                                       "--revision", "a" * 40, "--branch", "main", "--repository",
                                       "https://example.com/r"])
        with self.assertRaises(JobError):
            self.worker.command(self.root, output, {"engines": "auto --policy x"})
        with self.assertRaises(JobError):
            self.worker.command(self.root, output, {"fail_on": "severe"})

    def test_command_checks_engine_names(self):
        output = Path(self.temp.name) / "out"
        with self.assertRaisesRegex(JobError, "invalid engines option$"):
            self.worker.command(self.root, output, {"engines": "auto --policy x"})
        with self.assertRaisesRegex(JobError, "unknown engine"):
            self.worker.command(self.root, output, {"engines": "nosuch"})
        with self.assertRaisesRegex(JobError, "cannot be combined"):
            self.worker.command(self.root, output, {"engines": "auto,trivy"})
        with self.assertRaises(JobError) as raised:
            self.worker.command(self.root, output, {"engines": "trivy-image"})
        self.assertIn("jobs do not accept", str(raised.exception))
        self.assertNotIn("--image", str(raised.exception))
        command = self.worker.command(self.root, output, {"engines": "trivy,osv"})
        self.assertEqual(command[command.index("--engines") + 1], "trivy,osv-scanner")

    def test_scan_child_keeps_its_temporary_files_in_the_job_directory(self):
        workdir = Path(self.temp.name) / "job"
        workdir.mkdir()
        script = "import sys, tempfile; open('temp.txt', 'w').write(tempfile.gettempdir())"
        code, _ = self.worker.run_scan([sys.executable, "-c", script], workdir,
                                       SimpleNamespace(cancelled=threading.Event()))
        self.assertEqual(code, 0)
        self.assertEqual(Path((workdir / "temp.txt").read_text()).resolve(), (workdir / "tmp").resolve())

    @unittest.skipIf(os.name == "nt", "POSIX signals")
    def test_cancelled_scan_removes_its_run_workspace(self):
        self.assertEqual(self.stop_scan(handle_sigterm=True), [])

    @unittest.skipIf(os.name == "nt", "POSIX signals")
    def test_timed_out_scan_removes_its_run_workspace(self):
        self.worker.timeout = 1
        self.assertEqual(self.stop_scan(handle_sigterm=True, cancel=False), [])

    def test_scan_that_ignores_sigterm_is_killed_and_leaves_files_only_in_the_job_directory(self):
        # On Windows the worker kills the tree at once; the same leftovers remain in the job directory.
        with mock.patch.object(worker_module, "STOP_GRACE", 1):
            leftovers = self.stop_scan(handle_sigterm=False)
        self.assertEqual([path.name[:9] for path in leftovers], ["crab-run-"])

    def stop_scan(self, *, handle_sigterm, cancel=True):
        """Stop a stand-in scan that holds a crab-run-* directory; return what it left in its temp."""
        workdir = Path(self.temp.name) / "job"
        workdir.mkdir()
        guard = "engines.stop_on_signals()" if handle_sigterm else "contextlib.nullcontext()"
        script = ("import contextlib, signal, tempfile, time\n"
                  "from crab_risk_scan import engines\n"
                  "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
                  f"with {guard}, engines.temporary_directory('crab-run-') as run:\n"
                  "    open(run + '/report.json', 'w').write('{}')\n"
                  "    open('started', 'w').close()\n"
                  "    time.sleep(60)\n")
        heartbeat = SimpleNamespace(cancelled=threading.Event())

        def stop():
            deadline = time.monotonic() + 30
            while not (workdir / "started").exists() and time.monotonic() < deadline:
                time.sleep(0.05)
            heartbeat.cancelled.set()
        if cancel:
            threading.Thread(target=stop, daemon=True).start()
        started = time.monotonic()
        with self.assertRaisesRegex(JobError, "cancelled" if cancel else "timed out"):
            self.worker.run_scan([sys.executable, "-c", script], workdir, heartbeat)
        self.assertLess(time.monotonic() - started, 30)
        self.assertTrue((workdir / "started").exists())
        return sorted((workdir / "tmp").iterdir())

    @unittest.skipIf(os.name == "nt", "POSIX signals")
    def test_interrupting_the_grace_period_kills_the_scan(self):
        import _thread
        child = subprocess.Popen([sys.executable, "-c", "import signal, time; signal.signal(signal.SIGTERM, "
                                  "signal.SIG_IGN); print(flush=True); time.sleep(60)"], stdout=subprocess.PIPE)
        self.addCleanup(child.stdout.close)
        child.stdout.readline()  # the child ignores SIGTERM from here on

        def interrupt():
            time.sleep(0.5)
            if child.poll() is None:
                _thread.interrupt_main()
        threading.Thread(target=interrupt, daemon=True).start()
        with mock.patch.object(worker_module, "STOP_GRACE", 30), self.assertRaises(KeyboardInterrupt):
            worker_module.stop_scan(child)
        self.assertIsNotNone(child.poll())

    def test_workspace_left_behind_is_logged_without_failing_the_worker(self):
        heartbeat = SimpleNamespace(start=lambda: None, stop=lambda: None, cancelled=threading.Event(), lost=False,
                                    claim_identity={})
        kept = []

        def keep(folder):
            kept.append(folder.name)
        self.addCleanup(lambda: [shutil.rmtree(path, ignore_errors=True) for path in kept])
        with mock.patch.object(worker_module, "Heartbeat", return_value=heartbeat), \
                mock.patch.object(worker_module.tempfile.TemporaryDirectory, "cleanup", keep), \
                mock.patch.object(self.worker, "execute", side_effect=JobError("synthetic failure")), \
                mock.patch.object(self.worker, "send", return_value=(200, {})):
            self.assertEqual(self.worker.process({"job": {"id": "job-1", "project": "demo"}}), "failed")
        self.assertEqual(len(kept), 1)
        self.assertIn(f"could not remove the workspace of job job-1: {kept[0]}", self.worker.stream.getvalue())

    def test_heartbeat_interval_is_capped_by_the_cancel_poll(self):
        for lease, interval in ((300, 10.0), (12, 4.0), (1, 1.0)):
            with self.subTest(lease=lease):
                self.assertEqual(worker_module.heartbeat_interval(lease), interval)
                self.assertEqual(Heartbeat(None, "job-1", "unit", lease, io.StringIO()).interval, interval)
        with mock.patch.object(worker_module, "CANCEL_POLL", 2.0):
            self.assertEqual(worker_module.heartbeat_interval(300), 2.0)

    def test_heartbeat_keeps_the_cap_after_the_server_extends_the_lease(self):
        class RecordingEvent(threading.Event):
            """Records each wait instead of sleeping for it."""

            def __init__(self):
                super().__init__()
                self.waits = []

            def wait(self, timeout=None):
                self.waits.append(timeout)
                return super().wait(0)

        client = SimpleNamespace(request=mock.Mock(side_effect=[(200, {"lease_seconds": 300, "cancelled": False}),
                                                                (200, {"cancelled": True})]))
        beat = Heartbeat(client, "job-1", "unit", 12, io.StringIO())
        beat._halt = RecordingEvent()
        beat.start()
        beat.join(10)
        self.assertFalse(beat.is_alive())
        # The first wait uses the claim's lease; after the server answers 300 s the cap still applies.
        self.assertEqual(beat._halt.waits, [4.0, 10.0])
        self.assertEqual(beat.interval, 10.0)
        self.assertTrue(beat.cancelled.is_set())
        self.assertFalse(beat.lost)
        self.assertEqual(client.request.call_count, 2)

    def test_heartbeat_check_reports_the_outcome_without_setting_state(self):
        cases = (
            ((200, {"cancelled": True}), ("cancelled", None)),
            (worker_module.ServerError(409, "job lease is no longer active"), ("lost", None)),
            (worker_module.ServerError(404, "not found"), ("lost", None)),
            (worker_module.ServerError(500, "synthetic outage"), ("error", "HTTP 500: synthetic outage")),
            (ConnectionResetError("secret detail"), ("error", "ConnectionResetError")),
            ((200, {"lease_seconds": 30}), ("ok", 30.0)),
            ((200, {}), ("ok", 30.0)),
            ((200, None), ("error", "unreadable answer (AttributeError)")),
            ((200, {"lease_seconds": "soon"}), ("error", "unreadable answer (ValueError)")),
            (json.JSONDecodeError("Expecting value", "<html>", 0), ("error", "unreadable answer (JSONDecodeError)")),
            (UnicodeDecodeError("utf-8", b"\xff", 0, 1, "invalid start byte"),
             ("error", "unreadable answer (UnicodeDecodeError)")),
        )
        for response, expected in cases:
            with self.subTest(expected=expected):
                client = SimpleNamespace(request=mock.Mock(side_effect=[response]))
                stream = io.StringIO()
                beat = Heartbeat(client, "job-1", "unit", 30, stream, attempt=2)
                self.assertEqual(beat.check(), expected)
                client.request.assert_called_once_with("POST", "/jobs/job-1/heartbeat",
                                                       {"worker": "unit", "attempt": 2})
                self.assertFalse(beat.cancelled.is_set())
                self.assertFalse(beat.lost)
                self.assertEqual(stream.getvalue(), "")

    def test_heartbeat_thread_stops_on_a_lost_lease(self):
        client = SimpleNamespace(request=mock.Mock(side_effect=[
            worker_module.ServerError(409, "job lease is not held by this worker")]))
        stream = io.StringIO()
        beat = Heartbeat(client, "job-1", "unit", 30, stream)
        beat.interval = 0.01
        beat.start()
        self.assertTrue(beat.cancelled.wait(10))
        beat.join(10)
        self.assertFalse(beat.is_alive())
        self.assertTrue(beat.lost)
        self.assertEqual(client.request.call_count, 1)
        self.assertEqual(stream.getvalue(), "")

    def test_heartbeat_thread_logs_an_error_and_keeps_polling(self):
        for error, logged in ((worker_module.ServerError(500, "synthetic outage"), "HTTP 500: synthetic outage"),
                              (ConnectionResetError("secret detail"), "ConnectionResetError")):
            with self.subTest(logged=logged):
                client = SimpleNamespace(request=mock.Mock(side_effect=[error, (200, {"cancelled": True})]))
                stream = io.StringIO()
                beat = Heartbeat(client, "job-1", "unit", 30, stream)
                beat.interval = 0.01
                beat.start()
                self.assertTrue(beat.cancelled.wait(10))
                beat.join(10)
                self.assertFalse(beat.is_alive())
                self.assertFalse(beat.lost)
                self.assertEqual(client.request.call_count, 2)
                self.assertIn(f"heartbeat for job job-1 failed: {logged}", stream.getvalue())
                self.assertNotIn("secret detail", stream.getvalue())

    def test_cancel_flagged_by_the_heartbeat_thread_stops_without_reporting(self):
        for lost, message in ((True, "job job-1 lease was lost; stopped"), (False, "job job-1 was cancelled; stopped")):
            with self.subTest(lost=lost):
                check = mock.Mock()
                heartbeat = self.fake_heartbeat(check)
                heartbeat.cancelled.set()
                heartbeat.lost = lost
                send = mock.Mock()
                result, log = self.process_with(heartbeat, send)
                self.assertEqual(result, "cancelled")
                self.assertIn(message, log)
                send.assert_not_called()
                check.assert_not_called()

    def fake_heartbeat(self, check):
        return SimpleNamespace(start=lambda: None, stop=lambda: None, cancelled=threading.Event(), lost=False,
                               claim_identity={"worker": "unit"}, check=check)

    def process_with(self, heartbeat, send, execute=None):
        """Run process() for a synthetic job with the given heartbeat, send and execute stubs."""
        self.worker.stream = io.StringIO()
        execute = execute or mock.Mock(return_value=({"synthetic": True}, None, ""))
        with mock.patch.object(worker_module, "Heartbeat", return_value=heartbeat), \
                mock.patch.object(self.worker, "execute", execute), \
                mock.patch.object(self.worker, "send", side_effect=send):
            result = self.worker.process({"job": {"id": "job-1", "project": "demo"}})
        return result, self.worker.stream.getvalue()

    def test_cancel_found_when_complete_is_refused_discards_the_result(self):
        send = mock.Mock(side_effect=worker_module.ServerError(409, "job was cancelled"))
        result, log = self.process_with(self.fake_heartbeat(mock.Mock(return_value=("cancelled", None))), send)
        self.assertEqual(result, "cancelled")
        self.assertEqual(send.call_args.args[0], "/jobs/job-1/complete")
        self.assertIn("job job-1 was cancelled; result discarded", log)
        self.assertNotIn("could not report", log)

    def test_cancel_found_when_fail_is_refused_discards_the_result(self):
        send = mock.Mock(side_effect=worker_module.ServerError(409, "job was cancelled"))
        result, log = self.process_with(self.fake_heartbeat(mock.Mock(return_value=("cancelled", None))), send,
                                        execute=mock.Mock(side_effect=JobError("synthetic failure")))
        self.assertEqual(result, "cancelled")
        self.assertEqual(send.call_args.args[0], "/jobs/job-1/fail")
        self.assertIn("job job-1 was cancelled; result discarded", log)
        self.assertNotIn("could not report", log)

    def test_lost_lease_found_when_complete_is_refused_discards_the_result(self):
        send = mock.Mock(side_effect=worker_module.ServerError(409, "job lease is no longer active"))
        result, log = self.process_with(self.fake_heartbeat(mock.Mock(return_value=("lost", None))), send)
        self.assertEqual(result, "cancelled")
        self.assertIn("job job-1 lease was lost; result discarded", log)
        self.assertNotIn("could not report", log)

    def test_refused_result_without_a_cancel_is_still_reported_as_failed(self):
        for outcome in (("ok", 30.0), ("error", "OSError")):
            with self.subTest(outcome=outcome):
                check = mock.Mock(return_value=outcome)
                send = mock.Mock(side_effect=worker_module.ServerError(409, "job lease is no longer active"))
                result, log = self.process_with(self.fake_heartbeat(check), send)
                self.assertEqual(result, "failed")
                check.assert_called_once_with()
                self.assertIn("could not report the result of job job-1: HTTP 409: job lease is no longer active",
                              log)
                self.assertNotIn("result discarded", log)

    def test_unreadable_probe_answer_does_not_stop_the_worker(self):
        # A proxy may answer the heartbeat probe with a non-JSON 200 page; the refusal is then reported.
        def request(method, path, body=None):
            if path.endswith("/heartbeat"):
                raise json.JSONDecodeError("Expecting value", "<html>", 0)
            raise worker_module.ServerError(409, "job lease is no longer active")
        self.worker.stream = io.StringIO()
        with mock.patch.object(self.worker, "execute", return_value=({"synthetic": True}, None, "")), \
                mock.patch.object(self.worker.client, "request", side_effect=request) as sent:
            result = self.worker.process({"job": {"id": "job-1", "project": "demo"}})
        self.assertEqual(result, "failed")
        self.assertIn(mock.call("POST", "/jobs/job-1/heartbeat", mock.ANY), sent.call_args_list)
        self.assertIn("could not report the result of job job-1: HTTP 409: job lease is no longer active",
                      self.worker.stream.getvalue())

    def test_cancel_seen_by_the_heartbeat_thread_skips_the_probe(self):
        heartbeat = self.fake_heartbeat(mock.Mock(side_effect=AssertionError("check must not be called")))

        def send(path, body):
            # stop() gave up waiting for the thread, which saw the cancel after the pre-report check.
            heartbeat.cancelled.set()
            raise worker_module.ServerError(409, "job was cancelled")
        result, log = self.process_with(heartbeat, send)
        self.assertEqual(result, "cancelled")
        heartbeat.check.assert_not_called()
        self.assertIn("job job-1 was cancelled; result discarded", log)

    def test_other_server_errors_on_complete_do_not_probe(self):
        for status, sleeps in ((500, [mock.call(1), mock.call(2)]), (422, [])):
            with self.subTest(status=status):
                check = mock.Mock(side_effect=AssertionError("check must not be called"))
                self.worker.stream = io.StringIO()
                request = mock.Mock(side_effect=worker_module.ServerError(status, "synthetic refusal"))
                with mock.patch.object(worker_module, "Heartbeat", return_value=self.fake_heartbeat(check)), \
                        mock.patch.object(self.worker, "execute", return_value=({"synthetic": True}, None, "")), \
                        mock.patch.object(self.worker.client, "request", request), \
                        mock.patch.object(worker_module.time, "sleep") as sleep:
                    result = self.worker.process({"job": {"id": "job-1", "project": "demo"}})
                self.assertEqual(result, "failed")
                check.assert_not_called()
                self.assertEqual(sleep.call_args_list, sleeps)
                self.assertEqual({call.args[1] for call in request.call_args_list}, {"/jobs/job-1/complete"})
                self.assertIn(f"could not report the result of job job-1: HTTP {status}: synthetic refusal",
                              self.worker.stream.getvalue())

    def test_refusal_after_a_retry_reports_only_a_cancel(self):
        # The first /complete may have been stored before its answer was lost; the retry then sees a
        # finished job, which the probe also reports as a lost lease.
        for probe, expected, line in ((("lost", None), "failed", "could not report the result of job job-1: HTTP 409"),
                                      (("cancelled", None), "cancelled", "job job-1 was cancelled; result discarded")):
            with self.subTest(probe=probe):
                check = mock.Mock(return_value=probe)
                self.worker.stream = io.StringIO()
                request = mock.Mock(side_effect=[worker_module.ServerError(502, "synthetic gateway"),
                                                 worker_module.ServerError(409, "job lease is no longer active")])
                with mock.patch.object(worker_module, "Heartbeat", return_value=self.fake_heartbeat(check)), \
                        mock.patch.object(self.worker, "execute", return_value=({"synthetic": True}, None, "")), \
                        mock.patch.object(self.worker.client, "request", request), \
                        mock.patch.object(worker_module.time, "sleep"):
                    result = self.worker.process({"job": {"id": "job-1", "project": "demo"}})
                self.assertEqual(result, expected)
                self.assertEqual(request.call_count, 2)
                self.assertIn(line, self.worker.stream.getvalue())

    def test_path_sources_reject_unc_and_device_paths_without_resolving(self):
        original = os.path.realpath

        def guarded(path, *args, **kwargs):
            text = os.fspath(path)
            if len(text) >= 2 and text[0] in "\\/" and text[1] in "\\/":
                raise AssertionError(f"realpath called for {text!r}")
            return original(path, *args, **kwargs)
        with mock.patch("os.path.realpath", side_effect=guarded):
            for path in ("\\\\attacker.example\\share", "//attacker.example/share", "\\\\?\\UNC\\host\\share",
                         "\\\\.\\pipe\\crab", "\\\\?\\" + str(self.root / "demo")):
                with self.subTest(path=path), self.assertRaisesRegex(JobError, "UNC or device"):
                    self.worker.resolve_path(path)
        outside = str(Path(self.temp.name) / "elsewhere")

        def outside_guard(path, *args, **kwargs):
            if os.fspath(path).startswith(outside):
                raise AssertionError("realpath called for the job path")
            return original(path, *args, **kwargs)
        with mock.patch("os.path.realpath", side_effect=outside_guard):
            with self.assertRaisesRegex(JobError, "outside"):
                self.worker.resolve_path(outside)

    def git_worker(self, git_hosts=()):
        return Worker(Client("http://127.0.0.1:9", "crab_x"), "unit", allow_git=True, git_hosts=git_hosts,
                      stream=io.StringIO())

    @staticmethod
    def resolved(*addresses):
        return [(socket.AF_INET6 if ":" in a else socket.AF_INET, socket.SOCK_STREAM, 6, "", (a, 443))
                for a in addresses]

    def test_git_runs_with_a_minimal_environment_and_a_pinned_address(self):
        calls = []

        def run(command, **kwargs):
            calls.append((command, kwargs))
            return subprocess.CompletedProcess(command, 0, stdout="a" * 40 + "\n", stderr="")
        beat = Heartbeat(None, 1, "unit", 30, io.StringIO())
        directory = Path(self.temp.name) / "checkout"
        with mock.patch.dict(os.environ, {"GITHUB_TOKEN": "SYNTHETIC_SECRET", "HTTPS_PROXY": "http://proxy:1",
                                          "GIT_ASKPASS": "/bin/askpass"}), \
                mock.patch.object(worker_module.shutil, "which", return_value="git"), \
                mock.patch.object(worker_module.socket, "getaddrinfo", return_value=self.resolved("93.184.216.34")), \
                mock.patch.object(worker_module.subprocess, "run", side_effect=run):
            revision = self.git_worker((("example.com", None),)).checkout("https://Example.com/r.git", "main",
                                                                          directory, beat)
        self.assertEqual(revision, "a" * 40)
        self.assertEqual(len(calls), 4)
        allowed = {"PATH", "HOME", "GIT_CONFIG_NOSYSTEM", "GIT_CONFIG_GLOBAL", "GIT_TERMINAL_PROMPT",
                   "GIT_LFS_SKIP_SMUDGE", "GIT_ALLOW_PROTOCOL", "SYSTEMROOT", "TEMP", "TMP"}
        for command, kwargs in calls:
            env = kwargs["env"]
            self.assertLessEqual(set(env), allowed)
            self.assertEqual((env["GIT_CONFIG_NOSYSTEM"], env["GIT_CONFIG_GLOBAL"], env["GIT_ALLOW_PROTOCOL"]),
                             ("1", os.devnull, "http:https"))
            self.assertEqual(env["HOME"], str(Path(self.temp.name) / "git-home"))
            self.assertNotIn("SYNTHETIC_SECRET", json.dumps(env))
            pairs = {command[i + 1] for i, part in enumerate(command) if part == "-c"}
            for setting in ("credential.helper=", "http.followRedirects=false", "filter.lfs.smudge=",
                            "filter.lfs.process=", "filter.lfs.required=false", "submodule.recurse=false",
                            "protocol.allow=never", "protocol.http.allow=always", "protocol.https.allow=always",
                            "http.curloptResolve=example.com:443:93.184.216.34"):
                self.assertIn(setting, pairs)

    def test_git_rejects_internal_addresses_and_unlisted_hosts(self):
        beat = Heartbeat(None, 1, "unit", 30, io.StringIO())
        directory = Path(self.temp.name) / "checkout"
        for addresses in (("127.0.0.1",), ("169.254.169.254",), ("93.184.216.34", "10.0.0.1", "::1"),
                          ("fe80::1",), ("0.0.0.0",), ("224.0.0.1",), ("240.0.0.1",), ("::ffff:127.0.0.1",)):
            with self.subTest(addresses=addresses), \
                    mock.patch.object(worker_module.shutil, "which", return_value="git"), \
                    mock.patch.object(worker_module.socket, "getaddrinfo", return_value=self.resolved(*addresses)), \
                    mock.patch.object(worker_module.subprocess, "run", side_effect=AssertionError("git ran")):
                with self.assertRaisesRegex(JobError, "loopback"):
                    self.git_worker().checkout("https://example.com/r.git", None, directory, beat)
        with mock.patch.object(worker_module.shutil, "which", return_value="git"), \
                mock.patch.object(worker_module.socket, "getaddrinfo", side_effect=AssertionError("resolved")):
            with self.assertRaisesRegex(JobError, "--git-host"):
                self.git_worker((("git.example.com", None),)).checkout("https://example.com/r.git", None,
                                                                       directory, beat)
            with self.assertRaisesRegex(JobError, "--git-host"):
                self.git_worker((("example.com", None),)).checkout("https://example.com:8443/r.git", None,
                                                                   directory, beat)

    def test_git_failures_are_reported_as_categories_without_stderr(self):
        beat = Heartbeat(None, 1, "unit", 30, io.StringIO())
        directory = Path(self.temp.name) / "checkout"
        stderr = "fatal: could not read Username for 'https://example.com': terminal prompts disabled SYNTHETIC_SECRET"

        def run(command, **kwargs):
            code = 128 if "fetch" in command else 0
            return subprocess.CompletedProcess(command, code, stdout="", stderr=stderr if code else "")
        with mock.patch.object(worker_module.shutil, "which", return_value="git"), \
                mock.patch.object(worker_module.socket, "getaddrinfo", return_value=self.resolved("93.184.216.34")), \
                mock.patch.object(worker_module.subprocess, "run", side_effect=run):
            with self.assertRaises(JobError) as caught:
                self.git_worker().checkout("https://example.com/r.git", None, directory, beat)
        self.assertEqual(str(caught.exception), "git fetch failed: authentication required or repository not found")
        self.assertEqual(caught.exception.log, "")
        cases = {"fatal: unable to access 'https://x/': Could not resolve host: x": "could not connect",
                 "fatal: couldn't find remote ref refs/heads/nope": "reference not found",
                 "fatal: unable to access 'https://x/': The requested URL returned error: 403":
                     "authentication required or repository not found",
                 "error: RPC failed; curl 28 Operation timed out": "timed out",
                 "something unexpected": "git failed with status 7"}
        for text, category in cases.items():
            with self.subTest(text=text):
                self.assertEqual(worker_module.git_failure(text, 7), category)

    def test_cli_requires_token_and_http_server(self):
        args = argparse.Namespace(server="http://127.0.0.1:9", token=None, name=None, once=True, poll_interval=1,
                                  allow_git=False, scan_root=[], git_host=[], timeout=10)
        env = dict(os.environ)
        env.pop("CRAB_WORKER_TOKEN", None)
        result = subprocess.run([sys.executable, "-m", "crab_risk_scan", "worker", "--server", "http://127.0.0.1:9",
                                 "--once"], cwd=ROOT, env=env, capture_output=True, text=True, timeout=60)
        self.assertEqual(result.returncode, 2)
        self.assertIn("CRAB_WORKER_TOKEN", result.stderr)
        args.token, args.server = "crab_x", "ftp://example.com"
        self.assertEqual(worker_module.run(args), 2)

    def test_help_names_credential_key(self):
        result = subprocess.run([sys.executable, "-m", "crab_risk_scan", "worker", "--help"], cwd=ROOT,
                                capture_output=True, text=True, timeout=60)
        self.assertEqual(result.returncode, 0)
        self.assertIn("CRAB_CREDENTIAL_KEY", result.stdout)
        self.assertIn("64 hex characters", " ".join(result.stdout.split()))

    @staticmethod
    def server_args(server, **extra):
        values = dict(server=server, token="crab_synthetic_TOKEN", allow_insecure_server=False, name=None, once=True,
                      poll_interval=1, allow_git=False, scan_root=[], git_host=[], timeout=10, network_policy=[], engine_manifest=None)
        values.update(extra)
        return argparse.Namespace(**values)

    def run_quietly(self, args):
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr), contextlib.redirect_stdout(io.StringIO()):
            code = worker_module.run(args)
        return code, stderr.getvalue()

    def test_cli_refuses_plaintext_remote_server(self):
        # Regression (#107): the instance-wide worker token went out over plain http to any host.
        for server in ("http://crab.example.com", "HTTP://Crab.Example.com:8080/", "http://10.0.0.5:8080",
                       "http://127.0.0.2", "http://localhost.", "http://api:8080", "http://x.localhost:9",
                       "http://crab.example.com.localhost:9"):
            with self.subTest(server=server), \
                    mock.patch.object(Client, "request", side_effect=AssertionError("request sent")) as request:
                code, stderr = self.run_quietly(self.server_args(server))
                self.assertEqual(code, 2)
                self.assertIn("must use https", stderr)
                self.assertIn("--allow-insecure-server", stderr)
                self.assertNotIn("crab_synthetic_TOKEN", stderr)
                self.assertNotIn(server.split("//", 1)[1].rstrip("/").lower(), stderr.lower())
                request.assert_not_called()

    def test_cli_refuses_credentials_in_server_url(self):
        for server in ("https://synthuser:synthpass@crab.example.com", "https://synthuser@crab.example.com",
                       "https://:synthpass@crab.example.com", "http://synthuser:synthpass@127.0.0.1:9"):
            with self.subTest(server=server), \
                    mock.patch.object(Client, "request", side_effect=AssertionError("request sent")) as request:
                code, stderr = self.run_quietly(self.server_args(server, allow_insecure_server=True))
                self.assertEqual(code, 2)
                self.assertIn("without credentials", stderr)
                for secret in ("synthuser", "synthpass", "crab_synthetic_TOKEN"):
                    self.assertNotIn(secret, stderr)
                request.assert_not_called()

    def test_cli_accepts_loopback_and_explicit_override(self):
        # (server, --allow-insecure-server, plain http to a remote host)
        cases = [("http://127.0.0.1:9", False, False), ("http://localhost:9", False, False),
                 ("http://[::1]:9", False, False), ("https://crab.example.com", False, False),
                 ("http://crab.example.com", True, True), ("http://x.localhost:9", True, True),
                 ("https://crab.example.com", True, False), ("http://127.0.0.1:9", True, False)]
        # Keep only what the process needs, so the host's network policy, scan roots, git hosts and engine
        # manifest (CRAB_ENGINE_MANIFEST) stay out: only the https rule is under test.
        environ = {key: value for key, value in os.environ.items()
                   if key in ("PATH", "SYSTEMROOT", "TEMP", "TMP", "TMPDIR", "HOME", "USERPROFILE")}
        # run() installs a SIGTERM handler in the main thread; restore the test process's handler afterwards.
        self.addCleanup(signal.signal, signal.SIGTERM, signal.getsignal(signal.SIGTERM))
        load = worker_module.netpolicy.load
        for server, override, plaintext in cases:
            with self.subTest(server=server, override=override), mock.patch.dict(os.environ, environ, clear=True), \
                    mock.patch.object(worker_module.netpolicy, "load",
                                      side_effect=lambda paths: load(paths, environ={}, system_path=None)), \
                    mock.patch.object(Client, "request", side_effect=OSError("synthetic")) as request:
                code, stderr = self.run_quietly(self.server_args(server, allow_insecure_server=override))
                # Exit 1: validation passed and the claim was attempted (and failed offline).
                self.assertEqual(code, 1)
                request.assert_called()
                # The warning appears only when the override actually sends the token in clear text.
                self.assertEqual("unencrypted" in stderr, override and plaintext)
                self.assertNotIn("crab_synthetic_TOKEN", stderr)

    def test_token_help_mentions_process_listings(self):
        parser = argparse.ArgumentParser()
        worker_module.add_arguments(parser)
        helps = {option: action.help for action in parser._actions for option in action.option_strings}
        self.assertIn("process listings", helps["--token"])
        self.assertIn("CRAB_WORKER_TOKEN", helps["--token"])
        self.assertIn("trusted private network", helps["--allow-insecure-server"])
        self.assertFalse(parser.parse_args(["--server", "https://x"]).allow_insecure_server)

    def test_worker_command_refuses_plaintext_remote_server(self):
        # Run this checkout's CLI through the real `worker` subcommand from outside the checkout. An installed
        # `crab-risk-scan` on PATH may come from another checkout or version, so it is not used here.
        launcher = ("import runpy, sys; sys.path.insert(0, sys.argv.pop(1)); "
                    "runpy.run_module('crab_risk_scan', run_name='__main__', alter_sys=True)")
        with tempfile.TemporaryDirectory() as folder:
            env = dict(os.environ, CRAB_WORKER_TOKEN="crab_synthetic", HTTPS_PROXY="http://127.0.0.1:9",
                       HTTP_PROXY="http://127.0.0.1:9", NO_PROXY="")
            result = subprocess.run([sys.executable, "-I", "-c", launcher, str(ROOT), "worker", "--server",
                                     "http://crab.example.com", "--once"],
                                    cwd=folder, env=env, capture_output=True, text=True, timeout=60)
        self.assertEqual(result.returncode, 2)
        self.assertIn("must use https", result.stderr)
        self.assertNotIn("crab_synthetic", result.stderr)
        self.assertNotIn("polling", result.stdout + result.stderr)


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


@unittest.skipIf(os.name == "nt", "POSIX engine guard")
class EngineStopTests(unittest.TestCase):
    """The real scan CLI with a stand-in engine that forks a child and sleeps (#106)."""

    def setUp(self):
        from test_rawreports import fake_engine
        temp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(temp.cleanup)
        self.base = Path(os.path.realpath(temp.name))
        self.target = self.base / "repo"
        self.target.mkdir()
        (self.target / "a.py").write_text("x = 1\n")
        self.pids = self.base / "engine.pids"
        self.stub = fake_engine(self.base / "bin" / "bandit",
                                "child = os.fork()\n"
                                "if child == 0:\n"
                                "    time.sleep(60); os._exit(0)\n"
                                f"open({str(self.pids)!r} + '.tmp', 'w').write(f'{{os.getpid()}} {{child}}')\n"
                                f"os.replace({str(self.pids)!r} + '.tmp', {str(self.pids)!r})\n"
                                "time.sleep(60)\n")
        self.workdir = self.base / "job"
        self.workdir.mkdir()
        self.worker = Worker(Client("http://127.0.0.1:9", "crab_x"), "unit", stream=io.StringIO())

    def scan_args(self):
        return ["scan", str(self.target), "--engines", "bandit", "--engine-path", f"bandit={self.stub}",
                "--cache-dir", str(self.base / "cache"), "--output", str(self.base / "report.json")]

    def engine_pids(self):
        deadline = time.monotonic() + 60
        while not self.pids.exists():
            if time.monotonic() > deadline:
                raise AssertionError("the stand-in engine did not start")
            time.sleep(0.05)
        pids = [int(pid) for pid in self.pids.read_text().split()]
        self.addCleanup(kill_quietly, *pids)
        return pids

    def assert_engine_gone(self):
        engine, child = self.engine_pids()
        self.assertTrue(gone_within(engine), "the engine outlived the scan")
        self.assertTrue(gone_within(child), "the engine's child outlived the scan")

    def cancel_when_started(self, heartbeat):
        def cancel():
            with contextlib.suppress(AssertionError):
                self.engine_pids()
            heartbeat.cancelled.set()
        threading.Thread(target=cancel, daemon=True).start()

    def test_cancel_stops_the_engine(self):
        heartbeat = SimpleNamespace(cancelled=threading.Event())
        self.cancel_when_started(heartbeat)
        with self.assertRaisesRegex(JobError, "cancelled"):
            self.worker.run_scan([sys.executable, "-m", "crab_risk_scan", *self.scan_args()], self.workdir,
                                 heartbeat)
        self.assert_engine_gone()
        self.assertEqual(list((self.workdir / "tmp").iterdir()), [])

    def test_killed_scan_stops_its_engine(self):
        started = []
        real = subprocess.Popen

        def spy(*args, **kwargs):
            started.append(real(*args, **kwargs))
            return started[-1]

        def kill():
            with contextlib.suppress(AssertionError):
                self.engine_pids()
            started[0].kill()  # like the OOM killer: the scan gets no chance to clean up
        threading.Thread(target=kill, daemon=True).start()
        with mock.patch.object(worker_module.subprocess, "Popen", side_effect=spy):
            code, _ = self.worker.run_scan([sys.executable, "-m", "crab_risk_scan", *self.scan_args()],
                                           self.workdir, SimpleNamespace(cancelled=threading.Event()))
        self.assertEqual(code, -signal.SIGKILL)
        self.assert_engine_gone()

    def test_scan_that_outlives_the_grace_still_stops_its_engine(self):
        blocked = ("import runpy, signal, sys; signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGTERM}); "
                   "sys.argv = ['crab_risk_scan', *sys.argv[1:]]; runpy.run_module('crab_risk_scan', "
                   "run_name='__main__', alter_sys=True)")
        heartbeat = SimpleNamespace(cancelled=threading.Event())
        self.cancel_when_started(heartbeat)
        with mock.patch.object(worker_module, "STOP_GRACE", 1), self.assertRaisesRegex(JobError, "cancelled"):
            self.worker.run_scan([sys.executable, "-c", blocked, *self.scan_args()], self.workdir, heartbeat)
        self.assert_engine_gone()


@unittest.skipUnless(SERVER, "server extra not installed")
class WorkerEndToEndTests(unittest.TestCase):
    """A live uvicorn server and the real worker command running `scan --engines none`."""

    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        base = Path(cls.temp.name)
        cls.roots = Path(os.path.realpath(base)) / "repos"
        repo = cls.roots / "service"
        (repo / "src").mkdir(parents=True)
        (repo / "src" / "app.py").write_text("import subprocess\n\nsubprocess.call('ls', shell=True)\n",
                                             encoding="utf-8")
        (repo / "README.md").write_text("# Synthetic service\n", encoding="utf-8")
        cls.repo = repo
        cls.settings = Settings(database_url=f"sqlite:///{(base / 'crab.db').as_posix()}", data_dir=base,
                                scan_roots=(cls.roots,), admin_password=ADMIN_PASSWORD, scheduler=False,
                                lease_seconds=3, static_dir=base / "static")
        cls.app = create_app(cls.settings)
        cls.port = free_port()
        cls.server = uvicorn.Server(uvicorn.Config(cls.app, host="127.0.0.1", port=cls.port, log_level="warning",
                                                   lifespan="on"))
        cls.thread = threading.Thread(target=cls.server.run, daemon=True)
        cls.thread.start()
        deadline = time.monotonic() + 30
        while not cls.server.started:
            if time.monotonic() > deadline or not cls.thread.is_alive():
                raise RuntimeError("uvicorn did not start")
            time.sleep(0.05)
        cls.url = f"http://127.0.0.1:{cls.port}"
        cls.admin = Client(cls.url, cls.login())
        cls.admin.request("POST", "/projects", {"key": "service", "name": "Service",
                                                "repository_url": "https://example.com/service"})
        cls.token = cls.admin.request("POST", "/tokens", {"name": "worker", "scopes": ["worker"]})[1]["token"]

    @classmethod
    def tearDownClass(cls):
        cls.server.should_exit = True
        cls.thread.join(30)
        cls.app.state.engine.dispose()
        cls.temp.cleanup()

    @classmethod
    def login(cls):
        import urllib.request
        request = urllib.request.Request(cls.url + "/api/v1/auth/login", method="POST",
                                         data=json.dumps({"username": "admin", "password": ADMIN_PASSWORD}).encode(),
                                         headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(request, timeout=30) as response:
            return json.loads(response.read())["token"]

    def enqueue(self, path, options=None):
        return self.admin.request("POST", "/projects/service/jobs",
                                  {"source": {"type": "path", "path": str(path)},
                                   "options": options or {"engines": "none"}})[1]

    def run_worker(self, *extra):
        return subprocess.run([sys.executable, "-m", "crab_risk_scan", "worker", "--server", self.url,
                               "--token", self.token, "--name", "e2e", "--once", "--poll-interval", "1", *extra],
                              cwd=ROOT, capture_output=True, text=True, timeout=600)

    def test_worker_runs_a_scan_and_uploads_the_report(self):
        job = self.enqueue(self.repo)
        result = self.run_worker("--scan-root", str(self.roots))
        self.assertEqual(result.returncode, 0, result.stderr)
        detail = self.admin.request("GET", f"/jobs/{job['id']}")[1]
        self.assertEqual(detail["status"], "succeeded", detail)
        self.assertEqual(detail["worker"], "e2e")
        scan = self.admin.request("GET", f"/scans/{detail['scan_id']}")[1]
        self.assertEqual(scan["source"], "job")
        self.assertEqual(scan["target"], "service")
        self.assertEqual(scan["repository"], "https://example.com/service")
        self.assertNotIn(str(self.roots), json.dumps(scan))
        self.assertIn(scan["status"], ("passed", "failed"))
        report = self.admin.request("GET", f"/scans/{detail['scan_id']}/report?format=json")
        self.assertEqual(report[1]["schema_version"], 3)
        workers = self.admin.request("GET", "/workers")[1]["items"]
        self.assertIn(("e2e", None), [(w["name"], w["current_job"]) for w in workers])

    def test_worker_rejects_paths_outside_its_scan_roots(self):
        other = self.roots / "narrow"
        other.mkdir(exist_ok=True)
        job = self.enqueue(self.repo)
        result = self.run_worker("--scan-root", str(other))
        self.assertEqual(result.returncode, 1)
        detail = self.admin.request("GET", f"/jobs/{job['id']}")[1]
        self.assertEqual(detail["status"], "failed")
        self.assertIn("outside this worker's scan roots", detail["error"])

    def test_empty_queue_exits_cleanly(self):
        result = self.run_worker("--scan-root", str(self.roots))
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_heartbeat_observes_cancellation(self):
        job = self.enqueue(self.repo)
        client = Client(self.url, self.token)
        status, claim = client.request("POST", "/workers/claim", {"worker": "hb", "capabilities": {"git": False}})
        self.assertEqual((status, claim["job"]["id"]), (200, job["id"]))
        beat = Heartbeat(client, job["id"], "hb", claim["lease_seconds"], io.StringIO())
        beat.start()
        try:
            time.sleep(1.5)
            self.assertEqual(self.admin.request("GET", f"/jobs/{job['id']}")[1]["status"], "running")
            self.admin.request("POST", f"/jobs/{job['id']}/cancel")
            self.assertTrue(beat.cancelled.wait(10))
            self.assertFalse(beat.lost)
        finally:
            beat.stop()


if __name__ == "__main__":
    unittest.main()
