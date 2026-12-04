"""Boundary cases for qualifying operator-owned images; no Docker daemon required."""
import json
import runpy
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr
from io import StringIO
from pathlib import Path
from unittest.mock import patch

DEPLOYMENT = Path(__file__).resolve().parent / "deployment"
DIGEST = "sha256:" + "a" * 64
SERVER = "registry.test:5443/team/server@" + DIGEST
SCANNER = "registry.test:5443/team/scanner@sha256:" + "b" * 64


def invoke(*args):
    with patch.object(sys, "argv", ["smoke.py", *args]), patch.object(sys, "path", [str(DEPLOYMENT), *sys.path]):
        runpy.run_path(str(DEPLOYMENT / "smoke.py"), run_name="__main__")


class PublishedSmokeInputs(unittest.TestCase):
    def test_bad_inputs_rejected_before_creating_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            evidence = Path(tmp) / "proof"
            for opts in (["--scanner-image", SCANNER], ["--server-image", SERVER],
                         *(["--server-image", SERVER, "--scanner-image", value] for value in (
                             "scanner:latest", "@" + DIGEST, "scanner@sha256:abcd", "scanner@" + DIGEST + "0",
                             "scanner@sha256:" + "G" * 64, "registry.test//scanner@" + DIGEST))):
                with self.subTest(opts=opts), redirect_stderr(StringIO()), self.assertRaises(SystemExit) as exc:
                    invoke(str(evidence), *opts)
                self.assertEqual(exc.exception.code, 2)
                self.assertFalse(evidence.exists())

    def test_second_pull_failure_keeps_first_image_and_no_test_claims(self):
        local_id = "sha256:" + "c" * 64
        child = "sha256:" + "d" * 64

        def output(cmd, **kwargs):
            if cmd == ("docker", "image", "inspect", SERVER):
                # With the containerd store .Id can be the index, not the config digest.
                return json.dumps([{"Id": DIGEST, "RepoDigests": [SERVER], "Os": "linux", "Architecture": "amd64"}])
            inspect = ("docker", "buildx", "imagetools", "inspect", "--raw")
            if cmd == (*inspect, SERVER):
                return json.dumps({"manifests": [{"digest": child, "platform": {"os": "linux", "architecture": "amd64"}},
                                                 {"digest": SCANNER.split("@")[1], "platform": {"os": "linux", "architecture": "arm64"}}]})
            if cmd == (*inspect, SERVER.split("@")[0] + "@" + child):
                return json.dumps({"config": {"digest": local_id}})
            if cmd == ("docker", "version", "--format", "{{.Server.Os}}/{{.Server.Arch}}"):
                return "linux/amd64"
            if cmd in (("git", "rev-parse", "HEAD"), ("docker", "--version"), ("docker", "compose", "version"),
                       ("docker", "buildx", "version")):
                return "fixture"
            self.fail(f"unexpected metadata command: {cmd}")

        def run(cmd, **kwargs):
            if cmd == ("docker", "pull", "--platform", "linux/amd64", SCANNER):
                raise subprocess.CalledProcessError(1, cmd)
            if cmd != ("docker", "pull", "--platform", "linux/amd64", SERVER):
                self.fail(f"unexpected command (must not build, tag or delete): {cmd}")

        with tempfile.TemporaryDirectory() as tmp, patch.object(subprocess, "run", run), \
                patch.object(subprocess, "check_output", output):
            evidence = Path(tmp) / "proof"
            with self.assertRaises(subprocess.CalledProcessError):
                invoke(str(evidence), "--server-image", SERVER, "--scanner-image", SCANNER)
            record = json.loads((evidence / "qualification.json").read_text())
            self.assertFalse(record["passed"])
            self.assertEqual(record["requested_images"], {"scanner": SCANNER, "server": SERVER})
            self.assertEqual(record["tests"], {})
            self.assertEqual(set(record["images"]), {"server"})
            self.assertEqual(record["images"]["server"]["registry_digest"], DIGEST)
            self.assertEqual(record["images"]["server"]["image_id"], DIGEST)
            self.assertEqual(record["images"]["server"]["platform_manifest_digest"], child)
            self.assertEqual(record["images"]["server"]["config_digest"], local_id)

    def test_one_platform_or_emulation_cannot_qualify_a_release_index(self):
        with patch.object(sys, "path", [str(DEPLOYMENT), *sys.path]):
            pull = runpy.run_path(str(DEPLOYMENT / "smoke.py"))["pull"]
        info = json.dumps([{"Id": DIGEST, "RepoDigests": [SERVER], "Os": "linux", "Architecture": "amd64"}])
        one_platform = json.dumps({"manifests": [{"digest": DIGEST, "platform": {"os": "linux", "architecture": "amd64"}}]})
        for requested, error in (("linux/amd64", "release index lacks"), ("linux/arm64", "not the native")):
            with self.subTest(requested=requested), patch.object(subprocess, "run"), \
                    patch.object(subprocess, "check_output", side_effect=[info, one_platform]), \
                    self.assertRaisesRegex(RuntimeError, error):
                pull(SERVER, requested)

    def test_dependency_mismatch_keeps_diagnostics_and_checks_other_environments(self):
        with patch.object(sys, "path", [str(DEPLOYMENT), *sys.path]):
            check = runpy.run_path(str(DEPLOYMENT / "smoke.py"))["check_dependencies"]
        results = []

        def pip_check(cmd, **kwargs):
            image = cmd[cmd.index("-m") - 1]
            isolated = cmd[cmd.index("--network") + 1] == "none"
            self.assertTrue(isolated)
            self.assertEqual(cmd[-3:], ["-m", "pip", "check"])
            return subprocess.CompletedProcess(cmd, 1 if image == SERVER else 0,
                                               stdout="incompatible version" if image == SERVER else "ok")

        with patch.object(subprocess, "run", pip_check), self.assertRaisesRegex(RuntimeError, "server:/opt/crab/venv"):
            check({"server": SERVER, "scanner": SCANNER}, results)
        by_env = {(r["role"], r["venv"]): r for r in results}
        self.assertEqual(by_env["server", "/opt/crab/venv"]["output"], "incompatible version")
        for path in ("/opt/crab/venv", "/opt/crab/engines/venvs/checkov", "/opt/crab/engines/venvs/bandit"):
            self.assertEqual(by_env["scanner", path]["exit"], 0)

    def test_engine_drift_fails_qualification_and_keeps_every_status(self):
        with patch.object(sys, "path", [str(DEPLOYMENT), *sys.path]):
            check = runpy.run_path(str(DEPLOYMENT / "smoke.py"))["check_engines"]
        rows = [{"name": "checkov", "pinned": "3.2.495+crab.1", "version": "3.2.495+crab.1", "status": "ok"},
                {"name": "psscriptanalyzer", "pinned": "1.24.0", "version": None, "status": "not_installed"}]

        def engines(cmd, **kwargs):
            self.assertEqual(cmd, ("docker", "run", "--rm", "--network", "none", SCANNER, "engines", "--json"))
            return json.dumps(rows)

        record = {}
        with patch.object(subprocess, "check_output", engines), \
                self.assertRaisesRegex(RuntimeError, "psscriptanalyzer: not_installed"):
            check(SCANNER, record)
        self.assertEqual(record["engines"], rows)

    def test_engine_list_must_match_release_checkout(self):
        with patch.object(sys, "path", [str(DEPLOYMENT), *sys.path]):
            check = runpy.run_path(str(DEPLOYMENT / "smoke.py"))["check_engines"]
        lock = json.loads((DEPLOYMENT.parents[1] / "crab_risk_scan/engines.lock.json").read_text())
        rows = [dict(name=name, pinned=e["version"], version=e["version"], status="ok")
                for name, e in lock["engines"].items()]
        with patch.object(subprocess, "check_output", return_value=json.dumps(rows)):
            check(SCANNER, {})
        for invalid in ([], rows[1:], rows + rows[:1], [dict(rows[0], pinned="old", version="old"), *rows[1:]]):
            with patch.object(subprocess, "check_output", return_value=json.dumps(invalid)), self.assertRaises(RuntimeError):
                check(SCANNER, {})

    def test_build_evidence_names_the_digest_kind_each_image_store_reports(self):
        with patch.object(sys, "path", [str(DEPLOYMENT), *sys.path]):
            build = runpy.run_path(str(DEPLOYMENT / "smoke.py"))["build"]
        other = "sha256:" + "f" * 64
        # The containerd store reports a manifest descriptor; the classic store only the config digest.
        for metadata, kind in (({"containerimage.descriptor": {"digest": DIGEST}}, "manifest"),
                               ({"containerimage.config.digest": DIGEST}, "config"),
                               ({"containerimage.config.digest": other}, None)):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as tmp, patch.object(subprocess, "run"), \
                    patch.object(subprocess, "check_output", return_value=DIGEST):
                evidence = Path(tmp)
                (evidence / "server-build.json").write_text(json.dumps({"containerimage.digest": DIGEST, **metadata}))
                if kind is None:
                    with self.assertRaisesRegex(RuntimeError, "manifest or config"):
                        build("server", "local:server", evidence)
                else:
                    record = build("server", "local:server", evidence)
                    self.assertEqual((record["build_digest"], record["build_digest_kind"]), (DIGEST, kind))
