"""--keep-raw: opt-in private copies of raw engine reports (#135 item 5)."""
import io
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from crab_risk_scan import engines, pipeline, rawreports, reporting
from crab_risk_scan.pipeline import ScanOptions

ROOT = Path(__file__).resolve().parents[1]
CANARY = "SYNTHETIC_CANARY"
POSIX = os.name != "nt"

try:
    import jsonschema
except ImportError:  # The dev extra installs it; the schema check is skipped without it.
    jsonschema = None


def bandit_row():
    return {"filename": "a.py", "line_number": 1, "code": CANARY, "test_id": "B105", "issue_severity": "LOW",
            "issue_confidence": "HIGH", "issue_text": CANARY, "col_offset": 0, "end_col_offset": 3,
            "line_range": [1]}


def fake_engine(path, body, version="bandit 1.8.6"):
    """A Python stand-in for an engine: prints `version` for --version, otherwise runs `body`."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(f"#!{sys.executable}\nimport json, os, sys, time\n"
                    f"if sys.argv[1:] in (['--version'], ['version']):\n    print({version!r}); sys.exit(0)\n"
                    + body, encoding="utf-8")
    path.chmod(0o755)
    return path


BANDIT_OK = ("out = sys.argv[sys.argv.index('-o') + 1]\n"
             f"open(out, 'w').write(json.dumps({{'results': [{bandit_row()!r}], 'errors': []}}))\n")


class Folder(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name).resolve()
        self.target = self.base / "repo"
        self.target.mkdir()
        (self.target / "a.py").write_text("x = 1\n")
        self.raw = self.base / "raw"
        self.cache = self.base / "cache"

    def options(self, engine_body=BANDIT_OK, **kwargs):
        bandit = fake_engine(self.base / "bin" / "bandit", engine_body)
        settings = dict(engines="bandit", engine_paths={"bandit": bandit}, cache_dir=self.cache,
                        keep_raw=self.raw, revision="abc123")
        settings.update(kwargs)
        return ScanOptions(self.target, **settings)


class ValidationTests(Folder):
    def parse(self, *argv):
        import argparse

        parser = argparse.ArgumentParser()
        pipeline.add_scan_arguments(parser)
        return pipeline.options_from_args(parser.parse_args([str(a) for a in argv]))

    def test_valid_path_is_not_created(self):
        options = self.parse(self.target, "--keep-raw", self.raw, "--cache-dir", self.cache)
        self.assertEqual(options.keep_raw, self.raw)
        self.assertFalse(os.path.lexists(self.raw))
        relative = self.parse(self.target, "--keep-raw", "crab-raw-relative", "--cache-dir", self.cache)
        self.assertEqual(relative.keep_raw, Path(os.path.abspath("crab-raw-relative")))
        self.assertFalse(os.path.lexists("crab-raw-relative"))
        self.assertIsNone(self.parse(self.target, "--cache-dir", self.cache).keep_raw)

    def test_refused_paths(self):
        (self.base / "file").write_text("x")
        for folder in ("existing", "out", "envcache"):
            (self.base / folder).mkdir()
        self.cache.mkdir()
        cases = [(self.base / "existing", (), "new directory"), (self.base / "file", (), "new directory"),
                 (self.base / "missing" / "raw", (), "existing parent"),
                 (self.target / "raw", (), "scanned directory"),
                 (self.base / "out" / "raw", ("--output-dir", self.base / "out"), "--output-dir"),
                 (self.base / "new", ("--output-dir", self.base / "new" / "nested"), "--output-dir"),
                 (self.cache / "raw", (), "engine cache"), (self.raw, ("--engines", "none"), "at least one engine"),
                 (self.target / "sub" / "deeper" / "raw", (), "scanned directory"),
                 (self.base / "out" / "x" / "raw", ("--output-dir", self.base / "out"), "--output-dir")]
        (self.target / "sub" / "deeper").mkdir(parents=True)
        (self.base / "out" / "x").mkdir()
        if POSIX:
            (self.base / "dangling").symlink_to(self.base / "nowhere")
            cases.append((self.base / "dangling", (), "new directory"))
        for path, extra, message in cases:
            with self.subTest(path=path, extra=extra), self.assertRaisesRegex(ValueError, message):
                self.parse(self.target, "--keep-raw", path, "--cache-dir", self.cache, *extra)
        with mock.patch.dict(os.environ, {"CRAB_CACHE_DIR": str(self.base / "envcache")}), \
                self.assertRaisesRegex(ValueError, "engine cache"):
            self.parse(self.target, "--keep-raw", self.base / "envcache" / "raw")
        self.assertFalse(any(p.name in ("raw", "new") for p in self.base.rglob("*")))

    @unittest.skipUnless(POSIX, "uses a symlink alias")
    def test_overlap_follows_aliases(self):
        (self.base / "alias").symlink_to(self.target)
        with self.assertRaisesRegex(ValueError, "scanned directory"):
            rawreports.validate(self.base / "alias" / "raw", self.target)
        self.assertEqual(rawreports.validate(self.raw, self.target), self.raw)

    def link(self, source, link):
        try:
            os.symlink(source, link, target_is_directory=True)
        except (OSError, NotImplementedError) as exc:
            if os.name != "nt":
                self.skipTest(f"cannot create symbolic links here: {exc}")
            import _winapi

            _winapi.CreateJunction(str(source), str(link))

    def test_a_link_planted_in_the_working_or_scanned_directory_is_refused(self):
        # A checkout ships `debug -> elsewhere`: the raw copy must not follow it, as report outputs do not.
        elsewhere = self.base / "elsewhere"
        elsewhere.mkdir()
        self.link(elsewhere, self.target / "debug")
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(self.target)
        for path in (Path("debug") / "raw", self.target / "debug" / "raw"):
            with self.subTest(path=str(path)), self.assertRaisesRegex(ValueError, "link or junction"):
                self.parse(".", "--keep-raw", path, "--cache-dir", self.cache)
        # The scanned directory is untrusted even when the working directory is elsewhere.
        os.chdir(self.base)
        with self.assertRaisesRegex(ValueError, "link or junction"):
            rawreports.validate(self.target / "debug" / "raw", self.target)
        self.assertEqual(list(elsewhere.iterdir()), [])

    def test_a_link_outside_the_untrusted_directories_is_followed(self):
        # The operator's own environment, such as macOS /var -> /private/var.
        elsewhere = self.base / "elsewhere"
        elsewhere.mkdir()
        self.link(elsewhere, self.base / "operator")
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(ROOT)
        self.assertEqual(rawreports.validate(self.base / "operator" / "raw", self.target),
                         self.base / "operator" / "raw")

    def test_the_ci_workspace_is_untrusted_and_must_not_hold_the_folder(self):
        workspace = self.base
        with self.assertRaisesRegex(ValueError, "the CI workspace"):
            rawreports.validate(self.base / "raw", self.target, workspace=workspace)
        # A workspace that is the filesystem root or the home directory is the operator's, as for the cwd.
        with mock.patch.object(os.path, "expanduser", return_value=str(self.base)):
            self.assertEqual(rawreports.validate(self.base / "raw", self.target, workspace=self.base), self.base / "raw")
            # keep() must use the same roots, or a path validate() accepted would fail after the scan.
            self.assertEqual(rawreports.roots(self.target, self.base), (self.target,))
            operator, home_folder = self.base / "operator", self.base / "elsewhere-home"
            home_folder.mkdir()
            self.link(home_folder, operator)
            self.addCleanup(os.chdir, os.getcwd())
            os.chdir(ROOT)
            folder = rawreports.validate(operator / "raw", self.target, workspace=self.base)
            self.assertIsNone(rawreports.keep(folder, [], "rev", untrusted=rawreports.roots(self.target, self.base)))
            self.assertTrue((home_folder / "raw").is_dir())
        elsewhere = self.base.parent / (self.base.name + "-elsewhere")
        elsewhere.mkdir()
        self.addCleanup(elsewhere.rmdir)
        nested = self.base / "ws"
        nested.mkdir()
        self.link(elsewhere, nested / "debug")
        with self.assertRaisesRegex(ValueError, "link or junction"):
            rawreports.validate(nested / "debug" / "raw", self.target, workspace=nested)

    def test_a_parent_that_cannot_be_checked_is_a_usage_error(self):
        with mock.patch.object(rawreports, "checked_parent", side_effect=PermissionError(13, "denied")), \
                self.assertRaisesRegex(ValueError, "cannot be checked"):
            rawreports.validate(self.raw, self.target)

    def test_names_not_created_yet_are_compared_by_folded_spelling(self):
        # --output-dir is usually created after the raw folder: a spelling the volume may treat as the
        # same name (case, NFC/NFD) is refused before either exists.
        cases = [("results", "Results"), ("re\u0301sultats", "r\u00e9sultats"), ("RESULTS", "results/upload"),
                 ("results", "results"), ("results", "re\u200csults"), ("abc\u0390", "ABC\u03aa\u0301")]
        if os.name == "nt":
            cases += [("results", "results."), ("results", "results ")]
        for keep, output in cases:
            with self.subTest(keep=keep, output=output), self.assertRaisesRegex(ValueError, "--output-dir"):
                rawreports.validate(self.base / keep, self.target, output_dir=self.base / output)
        self.assertEqual(rawreports.validate(self.raw, self.target, output_dir=self.base / "results"), self.raw)
        self.assertEqual(rawreports.validate(self.raw, self.target, output_dir=self.base / "raw-other"), self.raw)

    def test_existing_folders_are_compared_by_identity_not_spelling(self):
        # Two folders whose names differ only in case are distinct on a case-sensitive volume.
        (self.base / "Project").mkdir()
        (self.base / "project").mkdir(exist_ok=True)
        if os.path.samefile(self.base / "Project", self.base / "project"):
            self.skipTest("case-insensitive volume")
        self.assertEqual(rawreports.validate(self.base / "project" / "raw", self.base / "Project"),
                         self.base / "project" / "raw")
        with self.assertRaisesRegex(ValueError, "scanned directory"):
            rawreports.validate(self.base / "Project" / "raw", self.base / "Project")

    def test_undecidable_overlap_refuses(self):
        with mock.patch.object(rawreports, "_anchor", side_effect=OSError(5, "I/O error")), \
                self.assertRaisesRegex(ValueError, "scanned directory"):
            rawreports.validate(self.raw, self.target)

    def test_unsearchable_parent_is_a_usage_error(self):
        with mock.patch.object(os.path, "isdir", return_value=False), \
                self.assertRaisesRegex(ValueError, "existing parent"):
            rawreports.validate(self.raw, self.target)

    def test_command_surface(self):
        for command in ("scan", "ci"):
            with self.subTest(command=command):
                result = subprocess.run([sys.executable, "-m", "crab_risk_scan", command, "--help"],
                                        capture_output=True, text=True, cwd=ROOT)
                self.assertIn("--keep-raw DIR", result.stdout)
        for command in (["gate", "report.json"], ["report", "report.json"]):
            with self.subTest(command=command):
                result = subprocess.run([sys.executable, "-m", "crab_risk_scan", *command, "--keep-raw", "x"],
                                        capture_output=True, text=True, cwd=ROOT)
                self.assertEqual(result.returncode, 2)
                self.assertIn("unrecognized arguments: --keep-raw", result.stderr)
        # ci's artifact folder is uploaded: the raw folder may not live inside it.
        (self.base / "crab-results").mkdir()
        result = subprocess.run([sys.executable, "-m", "crab_risk_scan", "ci", str(self.target), "--engines", "bandit",
                                 "--output-dir", str(self.base / "crab-results"),
                                 "--keep-raw", str(self.base / "crab-results" / "raw")],
                                capture_output=True, text=True, cwd=ROOT)
        self.assertEqual(result.returncode, 2)
        self.assertIn("--keep-raw must not overlap --output-dir", result.stderr)
        self.assertEqual(list((self.base / "crab-results").iterdir()), [])


@unittest.skipUnless(POSIX, "fake engines are POSIX scripts")
class KeepTests(Folder):
    def test_copies_executed_engine_reports(self):
        result = pipeline.execute(self.options())
        self.assertIsNone(result.raw_error)
        self.assertEqual(sorted(p.name for p in self.raw.iterdir()), ["01-bandit.json", "run-manifest.json"])
        self.assertEqual(json.loads((self.raw / "01-bandit.json").read_text())["results"][0]["code"], CANARY)
        self.assertEqual(stat.S_IMODE(self.raw.stat().st_mode), 0o700)
        for path in self.raw.iterdir():
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        self.assertEqual(result.report["imports"][0]["input"], 1)
        text = json.dumps(result.report)
        self.assertNotIn(CANARY, text)
        self.assertNotIn("raw_files", text)
        self.assertNotIn("crab-run-", text)
        self.assertEqual(result.exit_code, 1)

    def test_manifest_replays_the_engine_result(self):
        result = pipeline.execute(self.options())
        manifest = json.loads((self.raw / "run-manifest.json").read_text())
        self.assertEqual(manifest, {"version": 1, "revision": "abc123", "reports": [
            {"producer": "bandit", "status": "complete", "version": "1.8.6", "rule_pack": "bandit-default",
             "file": "01-bandit.json"}]})
        if jsonschema is not None:
            schema = json.loads((ROOT / "crab_risk_scan/schemas/run-manifest-v1.schema.json").read_text())
            jsonschema.Draft202012Validator(schema).validate(manifest)
        self.assertEqual(reporting.manifest(self.raw / "run-manifest.json")[0], "abc123")
        replay = pipeline.execute(ScanOptions(self.target, engines="none", run_manifest=self.raw / "run-manifest.json",
                                              revision="abc123"))
        self.assertEqual([f["fingerprint"] for f in replay.report["findings"]],
                         [f["fingerprint"] for f in result.report["findings"]])
        self.assertEqual(replay.report["imports"][0]["origin"], "manifest")

    def test_missing_lockfile_stays_partial_on_manifest_replay(self):
        (self.target / "uv.lock").touch()
        for db in (self.cache / "trivy/db/trivy.db", engines.osv_database_dir(self.cache) / "PyPI/all.zip"):
            db.parent.mkdir(parents=True)
            db.touch()
        paths = {}
        for tool, flag, doc in (
            ("trivy", "--output", {"SchemaVersion": 2, "ArtifactType": "filesystem", "Results": []}),
            ("osv-scanner", "--output-file", {"results": []}),
        ):
            body = ("if sys.argv[1] == 'version': print('{}'); sys.exit(0)\n"
                    f"out = sys.argv[sys.argv.index({flag!r}) + 1]\n"
                    f"open(out, 'w').write(json.dumps({doc!r}))\n")
            paths[tool] = fake_engine(self.base / "bin" / tool, body, version="1.2.3")

        live = pipeline.execute(self.options(engines="trivy,osv-scanner", engine_paths=paths))
        self.assertIsNone(live.raw_error)
        self.assertEqual([e["path"] for e in live.report["errors"]], ["uv.lock", "uv.lock"])
        manifest = self.raw / "run-manifest.json"
        replay = pipeline.execute(ScanOptions(self.target, engines="none", run_manifest=manifest))
        for result in (live, replay):
            self.assertEqual(result.exit_code, 2)
            self.assertEqual([(i["producer"], i["status"], i.get("reason")) for i in result.report["imports"]],
                             [("trivy", "partial", "lockfile_not_reported"), ("osv", "partial", "lockfile_not_reported")])
            self.assertEqual([e["reason"] for e in result.report["errors"]], ["lockfile_not_reported"] * 2)
        self.assertNotIn("uv.lock", manifest.read_text())

    def test_invalid_report_is_kept_and_replays_its_reason(self):
        body = "open(sys.argv[sys.argv.index('-o') + 1], 'w').write('{not json " + CANARY + "')\n"
        result = pipeline.execute(self.options(body))
        self.assertEqual(result.report["errors"], [{"input": 1, "producer": "bandit",
                                                    "reason": "invalid_report.json_syntax"}])
        self.assertIn(CANARY, (self.raw / "01-bandit.json").read_text())
        replay = pipeline.execute(ScanOptions(self.target, engines="none", run_manifest=self.raw / "run-manifest.json",
                                              revision="abc123"))
        self.assertEqual(replay.report["errors"][0]["reason"], "invalid_report.json_syntax")

    def test_failed_engines(self):
        cases = {
            "timeout": ("open(sys.argv[sys.argv.index('-o') + 1], 'w').write('{\"partial\": ')\n"
                        "time.sleep(30)\n", ["01-bandit.json"]),
            "exit_status": ("sys.exit(5)\n", []),
            "missing_report": ("sys.exit(0)\n", []),
        }
        for reason, (body, files) in cases.items():
            with self.subTest(reason=reason):
                result = pipeline.execute(self.options(body, engine_timeout=1))
                self.assertIsNone(result.raw_error)
                self.assertEqual(result.report["imports"][0]["reason"], reason)
                self.assertEqual(sorted(p.name for p in self.raw.iterdir()), files + ["run-manifest.json"])
                self.assertEqual(json.loads((self.raw / "run-manifest.json").read_text())["reports"], [
                    {"producer": "bandit", "status": "failed", "version": "1.8.6", "rule_pack": "bandit-default",
                     "reason": reason}])
                self.remove_raw()

    def remove_raw(self):
        for path in self.raw.iterdir():
            path.unlink()
        self.raw.rmdir()

    def test_symlinked_report_is_refused(self):
        outside = self.base / "outside.txt"
        outside.write_text(CANARY)
        body = f"os.symlink({str(outside)!r}, sys.argv[sys.argv.index('-o') + 1])\n"
        result = pipeline.execute(self.options(body))
        self.assertEqual(result.raw_error, "symlink")
        self.assertFalse((self.raw / "01-bandit.json").exists())
        self.assertNotIn(CANARY, "".join(p.read_text() for p in self.raw.iterdir()))

    def test_fifo_report_is_refused_without_blocking(self):
        body = "os.mkfifo(sys.argv[sys.argv.index('-o') + 1])\n"
        result = pipeline.execute(self.options(body))
        self.assertEqual(result.raw_error, "not_regular_file")

    def test_imported_reports_are_not_copied(self):
        saved = self.base / "saved.json"
        saved.write_text(json.dumps({"results": [], "errors": []}))
        result = pipeline.execute(self.options(imports=[("bandit", saved)]))
        self.assertEqual([i["origin"] for i in result.report["imports"]], ["engine", "report"])
        self.assertEqual(sorted(p.name for p in self.raw.iterdir()), ["01-bandit.json", "run-manifest.json"])
        self.assertEqual(len(json.loads((self.raw / "run-manifest.json").read_text())["reports"]), 1)

    def test_no_manifest_without_a_revision(self):
        with mock.patch.object(reporting, "snapshot", return_value=(None, None, None)):
            result = pipeline.execute(self.options(revision=None))
        self.assertIsNone(result.raw_error)
        self.assertEqual([p.name for p in self.raw.iterdir()], ["01-bandit.json"])

    def test_copies_are_kept_when_the_scan_raises(self):
        with mock.patch.object(pipeline, "collect", side_effect=RuntimeError("boom")), \
                self.assertRaises(RuntimeError):
            pipeline.execute(self.options())
        self.assertTrue((self.raw / "01-bandit.json").is_file())

    def test_engines_that_finished_are_kept_when_a_later_engine_is_interrupted(self):
        shellcheck = fake_engine(self.base / "bin" / "shellcheck", "print('[]')\n", version="version: 0.11.0")
        (self.target / "a.sh").write_text("echo $1\n")
        real = engines.run_engine

        def interrupted(engine, ctx, timeout):
            if engine.name == "shellcheck":
                raise KeyboardInterrupt
            return real(engine, ctx, timeout)

        options = self.options(engines="bandit,shellcheck")
        options.engine_paths["shellcheck"] = shellcheck
        with mock.patch.object(engines, "run_engine", interrupted), \
                self.assertRaises(KeyboardInterrupt) as raised:
            pipeline.execute(options)
        self.assertIsNone(raised.exception.raw_error)
        self.assertEqual(sorted(p.name for p in self.raw.iterdir()), ["01-bandit.json", "run-manifest.json"])
        self.assertEqual([e["producer"] for e in json.loads((self.raw / "run-manifest.json").read_text())["reports"]],
                         ["bandit"])

    def test_a_failing_copy_never_replaces_the_scan_result(self):
        with mock.patch.object(rawreports, "keep", side_effect=OSError(28, "no space")):
            result = pipeline.execute(self.options())
        self.assertEqual((result.raw_error, result.exit_code), ("write_failed", 1))
        with mock.patch.object(rawreports, "keep", side_effect=OSError(28, "no space")), \
                mock.patch.object(pipeline, "collect", side_effect=ValueError("boom")), \
                self.assertRaisesRegex(ValueError, "boom") as raised:
            pipeline.execute(self.options(keep_raw=self.base / "raw2"))
        self.assertEqual(raised.exception.raw_error, "write_failed")

    def test_shellcheck_batches_are_kept_when_merging_fails(self):
        (self.target / "a.sh").write_text("echo $1\n")
        shellcheck = fake_engine(self.base / "bin" / "shellcheck", "print('not json')\n", version="version: 0.11.0")
        result = pipeline.execute(ScanOptions(self.target, engines="shellcheck", cache_dir=self.cache,
                                              engine_paths={"shellcheck": shellcheck}, keep_raw=self.raw,
                                              revision="abc123"))
        self.assertEqual(result.report["imports"][0]["reason"], "invalid_report")
        self.assertEqual(sorted(p.name for p in self.raw.iterdir()),
                         ["01-shellcheck.batch-0.json", "run-manifest.json"])

    def test_engines_without_keep_raw_record_nothing(self):
        options = self.options(keep_raw=None)
        results = engines.run_engines(options, Path(tempfile.mkdtemp(dir=self.base)))
        self.assertNotIn("raw_files", results[0][2])


class LimitTests(Folder):
    def inputs(self, *sizes):
        inputs = []
        for index, size in enumerate(sizes):
            path = self.base / f"r{index}.json"
            path.write_bytes(b"x" * size)
            inputs.append(("bandit", path, {"status": "complete", "version": "1", "rule_pack": "p",
                                            "raw_files": [("", path)]}))
        return inputs

    def test_large_files_are_truncated(self):
        with mock.patch.object(rawreports, "FILE_LIMIT", 10):
            self.assertIsNone(rawreports.keep(self.raw, self.inputs(25, 5), "rev"))
        self.assertEqual((self.raw / "01-bandit.truncated.json").read_bytes(), b"x" * 10)
        self.assertEqual((self.raw / "02-bandit.json").read_bytes(), b"x" * 5)
        files = [r["file"] for r in json.loads((self.raw / "run-manifest.json").read_text())["reports"]]
        self.assertEqual(files, ["01-bandit.truncated.json", "02-bandit.json"])

    def test_total_budget(self):
        with mock.patch.object(rawreports, "TOTAL_LIMIT", 12):
            self.assertEqual(rawreports.keep(self.raw, self.inputs(10, 10, 2), "rev"), "size_budget")
        self.assertEqual(sorted(p.name for p in self.raw.iterdir()),
                         ["01-bandit.json", "03-bandit.json", "run-manifest.json"])
        # A complete input without its file cannot be replayed, so the manifest leaves it out.
        self.assertEqual([r["file"] for r in json.loads((self.raw / "run-manifest.json").read_text())["reports"]],
                         ["01-bandit.json", "03-bandit.json"])

    def test_write_errors_become_a_token(self):
        real_open, real_close, created = os.open, os.close, set()

        def tracking_open(path, flags, *args, **kwargs):
            fd = real_open(path, flags, *args, **kwargs)
            if flags & os.O_CREAT and Path(path).name != rawreports.MANIFEST:
                created.add(fd)
            return fd

        def deferred_error(fd):
            real_close(fd)
            if fd in created:
                created.discard(fd)
                raise OSError(122, "Disk quota exceeded")

        with mock.patch.object(rawreports.os, "open", tracking_open), \
                mock.patch.object(rawreports.os, "close", deferred_error):
            self.assertEqual(rawreports.keep(self.raw, self.inputs(3, 4), "rev"), "write_failed")
        # Partial copies are removed; the manifest cannot list a complete input without its file.
        self.assertEqual([p.name for p in self.raw.iterdir()], ["run-manifest.json"])
        self.assertEqual(json.loads((self.raw / "run-manifest.json").read_text())["reports"], [])

    def test_a_failed_manifest_write_leaves_no_manifest(self):
        real_open, real_close, manifest = os.open, os.close, set()

        def tracking_open(path, flags, *args, **kwargs):
            fd = real_open(path, flags, *args, **kwargs)
            if flags & os.O_CREAT and Path(path).name == rawreports.MANIFEST:
                manifest.add(fd)
            return fd

        def deferred_error(fd):
            real_close(fd)
            if fd in manifest:
                manifest.discard(fd)
                raise OSError(122, "Disk quota exceeded")

        with mock.patch.object(rawreports.os, "open", tracking_open), \
                mock.patch.object(rawreports.os, "close", deferred_error):
            self.assertEqual(rawreports.keep(self.raw, self.inputs(3), "rev"), "write_failed")
        self.assertEqual([p.name for p in self.raw.iterdir()], ["01-bandit.json"])

    @unittest.skipUnless(POSIX, "directory descriptors are POSIX")
    def test_a_parent_replaced_by_a_link_after_validation_is_refused(self):
        parent, elsewhere = self.base / "debug", self.base / "elsewhere"
        parent.mkdir()
        elsewhere.mkdir()
        folder = rawreports.validate(parent / "raw", self.target, workspace=self.base / "ws")
        parent.rmdir()
        parent.symlink_to(elsewhere)
        self.assertEqual(rawreports.keep(folder, self.inputs(3), "rev", untrusted=(self.target, self.base)), "symlink")
        self.assertEqual(list(elsewhere.iterdir()), [])

    @unittest.skipUnless(POSIX, "directory descriptors are POSIX")
    def test_files_land_in_the_folder_that_was_created(self):
        # Renaming the new folder mid-copy and planting a link in its place cannot redirect the copies.
        moved, elsewhere = self.base / "moved", self.base / "elsewhere"
        elsewhere.mkdir()
        real_copy = rawreports._copy

        def swap_then_copy(source, folder, stem, budget):
            if not moved.exists():
                self.raw.rename(moved)
                self.raw.symlink_to(elsewhere)
            return real_copy(source, folder, stem, budget)

        with mock.patch.object(rawreports, "_copy", swap_then_copy):
            self.assertIsNone(rawreports.keep(self.raw, self.inputs(3), "rev"))
        self.assertEqual(sorted(p.name for p in moved.iterdir()), ["01-bandit.json", "run-manifest.json"])
        self.assertEqual(list(elsewhere.iterdir()), [])

    def test_existing_folder_is_never_reused(self):
        self.raw.mkdir()
        self.assertEqual(rawreports.keep(self.raw, self.inputs(3), "rev"), "exists")
        self.assertEqual(list(self.raw.iterdir()), [])

    def test_invalid_revision_skips_the_manifest(self):
        self.assertIsNone(rawreports.keep(self.raw, self.inputs(3), "not a token"))
        self.assertEqual([p.name for p in self.raw.iterdir()], ["01-bandit.json"])


@unittest.skipUnless(POSIX, "fake engines are POSIX scripts")
class CommandTests(Folder):
    def run_cli(self, command, *extra, body=BANDIT_OK):
        bandit = fake_engine(self.base / "bin" / "bandit", body)
        out = self.base / f"out-{command}"
        return subprocess.run([sys.executable, "-m", "crab_risk_scan", command, str(self.target), "--engines", "bandit",
                               "--engine-path", f"bandit={bandit}", "--cache-dir", str(self.cache),
                               "--revision", "abc123", "--output-dir", str(out), *map(str, extra)],
                              capture_output=True, text=True, cwd=ROOT), out

    def test_scan_and_ci_are_quiet_on_success_and_fail_closed(self):
        for command in ("scan", "ci"):
            with self.subTest(command=command):
                raw = self.base / f"raw-{command}"
                result, out = self.run_cli(command, "--keep-raw", raw)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertNotIn("raw", result.stderr)
                self.assertTrue((raw / "01-bandit.json").is_file())
                for path in out.iterdir():
                    self.assertNotIn(CANARY, path.read_text(errors="replace"))
                self.assertNotIn(CANARY, result.stdout + result.stderr)
                if command == "ci":
                    self.assertIsNone(json.loads((out / "crab-run.json").read_text())["raw_error"])
        # A refused copy is exit 2 after the outputs are written; the message is a fixed token.
        outside = self.base / "outside.txt"
        outside.write_text(CANARY)
        body = f"os.symlink({str(outside)!r}, sys.argv[sys.argv.index('-o') + 1])\n"
        for command, message in (("scan", "crab-risk-scan scan: error: cannot keep raw reports: symlink"),
                                 ("ci", "error: keeping raw reports failed: symlink")):
            with self.subTest(command=command, refused=True):
                result, out = self.run_cli(command, "--keep-raw", self.base / f"refused-{command}", body=body)
                self.assertEqual(result.returncode, 2)
                self.assertIn(message, result.stderr)
                self.assertNotIn(str(self.base), result.stderr)
                self.assertTrue((out / "report.json").is_file())
                if command == "ci":
                    self.assertEqual(json.loads((out / "crab-run.json").read_text())["raw_error"], "symlink")
        # The folder appears between validation and the copy: the copy refuses it, outputs are still written.
        race = self.base / "race"
        original = rawreports.keep

        def planted(folder, *args, **kwargs):
            Path(folder).mkdir()
            return original(folder, *args, **kwargs)

        with mock.patch.object(rawreports, "keep", planted):
            result = pipeline.execute(self.options(keep_raw=race))
        self.assertEqual(result.raw_error, "exists")

    def test_ci_refuses_a_folder_inside_the_workspace_and_a_link_planted_there(self):
        # A monorepo job scans a subdirectory; the rest of the checkout is untrusted too.
        elsewhere = self.base / "elsewhere"
        elsewhere.mkdir()
        (self.base / "debug").symlink_to(elsewhere)
        env = {key: value for key, value in os.environ.items()
               if not key.startswith(("GITHUB_", "GITLAB_", "CI_", "BUILD_", "SYSTEM_", "TF_BUILD", "JENKINS_"))
               and key not in ("WORKSPACE", "CI")}
        env.update(GITHUB_ACTIONS="true", GITHUB_WORKSPACE=str(self.base))
        bandit = fake_engine(self.base / "bin" / "bandit", BANDIT_OK)
        for keep, message in ((self.base / "raw", "must not overlap the CI workspace"),
                              (self.base / "debug" / "raw", "must not overlap the CI workspace")):
            with self.subTest(keep=keep.name):
                result = subprocess.run([sys.executable, "-m", "crab_risk_scan", "ci", str(self.target),
                                         "--engines", "bandit", "--engine-path", f"bandit={bandit}",
                                         "--cache-dir", str(self.cache), "--output-dir", str(self.base / "out"),
                                         "--keep-raw", str(keep)], capture_output=True, text=True, cwd=ROOT, env=env)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertIn(message, result.stderr)
        self.assertFalse((self.base / "raw").exists())
        self.assertEqual(list(elsewhere.iterdir()), [])

    def test_a_refusal_after_the_scan_keeps_the_outputs(self):
        # The parent becomes a link between validation and the copy: the scan result stands, the copy fails.
        parent, elsewhere = self.base / "debug", self.base / "elsewhere"
        parent.mkdir()
        elsewhere.mkdir()
        original = rawreports.keep

        def swapped(folder, *args, **kwargs):
            parent.rmdir()
            parent.symlink_to(elsewhere)
            return original(folder, *args, **kwargs)

        with mock.patch.object(rawreports, "keep", swapped):
            result = pipeline.execute(self.options(keep_raw=parent / "raw", keep_raw_roots=(self.target, self.base)))
        self.assertEqual(result.raw_error, "symlink")
        self.assertIsNotNone(result.report)
        self.assertEqual(list(elsewhere.iterdir()), [])



@unittest.skipUnless(POSIX, "uses a symlink alias for the output folder")
class OutputGuardTests(Folder):
    """Once both folders exist, identity decides: aliases a name check cannot see (8.3 short names,
    NTFS stream syntax) are refused before anything is written into the output folder."""

    def setUp(self):
        super().setUp()
        self.raw.mkdir()
        (self.raw / "01-bandit.json").write_text(CANARY)
        self.alias = self.base / "alias"
        self.alias.symlink_to(self.raw)
        self.result = pipeline.ScanResult(report={}, sboms={}, exit_code=0, raw_folder=self.raw)

    def test_scan_refuses_an_output_dir_that_is_the_raw_folder(self):
        import argparse

        for output in (self.alias, self.alias / "nested", self.base):
            with self.subTest(output=output), self.assertRaisesRegex(ValueError, "overlaps the --keep-raw folder"):
                pipeline.write_scan_outputs(self.result, argparse.Namespace(output_dir=output, output=[]))
        self.assertEqual(sorted(p.name for p in self.raw.iterdir()), ["01-bandit.json", "nested"])
        self.assertEqual(list((self.raw / "nested").iterdir()), [])
        pipeline.guard_output_dir(self.raw, self.base / "elsewhere")

    def test_the_guard_never_follows_a_link_planted_in_the_checkout(self):
        from crab_risk_scan.reports import UnsafeOutputError

        outside = self.base / "outside"
        outside.mkdir()
        (self.target / "planted").symlink_to(outside)
        with self.assertRaises(UnsafeOutputError):
            pipeline.guard_output_dir(self.raw, self.target / "planted" / "out", untrusted=(self.target,))
        self.assertEqual(list(outside.iterdir()), [])

    def test_ci_writes_nothing_into_an_overlapping_output_dir(self):
        from crab_risk_scan import runner

        stderr = io.StringIO()
        code = runner.finish(self.result, directory=self.target, output_dir=self.alias,
                             platform=runner.Platform("local"), stdout=io.StringIO(), stderr=stderr)
        self.assertEqual(code, 2)
        self.assertIn("overlaps the --keep-raw folder", stderr.getvalue())
        self.assertEqual([p.name for p in self.raw.iterdir()], ["01-bandit.json"])
        with mock.patch("sys.stderr", io.StringIO()) as failed:
            runner._write_failed_run(self.alias, runner.Platform("local"), "t", "OSError", raw_folder=self.raw)
        self.assertIn("overlaps the --keep-raw folder", failed.getvalue())
        self.assertEqual([p.name for p in self.raw.iterdir()], ["01-bandit.json"])


class FailedCiRunTests(Folder):
    def test_scan_error_record_carries_the_raw_error(self):
        from crab_risk_scan import runner
        from crab_risk_scan.__main__ import build_parser

        out = self.base / "out"
        error = OSError(5, "boom")
        error.raw_error = "symlink"
        args = build_parser().parse_args(["ci", str(self.target), "--output-dir", str(out), "--engines", "bandit",
                                          "--cache-dir", str(self.cache), "--keep-raw", str(self.raw)])
        stderr = io.StringIO()
        with mock.patch.object(pipeline, "execute", side_effect=error), mock.patch("sys.stderr", stderr):
            self.assertEqual(runner.run_ci(args), 2)
        run = json.loads((out / "crab-run.json").read_text())
        self.assertEqual((run["scan_error"], run["raw_error"]), ("OSError", "symlink"))
        self.assertIn("error: keeping raw reports failed: symlink", stderr.getvalue())


class FailedScanRunTests(Folder):
    def test_scan_reports_the_raw_error_of_a_failed_scan(self):
        from crab_risk_scan.__main__ import main

        def failure(error, raw_error):
            error.raw_error = raw_error
            return error

        prefix = "crab-risk-scan scan: error: "
        lifecycle = "invalid lifecycle data (use a trusted file outside the checkout)"
        cases = [
            (failure(OSError(5, CANARY), "symlink"), f"{prefix}OSError\n{prefix}cannot keep raw reports: symlink\n"),
            # Mocked pairing: real lifecycle errors are raised before _run and never carry raw_error.
            (failure(ValueError(lifecycle), "write_failed"),
             f"{prefix}{lifecycle}\n{prefix}cannot keep raw reports: write_failed\n"),
            (failure(OSError(5, CANARY), None), f"{prefix}OSError\n"),
        ]
        single, out = self.base / "single.json", self.base / "out"
        for error, expected in cases:
            with self.subTest(error=type(error).__name__, raw_error=error.raw_error):
                stdout, stderr = io.StringIO(), io.StringIO()
                with mock.patch.object(pipeline, "execute", side_effect=error), mock.patch("sys.stderr", stderr), \
                        mock.patch("sys.stdout", stdout):
                    status = main(["scan", str(self.target), "--engines", "bandit", "--cache-dir", str(self.cache),
                                   "--keep-raw", str(self.raw), "--output", str(single), "--output-dir", str(out)])
                self.assertEqual(status, 2)
                self.assertEqual(stdout.getvalue(), "")
                self.assertEqual(stderr.getvalue(), expected)
                self.assertNotIn(CANARY, stderr.getvalue())
                self.assertNotIn("Traceback", stderr.getvalue())
                # The patched execute never creates the raw folder, so each case starts without one.
                self.assertFalse(single.exists() or out.exists() or self.raw.exists())


if __name__ == "__main__":
    unittest.main()
