"""--keep-raw: opt-in private copies of raw engine reports (#135 item 5)."""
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
        (self.base / "existing").mkdir()
        cases = [(self.base / "existing", ()), (self.base / "file", ()), (self.base / "missing" / "raw", ()),
                 (self.target / "raw", ()), (self.base / "out" / "raw", ("--output-dir", self.base / "out")),
                 (self.base / "out", ("--output-dir", self.base / "out" / "nested")),
                 (self.cache / "raw", ()), (self.base, ()),
                 (self.raw, ("--engines", "none"))]
        if POSIX:
            (self.base / "dangling").symlink_to(self.base / "nowhere")
            cases.append((self.base / "dangling", ()))
        self.cache.mkdir()
        for path, extra in cases:
            with self.subTest(path=path, extra=extra), self.assertRaises(ValueError):
                self.parse(self.target, "--keep-raw", path, "--cache-dir", self.cache, *extra)
        with mock.patch.dict(os.environ, {"CRAB_CACHE_DIR": str(self.base / "envcache")}), \
                self.assertRaises(ValueError):
            self.parse(self.target, "--keep-raw", self.base / "envcache" / "raw")
        self.assertFalse(any(p.name == "raw" for p in self.base.rglob("*")))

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
        # ci's default artifact folder is uploaded: the raw folder may not live inside it.
        result = subprocess.run([sys.executable, "-m", "crab_risk_scan", "ci", str(self.target), "--engines", "none",
                                 "--output-dir", str(self.base / "crab-results"),
                                 "--keep-raw", str(self.base / "crab-results" / "raw")],
                                capture_output=True, text=True, cwd=ROOT)
        self.assertEqual(result.returncode, 2)
        self.assertIn("--keep-raw", result.stderr)
        self.assertFalse((self.base / "crab-results").exists())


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
        secret = self.base / "outside.txt"
        secret.write_text(CANARY)
        body = f"os.symlink({str(secret)!r}, sys.argv[sys.argv.index('-o') + 1])\n"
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
        secret = self.base / "outside.txt"
        secret.write_text(CANARY)
        body = f"os.symlink({str(secret)!r}, sys.argv[sys.argv.index('-o') + 1])\n"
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


if __name__ == "__main__":
    unittest.main()
