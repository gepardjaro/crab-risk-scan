import argparse
import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from crab_risk_scan import enginepolicy, netpolicy, pipeline
from crab_risk_scan.pipeline import ScanOptions

ROOT = Path(__file__).resolve().parents[1]
DEMO = ROOT / "examples/demo"


def parse(*argv):
    parser = argparse.ArgumentParser()
    pipeline.add_scan_arguments(parser)
    return parser.parse_args([str(a) for a in argv])


def cli(*args, env=None):
    return subprocess.run([sys.executable, "-m", "crab_risk_scan", *map(str, args)], capture_output=True,
                          text=True, cwd=ROOT, env=env)


class Folder(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name).resolve()


class OptionTests(Folder):
    def test_defaults(self):
        with mock.patch.object(netpolicy, "system_policy_path", return_value=None), \
                mock.patch.object(enginepolicy, "system_policy_path", return_value=None), \
                mock.patch.dict(os.environ, {netpolicy.ENVIRONMENT: "", enginepolicy.ENVIRONMENT: ""}):
            options = pipeline.options_from_args(parse(self.base))
        self.assertEqual(options, ScanOptions(self.base, network_policy=netpolicy.NO_POLICY,
                                              engine_policy=enginepolicy.NO_POLICY))
        self.assertTrue(options.offline)
        self.assertEqual(options.engine_timeout, 900)

    def test_full_surface(self):
        engine = self.base / "bin" / "gitleaks"
        args = parse(DEMO, "--engines", "bandit,gitleaks", "--trivy", "t.json", "--bandit", "b.json",
                     "--sarif", "s.sarif", "--trivy-image", "i.json", "--run-manifest", "run.json",
                     "--revision", "abc123", "--branch", "feature/x", "--repository", "https://example.test/r",
                     "--image", "app:1", "--policy", "p.json", "--exceptions", "e.json", "--fail-on", "none",
                     "--new-since", "base.json", "--epss", "epss.csv.gz", "--kev", "kev.json", "--online",
                     "--cache-dir", self.base / "cache", "--engine-path", f"gitleaks={engine}",
                     "--engine-timeout", "30", "--output", "out.json", "--format", "markdown")
        options = pipeline.options_from_args(args)
        self.assertEqual(options.engines, "bandit,gitleaks")
        self.assertEqual(options.imports, [("trivy", Path("t.json")), ("bandit", Path("b.json")),
                                           ("sarif", Path("s.sarif")), ("trivy-image", Path("i.json"))])
        self.assertEqual((options.revision, options.branch, options.repository, options.image),
                         ("abc123", "feature/x", "https://example.test/r", "app:1"))
        self.assertEqual(options.fail_on, "none")
        self.assertFalse(options.offline)
        self.assertEqual(options.engine_paths, {"gitleaks": engine})
        self.assertEqual(options.engine_timeout, 30)
        self.assertEqual(options.sbom_formats, [])
        self.assertEqual(args.format, "markdown")

    def test_sbom_formats(self):
        self.assertEqual(pipeline.options_from_args(parse(DEMO, "--sbom")).sbom_formats, ["cyclonedx-json"])
        options = pipeline.options_from_args(parse(DEMO, "--output", "x.spdx.json", "--output", "r.json"))
        self.assertEqual(options.sbom_formats, ["cyclonedx-json", "spdx-json"])
        options = pipeline.options_from_args(parse(DEMO, "--output", "bom.cdx.json"))
        self.assertEqual(options.sbom_formats, ["cyclonedx-json"])
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            parse("repo", "--sbom", "--inventory", "bom.json")

    def test_invalid_options(self):
        rejected = [("repo", "--repository", "https://user:SYNTHETIC_CANARY@example.test/r"),
                    ("repo", "--repository", "ftp://example.test/r"),
                    ("repo", "--engine-path", "gitleaks=relative/gitleaks"),
                    ("repo", "--engine-path", "unknown=/x"),
                    ("repo", "--engine-timeout", "0"),
                    ("repo", "--fail-on", "severe"),
                    ("repo", "--revision", "bad revision"),
                    ("repo", "--image", "-x")]
        for argv in rejected:
            with self.subTest(argv=argv), contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                parse(*argv)
        target = self.base / "repo"
        target.mkdir()
        inconsistent = [(target, "--engines", "semgrep"), (target, "--engines", "trivy-image"),
                        (target, "--cache-dir", target / "cache"), (target, "--mojo-grammar", "relative.so"),
                        (target, "--engine-path", f"gitleaks={self.base / 'a'}",
                         "--engine-path", f"gitleaks={self.base / 'b'}")]
        for argv in inconsistent:
            with self.subTest(argv=argv), self.assertRaises(ValueError):
                pipeline.options_from_args(parse(*argv))


class ScanPathTests(Folder):
    def assert_refused(self, target, message, *flags):
        single, out = self.base / "single.json", self.base / "out"
        for command in ("scan", "ci"):
            with self.subTest(command=command, target=target, flags=flags):
                run = cli(command, target, *flags, "--output", single, "--output-dir", out)
                self.assertEqual((run.returncode, run.stdout), (2, ""), run.stderr)
                self.assertEqual(run.stderr, f"crab-risk-scan {command}: error: {message}\n")
                self.assertFalse(single.exists())
                self.assertFalse(out.exists())

    def symlink(self, link, target):
        try:
            link.symlink_to(target, target_is_directory=True)
        except (OSError, NotImplementedError):
            self.skipTest("symbolic links are not available")

    def test_missing_and_file_targets_do_not_produce_reports(self):
        target = self.base / "private_canary"
        self.assert_refused(target, "scan target does not exist", "--engines", "all", "--sbom")
        target.write_text("x = 1\n")
        self.assert_refused(target, "scan target is not a directory", "--engines", "all", "--sbom")

    def test_symlink_target_with_or_without_trailing_separator(self):
        alias = self.base / "alias"
        self.symlink(alias, DEMO)
        for target in (str(alias), str(alias) + os.sep):
            self.assert_refused(target, "scan target is a symbolic link. Pass the real directory",
                                "--engines", "all", "--sbom")

    def test_symlink_loops_fail_before_scan_or_ci_output(self):
        first, second = self.base / "private_canary", self.base / "other"
        self.symlink(first, second)
        self.symlink(second, first)
        flags = ("--engines", "none")
        self.assert_refused(first, "scan target is a symbolic link. Pass the real directory", *flags)
        # lstat reports a missing child on Windows and ELOOP on POSIX when a parent is a loop.
        message = "scan target does not exist" if os.name == "nt" else "cannot inspect scan target"
        self.assert_refused(first / "repo", message, *flags)
        for engines in ("none", "gitleaks"):
            self.assert_refused(DEMO, "--cache-dir: unsafe engine cache path",
                                "--engines", engines, "--cache-dir", first)
        self.assert_refused(DEMO, "--ownership-root must contain the scanned directory",
                            *flags, "--codeowners", "auto", "--ownership-root", first)
        self.assert_refused(DEMO, "--mojo-grammar requires a trusted library outside the scanned directory",
                            *flags, "--mojo-grammar", first)

    def test_ci_ownership_rejects_looped_workspace(self):
        loop = self.base / "private_canary"
        self.symlink(loop, loop)
        env = dict(os.environ, GITHUB_ACTIONS="true", GITHUB_WORKSPACE=str(loop))
        out = self.base / "out"
        run = cli("ci", DEMO, "--engines", "none", "--codeowners", "auto", "--output-dir", out, env=env)
        self.assertEqual((run.returncode, run.stdout), (2, ""), run.stderr)
        self.assertEqual(run.stderr, "crab-risk-scan ci: error: cannot resolve CI workspace\n")
        self.assertFalse(out.exists())

    def test_ci_ownership_falls_back_to_target_for_missing_host_workspace(self):
        options = pipeline.options_from_args(parse(DEMO, "--codeowners", "auto"), workspace=self.base / "host")
        self.assertEqual((options.ownership.root, options.ownership.prefix), (DEMO, ""))


class ExecuteTests(Folder):
    def test_exit_statuses(self):
        clean = self.base / "clean"
        clean.mkdir()
        (clean / "ok.py").write_text("print(1)\n")
        self.assertEqual(pipeline.execute(ScanOptions(clean, engines="none")).exit_code, 0)
        result = pipeline.execute(ScanOptions(DEMO, engines="none"))
        self.assertEqual(result.exit_code, 1)
        self.assertEqual(result.sboms, {})
        self.assertEqual(pipeline.execute(ScanOptions(DEMO, engines="none", fail_on="high")).exit_code, 0)
        self.assertEqual(pipeline.execute(ScanOptions(self.base / "absent", engines="none")).exit_code, 2)
        broken = self.base / "broken.json"
        broken.write_text("{")
        result = pipeline.execute(ScanOptions(clean, engines="none", imports=[("bandit", broken)]))
        self.assertEqual(result.exit_code, 2)
        self.assertEqual(result.report["imports"][0]["origin"], "report")

    def test_missing_engines(self):
        empty = self.base / "empty"
        empty.mkdir()
        with mock.patch.dict(os.environ, {"CRAB_ENGINE_DIR": str(empty), "PATH": str(empty)}):
            auto = pipeline.execute(ScanOptions(DEMO, engines="auto"))
            required = pipeline.execute(ScanOptions(DEMO, engines="all"))
        self.assertEqual(auto.exit_code, 1)
        imports = {i["producer"]: i for i in auto.report["imports"]}
        for producer in ("bandit", "opengrep"):
            entry = imports[producer]
            self.assertEqual((entry["origin"], entry["status"], entry["reason"]),
                             ("engine", "skipped", "not_installed"), producer)
        self.assertEqual((imports["shellcheck"]["status"], imports["shellcheck"]["reason"]),
                         ("skipped", "not_applicable"))
        self.assertEqual(required.exit_code, 2)
        failed = {i["producer"] for i in required.report["imports"] if i["status"] == "failed"}
        self.assertEqual(failed, {"opengrep", "bandit", "gitleaks", "checkov"})

    def test_sbom_without_syft_is_an_error(self):
        empty = self.base / "empty"
        empty.mkdir()
        with mock.patch.dict(os.environ, {"CRAB_ENGINE_DIR": str(empty), "PATH": str(empty)}):
            result = pipeline.execute(ScanOptions(DEMO, engines="none", sbom_formats=["cyclonedx-json"]))
        self.assertEqual(result.exit_code, 2)
        self.assertIn({"reason": "sbom_not_installed", "producer": "syft"}, result.report["errors"])
        self.assertNotIn("inventory", result.report)


class OutputTests(Folder):
    def test_output_files_and_directory(self):
        out = self.base / "out"
        run = cli("scan", DEMO, "--engines", "none", "--output", self.base / "single.sarif",
                  "--output-dir", out)
        self.assertEqual(run.returncode, 1, run.stderr)
        self.assertEqual(run.stdout, "")
        self.assertEqual(sorted(p.name for p in out.iterdir()), sorted(pipeline.DIRECTORY_OUTPUTS))
        report = json.loads((out / "report.json").read_text(encoding="utf-8"))
        self.assertEqual(report["schema_version"], 3)
        self.assertEqual(json.loads((self.base / "single.sarif").read_text(encoding="utf-8"))["version"], "2.1.0")
        self.assertIn("CRAB-PY-001", (out / "report.csv").read_text(encoding="utf-8"))

    def test_stdout_format_and_unknown_extension(self):
        run = cli("scan", DEMO, "--engines", "none", "--format", "sarif")
        self.assertEqual(run.returncode, 1, run.stderr)
        self.assertEqual(json.loads(run.stdout)["version"], "2.1.0")
        target = self.base / "report.txt"
        run = cli("scan", DEMO, "--engines", "none", "--output", target, "--format", "markdown")
        self.assertEqual(run.returncode, 1, run.stderr)
        self.assertIn("CRAB-CTR-001", target.read_text(encoding="utf-8"))
        run = cli("scan", DEMO, "--engines", "none", "--output", self.base / "report.unknown")
        self.assertEqual(run.returncode, 2)
        self.assertIn("cannot write outputs", run.stderr)

    def test_usage_errors_exit_2(self):
        run = cli("scan", DEMO, "--engines", "semgrep")
        self.assertEqual(run.returncode, 2)
        self.assertIn("unknown engine", run.stderr)

    def test_rejected_image_options_exit_2_without_outputs(self):
        # Deterministic: the default is offline and execute() refuses these before any engine runs.
        invalid = self.base / "invalid.json"
        invalid.write_text("[]", encoding="utf-8")
        archive = self.base / "image.tar"  # never created: the lifecycle file is refused before it is opened
        cases = [
            (("--image-secrets",), "--image-secrets requires at least one local image archive"),
            (("--image-lifecycle", invalid), "--image-lifecycle requires at least one local image archive"),
            (("--image-archive", archive, "--image-lifecycle", invalid),
             "invalid lifecycle data (use a trusted file outside the checkout)"),
            (("--image-reference-policy", invalid),
             "invalid image reference policy (use a trusted file outside the checkout)"),
        ]
        single, out = self.base / "single.json", self.base / "out"
        for flags, message in cases:
            with self.subTest(flags=flags[0::2]):
                run = cli("scan", DEMO, "--engines", "none", *flags, "--output", single, "--output-dir", out)
                self.assertEqual(run.returncode, 2, run.stderr)
                self.assertEqual(run.stdout, "")
                self.assertNotIn("Traceback", run.stderr)
                self.assertEqual(run.stderr, f"crab-risk-scan scan: error: {message}\n")
                self.assertFalse(single.exists())
                self.assertFalse(out.exists())

    def test_execute_error_is_one_plain_line(self):
        from crab_risk_scan.__main__ import main

        class Detail(ValueError):
            pass

        cases = [
            (ValueError("##[error]bad\nnext"), "crab-risk-scan scan: error: # #[error]bad?next\n"),
            # A subclass may carry input-derived text, so only its class name is shown.
            (Detail("private_canary"), "crab-risk-scan scan: error: Detail\n"),
            # An OSError may carry a path, so only its class name is shown, as `ci` does (#225).
            (OSError("private_canary"), "crab-risk-scan scan: error: OSError\n"),
            (PermissionError("private_canary"), "crab-risk-scan scan: error: PermissionError\n"),
        ]
        for error, expected in cases:
            with self.subTest(error=type(error).__name__):
                stderr = io.StringIO()
                with mock.patch.object(pipeline, "execute", side_effect=error), contextlib.redirect_stderr(stderr):
                    self.assertEqual(main(["scan", str(DEMO), "--engines", "none"]), 2)
                self.assertEqual(stderr.getvalue(), expected)
                self.assertNotIn("private_canary", stderr.getvalue())

    def test_osv_selects_osv_scanner(self):
        # The engine path does not exist, so the selected engine fails whatever is installed on the host.
        target = self.base / "repo"
        target.mkdir()
        (target / "requirements.txt").write_text("synthetic-package==1.0.0\n", encoding="utf-8")
        saved = self.base / "osv.json"
        run = cli("scan", target, "--engines", "osv", "--engine-path", f"osv-scanner={self.base / 'missing' / 'osv'}",
                  "--output", saved)
        self.assertNotIn("unknown engine", run.stderr)
        imports = json.loads(saved.read_text(encoding="utf-8"))["imports"]
        self.assertEqual([(item["producer"], item["status"]) for item in imports], [("osv", "failed")])
        run = cli("scan", target, "--engines", "nosuch", "--output", self.base / "nosuch.json")
        self.assertEqual(run.returncode, 2)
        self.assertIn("unknown engine", run.stderr)
        self.assertIn("osv is accepted for osv-scanner", run.stderr)
        self.assertFalse((self.base / "nosuch.json").exists())

    def test_report_and_gate(self):
        saved = self.base / "demo.json"
        self.assertEqual(cli("scan", DEMO, "--engines", "none", "--output", saved).returncode, 1)
        rendered = self.base / "demo.md"
        run = cli("report", saved, "--output", rendered)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertIn("CRAB-PY-001", rendered.read_text(encoding="utf-8"))
        run = cli("report", saved, "--format", "csv")
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertIn("CRAB-CTR-001", run.stdout)
        gate = cli("gate", saved)
        self.assertEqual(gate.returncode, 1, gate.stderr)
        self.assertFalse(json.loads(gate.stdout)["passed"])
        gate = cli("gate", saved, "--fail-on", "high")
        self.assertEqual(gate.returncode, 0, gate.stderr)
        self.assertTrue(json.loads(gate.stdout)["passed"])
        legacy = self.base / "legacy.json"
        legacy.write_text(json.dumps({"schema_version": 2}))
        self.assertEqual(cli("gate", legacy).returncode, 2)
        self.assertEqual(cli("report", legacy, "--format", "json").returncode, 2)

    def broken_compose(self, name="repo"):
        repo = self.base / name
        repo.mkdir(parents=True)
        (repo / "docker-compose.yml").write_text("services:\n  web: [\n", encoding="utf-8")
        return self.base / name.split("/")[0]

    def test_incomplete_scan_and_gate_explain_exit_2_on_stderr(self):
        saved = self.base / "report.json"
        run = cli("scan", self.broken_compose(), "--engines", "none", "--output", saved,
                  "--output-dir", self.base / "out")
        self.assertEqual((run.returncode, run.stdout), (2, ""))
        errors = json.loads(saved.read_text(encoding="utf-8"))["errors"]
        self.assertEqual([e["path"] for e in errors], ["docker-compose.yml"])
        self.assertTrue(errors[0]["reason"].startswith("compose_invalid"))
        expected = ["crab-risk-scan scan: incomplete: 1 error", f"  docker-compose.yml: {errors[0]['reason']}"]
        self.assertEqual(run.stderr.splitlines(), expected)
        gate = cli("gate", saved)
        self.assertEqual(gate.returncode, 2)
        self.assertIn("passed", json.loads(gate.stdout))
        self.assertEqual(gate.stderr.splitlines(), ["crab-risk-scan gate: incomplete: 1 error", expected[1]])
        gate = cli("gate", saved, "--fail-on", "none")
        self.assertEqual(gate.returncode, 2)
        self.assertIn("gate: incomplete", gate.stderr)

    def test_complete_scan_prints_no_error_summary(self):
        run = cli("scan", DEMO, "--engines", "none", "--output", self.base / "r.json")
        self.assertEqual(run.returncode, 1)
        self.assertNotIn("incomplete", run.stderr)

    def test_error_summary_sanitises_hostile_paths(self):
        # Windows file names cannot hold C0 controls such as ESC or a newline, but can hold C1 CSI.
        names = {"x\x9b31m##[error]y": "  x?31m# #[error]y/docker-compose.yml: compose_invalid"}
        if os.name != "nt":
            names["x\x1b[31m\n##[error]y"] = "  x?[31m?# #[error]y/docker-compose.yml: compose_invalid"
        for index, (name, expected) in enumerate(names.items()):
            with self.subTest(expected=expected):
                run = cli("scan", self.broken_compose(f"repo{index}/{name}"), "--engines", "none",
                          "--output", self.base / f"r{index}.json")
                self.assertEqual((run.returncode, run.stdout), (2, ""))
                self.assertFalse({"\x1b", "\x9b"} & set(run.stderr))
                lines = run.stderr.splitlines()
                self.assertEqual(len(lines), 2)
                self.assertTrue(lines[1].startswith(expected), lines)

    def test_error_lines_locations_and_cap(self):
        from crab_risk_scan.runner import error_lines
        errors = [{"path": "a\x9bb", "reason": "walk_error"}, {"input": 2, "producer": "trivy", "reason": "x"},
                  {"input": True, "producer": "syft", "reason": "y"}, {"reason": "invalid_policy"}, "junk",
                  *({"producer": "crab", "reason": f"r{i}"} for i in range(20))]
        lines = error_lines(errors)
        self.assertEqual(lines[:5], ["  a?b: walk_error", "  input 2 (trivy): x", "  syft: y",
                                     "  invalid_policy", "  invalid_reason"])
        self.assertEqual(len(lines), 21)
        self.assertEqual(lines[-1], "  ... and 5 more")
        self.assertEqual(error_lines([{"path": "p" * 5000, "reason": "r"}]), ["  " + "p" * 256 + ": r"])
        # A saved report is untrusted: free text, non-strings and non-identifier producers are never echoed.
        hostile = [{"reason": "SECRET CANARY"}, {"producer": "CANARY prod", "reason": {"x": "CANARY"}},
                   {"input": 3, "producer": "CANARY x", "reason": "ok"}, {"path": ["CANARY"], "reason": "r"}]
        self.assertEqual(error_lines(hostile), ["  invalid_reason", "  invalid_reason", "  input 3: ok", "  r"])
        self.assertEqual(error_lines([{"path": " ::stop-commands::t/a", "reason": "r"}, {"reason": "::error::x"}]),
                         ["   : :stop-commands::t/a: r", "  : :error::x"])

    def test_rules_and_engines_listing(self):
        run = cli("rules")
        self.assertEqual(run.returncode, 0)
        self.assertTrue(Path(run.stdout.strip()).is_file())
        empty = self.base / "empty"
        empty.mkdir()
        env = dict(os.environ, CRAB_ENGINE_DIR=str(empty), PATH=str(empty))
        run = cli("engines", "--json", env=env)
        self.assertEqual(run.returncode, 0, run.stderr)
        rows = {row["name"]: row for row in json.loads(run.stdout)}
        self.assertEqual(rows["opengrep"]["pinned"], "2.0.0")
        self.assertEqual(rows["syft"]["status"], "not_installed")
        self.assertEqual(rows["trivy"]["engines"], ["trivy", "trivy-image"])
