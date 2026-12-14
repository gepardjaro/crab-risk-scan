"""Run the pinned engines through `scan` and `ci`.

The CI job installs them with `crab-risk-scan engines install --dest DIR` and sets CRAB_ENGINE_DIR=DIR/bin.
"""
import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from crab_risk_scan.engines import load_lock, run_engines
from crab_risk_scan.pipeline import ScanOptions
from test_reports import cli

CHECKOV_FIXTURES = Path(__file__).parent / "fixtures" / "checkov"


def mixed_checkov_target(tmp, variant):
    target = shutil.copytree(CHECKOV_FIXTURES / variant, Path(tmp) / "target")
    shutil.copytree(CHECKOV_FIXTURES / "chart", target / "chart")
    return target


def engine_run(test, target, engines, status, *extra):
    run = cli("scan", target, "--engines", engines, *extra)
    test.assertEqual(run.returncode, status, run.stderr + run.stdout[:3000])
    report = json.loads(run.stdout)
    for entry in report["imports"]:
        test.assertEqual((entry["origin"], entry["status"]), ("engine", "complete"), entry)
        test.assertIsNotNone(entry["producer_version"])
    return report


@unittest.skipUnless(os.getenv("CRAB_ENGINE_DIR"), "requires engines installed with `engines install`")
class LiveEngineTests(unittest.TestCase):
    def assert_checkov_coverage(self, report, kubernetes_count):
        entry, = report["imports"]
        self.assertEqual((entry["producer"], entry["origin"], entry["status"]), ("checkov", "engine", "complete"))
        self.assertEqual(entry["producer_version"], load_lock()["engines"]["checkov"]["version"])
        rows = {row["framework"]: row for row in entry["frameworks"]}
        self.assertEqual(rows["kubernetes"]["status"], "complete")
        self.assertEqual(rows["kubernetes"]["findings"], kubernetes_count)
        self.assertEqual(rows["cloudformation"]["status"], "complete")
        self.assertEqual((rows["helm"]["status"], rows["helm"]["reason"]), ("skipped", "offline"))
        self.assertNotIn("findings", rows["helm"])

    def test_checkov_mixed_scan_reports_failing_resources(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = mixed_checkov_target(tmp, "failing")
            report = engine_run(self, target, "checkov", 1)
        hits = {(f["rule"], f["framework"], f["resource"], f["path"], f["line"], f["end_line"])
                for f in report["findings"] if f["producer"] == "checkov"}
        self.assertIn(("CKV_K8S_21", "kubernetes", "ConfigMap.default.fixture-settings", "configmap.yaml", 1, 7), hits)
        self.assertIn(("CKV_AWS_21", "cloudformation", "AWS::S3::Bucket.FixtureBucket", "bucket.yaml", 3, 7), hits)
        self.assert_checkov_coverage(report, sum(f[1] == "kubernetes" for f in hits))

    def test_checkov_mixed_ci_reports_corrected_resources(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = mixed_checkov_target(tmp, "corrected")
            output = Path(tmp) / "results"
            summary_path = Path(tmp) / "summary.md"
            env = {"GITHUB_ACTIONS": "true", "GITHUB_WORKSPACE": str(target),
                   "GITHUB_STEP_SUMMARY": str(summary_path), "GITHUB_OUTPUT": str(Path(tmp) / "outputs")}
            # The bucket corrects versioning only; unrelated checks can still fail policy.
            with mock.patch.dict(os.environ, env):
                run = cli("ci", target, "--engines", "checkov", "--no-fail", "--output-dir", output)
            self.assertEqual(run.returncode, 0, run.stderr + run.stdout)
            report = json.loads((output / "report.json").read_text(encoding="utf-8"))
            summary = summary_path.read_text(encoding="utf-8")
        self.assert_checkov_coverage(report, 0)
        rules = {f["rule"] for f in report["findings"] if f["producer"] == "checkov"}
        self.assertNotIn("CKV_K8S_21", rules)
        self.assertNotIn("CKV_AWS_21", rules)
        self.assertRegex(run.stdout, r"checkov/kubernetes complete; findings: 0\b")
        self.assertIn("checkov/helm skipped (offline)", run.stdout)
        self.assertRegex(summary.lower(), r"kubernetes.*complete.*\b0\b")
        self.assertRegex(summary.lower(), r"helm.*skipped.*offline")

    def test_opengrep_language_pack(self):
        files = {
            "browser.js": ("node.innerHTML = html;", "node.textContent = html;"),
            "server.js": ("child_process.exec(command);", "child_process.execFile(file, args);"),
            "wrapper.ts": ("function render(x: string) { node.innerHTML = x; }",
                           "function render(x: string) { node.textContent = x; }"),
            "widget.tsx": ("const el = <div dangerouslySetInnerHTML={{__html: html}} />;",
                           "const el = <div>{html}</div>;"),
            "lib.rs": ("unsafe fn cast(x: u32) -> f32 { std::mem::transmute(x) }",
                       "fn cast(x: u32) -> f32 { f32::from_bits(x) }"),
        }
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "src"
            target.mkdir()
            for name, (positive, clean) in files.items():
                (target / name).write_text(positive)
                (target / ("safe_" + name)).write_text(clean)
            # Target-controlled ignore files must not hide results.
            (target / ".semgrepignore").write_text("*\n")
            (target / ".gitignore").write_text("*\n")
            report = engine_run(self, target, "opengrep", 1)
            self.assertEqual(report["imports"][0]["rule_pack"], "crab-opengrep-v3")
            hits = report["findings"]
            self.assertEqual({hit["path"] for hit in hits}, set(files))
            self.assertEqual(len(hits), len(files))
            self.assertTrue(all(hit["rule"].startswith("crab-") for hit in hits))

    def test_python_sql_interfile_trace(self):
        target = Path(__file__).resolve().parent / "fixtures" / "python_sql"
        with tempfile.TemporaryDirectory() as work:
            (_, path, meta), = run_engines(ScanOptions(target, engines="opengrep", offline=True), Path(work))
            self.assertEqual(meta["status"], "complete", meta)
            self.assertEqual(meta["version"], load_lock()["engines"]["opengrep"]["version"])
            report = json.loads(path.read_bytes())
        self.assertEqual(report["errors"], [])

        def span(loc):
            return (Path(loc["path"]).name, loc["start"]["line"], loc["start"]["col"],
                    loc["end"]["line"], loc["end"]["col"])

        def endpoints(steps):
            for step in steps:
                if step["kind"] in ("source", "sink"):
                    yield step["kind"], span(step["location"])
                yield from endpoints(step["children"])

        hits = [row for row in report["results"] if row["check_id"] == "crab-python-request-sql"]
        # Only the constructed SQL argument, not the bound value on the same line
        # or either of the parameterized and fixed-identifier control queries.
        sql = ("database.py", 2, 20, 2, 80)
        self.assertEqual([span(row) for row in hits], [sql])
        self.assertEqual(list(endpoints(hits[0]["extra"]["dataflow_trace"])),
                         [("source", ("handler.py", 7, 14, 7, 38)), ("sink", sql)])

    def test_python_request_url_and_path_sinks(self):
        report = engine_run(self, Path(__file__).resolve().parent / "fixtures" / "python_flows", "opengrep", 1)
        hits = {(f["rule"], f["path"], f["line"]) for f in report["findings"]}
        # Positional, keyword and method-first URLs. Query parameters and the method stay clean.
        url = {("crab-python-request-url", "fetch.py", line) for line in (12, 17, 22, 27, 33)}
        # Positional and keyword file arguments, Path methods (also in a helper), safe_join under a
        # variable, parameter or request-derived base, and a read nested in secure_filename. A file
        # name served from a fixed directory, cleaned names, a constant base, a path that is only
        # built and an in-memory archive stay clean.
        path = {("crab-python-request-path", "files.py", line)
                for line in (15, 20, 26, 31, 36, 56, 61, 67, 72, 77, 82, 90)}
        self.assertEqual(hits, url | path)
        self.assertEqual(len(report["findings"]), len(hits))

    def test_pinned_powershell_module_scans_a_clean_script(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "hello.ps1").write_text("Write-Output 'hello'\n")
            report = engine_run(self, root, "psscriptanalyzer", 0)
            self.assertEqual(report["imports"][0]["producer_version"],
                             load_lock()["engines"]["psscriptanalyzer"]["version"])

    def test_gitleaks_later_line_columns_match_first_line(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            line = "token = 'SYNTHETIC_" + "9f8X1zd6Pw202k4UeCBQ'"
            (root / "synthetic.txt").write_text(line + "\n\n" + line + "\n", encoding="utf-8")
            report = engine_run(self, root, "gitleaks", 1)
            self.assertNotIn(line, json.dumps(report))
            self.assertEqual([(h["line"], h["column"], h["end_column"]) for h in report["findings"]],
                             [(1, 1, len(line) + 1), (3, 1, len(line) + 1)])

    def test_bandit_and_shellcheck(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "client.py").write_text("import ssl\nssl._create_unverified_context()  # nosec\n")
            (root / "script.sh").write_text('#!/bin/bash\necho $HOME\necho "$HOME"\n')
            (root / ".shellcheckrc").write_text("disable=SC2086\n")
            (root / ".bandit").write_text("[bandit]\nskips = B323\n")
            report = engine_run(self, root, "bandit,shellcheck", 1)
            self.assertEqual({f["producer"] for f in report["findings"]}, {"crab", "shellcheck", "bandit"})
            self.assertIn(2, [len(g["observations"]) for g in report["groups"]])

    def test_shellcheck_scans_shebang_only_scripts(self):
        # Issue #163: extensionless scripts are selected by their shell shebang.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "hooks").mkdir()
            (root / "hooks" / "pre-commit").write_text("#!/usr/bin/env bash\necho $HOME\n")
            (root / "envs").write_text("#!/usr/bin/env -S bash -e\necho $HOME\n")
            (root / "crlf").write_bytes(b"#!/bin/sh\r\necho $HOME\r\n")
            (root / "tool").write_text("#!/usr/bin/env python3\nprint('ok')\n")
            report = engine_run(self, root, "shellcheck", 1)
        hits = {(f["rule"], f["path"]) for f in report["findings"] if f["producer"] == "shellcheck"}
        self.assertEqual(hits, {("SC2086", "hooks/pre-commit"), ("SC2086", "envs"), ("SC2086", "crlf")})

    def test_auto_records_every_engine(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app.py").write_text("print('ok')\n")
            run = cli("scan", root, "--engines", "auto")
            report = json.loads(run.stdout)
            statuses = {i["producer"]: (i["status"], i.get("reason")) for i in report["imports"]}
            self.assertEqual(statuses["bandit"], ("complete", None))
            self.assertEqual(statuses["shellcheck"], ("skipped", "not_applicable"))
            self.assertEqual(statuses["trivy-image"], ("skipped", "not_applicable"))
            self.assertTrue(all(i["origin"] == "engine" for i in report["imports"]))

    @unittest.skipUnless(os.getenv("CRAB_TEST_ENGINE_MANIFEST"), "requires engines installed with --manifest")
    def test_strict_mode_verifies_the_installed_engines(self):
        manifest = os.environ["CRAB_TEST_ENGINE_MANIFEST"]
        run = cli("engines", "--engine-manifest", manifest, "--json")
        self.assertEqual(run.returncode, 0, run.stderr)
        recorded = json.loads(Path(manifest).read_text(encoding="utf-8"))["engines"]
        rows = {row["name"]: row["status"] for row in json.loads(run.stdout)}
        self.assertEqual({tool: rows[tool] for tool in recorded}, {tool: "ok" for tool in recorded})
        self.assertTrue({"bandit", "checkov", "gitleaks", "syft"} <= set(recorded))
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "client.py").write_text("import ssl\nssl._create_unverified_context()\n")
            engine_run(self, root, "bandit,gitleaks", 1, "--engine-manifest", manifest)
