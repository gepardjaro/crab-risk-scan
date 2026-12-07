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
            self.assertEqual(report["imports"][0]["rule_pack"], "crab-opengrep-v2")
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

    def test_pinned_powershell_module_scans_a_clean_script(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "hello.ps1").write_text("Write-Output 'hello'\n")
            report = engine_run(self, root, "psscriptanalyzer", 0)
            self.assertEqual(report["imports"][0]["producer_version"],
                             load_lock()["engines"]["psscriptanalyzer"]["version"])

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

    def test_image_archive_packages_and_inventory(self):
        from image_fixtures import Image, docker_legacy, layer_tar, oci_layout, write_dir, write_tar

        # An Alpine 3.18.0 package database entry for an OpenSSL release with published advisories.
        installed = (b"C:Q1AAAAAAAAAAAAAAAAAAAAAAAAAAA=\nP:libcrypto3\nV:3.1.0-r4\nA:x86_64\nS:1\nI:1\n"
                     b"T:Crypto library from openssl\nU:https://www.openssl.org/\nL:Apache-2.0\no:openssl\n\n")
        layer = layer_tar([("etc/", None), ("etc/alpine-release", b"3.18.0\n"),
                           ("etc/os-release", b'NAME="Alpine Linux"\nID=alpine\nVERSION_ID=3.18.0\n'),
                           ("lib/", None), ("lib/apk/", None), ("lib/apk/db/", None),
                           ("lib/apk/db/installed", installed)])
        image = Image("1000", layers=[layer])
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            root.mkdir()
            exports = {"oci-layout": write_dir(Path(tmp) / "layout", oci_layout(image)),
                       "docker-archive": write_tar(Path(tmp) / "legacy.tar", docker_legacy((image, ["app:1"])))}
            for name, path in exports.items():
                with self.subTest(export=name):
                    sbom = Path(tmp) / f"{name}.cdx.json"
                    run = cli("scan", root, "--engines", "trivy-image", "--image-archive", path, "--image-sbom", sbom)
                    self.assertIn(run.returncode, (0, 1), run.stderr + run.stdout[:3000])
                    report = json.loads(run.stdout)
                    self.assertEqual(report["image_archive"]["format"], name)
                    scopes = report["container_coverage"]
                    self.assertEqual((scopes["image-packages"]["status"], scopes["image-sbom"]["status"]),
                                     ("complete", "complete"))
                    entry, = report["imports"]
                    self.assertEqual((entry["producer"], entry["status"]), ("trivy-image", "complete"))
                    hits = [f for f in report["findings"] if f["producer"] == "trivy"]
                    self.assertIn("libcrypto3", {f["package"]["name"] for f in hits})
                    self.assertEqual({f["image_digest"] for f in hits}, {report["image_archive"]["image_digest"]})
                    self.assertEqual(scopes["image-packages"]["findings"], len(hits))
                    components = json.loads(sbom.read_text(encoding="utf-8"))["components"]
                    self.assertIn("libcrypto3", {component.get("name") for component in components})
