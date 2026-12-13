"""Run the pinned infrastructure, secrets, dependency and SBOM engines through `scan` in CI.

Requires CRAB_ENGINE_DIR (from `engines install`), pwsh with the installed PSScriptAnalyzer module, and for
the dependency test a CRAB_CACHE_DIR prepared with `crab-risk-scan db update`.
"""
import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path

from crab_risk_scan.engines import load_lock
from test_live_engines import engine_run
from test_reports import cli

TOKEN = "ghp_" + "SYNTHETICCANARY0001" + "k7Qz2RmX9vLb4TfNw"  # synthetic, 36 characters after the prefix


@unittest.skipUnless(os.getenv("CRAB_ENGINE_DIR"), "requires engines installed with `engines install`")
class InfrastructureTests(unittest.TestCase):
    def test_dockerfile_user_evidence(self):
        base = "FROM busybox:1.36\n"
        health = 'HEALTHCHECK CMD ["true"]\n'
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp)
            (target / "build files").mkdir()
            for name, text in {
                "Dockerfile": base + "USER root\n" + health,
                "Dockerfile.numeric": base + "USER 0\n" + health,
                "group.Dockerfile": base + "USER root:root\n" + health,
                "inherited.Dockerfile": base + health,
                "build files/service.Dockerfile": "FROM busybox:latest\nUSER app\nEXPOSE 22\n",
                "Dockerfile.corrected": base + "USER root\n" + base + "USER 1000\n" + health,
            }.items():
                (target / name).write_text(text)
            report = engine_run(self, target, "checkov", 1)
            # The inherited runtime user leaves the scope partial, but is not an error (#108).
            self.assertEqual(report["errors"], [])
            self.assertEqual(report["container_coverage"]["dockerfile"]["reasons"], ["dockerfile_user_inherited"])
            self.assertEqual(report["imports"][0]["producer_version"], load_lock()["engines"]["checkov"]["version"])
            hits = report["findings"]
            self.assertEqual({(h["path"], h["line"]) for h in hits if h["rule"] == "CRAB-CTR-001"},
                             {("Dockerfile", 2), ("Dockerfile.numeric", 2), ("group.Dockerfile", 2)})
            self.assertEqual({(h["path"], h["line"]) for h in hits if h["rule"] == "CKV_DOCKER_8"},
                             {("Dockerfile", 2)})
            self.assertEqual({h["path"] for h in hits if h["rule"] == "CKV_DOCKER_3"}, {"inherited.Dockerfile"})
            nested = [h for h in hits if h["path"] == "build files/service.Dockerfile"]
            self.assertEqual({(h["rule"], h["resource"]) for h in nested}, {
                ("CKV_DOCKER_7", "/build files/service.Dockerfile.FROM"),
                ("CKV_DOCKER_2", "/build files/service.Dockerfile."),
                ("CKV_DOCKER_1", "/build files/service.Dockerfile.EXPOSE")})
            self.assertNotIn("Dockerfile.corrected", {h["path"] for h in hits})
            overlapping = [h for h in hits if h["path"] == "Dockerfile" and h["rule"] in {
                "CRAB-CTR-001", "CKV_DOCKER_8"}]
            self.assertEqual({(h["producer"], h["rule"]) for h in overlapping},
                             {("crab", "CRAB-CTR-001"), ("checkov", "CKV_DOCKER_8")})
            singletons = {g["observations"][0] for g in report["groups"] if len(g["observations"]) == 1}
            self.assertTrue(all(h["fingerprint"] in singletons for h in overlapping))

    def test_terraform_powershell_and_redacted_secret(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "src"
            target.mkdir()
            tf = '''resource "aws_security_group" "demo" {
  description = "fixture"
  ingress {
    description = "fixture"
    protocol = "tcp"
    from_port = 22
    to_port = 22
    cidr_blocks = ["NETWORK"]
  }
}
'''
            (target / "exposed.tf").write_text(tf.replace("NETWORK", "0.0.0.0/0"))
            (target / "restricted.tf").write_text(tf.replace('"demo"', '"internal"').replace("NETWORK", "10.0.0.0/24"))
            (target / "plain.ps1").write_text("param([string] $Password)\n")
            (target / "secure.ps1").write_text("param([SecureString] $Password)\n")
            (target / "demo.env").write_text(f"GITHUB_TOKEN={TOKEN}\n")
            # Target-controlled configuration that would hide the results above.
            (target / ".gitleaks.toml").write_text('[allowlist]\npaths = [".*"]\n')
            (target / "PSScriptAnalyzerSettings.psd1").write_text("@{ ExcludeRules = @('*') }\n")
            (target / ".checkov.yaml").write_text("skip-check:\n  - CKV_AWS_24\n  - CKV_AWS_23\n")
            report = engine_run(self, target, "checkov,psscriptanalyzer,gitleaks", 1)
            run_text = json.dumps(report)
            self.assertNotIn(TOKEN, run_text)
            self.assertNotIn("SYNTHETICCANARY", run_text)
            hits = report["findings"]
            self.assertIn(("checkov", "exposed.tf"), {(f["producer"], f["path"]) for f in hits})
            self.assertNotIn(("checkov", "restricted.tf", "CKV_AWS_24"),
                             {(f["producer"], f["path"], f["rule"]) for f in hits})
            self.assertEqual({f["path"] for f in hits if f["producer"] == "psscriptanalyzer"}, {"plain.ps1"})
            self.assertEqual({f["path"] for f in hits if f["producer"] == "gitleaks"}, {"demo.env"})

    @unittest.skipUnless(os.getenv("CRAB_CACHE_DIR"), "requires databases prepared with `db update`")
    def test_offline_dependency_engines(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "src"
            target.mkdir()
            (target / "requirements.txt").write_text("requests==2.19.0\n")
            report = engine_run(self, target, "trivy,osv-scanner", 1)
            producers = {f["producer"] for f in report["findings"]}
            self.assertEqual(producers, {"trivy", "osv"})
            self.assertTrue(all(f["package"]["name"] == "requests" for f in report["findings"]))
            self.assertTrue(report["imports"][0]["rule_pack"].startswith("trivy-db-v2"))

    @unittest.skipUnless(os.getenv("CRAB_CACHE_DIR"), "requires databases prepared with `db update`")
    def test_ignored_dev_lockfile_and_clean_source(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = shutil.copytree(Path(__file__).resolve().parents[1] / "examples/inventory", Path(tmp) / "src")
            tools = target / "tools"
            tools.mkdir()
            (target / ".gitignore").write_text("tools/package-lock.json\n")
            manifest = {"name": "demo-tools", "version": "1.0.0", "devDependencies": {"lodash": "4.17.10"}}
            (tools / "package.json").write_text(json.dumps(manifest))
            packages = {"": manifest, "node_modules/lodash": {"version": "4.17.10", "dev": True}}
            (tools / "package-lock.json").write_text(json.dumps({"lockfileVersion": 3, "packages": packages}))
            report = engine_run(self, target, "trivy,osv-scanner", 1)
            self.assertEqual({(f["producer"], f["path"], f["package"]["name"]) for f in report["findings"]},
                             {("trivy", "tools/package-lock.json", "lodash"),
                              ("osv", "tools/package-lock.json", "lodash")})
            osv = next(row for row in report["imports"] if row["producer"] == "osv")
            self.assertEqual((osv["targets"], osv["rule_pack"]), (2, "osv-offline-v2"))

    def test_sbom_formats_from_one_run(self):
        root = Path(__file__).resolve().parents[1] / "examples/inventory"
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            run = cli("scan", root, "--engines", "none", "--sbom", "--output", out / "report.json",
                      "--output", out / "bom.spdx.json", "--output-dir", out / "dir")
            self.assertEqual(run.returncode, 0, run.stderr)
            report = json.loads((out / "report.json").read_text(encoding="utf-8"))
            names = {(c["name"], c["version"]) for c in report["inventory"]["components"]}
            self.assertIn(("crab-demo-leaf", "1.0.0"), names)
            spdx = json.loads((out / "bom.spdx.json").read_text(encoding="utf-8"))
            self.assertTrue(spdx["spdxVersion"].startswith("SPDX-"))
            cdx = json.loads((out / "dir" / "sbom.cdx.json").read_text(encoding="utf-8"))
            self.assertEqual(cdx["bomFormat"], "CycloneDX")
            serialized = json.dumps(cdx) + json.dumps(spdx)
            for form in {str(root.parent), root.parent.as_posix(), json.dumps(str(root.parent))[1:-1]}:
                self.assertNotIn(form, serialized)
