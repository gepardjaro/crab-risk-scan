import gzip
import json
import os
import re
from datetime import date
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import jsonschema

from crab_risk_scan import adapters, evidence
from crab_risk_scan.reporting import clean_repository, collect

ROOT = Path(__file__).resolve().parents[1]
REPORT = ROOT / "examples/trivy-fs.json"
SCHEMA = json.loads((ROOT / "crab_risk_scan/schemas/report-v3.schema.json").read_text(encoding="utf-8"))


def cli(*args):
    return subprocess.run([sys.executable, "-m", "crab_risk_scan", *map(str, args)],
                          capture_output=True, text=True, cwd=ROOT)


def validate(report):
    jsonschema.Draft202012Validator(SCHEMA).validate(report)
    return report


def save(folder, name, doc):
    path = Path(folder) / name
    path.write_text(json.dumps(doc), encoding="utf-8")
    return path


def trivy_row(**extra):
    return dict({"VulnerabilityID": "CVE-2099-0001", "PkgName": "widget", "InstalledVersion": "1.0.0",
                 "Severity": "CRITICAL", "Description": "SYNTHETIC_CANARY", "Title": "SYNTHETIC_CANARY"}, **extra)


def trivy_doc(rows, *, image=None):
    doc = {"SchemaVersion": 2, "ArtifactType": "container_image" if image else "filesystem",
           "Trivy": {"Version": "0.72.0"},
           "Results": [{"Class": "lang-pkgs", "Type": "npm", "Target": "package-lock.json",
                        "Vulnerabilities": rows}]}
    if image:
        doc["Metadata"] = {"RepoDigests": ["registry.example/app@sha256:" + image * 64]}
    return doc


def osv_doc(path, vulnerabilities, name="widget", version="1.0.0"):
    return {"results": [{"source": {"path": path, "type": "lockfile"}, "packages": [
        {"package": {"name": name, "version": version, "ecosystem": "npm"},
         "vulnerabilities": vulnerabilities}]}]}


def cyclonedx(components, dependencies=None, root_ref="app"):
    doc = {"bomFormat": "CycloneDX", "specVersion": "1.6",
           "metadata": {"component": {"name": "app", "bom-ref": root_ref}}, "components": components}
    if dependencies is not None:
        doc["dependencies"] = dependencies
    return doc


class ReportTests(unittest.TestCase):
    def scan(self, expected, *args):
        run = cli("scan", *args[:1], "--engines", "none", *args[1:])
        self.assertEqual(run.returncode, expected, run.stderr + run.stdout[:2000])
        self.assertNotIn("SYNTHETIC_CANARY", run.stdout + run.stderr)
        return validate(json.loads(run.stdout))

    def test_opengrep_skipped_target_is_partial(self):
        doc = {"version": "2.0.0", "results": [], "errors": [], "paths": {"skipped": [
            {"path": "app.min.js", "reason": "SYNTHETIC_CANARY"}]}}
        with tempfile.TemporaryDirectory() as tmp:
            result = self.scan(2, tmp, "--opengrep", save(tmp, "input.json", doc))
            self.assertEqual(result["imports"][0]["reason"], "opengrep_skipped_target")

    def test_opengrep_depth_warning_is_safe_and_preserves_partial_status(self):
        doc = {"version": "2.0.0", "results": [], "errors": []}
        with tempfile.TemporaryDirectory() as tmp:
            for rule, reason in (("crab-python-request-sql", "interfile_depth_limit.crab-python-request-sql"),
                                 ("crab-python-request-url", "interfile_depth_limit.crab-python-request-url"),
                                 ("crab-python-request-path", "interfile_depth_limit.crab-python-request-path"),
                                 ("crab-dom-html", "producer_partial")):
                with self.subTest(rule=rule):
                    message = (f"SemgrepWarning:\n rule {rule}: the interfile search stopped at depth 3 "
                               "with calls beyond it, SYNTHETIC_CANARY")
                    doc["errors"] = [{"type": "SemgrepWarning", "message": message}]
                    report = save(tmp, "input.json", doc)
                    self.assertEqual(self.scan(2, tmp, "--opengrep", report)["imports"][0]["reason"], reason)
            doc["errors"] = []
            report = save(tmp, "input.json", doc)
            self.assertEqual(self.scan(0, tmp, "--opengrep", report)["imports"][0]["status"], "imported")

    def test_compose_coverage_depends_on_the_rendered_configuration(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "compose.yaml"
            for value, code in (("${SYNTHETIC_CANARY:-false}", 2), ("false", 0), ("true", 1)):
                with self.subTest(value=value):
                    path.write_text(f"services:\n  app:\n    privileged: {value}\n")
                    result = self.scan(code, tmp)
                    if code == 2:
                        self.assertEqual(result["errors"], [{"path": "compose.yaml",
                                                             "reason": "compose_interpolation.line-3"}])
                    else:
                        self.assertEqual(result["errors"], [])
                        self.assertEqual(len(result["findings"]), code)

    def test_osv_unversioned_source_is_visible(self):
        doc = osv_doc("requirements.txt", [], version="")
        with tempfile.TemporaryDirectory() as tmp:
            result = self.scan(0, tmp, "--osv", save(tmp, "input.json", doc))
            self.assertEqual(result["imports"][0]["unevaluated_manifests"], ["requirements.txt"])

    def test_duplicate_import_and_priority(self):
        args = ("examples/demo", "--trivy", REPORT, "--trivy", REPORT)
        data = self.scan(1, *args)
        self.assertEqual(json.dumps(data), json.dumps(self.scan(1, *args)))
        self.assertEqual(data["files_scanned"], 2)
        self.assertEqual(len(data["findings"]), 3)
        self.assertEqual(data["findings"][0]["rule"], "CRAB-DEMO-001")
        self.assertEqual(data["findings"][0]["inputs"], [1, 2])
        self.assertIsNone(data["findings"][0]["line"])
        self.assertEqual(len(data["imports"]), 2)
        self.assertEqual(data["target"], "demo")
        self.assertEqual(data["tool"]["name"], "crab-risk-scan")

    def test_trace_survives_duplicate_import_without_changing_identity(self):
        fixture = ROOT / "tests/fixtures/opengrep-flow"
        capture = fixture / "native.json"
        native = json.loads(capture.read_bytes())
        del native["results"][0]["extra"]["dataflow_trace"]
        with tempfile.TemporaryDirectory() as tmp:
            legacy = save(tmp, "no-trace.json", native)
            root = fixture / "target"
            original, = self.scan(1, root, "--opengrep", legacy)["findings"]
            for first, second in ((legacy, capture), (capture, legacy)):
                with self.subTest(first=first.name):
                    hit, = self.scan(1, root, "--opengrep", first, "--opengrep", second)["findings"]
                    self.assertEqual(hit["fingerprint"], original["fingerprint"])
                    self.assertEqual(hit["inputs"], [1, 2])
                    self.assertEqual(hit["data_flow"][0], {"path": "handler.py", "line": 5})
                    self.assertEqual(hit["data_flow"][-1], {"path": "database.py", "line": 7})

    def test_schema_and_cli_reject_unsafe_flow_before_writing_outputs(self):
        report = json.loads((ROOT / "tests/fixtures/report-v3.json").read_bytes())
        source = {"path": "src/source.py", "line": 3}
        sink = {"path": "sink.py", "line": 7}
        bad_paths = ("/host/file.py", "C:/host/file.py", r"\\server\file.py", "a/../file.py",
                     "./file.py", "a//file.py", "bad\ud800.py")
        with tempfile.TemporaryDirectory() as tmp:
            output, sarif = Path(tmp) / "output.json", Path(tmp) / "output.sarif"
            for flow in ([source], [source, dict(sink, content="SYNTHETIC_CANARY")],
                         [source, dict(sink, line=0)], *([source, dict(sink, path=p)] for p in bad_paths)):
                with self.subTest(flow=flow):
                    report["findings"][0]["data_flow"] = flow
                    with self.assertRaises(jsonschema.ValidationError):
                        validate(report)
                    saved = save(tmp, "input.json", report)
                    run = cli("report", saved, "--output", output, "--output", sarif)
                    self.assertEqual(run.returncode, 2)
                    self.assertNotIn("SYNTHETIC_CANARY", run.stderr)
                    self.assertEqual(run.stdout, "")
                    self.assertFalse(output.exists())
                    self.assertFalse(sarif.exists())

    def test_invalid_and_clean_reports(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "report.json"
            report = json.loads(REPORT.read_text())
            report["Results"][0]["Target"] = "../SYNTHETIC_CANARY"
            path.write_text(json.dumps(report))
            data = self.scan(2, "examples/demo", "--trivy", path)
            self.assertEqual(len(data["findings"]), 2)
            self.assertEqual((data["imports"][0]["status"], data["imports"][0]["reason"]),
                             ("failed", "invalid_report.parent_traversal"))
            report["Results"] = []
            path.write_text(json.dumps(report))
            self.assertEqual(self.scan(0, tmp, "--trivy", path)["imports"][0]["targets"], 0)

    def test_unknown_severity_and_source_redaction(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "report.json"
            report = json.loads(REPORT.read_text())
            vuln = report["Results"][0]["Vulnerabilities"][0]
            vuln.update(Severity="UNRATED", Description="SYNTHETIC_CANARY")
            path.write_text(json.dumps(report))
            hit = self.scan(1, tmp, "--trivy", path)["findings"][0]
            self.assertEqual((hit["original_severity"], hit["severity"]), ("UNRATED", "unknown"))

    def test_trivy_cvss_cwe_and_fixed_version_are_retained(self):
        # Regression: Trivy fields were dropped.
        with tempfile.TemporaryDirectory() as tmp:
            row = trivy_row(CweIDs=["CWE-79", "CWE-79", "NVD-CWE-noinfo"], FixedVersion="1.0.1, 1.1.0",
                            PrimaryURL="https://avd.aquasec.com/nvd/cve-2099-0001",
                            CVSS={"ghsa": {"V3Score": 8.1, "V3Vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H"},
                                  "nvd": {"V2Score": 7.5, "V3Score": 9.8,
                                          "V3Vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}})
            other = trivy_row(VulnerabilityID="CVE-2099-0002", CVSS={"redhat": {"V3Score": "bad"},
                                                                      "ghsa": {"V3Score": 5.3}},
                              PrimaryURL="javascript:alert(1)")
            path = save(tmp, "trivy.json", trivy_doc([row, other]))
            hits = {f["rule"]: f for f in self.scan(1, tmp, "--trivy", path)["findings"]}
            first, second = hits["CVE-2099-0001"], hits["CVE-2099-0002"]
            self.assertEqual(first["cwe"], ["CWE-79"])
            self.assertEqual(first["fixed_version"], "1.0.1")
            self.assertEqual(first["cvss"], {"score": 9.8, "source": "nvd",
                                             "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"})
            self.assertEqual(first["help_uri"], "https://avd.aquasec.com/nvd/cve-2099-0001")
            self.assertEqual(first["risk_type"], "vulnerability")
            self.assertEqual(second["cvss"], {"score": 5.3, "vector": None, "source": "ghsa"})
            self.assertNotIn("help_uri", second)
            self.assertNotIn("fixed_version", second)

    def test_osv_unversioned_packages_do_not_prove_coverage(self):
        doc = osv_doc("requirements.txt", [], version="")
        result = adapters.osv(doc, None)
        self.assertEqual((result.targets, result.findings), (0, []))
        doc["results"][0]["packages"].append({"package": {"name": "other", "version": "1.0", "ecosystem": "PyPI"}})
        self.assertEqual(adapters.osv(doc, None).targets, 1)

    def test_osv_all_packages_counts_only_lockfiles_and_never_drops_advisories(self):
        doc = osv_doc("package-lock.json", [{"id": "CVE-2099-0001"}])
        sbom = {"source": {"path": "bom.cdx.json", "type": "sbom"},
                "packages": [{"package": {"name": "clean", "ecosystem": "npm", "version": "1.0.0"}}]}
        doc["results"].append(sbom)
        result = adapters.osv(doc, None)
        self.assertEqual(result.targets, 1)
        self.assertEqual([hit["rule"] for hit in result.findings], ["CVE-2099-0001"])
        with self.assertRaisesRegex(ValueError, "expected OSV lockfile"):
            adapters.osv({"results": [sbom]}, None)
        sbom["packages"][0]["vulnerabilities"] = [{"id": "CVE-2099-0002"}]
        with self.assertRaisesRegex(ValueError, "expected OSV lockfile"):
            adapters.osv(doc, None)

    def test_osv_fixed_matches_the_installed_release_line(self):
        package = {"name": "demo", "ecosystem": "npm"}
        events = [{"fixed": "2.1.0"}, {"introduced": "0"}, {"fixed": "1.3.0"},
                  {"introduced": "2.0.0-beta.1"}]
        advisory = {"affected": [{"package": package, "ranges": [{"type": "SEMVER", "events": events}]}]}
        for version, expected in (("1.2.0", "1.3.0"), ("1.3.0", None), ("2.0.0-beta.2", "2.1.0"),
                                  ("2.1.0", None), ("unknown", None)):
            self.assertEqual(adapters.osv_fixed(advisory, dict(package, version=version)), expected)
        advisory["affected"][0]["ranges"][0]["type"] = "GIT"
        self.assertIsNone(adapters.osv_fixed(advisory, dict(package, version="1.2.0")))

    def test_malicious_osv_advisory_is_critical(self):
        # Regression: MAL-* advisories had severity unknown.
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "package-lock.json").write_text("{}")
            advisories = [
                {"id": "MAL-2026-1234", "summary": "SYNTHETIC_CANARY", "details": "SYNTHETIC_CANARY"},
                {"id": "GHSA-demo-0001", "aliases": ["CVE-2099-0003"],
                 "database_specific": {"severity": "MODERATE", "cwe_ids": ["CWE-1321"]},
                 "affected": [{"package": {"name": "other", "ecosystem": "npm"},
                               "ranges": [{"events": [{"introduced": "0"}, {"fixed": "9.9.9"}]}]},
                              {"package": {"name": "widget", "ecosystem": "npm"},
                               "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.2.0"}]}]}]}]
            path = save(tmp, "osv.json", osv_doc("package-lock.json", advisories))
            data = self.scan(1, tmp, "--osv", path, "--fail-on", "critical")
            malicious, advisory = data["findings"]
            self.assertEqual((malicious["rule"], malicious["severity"], malicious["original_severity"],
                              malicious["risk_type"]), ("MAL-2026-1234", "critical", "unknown", "malicious"))
            self.assertEqual(malicious["message"], "Remove this package. It is listed as malicious.")
            self.assertEqual((advisory["severity"], advisory["risk_type"], advisory["cwe"],
                              advisory["fixed_version"]), ("medium", "vulnerability", ["CWE-1321"], "1.2.0"))
            self.assertIn({"gate": "malicious", "count": 1}, data["policy"]["violations"])

    def test_cyclonedx_licenses_and_direct_dependencies_are_retained(self):
        # Regression: licenses and dependencies were ignored.
        with tempfile.TemporaryDirectory() as tmp:
            components = [
                {"name": "widget", "version": "1.0.0", "purl": "pkg:npm/widget@1.0.0", "bom-ref": "w",
                 "licenses": [{"license": {"id": "MIT"}}, {"license": {"name": "Custom License"}}]},
                {"name": "leaf", "version": "2.0.0", "purl": "pkg:npm/leaf@2.0.0?vcs_url=x#lib", "bom-ref": "l",
                 "licenses": [{"expression": "Apache-2.0 OR MIT"}]},
                {"name": "loose", "version": "0.1.0"}]
            graph = [{"ref": "app", "dependsOn": ["w"]}, {"ref": "w", "dependsOn": ["l"]}]
            bom = save(tmp, "bom.json", cyclonedx(components, graph))
            row = trivy_row(PkgName="leaf", InstalledVersion="2.0.0", PkgIdentifier={"PURL": "pkg:npm/leaf@2.0.0"})
            trivy = save(tmp, "trivy.json", trivy_doc([row]))
            data = self.scan(1, tmp, "--inventory", bom, "--trivy", trivy)
            inventory = data["inventory"]
            self.assertEqual(inventory["format"], "cyclonedx")
            self.assertEqual([(c["licenses"], c["direct"]) for c in inventory["components"]],
                             [(["MIT", "Custom License"], True), (["Apache-2.0 OR MIT"], False), ([], None)])
            # Qualifiers and subpaths are dropped from the join key, not from the output.
            self.assertEqual(inventory["components"][1]["purl"], "pkg:npm/leaf@2.0.0?vcs_url=x#lib")
            self.assertEqual(len(inventory["components"][1]["observations"]), 1)
            self.assertEqual(data["findings"][0]["inventory_components"], [1])
            bom = save(tmp, "bom.json", cyclonedx(components))
            self.assertEqual({c["direct"] for c in self.scan(1, tmp, "--inventory", bom,
                                                            "--trivy", trivy)["inventory"]["components"]}, {None})

    def test_combined_multi_producer_report_validates(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder, root = Path(tmp), Path(tmp) / "service"
            root.mkdir()
            (root / "app.py").write_text("import ssl\n\nctx = ssl._create_unverified_context()\n")
            (root / "web.ts").write_text("el.innerHTML = value;\n")
            (root / "config.env").write_text("TOKEN=SYNTHETIC_CANARY\n")
            (root / "main.tf").write_text('resource "aws_security_group" "demo" {\n}\n')
            (root / "run.sh").write_text("#!/bin/sh\necho $1\n")
            (root / "x.ps1").write_text("param($Password)\n")
            (root / "cmd.go").write_text("package main\n\nfunc main() { exec(arg) }\n")
            (root / "Dockerfile").write_text("FROM scratch\nUSER root\n")
            (root / "package-lock.json").write_text("{}")
            reports = {
                "bandit": {"errors": [], "results": [
                    {"test_id": "B323", "filename": "app.py", "line_number": 3, "line_range": [3],
                     "col_offset": 6, "end_col_offset": 38, "issue_severity": "MEDIUM", "issue_confidence": "HIGH",
                     "issue_text": "SYNTHETIC_CANARY", "code": "SYNTHETIC_CANARY",
                     "issue_cwe": {"id": 295, "link": "https://cwe.mitre.org/data/definitions/295.html"},
                     "more_info": "https://bandit.readthedocs.io/en/1.8.6/plugins/b323_unverified_context.html"}]},
                "opengrep": {"version": "2.0.0", "errors": [], "results": [
                    {"check_id": "crab-dom-html", "path": "web.ts", "start": {"line": 1, "col": 1},
                     "end": {"line": 1, "col": 22},
                     "extra": {"severity": "WARNING", "message": "SYNTHETIC_CANARY", "lines": "SYNTHETIC_CANARY",
                               "metadata": {"cwe": "CWE-79: Improper Neutralization",
                                            "references": ["not a url", "https://owasp.org/Top10/A03_2021-Injection/"]}}}]},
                "gitleaks": [{"RuleID": "aws-access-token", "File": "config.env", "StartLine": 1, "EndLine": 1,
                              "StartColumn": 7, "EndColumn": 23, "Secret": "SYNTHETIC_CANARY",
                              "Match": "SYNTHETIC_CANARY", "Commit": "SYNTHETIC_CANARY"}],
                "checkov": {"check_type": "terraform", "results": {"failed_checks": [
                    {"check_id": "CKV_AWS_24", "file_path": "/main.tf", "repo_file_path": "/main.tf",
                     "resource": "aws_security_group.demo", "file_line_range": [1, 2], "severity": None,
                     "guideline": "https://docs.prismacloud.io/en/enterprise-edition/policy-reference",
                     "code_block": [[1, "SYNTHETIC_CANARY"]]}]}},
                "shellcheck": [{"code": 2086, "level": "info", "file": "run.sh", "line": 2, "endLine": 2,
                                "column": 6, "endColumn": 8, "message": "SYNTHETIC_CANARY"}],
                "psscriptanalyzer": [{"RuleName": "PSAvoidUsingPlainTextForPassword", "ScriptPath": "x.ps1",
                                      "Severity": "Warning", "Message": "SYNTHETIC_CANARY", "Extent": {
                                          "StartLineNumber": 1, "EndLineNumber": 1, "StartColumnNumber": 7,
                                          "EndColumnNumber": 16}}],
                "trivy": trivy_doc([trivy_row(CweIDs=["CWE-79"], FixedVersion="1.0.1",
                                              CVSS={"nvd": {"V3Score": 9.8}})]),
                "trivy-image": trivy_doc([trivy_row(VulnerabilityID="CVE-2099-0002", Severity="HIGH")], image="a"),
                "osv": osv_doc(str(root / "package-lock.json"), [
                    {"id": "GHSA-demo-0001", "aliases": ["CVE-2099-0001"]}, {"id": "MAL-2026-0001"}]),
                "sarif": {"version": "2.1.0", "runs": [{
                    "tool": {"driver": {"name": "gosec", "version": "2.22.0", "rules": [
                        {"id": "G204", "helpUri": "https://securego.io/docs/rules/g204.html",
                         "properties": {"tags": ["security", "CWE-78"], "security-severity": "8.8"}}]}},
                    "results": [{"ruleId": "G204", "level": "warning", "message": {"text": "SYNTHETIC_CANARY"},
                                 "locations": [{"physicalLocation": {"artifactLocation": {"uri": "cmd.go"},
                                                                     "region": {"startLine": 3, "startColumn": 15,
                                                                                "endColumn": 24}}}]}]}]},
            }
            inputs = [(name, save(folder, name + ".json", doc), {"origin": "report"}) for name, doc in reports.items()]
            inputs.append(("checkov", None, {"origin": "engine", "status": "skipped", "reason": "not_installed"}))
            bom = cyclonedx([{"name": "widget", "version": "1.0.0", "purl": "pkg:npm/widget@1.0.0", "bom-ref": "w",
                              "licenses": [{"license": {"id": "MIT"}}]},
                             {"name": "agpl-lib", "version": "2.0.0", "purl": "pkg:npm/agpl-lib@2.0.0",
                              "bom-ref": "a", "licenses": [{"expression": "AGPL-3.0-only"}]}],
                            [{"ref": "app", "dependsOn": ["w", "a"]}])
            policy = save(folder, "policy.json", {"version": 1, "fail_on": "high", "gates": {"epss": 0.5},
                                                  "licenses": {"deny": ["AGPL-3.0-only"]}})
            epss = folder / "epss.csv.gz"
            epss.write_bytes(gzip.compress(b"#model_version:v2025.03.14,score_date:2026-11-19T00:00:00Z\n"
                                           b"cve,epss,percentile\nCVE-2099-0001,0.97310,0.99930\n"))
            kev = save(folder, "kev.json", {"vulnerabilities": [{"cveID": "CVE-2099-0001"}]})
            from crab_risk_scan.pipeline import scan as builtin_scan
            local = builtin_scan(root)
            report = collect(local, root=root, inputs=inputs, revision="4f1c2e9", branch="main",
                             repository="https://ci:SYNTHETIC_CANARY@git.example/demo.git", inventory=bom,
                             policy=policy, epss=epss, kev=kev, today=date(2026, 11, 20))
            validate(report)
            base = save(folder, "base.json", report)
            exceptions = save(folder, "exceptions.json", {"version": 2, "exceptions": [
                {"fingerprint": f["fingerprint"], "status": "not_affected", "justification": "protected_at_runtime",
                 "reason": "Synthetic review", "reviewer": "platform-team"}
                for f in report["findings"] if f["rule"] == "CRAB-CTR-001"]})
            again = collect(local, root=root, inputs=inputs, revision="4f1c2e9", inventory=bom, policy=policy,
                            repository=report["repository"], exceptions=exceptions, new_since=base, epss=epss, kev=kev, today=date(2026, 11, 20))
            validate(again)
            text = json.dumps(report) + json.dumps(again)
            self.assertNotIn("SYNTHETIC_CANARY", text)
            self.assertNotIn(folder.as_posix(), text)
            self.assertNotIn(json.dumps(str(folder))[1:-1], text)
            self.assertEqual(report["repository"], "https://git.example/demo.git")
            self.assertEqual(report["errors"], [])
            self.assertEqual(sorted({f["producer"] for f in report["findings"]}),
                             ["bandit", "checkov", "crab", "gitleaks", "gosec", "opengrep", "osv",
                              "psscriptanalyzer", "shellcheck", "trivy"])
            self.assertEqual(sorted({f["category"] for f in report["findings"]}),
                             ["container", "iac", "sast", "sca", "secrets"])
            by_rule = {f["rule"]: f for f in report["findings"]}
            self.assertEqual(by_rule["B323"]["cwe"], ["CWE-295"])
            self.assertEqual(by_rule["crab-dom-html"]["kind"], "review")
            self.assertEqual(by_rule["crab-dom-html"]["help_uri"], "https://owasp.org/Top10/A03_2021-Injection/")
            self.assertEqual(by_rule["G204"]["severity"], "high")
            self.assertEqual(by_rule["CKV_AWS_24"]["help_uri"],
                             "https://docs.prismacloud.io/en/enterprise-edition/policy-reference")
            self.assertEqual(by_rule["SC2086"]["help_uri"], "https://www.shellcheck.net/wiki/SC2086")
            self.assertTrue(by_rule["PSAvoidUsingPlainTextForPassword"]["help_uri"].endswith(
                "/rules/avoidusingplaintextforpassword"))
            self.assertEqual(by_rule["CVE-2099-0001"]["epss"],
                             {"score": 0.9731, "percentile": 0.9993, "date": "2026-11-19"})
            self.assertTrue(by_rule["CVE-2099-0001"]["kev"])
            self.assertEqual(by_rule["CRAB-LIC-001"]["license"], "AGPL-3.0-only")
            self.assertEqual({v["gate"] for v in report["policy"]["violations"]},
                             {"severity", "secrets", "malicious", "kev", "epss", "licenses"})
            self.assertEqual(again["comparison"]["new"], 1)
            self.assertEqual([f["rule"] for f in again["comparison"]["unverified"]], ["aws-access-token"])
            self.assertEqual(again["comparison"]["fixed"], [])
            self.assertEqual(again["policy"]["suppressed"], 1)

    def test_sbom_failure_preserves_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "bom.json"
            output.write_text("previous")
            result = cli("sbom", tmp, "--syft", Path(tmp) / "missing", "--output", output)
            self.assertEqual(result.returncode, 2)
            self.assertEqual(output.read_text(), "previous")
            self.assertEqual(result.stdout, "")

    @unittest.skipUnless(os.environ.get("CRAB_TEST_SYFT"), "set CRAB_TEST_SYFT to run with real Syft")
    def test_sbom_from_lockfile(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "bom.json"
            result = cli("sbom", "examples/inventory", "--syft", os.environ["CRAB_TEST_SYFT"],
                         "--output", output)
            self.assertEqual(result.returncode, 0, result.stderr)
            bom = json.loads(output.read_bytes())
            self.assertEqual(bom["bomFormat"], "CycloneDX")
            self.assertIn(("crab-demo-leaf", "1.0.0"),
                          [(pkg["name"], pkg.get("version")) for pkg in bom["components"]])


class FrameworkCoverageTests(unittest.TestCase):
    def report(self, doc, **meta):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = save(root, "checkov.json", doc)
            return validate(collect({"files_scanned": 0, "errors": [], "findings": []}, root=root,
                                    inputs=[("checkov", path, meta)]))

    def test_quiet_summary_is_evidence_but_selection_is_not(self):
        block = {"check_type": "kubernetes", "results": {"failed_checks": []}, "summary": {"passed": 3}}
        report = self.report(block, origin="engine", status="complete", selected_frameworks=["kubernetes", "arm"],
                             offline_helm=True)
        self.assertEqual(report["errors"], [])
        self.assertCountEqual(report["imports"][0]["frameworks"], [
            {"framework": "arm", "status": "skipped", "reason": "not_reported"},
            {"framework": "kubernetes", "status": "complete", "findings": 0},
            {"framework": "helm", "status": "skipped", "reason": "offline"}])

    def test_suppressed_checks_do_not_erase_evaluated_checks_or_leak_comments(self):
        block = {"check_type": "kubernetes", "results": {"failed_checks": [],
                 "skipped_checks": [{"check_id": "CKV_1", "suppress_comment": "SYNTHETIC_CANARY"}]}}
        passed = {"check_type": "kubernetes", "results": {"failed_checks": []}, "summary": {"passed": 1}}
        report = self.report([block, passed])
        self.assertEqual(report["errors"], [])
        self.assertEqual(report["imports"][0]["frameworks"], [
            {"framework": "kubernetes", "status": "partial", "reason": "checks_skipped", "findings": 0}])
        self.assertNotIn("SYNTHETIC_CANARY", json.dumps(report))

    def test_multiple_blocks_preserve_evidence_and_incompleteness(self):
        hit = {"check_id": "CKV_1", "file_path": "/main.tf", "file_line_range": [1, 1], "resource": "demo.test"}
        blocks = [{"check_type": "terraform", "results": {"failed_checks": [hit]}},
                  {"check_type": "terraform", "results": {"failed_checks": [], "parsing_errors": ["SYNTHETIC_CANARY"]}},
                  {"check_type": "kubernetes", "results": {"failed_checks": [],
                                                           "passed_checks": [{"check_id": "CKV_2"}]}},
                  {"check_type": "helm", "results": {"failed_checks": []}, "summary": {"skipped": 1}},
                  {"check_type": "arm", "results": {"failed_checks": []}}]
        for doc in (blocks, list(reversed(blocks))):
            report = self.report(doc)
            self.assertEqual(report["imports"][0]["status"], "partial")
            self.assertEqual(report["imports"][0]["frameworks"], [
                {"framework": "arm", "status": "skipped", "reason": "no_checks"},
                {"framework": "helm", "status": "skipped", "reason": "checks_skipped"},
                {"framework": "kubernetes", "status": "complete", "findings": 0},
                {"framework": "terraform", "status": "partial", "reason": "parsing_errors", "findings": 1}])
            self.assertNotIn("SYNTHETIC_CANARY", json.dumps(report))

    def test_unattributed_errors_and_truncation_are_not_clean(self):
        meta = {"origin": "engine", "selected_frameworks": ["kubernetes"]}
        report = self.report({"passed": 0, "failed": 0, "skipped": 0, "parsing_errors": 2}, **meta)
        self.assertEqual(report["imports"][0]["frameworks"], [
            {"framework": "kubernetes", "status": "partial", "reason": "parsing_errors"}])
        block = {"check_type": "kubernetes", "results": {"failed_checks": []}, "summary": {"passed": 1}}
        report = self.report(block, **meta, status="partial", reason="inventory_truncated")
        self.assertEqual(report["imports"][0]["frameworks"], [
            {"framework": "kubernetes", "status": "partial", "reason": "inventory_truncated", "findings": 0}])

    def test_invalid_evidence_never_manufactures_coverage(self):
        for results, summary in (({}, {"passed": -1}), ({}, {"passed": True}), ({}, {"failed": 2}),
                                 ({"passed_checks": "SYNTHETIC_CANARY"}, {}),
                                 ({"passed_checks": [None]}, {}), ({"passed_checks": []}, {"passed": 3})):
            with self.subTest(results=results, summary=summary):
                block = {"check_type": "arm", "results": {"failed_checks": [], **results}, "summary": summary}
                report = self.report(block, origin="engine", status="complete", selected_frameworks=["arm"])
                self.assertEqual(report["imports"][0]["frameworks"], [
                    {"framework": "arm", "status": "failed", "reason": "invalid_report"}])
                self.assertEqual(report["imports"][0]["reason"], report["errors"][0]["reason"])
                self.assertTrue(report["errors"][0]["reason"].startswith("invalid_report."))
                self.assertNotIn("SYNTHETIC_CANARY", json.dumps(report))


class ImportReasonTests(unittest.TestCase):
    """Issue #135: a rejected input names its cause with a fixed token, never with text from the input."""

    def collect(self, name, doc, **kwargs):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / "input.json"
            path.write_bytes(doc) if isinstance(doc, bytes) else save(root, "input.json", doc)
            report = validate(collect({"files_scanned": 0, "errors": [], "findings": []}, root=root,
                                      inputs=[(name, path, kwargs.pop("meta", {}))] if name else (),
                                      **{k: path for k in kwargs}))
            self.assertNotIn("SYNTHETIC_CANARY", json.dumps(report))
            return report

    def assert_import(self, report, reason):
        self.assertEqual(report["imports"][0]["status"], "failed")
        self.assertEqual(report["imports"][0]["reason"], reason)
        self.assertEqual(report["errors"], [{"input": 1, "producer": report["imports"][0]["producer"],
                                             "reason": reason}])

    def test_rejected_reports_name_a_fixed_cause(self):
        row = {"filename": "app.py", "line_number": 0, "test_id": "B501", "issue_severity": "HIGH",
               "issue_confidence": "HIGH", "issue_text": "SYNTHETIC_CANARY"}
        self.assert_import(self.collect("bandit", {"errors": [], "results": [row]}),
                           "invalid_report.invalid_position")
        self.assert_import(self.collect("bandit", b'{"results": ["SYNTHETIC_CANARY'), "invalid_report.json_syntax")
        self.assert_import(self.collect("bandit", b'{"SYNTHETIC_CANARY": "\xff\xfe"}'), "invalid_report.json_encoding")
        self.assert_import(self.collect("bandit", {"results": [], "SYNTHETIC_CANARY": 1}),
                           "invalid_report.missing_field")
        self.assert_import(self.collect("bandit", {"errors": [], "results": "SYNTHETIC_CANARY"}),
                           "invalid_report.expected_array")
        self.assert_import(self.collect("trivy", trivy_doc([trivy_row()]), meta={"version": "0.1.0"}),
                           "invalid_report.version_mismatch")

    def test_nan_and_nesting(self):
        self.assert_import(self.collect("bandit", b'{"results": NaN, "SYNTHETIC_CANARY": 1}'),
                           "invalid_report.non_standard_json_constant")
        self.assert_import(self.collect("bandit", b"[" * 100000), "invalid_report.nesting_limit")

    def test_missing_file_and_run_manifest(self):
        with tempfile.TemporaryDirectory() as tmp:
            report = validate(collect({"files_scanned": 0, "errors": [], "findings": []}, root=tmp,
                                      inputs=[("bandit", Path(tmp) / "absent.json", {})]))
        self.assert_import(report, "invalid_report.not_found")
        report = self.collect(None, {"version": 2, "revision": "SYNTHETIC_CANARY", "reports": []}, run_manifest=1)
        self.assertEqual(report["errors"], [{"reason": "invalid_run_manifest.unsupported_manifest"}])
        report = self.collect(None, b"SYNTHETIC_CANARY", run_manifest=1)
        self.assertEqual(report["errors"], [{"reason": "invalid_run_manifest.json_syntax"}])

    def test_unknown_messages_and_subclasses_keep_the_bare_reason(self):
        for exc in (ValueError("SYNTHETIC_CANARY"), ValueError("invalid span", "SYNTHETIC_CANARY"),
                    type("Custom", (ValueError,), {})("invalid span"), RuntimeError("invalid span")):
            with self.subTest(exc=type(exc).__name__):
                self.assertIsNone(evidence.error_detail(exc))
                self.assertEqual(evidence.error_reason("invalid_report", exc), "invalid_report")
        self.assertEqual(evidence.error_detail(json.JSONDecodeError("invalid span", "SYNTHETIC_CANARY", 0)),
                         "json_syntax")
        self.assertEqual(evidence.error_detail(IsADirectoryError()), "unreadable")
        self.assertEqual(evidence.error_detail(PermissionError()), "permission_denied")

    def test_vocabulary_is_closed_and_matches_the_identifier_pattern(self):
        for token in [*evidence.VALUE_ERRORS.values(), *evidence.ERROR_CLASSES.values()]:
            self.assertRegex("invalid_report." + token, r"^invalid_report\.[a-z][a-z0-9_]{0,63}$")
        for module in ("adapters", "evidence", "reporting"):
            source = (ROOT / "crab_risk_scan" / f"{module}.py").read_text(encoding="utf-8")
            for message in re.findall(r'raise ValueError\("([^"]*)"\)', source):
                with self.subTest(message=message):
                    self.assertIn(message, evidence.VALUE_ERRORS)


class NetworkPathTests(unittest.TestCase):
    """Report-supplied paths are checked lexically and never resolved or opened (F1)."""

    UNC = "\\\\attacker.example\\share\\client.py"

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name) / "repo"
        self.root.mkdir()
        (self.root / "client.py").write_text("import ssl\n", encoding="utf-8")
        original_resolve, original_realpath = Path.resolve, os.path.realpath

        def guarded(name, original):
            def call(target, *args, **kwargs):
                text = str(target).replace("\\", "/")
                if text.startswith("//") or "attacker" in text:
                    raise AssertionError(f"{name} touched {target!r}")
                return original(target, *args, **kwargs)
            return call

        for patcher in (mock.patch.object(Path, "resolve", guarded("Path.resolve", original_resolve)),
                        mock.patch("os.path.realpath", guarded("os.path.realpath", original_realpath))):
            patcher.start()
            self.addCleanup(patcher.stop)

    def test_relative_path_rejects_network_and_device_paths(self):
        for value in (self.UNC, "//attacker.example/share/x.py", "\\\\?\\C:\\repo\\x.py", "\\\\.\\pipe\\x",
                      "\\\\?\\UNC\\attacker.example\\share\\x.py"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                evidence.relative_path(value, self.root)
        self.assertEqual(evidence.relative_path(str(self.root / "client.py"), self.root), "client.py")
        with self.assertRaises(ValueError):
            evidence.relative_path(str(self.root.parent / "other.py"), self.root)

    def test_bandit_and_checkov_paths_are_checked_lexically(self):
        row = {"test_id": "B323", "filename": self.UNC, "line_number": 1, "issue_severity": "MEDIUM",
               "issue_confidence": "HIGH"}
        with self.assertRaises(ValueError):
            adapters.bandit({"results": [row], "errors": []}, self.root)
        check = {"check_id": "CKV_DEMO_1", "file_path": "/client.py", "file_abs_path": self.UNC,
                 "resource": "aws.demo", "file_line_range": [1, 1]}
        result = adapters.checkov({"check_type": "terraform", "results": {"failed_checks": [check]}}, self.root)
        self.assertEqual([hit["path"] for hit in result.findings], ["client.py"])

    def test_sarif_network_uris_are_skipped(self):
        absolute_base = self.root.as_uri() + "/"
        uris = [("file:////attacker.example/share/client.py", None),
                ("%2F%2Fattacker.example/share/client.py", None),
                ("\\\\attacker.example\\share\\client.py", "SRC"),
                ("client.py", "REMOTE")]
        results = [{"ruleId": "R1", "level": "error", "message": {"text": "x"},
                    "locations": [{"physicalLocation": {"artifactLocation": dict(
                        {"uri": uri}, **({"uriBaseId": base} if base else {})),
                        "region": {"startLine": 1}}}]} for uri, base in uris]
        doc = {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "demo", "rules": [{"id": "R1"}]}},
                                             "originalUriBaseIds": {"SRC": {"uri": absolute_base},
                                                                    "REMOTE": {"uri": "file:////attacker.example/s/"}},
                                             "results": results}]}
        self.assertEqual(adapters.sarif(doc, self.root).findings, [])

    @unittest.skipUnless(sys.platform == "win32", "8.3 short names exist only on Windows")
    def test_windows_short_name_root_matches_long_name_paths(self):
        import ctypes
        buffer = ctypes.create_unicode_buffer(1024)
        if not ctypes.windll.kernel32.GetShortPathNameW(str(self.root), buffer, 1024) or \
                buffer.value.upper() == str(self.root).upper():
            self.skipTest("8.3 short names are disabled on this volume")
        short = Path(buffer.value)
        long = Path(os.path.realpath(self.root))
        self.assertEqual(evidence.relative_path(str(long / "client.py"), short), "client.py")
        self.assertEqual(evidence.relative_path(str(short / "client.py"), short), "client.py")


class StrictInputTests(unittest.TestCase):
    """Regression (security review F5): NaN and trailing newlines passed schema validation."""

    def test_report_schema_rejects_trailing_newlines(self):
        report = json.loads((ROOT / "tests/fixtures/report-v3.json").read_text(encoding="utf-8"))
        validate(report)
        for mutate in (lambda r: r["findings"][0].update(rule=r["findings"][0]["rule"] + "\n"),
                       lambda r: r["findings"][0].update(fingerprint=r["findings"][0]["fingerprint"] + "\n"),
                       lambda r: r.update(repository="https://github.com/example/demo-service\n"),
                       lambda r: next(f for f in r["findings"] if f.get("exception", {}).get("expires"))
                       ["exception"].update(expires="2027-03-31\n")):
            broken = json.loads(json.dumps(report))
            mutate(broken)
            with self.subTest(mutate=mutate), self.assertRaises(jsonschema.ValidationError):
                validate(broken)

    def test_json_inputs_reject_nan_and_infinity(self):
        with tempfile.TemporaryDirectory() as tmp:
            for constant in ("NaN", "Infinity", "-Infinity"):
                path = Path(tmp) / "doc.json"
                path.write_text('{"cvss": {"score": %s}}' % constant, encoding="utf-8")
                with self.subTest(constant=constant), self.assertRaises(ValueError):
                    evidence.load_json(path)

    def test_kept_http_uris_match_the_report_schema(self):
        # Issue #110: gate and report now refuse a saved report whose help or repository URL the schema rejects.
        for scheme in ("http", "https"):
            longest = f"{scheme}://example.org/" + "a" * (2040 - len("example.org/"))
            with self.subTest(scheme=scheme):
                self.assertEqual(evidence.http_uri(longest), longest)
                self.assertRegex(longest, SCHEMA["$defs"]["httpUri"]["pattern"])
                self.assertIsNone(evidence.http_uri(longest + "a"))
        # The repository URL is checked again after its host is lowercased, which turns "İ" into two characters.
        self.assertEqual(clean_repository("http://I/" + "a" * 2038), "http://i/" + "a" * 2038)
        with self.assertRaises(ValueError):
            clean_repository("http://İ/" + "a" * 2038)


class SavedReportTests(unittest.TestCase):
    """Issue #110: gate, report and remediation refuse a saved report they cannot evaluate or render, with exit
    status 2 and one line on stderr, instead of a traceback (exit 1, "policy failed") or an echo (exit 0)."""

    FORMATS = ("sarif", "markdown", "html", "csv", "codequality", "vex", "docx")
    REMEDIATION = "invalid or unreadable schema-3 report or manifest-scoped CycloneDX graph"

    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.folder = Path(scratch.name)
        self.fixture = (ROOT / "tests/fixtures/report-v3.json").read_bytes()

    def saved(self, change, name="saved.json"):
        report = json.loads(self.fixture)
        change(report)
        return save(self.folder, name, report)

    def assert_refused(self, run, message):
        self.assertEqual(run.returncode, 2, run.stderr)
        self.assertEqual(run.stdout, "")
        self.assertNotIn("Traceback", run.stderr)
        self.assertNotIn("SYNTHETIC_CANARY", run.stderr)
        self.assertEqual(len(run.stderr.splitlines()), 1, run.stderr)
        self.assertIn(message, run.stderr)

    def test_truncated_reports_and_findings_with_missing_keys(self):
        truncated = self.folder / "truncated.json"
        truncated.write_bytes(self.fixture[:len(self.fixture) // 2])
        cases = {"cannot read truncated.json: ": truncated,
                 "at / (required)": save(self.folder, "partial.json", {"schema_version": 3, "findings": []}),
                 "at /findings/0 (required)": self.saved(lambda report: report["findings"][0].pop("rule"))}
        for message, path in cases.items():
            for command in ("gate", "report", "remediation"):
                with self.subTest(path=path.name, command=command):
                    self.assert_refused(cli(command, path),
                                        self.REMEDIATION if command == "remediation" else message)

    def test_every_format_refuses_an_empty_finding(self):
        path = self.saved(lambda report: report.update(findings=[{}]))
        for fmt in self.FORMATS:
            with self.subTest(fmt=fmt):
                self.assert_refused(cli("report", path, "--format", fmt),
                                    "cannot read saved.json: report does not match schema 3 at /findings/0 (required)")

    def test_crashes_reported_on_issue_110(self):
        cases = {"/ (required)": [lambda report: report.pop("errors"), lambda report: report.pop("policy")],
                 "/findings/0/severity (enum)": [lambda report: report["findings"][0].update(severity="SYNTHETIC_CANARY"),
                                                 lambda report: report["findings"][0].update(severity=[])],
                 "/findings/1/package (type)": [lambda report: report["findings"][1].update(package="SYNTHETIC_CANARY")]}
        for location, changes in cases.items():
            for change in changes:
                path = self.saved(change)
                for command in ("gate", "report"):
                    with self.subTest(location=location, command=command):
                        self.assert_refused(cli(command, path), f"report does not match schema 3 at {location}")

    def test_existing_outputs_survive_a_refused_report(self):
        path = self.saved(lambda report: report["findings"][0].pop("rule"))
        folder = self.folder / "out"
        folder.mkdir()
        (folder / "report.json").write_bytes(b"SENTINEL")
        self.assert_refused(cli("report", path, "--output-dir", folder), "at /findings/0 (required)")
        self.assertEqual([entry.name for entry in folder.iterdir()], ["report.json"])
        self.assertEqual((folder / "report.json").read_bytes(), b"SENTINEL")
        first, second = self.folder / "first.json", self.folder / "second.sarif"
        first.write_bytes(b"SENTINEL")
        self.assert_refused(cli("report", path, "--output", first, "--output", second), "at /findings/0 (required)")
        self.assertEqual(first.read_bytes(), b"SENTINEL")
        self.assertFalse(second.exists())

    def test_schema_valid_reports_without_the_evidence_consumers_read(self):
        secret = {"source": "configuration", "detector": "private-key"}
        cases = [
            (lambda report: report["findings"][5].update(image_secret=secret), ("report", "--format", "markdown"),
             "report evidence is incomplete at /findings/5 (image_digest)"),
            (lambda report: report["findings"][6]["exception"].update(expires="2099-02-29"), ("gate",),
             "report date is invalid at /findings/6/exception/expires")]
        for change, (command, *flags), message in cases:
            with self.subTest(message=message):
                self.assert_refused(cli(command, self.saved(change), *flags), message)

    def test_gate_correlates_only_complete_locations(self):
        # Bandit B323 and CRAB-PY-001 group by byte offsets and end line; without end_line they stay separate.
        expected = cli("gate", self.saved(lambda report: None, "complete.json"))
        run = cli("gate", self.saved(lambda report: report["findings"][7].pop("end_line")))
        self.assertEqual(run.returncode, expected.returncode, run.stderr)
        self.assertNotIn("Traceback", run.stderr)
        self.assertEqual(json.loads(run.stdout)["passed"], json.loads(expected.stdout)["passed"])

    def test_docx_properties_hold_the_longest_target(self):
        path = self.saved(lambda report: report.update(target="SYNTHETIC_CANARY" + "t" * 240))
        for template in ("technical", "executive"):
            output = self.folder / f"{template}.docx"
            with self.subTest(template=template):
                run = cli("report", path, "--template", template, "--output", output)
                self.assertEqual((run.returncode, run.stderr), (0, ""))
                self.assertTrue(output.exists())

    def test_gate_refuses_a_baseline_that_does_not_match_the_schema(self):
        base = self.saved(lambda report: report.update(policy=None), "base.json")
        run = cli("gate", self.saved(lambda report: None), "--new-since", base)
        self.assertEqual(run.returncode, 2, run.stderr)
        self.assertNotIn("Traceback", run.stderr)
        self.assertIn("invalid_comparison_base", run.stderr)
