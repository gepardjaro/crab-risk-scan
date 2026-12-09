import json
import tempfile
import unittest
from pathlib import Path

from crab_risk_scan.image_config import prepare_image
from crab_risk_scan.image_secrets import SecretProbe
from crab_risk_scan.pipeline import ScanOptions, execute
from crab_risk_scan.reports import render
from test_image_config import _blob, _bytes, _digest, _entry, _layer_tar, _tar
from test_reports import cli, validate


CANARY = "SYNTHETIC_IMAGE_CANARY_2026"
PAYLOAD = ("PASSWORD=" + CANARY).encode()


def archive(path, layers, *, config=None, history=None):
    files = {"oci-layout": _bytes({"imageLayoutVersion": "1.0.0"})}
    value = {"os": "linux", "architecture": "amd64", "config": config or {"User": "1000"},
             "history": history if history is not None else [], "rootfs": {
                 "type": "layers", "diff_ids": [_digest(layer) for layer in layers]}}
    manifest = {"schemaVersion": 2, "config": _blob(files, "config.v1+json", _bytes(value)),
                "layers": [_blob(files, "layer.v1.tar", layer) for layer in layers]}
    descriptor = _blob(files, "manifest.v1+json", _bytes(manifest))
    files["index.json"] = _bytes({"schemaVersion": 2, "manifests": [descriptor]})
    _tar(path, files.items())
    return descriptor["digest"]


class ImageSecretsTests(unittest.TestCase):
    def test_final_deleted_overwritten_config_and_history_are_redacted(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder) / "repo"
            root.mkdir()
            path = root.parent / "image.tar"
            first = _layer_tar(_entry("app/.env", raw=PAYLOAD),
                               _entry("app/" + CANARY, raw=PAYLOAD),
                               _entry("etc/credentials", raw=PAYLOAD))
            second = _layer_tar(_entry("app/.wh..wh..opq"), _entry("app/.env", raw=PAYLOAD),
                                _entry("etc/credentials", raw=b"clean"))
            digest = archive(path, [first, second], config={"User": "1000", "Env": [PAYLOAD.decode()]},
                             history=[{"created_by": PAYLOAD.decode()}, {}])
            result = execute(ScanOptions(root, engines="none", image_archive=path, image_secrets=True))
            report = validate(result.report)
            hits = [f for f in report["findings"] if f.get("image_secret")]
            self.assertEqual(len(hits), 6)
            sources = [f["image_secret"]["source"] for f in hits]
            self.assertEqual(sources.count("deleted"), 2)
            self.assertEqual(sources.count("overwritten"), 1)
            self.assertEqual(sources.count("filesystem"), 1)
            self.assertEqual(sources.count("configuration"), 1)
            self.assertEqual(sources.count("history"), 1)
            self.assertTrue(all(f["image_digest"] == digest and f["path"] is None and f["category"] == "secrets"
                                for f in hits))
            self.assertEqual(report["image_archives"][0]["secrets"], "complete")
            self.assertEqual(result.exit_code, 1)
            self.assertNotIn(CANARY, json.dumps(report))
            for format in ("json", "sarif", "markdown", "html", "csv", "codequality", "vex"):
                self.assertNotIn(CANARY.encode(), render(report, format))
            sarif = json.loads(render(report, "sarif"))
            rows = sarif["runs"][0]["results"]
            self.assertEqual(len({r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] for r in rows}), 6)

    def test_corrected_and_unavailable_coverage(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder) / "repo"
            root.mkdir()
            path = root.parent / "clean.tar"
            archive(path, [_layer_tar(_entry("app/.env", raw=b"clean"))])
            result = execute(ScanOptions(root, engines="none", image_archive=path, image_secrets=True))
            self.assertEqual(result.exit_code, 0)
            self.assertEqual(validate(result.report)["image_archives"][0]["secrets"], "complete")
            big = root.parent / "big.tar"
            archive(big, [_layer_tar(_entry("app/.env", raw=b"x" * (1024*1024+1)))])
            result = execute(ScanOptions(root, engines="none", image_archive=big, image_secrets=True))
            self.assertEqual(result.exit_code, 2)
            self.assertEqual(validate(result.report)["image_archives"][0]["secret_coverage"]["filesystem"]["status"], "partial")
            path.write_bytes(b"invalid")
            result = execute(ScanOptions(root, engines="none", image_archive=path, image_secrets=True))
            self.assertEqual(result.exit_code, 2)
            self.assertEqual(validate(result.report)["image_archives"][0]["secret_coverage"]["history"]["status"], "unknown")

    def test_image_gate_independent_of_repository_secrets(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder) / "repo"
            root.mkdir()
            path = root.parent / "image.tar"
            archive(path, [_layer_tar(_entry("app/.env", raw=PAYLOAD))])
            policy = root.parent / "policy.json"
            for enabled, code in ((False, 0), (True, 1)):
                policy.write_text(json.dumps({"version": 1, "fail_on": "none",
                                               "gates": {"secrets": False, "image_secrets": enabled}}))
                result = execute(ScanOptions(root, engines="none", image_archive=path, image_secrets=True, policy=policy))
                self.assertEqual(result.exit_code, code)
                validate(result.report)


    def test_all_three_offline_options_through_cli(self):
        from datetime import date, timedelta
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder) / "repo"
            root.mkdir()
            path = root.parent / "image.tar"
            digest = archive(path, [_layer_tar(_entry("etc/os-release", raw=b"ID=example\nVERSION_ID=1\n"),
                                                 _entry("app/.env", raw=b"clean"))])
            (root / "Dockerfile").write_text("FROM registry.example/team/app@" + digest + "\nUSER 1000\n")
            data = root.parent / "lifecycle.json"
            data.write_text(json.dumps({"version": 1, "source": "synthetic", "as_of": date.today().isoformat(),
                "releases": [{"family": "example", "version": "1",
                              "end_of_support": (date.today() + timedelta(days=30)).isoformat()}]}))
            refs = root.parent / "images.json"
            refs.write_text(json.dumps({"version": 1, "registries": ["registry.example"],
                                        "namespaces": ["registry.example/team"]}))
            policy = root.parent / "policy.json"
            policy.write_text(json.dumps({"version": 1, "gates": {"image_eol": True, "image_secrets": True}}))
            for command in ("scan", "ci"):
                output = root.parent / (command + "-out")
                run = cli(command, root, "--engines", "none", "--offline", "--repository", "https://git.example/team/repo",
                          "--image-archive", path, "--image-secrets", "--image-lifecycle", data,
                          "--image-reference-policy", refs, "--policy", policy, "--output-dir", output)
                self.assertEqual(run.returncode, 0, run.stderr + run.stdout)
                report = validate(json.loads((output / "report.json").read_bytes()))
                row = report["image_archives"][0]
                self.assertEqual(row["os_lifecycle"]["status"], "supported")
                self.assertEqual(row["secrets"], "complete")
                self.assertEqual(report["container_coverage"]["image-references"]["status"], "complete")
                self.assertEqual(report["errors"], [])
                self.assertNotIn(CANARY, run.stdout + run.stderr)


    def test_quoted_json_credential_keys(self):
        from crab_risk_scan.image_secrets import detectors
        for raw in (b'{"password":"SYNTHETIC_CANARY_2026"}',
                    b'{"api_key": "SYNTHETIC_CANARY_2026"}',
                    b"PASSWORD=SYNTHETIC_CANARY_2026"):
            self.assertIn("credential-assignment", detectors(raw))
        self.assertNotIn("credential-assignment", detectors(b'{"password":"short"}'))
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder) / "repo"
            root.mkdir()
            path = root.parent / "image.tar"
            archive(path, [_layer_tar(_entry("app/config.json",
                                           raw=b'{"password":"SYNTHETIC_CANARY_2026"}'))])
            result = execute(ScanOptions(root, engines="none", image_archive=path, image_secrets=True))
            self.assertEqual(result.exit_code, 1)
            report = validate(result.report)
            hits = [f for f in report["findings"] if f.get("image_secret")]
            self.assertEqual(len(hits), 1)
            self.assertEqual(hits[0]["image_secret"]["detector"], "credential-assignment")
            self.assertNotIn("SYNTHETIC_CANARY_2026", json.dumps(report))


    def test_required_secret_coverage_rejects_missing_or_inconsistent_saved_evidence(self):
        import copy
        from crab_risk_scan.policy import exit_status, reevaluate

        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder) / "repo"
            root.mkdir()
            path = root.parent / "image.tar"
            archive(path, [_layer_tar(_entry("app/.env", raw=b"clean"))])
            initial = execute(ScanOptions(root, engines="none", image_archive=path, image_secrets=True))
            self.assertEqual(initial.exit_code, 0)
            rules = {"version": 1, "fail_on": "none", "gates": {"image_secrets": True}}
            self.assertEqual(exit_status(reevaluate(initial.report, policy=rules)), 0)
            for coverage in (None, {}, {"filesystem": {"status": "complete", "reasons": []}},
                             dict(initial.report["image_archives"][0]["secret_coverage"],
                                  history={"status": "unknown", "reasons": ["image_secret_history_unknown"]}),
                             dict(initial.report["image_archives"][0]["secret_coverage"],
                                  history={"status": "complete", "reasons": ["image_secret_history_unknown"]})):
                with self.subTest(coverage=coverage):
                    malformed = copy.deepcopy(initial.report)
                    malformed["image_archives"][0]["secret_coverage"] = coverage
                    checked = reevaluate(malformed, policy=rules)
                    self.assertEqual(exit_status(checked), 2)
                    self.assertIn({"reason": "image_secret_coverage_missing"}, checked["errors"])
                    self.assertEqual(exit_status(reevaluate(checked, policy={"version": 1, "fail_on": "none"})), 0)


    def test_console_coverage_summary_only_logs_fixed_public_labels(self):
        import copy
        from crab_risk_scan.runner import compact_markdown, summary_lines

        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder) / "repo"
            root.mkdir()
            path = root.parent / "image.tar"
            archive(path, [_layer_tar(_entry("app/.env", raw=b"clean"))])
            initial = execute(ScanOptions(root, engines="none", image_archive=path, image_secrets=True))
            self.assertEqual(initial.exit_code, 0)
            report = validate(initial.report)
            self.assertIn("Image secrets: filesystem complete, configuration complete, history complete, "
                          "deleted_layers complete", summary_lines(report, exit_code=0))

            malformed = copy.deepcopy(report)
            row = malformed["image_archives"][0]
            row["secrets"] = CANARY
            row["secret_coverage"] = {
                CANARY: {"status": CANARY},
                "filesystem": {"status": CANARY, "reasons": [CANARY]},
                "configuration": {"status": "partial", "reasons": [CANARY]},
                "history": CANARY,
            }
            lines = summary_lines(malformed, exit_code=2)
            self.assertIn("Image secrets: filesystem unknown, configuration partial, history unknown, "
                          "deleted_layers unknown", lines)
            self.assertTrue(any("secrets unknown" in line for line in lines))
            self.assertNotIn(CANARY, "\n".join(lines))
            self.assertNotIn(CANARY, compact_markdown(malformed, 2))
