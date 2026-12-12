"""Container evidence through both public commands; also runs in the network-isolated scanner image."""
import json
import os
from importlib.resources import files
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from test_image_config import write_image_archive

try:
    from jsonschema import Draft202012Validator
except ImportError:  # Production scanner image intentionally omits the development validator.
    VALIDATOR = None
else:
    VALIDATOR = Draft202012Validator(json.loads(
        files("crab_risk_scan").joinpath("schemas/report-v3.schema.json").read_bytes()))

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "compose"
HARDENING = ("--compose-hardening", "all", "--compose-admin-ports", "22,3389")


def marked(path, *rows):
    """(rule, service, line) rows; a text marker names the first line that contains it."""
    lines = path.read_text(encoding="utf-8").splitlines()
    return sorted((f"CRAB-COMPOSE-{rule}", service,
                   next(number for number, line in enumerate(lines, 1) if marker in line)) for rule, service, marker in rows)


def rows(report):
    return sorted((f["rule"], f["resource"], f["line"]) for f in report["findings"])


class ContainerScanTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name)
        self.repo = self.work / "repo"
        self.repo.mkdir()
        self.archive = self.work / "image.tar"
        self.dockerfile = self.repo / "app.Dockerfile"
        self.compose = self.repo / "compose.yaml"

    def commands(self, expected, *args, engines="none"):
        reports = []
        for command in ("scan", "ci"):
            with self.subTest(command=command, expected=expected):
                out = self.work / command
                run = subprocess.run([sys.executable, "-m", "crab_risk_scan", command, str(self.repo),
                                      "--engines", engines, "--offline", "--output-dir", str(out), *map(str, args)],
                                     capture_output=True, text=True)
                self.assertEqual(run.returncode, expected, (run.stderr + run.stdout)[-2000:])
                report = json.loads((out / "report.json").read_bytes())
                if VALIDATOR is not None:
                    VALIDATOR.validate(report)
                self.assertEqual(bool(report["errors"]), expected == 2)
                if command == "ci":
                    for name, row in report["container_coverage"].items():
                        self.assertIn(f"Native {name}: {row['status']}", run.stdout)
                reports.append(report)
        return reports

    def test_matched_findings_and_corrections(self):
        # The offline deployment harness supplies the pinned engine; unit jobs need no binaries.
        engines = "checkov" if os.environ.get("CRAB_ENGINE_DIR") else "none"
        dockerfile = 'FROM busybox:1.36 AS build\nUSER 0\nFROM busybox:1.36\nUSER {}\nHEALTHCHECK CMD ["true"]\n'
        self.dockerfile.write_text(dockerfile.format("root"))
        self.compose.write_text("services:\n  web:\n    privileged: true\n")
        digest = write_image_archive(self.archive, "0:1000")
        # A complete, clean package scan says nothing about the runtime user.
        package = self.work / "packages.json"
        package.write_text(json.dumps({"SchemaVersion": 2, "ArtifactType": "container_image",
                                      "Metadata": {"RepoDigests": ["example/app@" + digest]}, "Results": []}))
        for report in self.commands(1, "--image-archive", self.archive, "--trivy-image", package, engines=engines):
            hits = {f["rule"]: f for f in report["findings"]}
            expected = {"CRAB-CTR-001", "CRAB-COMPOSE-001", "CRAB-IMG-001"}
            if engines == "checkov":
                expected.add("CKV_DOCKER_8")
                self.assertEqual(hits["CKV_DOCKER_8"]["producer"], "checkov")
            self.assertEqual(set(hits), expected)
            self.assertEqual((hits["CRAB-CTR-001"]["path"], hits["CRAB-CTR-001"]["line"]), ("app.Dockerfile", 4))
            service = hits["CRAB-COMPOSE-001"]
            self.assertEqual((service["path"], service["line"], service["resource"]), ("compose.yaml", 3, "web"))
            image = hits["CRAB-IMG-001"]
            self.assertEqual((image["image_digest"], image["path"], image["line"], image["category"]),
                             (digest, None, None, "container"))
            self.assertEqual(len(report["groups"]), len(expected))
            self.assertFalse(report["policy"]["passed"])
            self.assertEqual(report["container_coverage"]["image-config"]["image_digest"], digest)
            self.assertEqual({(r["status"], r["findings"]) for r in report["container_coverage"].values()},
                             {("complete", 1)})
        self.dockerfile.write_text(dockerfile.format("1000"))
        self.compose.write_text("services:\n  web:\n    privileged: false\n")
        write_image_archive(self.archive, "1000:0")
        for report in self.commands(0, "--image-archive", self.archive, engines=engines):
            self.assertTrue(report["policy"]["passed"])
            self.assertEqual(report["findings"], [])
            self.assertEqual({(r["status"], r["targets"], r["findings"]) for r in report["container_coverage"].values()},
                             {("complete", 1, 0)})
        for report in self.commands(0, "--trivy-image", package):
            self.assertEqual(report["container_coverage"]["image-config"]["status"], "skipped")

    def test_partial_scopes_do_not_discard_known_findings(self):
        self.dockerfile.write_text("FROM example:1\n")
        self.compose.write_text("services:\n  api:\n    pid: host\n    privileged: ${PRIV}\n")
        for report in self.commands(2, "--image-archive", self.archive):
            self.assertEqual([f["rule"] for f in report["findings"]], ["CRAB-COMPOSE-003"])
            self.assertEqual(set(report["container_coverage"]), {"dockerfile", "compose", "image-config"})
            for row in report["container_coverage"].values():
                self.assertEqual(row["status"], "partial")
                self.assertTrue(row["reasons"])

    def test_final_stage_without_user_is_partial_coverage_not_an_error(self):
        # Issue #108: the base image's user is not assessed, but nothing in the Dockerfile was left unread.
        self.dockerfile.write_text("FROM alpine:3.20\nRUN echo hi\n")
        inherited = {"status": "partial", "targets": 1, "findings": 0, "reasons": ["dockerfile_user_inherited"]}
        for report in self.commands(0):
            self.assertEqual(report["container_coverage"]["dockerfile"], inherited)
        (self.repo / "root.Dockerfile").write_text("FROM alpine:3.20\nUSER root\n")
        for report in self.commands(1):
            self.assertEqual(report["container_coverage"]["dockerfile"], dict(inherited, targets=2, findings=1))
        self.dockerfile.write_text("FROM alpine:3.20\nUSER $APP_USER\n")
        for report in self.commands(2):
            self.assertEqual(report["errors"], [{"path": "app.Dockerfile", "reason": "dockerfile_user_unknown"}])

    def test_compose_fixtures_through_scan_and_ci(self):
        unsafe = FIXTURES / "unsafe" / "compose.yaml"
        self.compose.write_bytes(unsafe.read_bytes())
        found = marked(unsafe, ("005", "agent", "/etc:/host/etc:rw"), ("005", "agent", "source: /var/lib/docker"),
                       ("006", "agent", "containerd.sock"), ("007", "agent", "/dev/kmsg"), ("008", "agent", "a *:* rwm"),
                       ("009", "agent", "seccomp=unconfined"), ("010", "agent", "user: root"),
                       ("011", "agent", '"2222:22"'), ("011", "agent", "target: 3389"))
        for report in self.commands(1):
            self.assertEqual(rows(report), found)
            self.assertNotIn("settings", report["container_coverage"]["compose"])
        hardened = sorted(found + marked(unsafe, *((rule, "agent", "agent:") for rule in ("012", "013", "014", "015"))))
        for report in self.commands(1, *HARDENING):
            self.assertEqual(rows(report), hardened)
            self.assertEqual({f["severity"] for f in report["findings"] if f["rule"] >= "CRAB-COMPOSE-012"}, {"low"})
            self.assertEqual(report["container_coverage"]["compose"]["settings"],
                             {"hardening": ["cpu-limit", "memory-limit", "no-new-privileges", "read-only"],
                              "admin_ports": ["22", "3389"]})
        self.compose.write_bytes((FIXTURES / "corrected" / "compose.yaml").read_bytes())
        for args in ((), HARDENING):
            for report in self.commands(0, *args):
                self.assertEqual(report["findings"], [])
        # The opt-in checks alone decide this service.
        hardening = FIXTURES / "hardening" / "compose.yaml"
        self.compose.write_bytes(hardening.read_bytes())
        self.commands(0)
        for report in self.commands(1, "--compose-hardening", "all"):
            self.assertEqual(rows(report), marked(hardening, *((rule, "worker", "worker:")
                                                               for rule in ("012", "013", "014", "015"))))
        for flag, value in (("--compose-hardening", "everything"), ("--compose-admin-ports", "70000")):
            run = subprocess.run([sys.executable, "-m", "crab_risk_scan", "scan", str(self.repo), flag, value],
                                 capture_output=True, text=True)
            self.assertEqual(run.returncode, 2)
            self.assertIn(flag, run.stderr)

    def scan(self, *args):
        out = self.work / "report.json"
        run = subprocess.run([sys.executable, "-m", "crab_risk_scan", "scan", str(self.repo), "--engines", "none",
                              "--offline", "--repository", "https://example.test/repo", "--output", str(out),
                              *map(str, args)], capture_output=True, text=True)
        report = json.loads(out.read_bytes())
        return run.returncode, report

    def test_check_switched_off_in_head_cannot_verify_a_fix(self):
        self.compose.write_text("services:\n  web:\n    privileged: true\n")
        status, base = self.scan("--compose-hardening", "read-only")
        self.assertEqual((status, [f["rule"] for f in base["findings"]]), (1, ["CRAB-COMPOSE-001", "CRAB-COMPOSE-013"]))
        baseline = self.work / "base.json"
        baseline.write_text(json.dumps(base))
        self.compose.write_text("services:\n  web:\n    privileged: false\n")
        status, head = self.scan("--new-since", baseline)
        self.assertEqual(status, 0)
        comparison = head["comparison"]
        self.assertEqual([f["rule"] for f in comparison["fixed"]], ["CRAB-COMPOSE-001"])
        self.assertEqual([f["rule"] for f in comparison["unverified"]], ["CRAB-COMPOSE-013"])

    def test_exception_survives_inserted_lines_for_a_new_rule(self):
        service = "services:\n  web:\n    volumes:\n      - /etc:/host/etc\n"
        self.compose.write_text(service)
        status, first = self.scan()
        finding, = first["findings"]
        self.assertEqual((status, finding["rule"], finding["line"]), (1, "CRAB-COMPOSE-005", 4))
        exceptions = self.work / "exceptions.json"
        exceptions.write_text(json.dumps({"version": 2, "exceptions": [
            {"fingerprint": finding["fingerprint"], "status": "accepted", "reason": "Reviewed fixture",
             "reviewer": "maintainer"}]}))
        self.compose.write_text("# Reviewed host mount.\nx-note: unrelated\n" + service)
        status, second = self.scan("--exceptions", exceptions)
        moved, = second["findings"]
        self.assertEqual((status, moved["line"], moved["fingerprint"], moved["suppressed"]),
                         (0, 6, finding["fingerprint"], True))

    def test_discovery_pins_sources_and_deduplicates(self):
        digest = write_image_archive(self.archive, "1000")
        ref = "example/app@" + digest
        self.dockerfile.write_text(f"ARG BASE={ref}\nFROM ${{BASE}} AS builder\nFROM builder AS local\n"
                                   "FROM scratch\nCOPY --from=0 /a /b\nCOPY --from=local /c /d\n"
                                   f"COPY --from={ref} /x /y\nUSER 1000\n")
        self.compose.write_text(f"services:\n  app:\n    image: {ref}\n")
        for report in self.commands(0, "--discover-images", "--image-archive", self.archive,
                                    "--image-archive", self.archive):
            target, = report["image_targets"]
            self.assertEqual((target["reference"], target["image_digest"], target["status"]), (ref, digest, "matched"))
            self.assertEqual(target["sources"], [{"path": "app.Dockerfile", "stage": 0, "line": 2},
                                                  {"path": "app.Dockerfile", "stage": 2, "line": 7},
                                                  {"path": "compose.yaml", "service": "app", "line": 3}])
            self.assertEqual(len(report["image_archives"]), 1)
            self.assertEqual(report["image_archives"][0]["packages"], "skipped")
            self.assertEqual(report["container_coverage"]["image-config"]["targets"], 1)

    def test_merged_anchor_image_is_discovered_and_hardened(self):
        digest = write_image_archive(self.archive, "1000")
        ref = "example/app@" + digest
        self.dockerfile.write_text("FROM scratch\nUSER 1000\n")
        self.compose.write_text(f"x-image: &image {ref}\nx-base: &base\n  image: *image\n  read_only: true\n"
                                "services:\n  app:\n    <<: *base\n  web: *base\n")
        for report in self.commands(1, "--discover-images", "--image-archive", self.archive,
                                    "--compose-hardening", "read-only,no-new-privileges"):
            target, = report["image_targets"]
            self.assertEqual((target["reference"], target["status"]), (ref, "matched"))
            self.assertEqual(target["sources"], [{"path": "compose.yaml", "service": "app", "line": 1},
                                                  {"path": "compose.yaml", "service": "web", "line": 1}])
            self.assertEqual(sorted((f["rule"], f["resource"], f["line"]) for f in report["findings"]),
                             [("CRAB-COMPOSE-012", "app", 6), ("CRAB-COMPOSE-012", "web", 8)])
            self.assertEqual(report["container_coverage"]["compose"]["status"], "complete")

    def test_malformed_image_and_platform_nodes_retain_findings(self):
        # Explicit string tags do not turn YAML sequences or mappings into scalar nodes.
        self.dockerfile.write_text("FROM scratch\nUSER root\n")
        for value in ("!!str [demo]", "!!str {name: demo}"):
            for field in ("image", "platform"):
                with self.subTest(field=field, value=value):
                    image = value if field == "image" else "demo:1"
                    platform = value if field == "platform" else "linux/amd64"
                    self.compose.write_text(f"services:\n  app:\n    image: {image}\n"
                                            f"    platform: {platform}\n    privileged: true\n")
                    for flags in ((), ("--discover-images",)):
                        for report in self.commands(2, *flags):
                            self.assertEqual({f["rule"] for f in report["findings"]},
                                             {"CRAB-CTR-001", "CRAB-COMPOSE-001"})
                            scope = report["container_coverage"]["compose"]
                            self.assertEqual(scope["status"], "partial")
                            reason = f"compose_invalid.wrong_type.line-{3 if field == 'image' else 4}"
                            self.assertEqual(scope["reasons"], [reason])
                            self.assertIn({"path": "compose.yaml", "reason": reason}, report["errors"])
                            target, = report["image_targets"]
                            self.assertEqual(target["status"], "unresolved")
                            self.assertEqual(target["sources"],
                                             [{"path": "compose.yaml", "line": 3, "service": "app"}])
                            if field == "image":
                                self.assertIsNone(target["reference"])
                            else:
                                self.assertEqual(target["platform"], "unknown")

    def test_missing_and_unresolved_images_retain_findings(self):
        self.dockerfile.write_text("FROM $HOME\nFROM acme/app:1\nUSER root\n")
        self.compose.write_text("services:\n  web:\n    image: https://user:PRIVATE_CANARY@example.test/a\n")
        for report in self.commands(2, "--discover-images"):
            self.assertEqual([row["status"] for row in report["image_targets"]],
                             ["unresolved", "unavailable", "unresolved"])
            self.assertNotIn("PRIVATE_CANARY", json.dumps(report))
            self.assertEqual(report["findings"][0]["rule"], "CRAB-CTR-001")
        for report in self.commands(1):
            self.assertEqual(report["image_targets"][1]["reference"], "acme/app:1")

    def test_directory_and_docker_save(self):
        from test_image_config import _layout, _tar, _bytes

        files, digest = _layout("1000")
        directory = self.work / "layout"
        for name, raw in files.items():
            dest = directory / name
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(raw)
        manifest = json.loads(files["blobs/sha256/" + digest[7:]])
        config = manifest["config"]["digest"][7:]
        layer = manifest["layers"][0]["digest"][7:]
        entry = {"Config": config + ".json", "RepoTags": ["docker.io/library/demo:latest"], "Layers": ["a/layer.tar"]}
        _tar(self.archive, [("manifest.json", _bytes([entry])), (entry["Config"], files["blobs/sha256/" + config]),
                            ("a/layer.tar", files["blobs/sha256/" + layer])])
        self.compose.write_text("services:\n  app:\n    image: ${APP:-demo}\n")
        for report in self.commands(0, "--image-archive", directory, "--image-archive", self.archive, "--discover-images"):
            oci, docker = report["image_archives"]
            self.assertEqual((oci["identity"], oci["image_digest"]), ("manifest", digest))
            self.assertEqual((docker["identity"], docker["image_digest"]), ("config", "sha256:" + config))
            self.assertEqual(report["image_targets"][0]["image_digest"], docker["image_digest"])
            self.assertEqual(report["container_coverage"]["image-config"]["targets"], 2)

    def test_missing_archive_engine(self):
        write_image_archive(self.archive, "1000")
        for report in self.commands(2, "--image-archive", self.archive, "--engine-path",
                                    f"trivy={self.work / 'missing'}", engines="trivy-image"):
            self.assertEqual(report["image_archives"][0]["packages"], "failed")
            self.assertEqual(report["image_archives"][0]["configuration"], "complete")

    @unittest.skipUnless(os.getenv("CRAB_ENGINE_DIR") and os.getenv("CRAB_CACHE_DIR"), "requires Trivy DB and Syft")
    def test_offline_archive_engines(self):
        from test_image_config import vulnerable_image

        digest = vulnerable_image(self.archive)
        self.compose.write_text("services:\n  web:\n    image: app:1\n")
        for report in self.commands(1, "--image-archive", self.archive, "--image-sbom", "--discover-images",
                                    engines="trivy-image"):
            self.assertEqual(report["inventory"]["image_digest"], digest)
            hits = [hit for hit in report["findings"] if hit["rule"] == "CVE-2018-18074"]
            self.assertEqual(len(hits), 1)
            self.assertEqual(hits[0]["image_digest"], digest)
            self.assertIsNone(hits[0]["path"])
            self.assertTrue(hits[0]["inventory_components"])
            self.assertEqual(report["image_archives"][0]["packages"], "complete")

    @unittest.skipUnless(os.getenv("CRAB_ENGINE_DIR") and os.getenv("CRAB_CACHE_DIR"), "requires Trivy DB and Syft")
    def test_offline_per_image_inventories(self):
        """#87: one real Syft inventory per platform, each linked only to its own image's advisories."""
        from test_image_platforms import multi_platform_layout

        digests = multi_platform_layout(self.archive, real_packages=True, missing=False)
        for report in self.commands(1, "--image-archive", self.archive, "--image-platform", "all", "--image-sbom",
                                    "--image-sbom-format", "spdx-json", engines="trivy-image"):
            self.assertNotIn("inventory", report)
            rows = {row["image_digest"]: row for row in report["image_inventories"]}
            self.assertEqual(sorted(rows), sorted([digests["amd64"], digests["arm64"]]))
            image_of = {hit["fingerprint"]: hit["image_digest"] for hit in report["findings"]}
            for digest, row in rows.items():
                self.assertEqual((row["status"], row["index_digest"]), ("complete", digests["index"]))
                self.assertTrue(row["tool"]["version"])
                # Every fingerprint a row's components carry belongs to a finding of that row's image.
                for item in row["components"]:
                    for fingerprint in item["observations"] + item["ambiguous_observations"]:
                        self.assertEqual(image_of.get(fingerprint), digest)
                hit, = [h for h in report["findings"] if h["rule"] == "CVE-2018-18074" and h["image_digest"] == digest]
                self.assertTrue(hit["inventory_components"])
                for position in hit["inventory_components"]:
                    self.assertIn(hit["fingerprint"], row["components"][position]["observations"])
            # urllib3 is installed only in the arm64 image: its advisories never reach the amd64 row.
            urllib3 = [hit for hit in report["findings"] if (hit.get("package") or {}).get("name") == "urllib3"]
            self.assertTrue(urllib3)
            self.assertEqual({hit["image_digest"] for hit in urllib3}, {digests["arm64"]})
            self.assertTrue(all(hit["inventory_components"] for hit in urllib3))
            amd64 = rows[digests["amd64"]]
            self.assertFalse([item for item in amd64["components"] if item["name"] == "urllib3"])
            amd64_fingerprints = {fp for item in amd64["components"]
                                  for fp in item["observations"] + item["ambiguous_observations"]}
            self.assertFalse(amd64_fingerprints & {hit["fingerprint"] for hit in urllib3})
            self.assertTrue((self.work / "scan" / f"sbom-image-{digests['amd64'][7:]}.spdx.json").exists())

    def test_multi_platform_index_scan_and_ci(self):
        from test_image_platforms import multi_platform_layout

        clean = multi_platform_layout(self.archive, missing=False)
        self.dockerfile.write_text(f"FROM --platform=linux/arm64 app@{clean['index']}\nUSER 1000\n")
        both = ("--image-archive", self.archive, "--image-platform", "linux/amd64", "--image-platform", "linux/arm64")
        for report in self.commands(0, *both, "--discover-images"):
            self.assertEqual([(row["platform"], row["index_digest"]) for row in report["image_archives"]],
                             [("linux/amd64", clean["index"]), ("linux/arm64/v8", clean["index"])])
            self.assertEqual([(row["platform"], row["status"]) for row in report["image_platforms"]], [
                ("linux/amd64", "scanned"), ("linux/arm64/v8", "scanned"), ("windows/amd64", "skipped"),
                ("unknown/unknown", "skipped")])
            self.assertEqual(report["image_targets"][0]["image_digest"], clean["arm64"])
            self.assertEqual(report["container_coverage"]["image-config"]["status"], "complete")
        full = multi_platform_layout(self.archive, user="")
        for report in self.commands(2, "--image-archive", self.archive, "--image-platform", "all"):
            self.assertEqual(sorted(f["image_digest"] for f in report["findings"] if f["rule"] == "CRAB-IMG-001"),
                             sorted([full["amd64"], full["arm64"]]))
            self.assertEqual(report["container_coverage"]["image-config"]["reasons"], ["image_platform_missing"])
        run = subprocess.run([sys.executable, "-m", "crab_risk_scan", "ci", str(self.repo), "--engines", "none",
                              "--offline", "--output-dir", str(self.work / "summary"), "--image-archive",
                              str(self.archive), "--image-platform", "all"], capture_output=True, text=True)
        self.assertEqual(run.returncode, 2)
        self.assertIn("Image platform linux/arm/v7 (input 1): missing (image_platform_missing)", run.stdout)
        self.assertIn(f"Image platform linux/amd64 (input 1): scanned {full['amd64']} of index {full['index']}; "
                      "findings 1", run.stdout)
        for report in self.commands(2, "--image-archive", self.archive, "--image-platform", "linux/ppc64le"):
            self.assertEqual(report["container_coverage"]["image-config"]["reasons"], ["image_platform_unavailable"])
            self.assertNotIn("image_archives", report)
        # Without --image-platform an index is refused as before.
        for report in self.commands(2, "--image-archive", self.archive):
            self.assertEqual(report["image_archives"], [{"input": 1, "error": "image_archive_unsupported"}])
            self.assertNotIn("image_platforms", report)

    def test_platform_mismatch_and_ambiguous_tags(self):
        from test_image_config import _layout, _tar

        def tag(index):
            index["manifests"][0]["annotations"] = {"org.opencontainers.image.ref.name": "demo:1"}

        other = self.work / "arm.tar"
        for path, arch in ((self.archive, "amd64"), (other, "arm64")):
            files, _ = _layout("1000", config_fields={"architecture": arch}, index_edit=tag)
            _tar(path, files.items())
        self.dockerfile.write_text("FROM --platform=linux/arm64 demo:1\nUSER 1000\n")
        for report in self.commands(2, "--discover-images", "--image-archive", self.archive):
            self.assertEqual(report["image_targets"][0]["status"], "unavailable")
        both = ("--discover-images", "--image-archive", self.archive, "--image-archive", other)
        for report in self.commands(0, *both):
            self.assertEqual(report["image_targets"][0]["image_digest"], report["image_archives"][1]["image_digest"])
        self.dockerfile.write_text("FROM demo:1\nUSER 1000\n")
        for report in self.commands(2, *both):
            self.assertEqual(report["image_targets"][0]["status"], "ambiguous")
