"""Per-image SBOM inventories (#87). Synthetic archives with fake Syft and Trivy runs: nothing is installed,
pulled or executed, and every package, advisory and label is invented."""
import argparse
import contextlib
import copy
import hashlib
import io
import json
import os
import tarfile
import tempfile
import unittest
import uuid
from pathlib import Path
from unittest import mock

from test_image_config import _bytes, _layout, _tar, write_image_archive
from test_image_platforms import multi_platform_layout

from crab_risk_scan import engines, integrity, pipeline, policy, reports, sbom, triage
from crab_risk_scan.reports import remediation
from crab_risk_scan.reports.remediation_graph import image_scope, package_scope
from crab_risk_scan.__main__ import main
from crab_risk_scan.evidence import fingerprint, purl_identity
from crab_risk_scan.pipeline import ScanOptions

try:
    from test_reports import validate
    from test_remediation import VALIDATOR as WORK_VALIDATOR
except (ImportError, OSError):
    # The production scanner image omits the development validator, and its
    # test mount has no repository checkout for test_reports to read the schema from.
    WORK_VALIDATOR = None

    def validate(report):
        return report

CANARY = "PRIVATE_CANARY"
WIDGET = "pkg:pypi/widget@1.0.0"
# Trivy rows per architecture: (advisory, class, type, name, version, purl).
TRIVY = {
    "amd64": [("CVE-2099-0001", "lang-pkgs", "python-pkg", "widget", "1.0.0", WIDGET),
              ("CVE-2099-0002", "lang-pkgs", "python-pkg", "six", "1.15.0", "pkg:pypi/six@1.15.0")],
    "arm64": [("CVE-2099-0001", "lang-pkgs", "python-pkg", "widget", "1.0.0", WIDGET),
              ("CVE-2099-0003", "lang-pkgs", "python-pkg", "six", "1.16.0", "pkg:pypi/six@1.16.0"),
              # No arch on the finding: the two arch variants Syft lists cannot be told apart.
              ("CVE-2099-0004", "os-pkgs", "debian", "libfoo", "1.0", "pkg:deb/debian/libfoo@1.0?distro=debian-12.4"),
              # Trivy and Syft spell distro differently; arch alone must decide.
              ("CVE-2099-0005", "os-pkgs", "debian", "libbar", "2.0",
               "pkg:deb/debian/libbar@2.0?arch=amd64&distro=debian-12.4"),
              # One candidate with another distro spelling still matches.
              ("CVE-2099-0006", "os-pkgs", "debian", "libbaz", "3.0",
               "pkg:deb/debian/libbaz@3.0?arch=arm64&distro=debian-12.4")],
}
MIT = [{"license": {"id": "MIT"}}]
SYFT = {
    "amd64": [("widget", "1.0.0", WIDGET, MIT), ("six", "1.15.0", "pkg:pypi/six@1.15.0", [])],
    "arm64": [("widget", "1.0.0", WIDGET, MIT), ("six", "1.16.0", "pkg:pypi/six@1.16.0", []),
              ("libfoo", "1.0", "pkg:deb/debian/libfoo@1.0?arch=amd64&distro=debian-12", []),
              ("libfoo", "1.0", "pkg:deb/debian/libfoo@1.0?arch=i386&distro=debian-12", []),
              ("libbar", "2.0", "pkg:deb/debian/libbar@2.0?arch=amd64&distro=debian-12", []),
              ("libbar", "2.0", "pkg:deb/debian/libbar@2.0?arch=i386&distro=debian-12", []),
              ("libbaz", "3.0", "pkg:deb/debian/libbaz@3.0?arch=arm64&distro=debian-12", [])],
}


def export_config(path):
    """(config digest, architecture) of a private Docker export."""
    with tarfile.open(path) as export:
        config_name = json.load(export.extractfile("manifest.json"))[0]["Config"]
        arch = json.load(export.extractfile(config_name))["architecture"]
    return "sha256:" + Path(config_name).name.removesuffix(".json"), arch


def fake_trivy(test):
    """Stand-in for the trivy-image engine: one synthetic report per private export."""
    calls = []

    def run(options, work, *, archive=None, omit_image=False, into=None):
        if archive is None:
            return []
        test.assertEqual(sorted(Path(work).glob("image-*.tar")), [archive])  # one export at a time
        config, arch = export_config(archive)
        groups = {}
        for advisory, kind, ecosystem, name, version, purl in TRIVY.get(arch, TRIVY["amd64"]):
            row = {"VulnerabilityID": advisory, "PkgName": name, "InstalledVersion": version, "Severity": "HIGH",
                   "PkgIdentifier": {"PURL": purl}}
            if advisory == "CVE-2099-0001":
                row["FixedVersion"] = "1.0.1"
            groups.setdefault((kind, ecosystem), []).append(row)
        doc = {"SchemaVersion": 2, "ArtifactType": "container_image", "Trivy": {"Version": "0.72.0"},
               "Metadata": {"ImageID": config},
               "Results": [{"Class": kind, "Type": ecosystem, "Target": "image", "Vulnerabilities": rows}
                           for (kind, ecosystem), rows in groups.items()]}
        report = Path(work) / f"trivy-{len(calls)}.json"
        report.write_text(json.dumps(doc), encoding="utf-8")
        calls.append(arch)
        return [("trivy-image", report, {"origin": "engine", "status": "complete", "version": "0.72.0"})]

    run.calls = calls
    return run


class FakeSyft:
    """Replaces engines.run_isolated for Syft: `syft version` and one `syft scan` per private export."""

    def __init__(self, test, *, fail=(), components=None):
        self.test, self.fail, self.components = test, set(fail), components
        self.versions, self.scans = 0, []

    def __call__(self, command, work, *, timeout=None, target=None, env=None, stdout=None, guard=None, **_):
        if guard is not None:
            guard()  # As run_isolated: the strict-mode check comes before any child starts.
        if command[1] == "version":
            self.versions += 1
            Path(stdout).write_text("Application: syft\nVersion: 1.32.0\n", encoding="utf-8")
            return engines.Outcome(0)
        export = Path(command[2].removeprefix("docker-archive:"))
        self.test.assertEqual(sorted(export.parent.glob("image-*.tar")), [export])  # this image's export exists
        digest = command[command.index("--source-name") + 1]
        _, arch = export_config(export)
        self.scans.append((digest, arch))
        if arch in self.fail:
            return engines.Outcome(1)
        components = self.components if self.components is not None else SYFT.get(arch, SYFT["amd64"])
        items = [{"type": "library", "name": name, "version": version, "purl": purl, "licenses": licenses}
                 for name, version, purl, licenses in components]
        for item in command:
            fmt, _, path = item.partition("=")
            if fmt == "cyclonedx-json":
                doc = {"bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": f"urn:uuid:{uuid.uuid4()}",
                       "metadata": {"properties": [{"name": "syft:image:labels:x", "value": CANARY},
                                                   {"name": "syft:image:id", "value": digest}]},
                       "components": items}
            elif fmt == "spdx-json":
                doc = {"spdxVersion": "SPDX-2.3", "documentNamespace": f"https://example.invalid/{uuid.uuid4()}",
                       "packages": [{"name": name, "versionInfo": version} for name, version, _, _ in components]}
            else:
                continue
            Path(path).write_text(json.dumps(doc), encoding="utf-8")
        return engines.Outcome(0)


class Fixture(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.repo = self.base / "repo"
        self.repo.mkdir()
        self.cache = self.base / "cache"
        self.cache.mkdir()
        self.archives = {}
        for arch in ("amd64", "arm64"):
            files, digest = _layout("1000", config_fields={"architecture": arch})
            path = self.base / f"{arch}.tar"
            _tar(path, files.items())
            self.archives[arch] = (path, digest, files)

    @contextlib.contextmanager
    def fakes(self, **syft):
        trivy, fake = fake_trivy(self), FakeSyft(self, **syft)
        discover = mock.Mock(return_value=(self.base / "syft", None))
        with mock.patch.object(engines, "run_engines", trivy), mock.patch.object(engines, "discover", discover), \
                mock.patch.object(engines, "run_isolated", side_effect=fake):
            fake.trivy, fake.discover = trivy, discover
            yield fake

    def paths(self, *names):
        return [self.archives[name][0] for name in names or ("amd64", "arm64")]

    def execute(self, archives=None, formats=("cyclonedx-json", "spdx-json"), **options):
        options.setdefault("engines", "trivy-image")
        return pipeline.execute(ScanOptions(self.repo, image_archive=archives or self.paths(), image_sbom=True,
                                            image_sbom_formats=list(formats), cache_dir=self.cache, **options))

    def cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), \
                mock.patch.dict(os.environ, {"GITHUB_ACTIONS": "", "GITLAB_CI": "", "TF_BUILD": ""}):
            try:
                status = main([str(value) for value in argv])
            except SystemExit as exc:
                status = exc.code
        return status, out.getvalue(), err.getvalue()


def rows(report):
    return {row["platform"]: row for row in report["image_inventories"]}


def hits(report, rule):
    return [hit for hit in report["findings"] if hit["rule"] == rule]


def component(row, purl):
    position, = [i for i, item in enumerate(row["components"]) if item["purl"] == purl]
    return position, row["components"][position]


class OptionTests(Fixture):
    def parse(self, *extra):
        parser = argparse.ArgumentParser()
        pipeline.add_scan_arguments(parser)
        return parser.parse_args([str(self.repo), "--engines", "none", *map(str, extra)])

    def test_options_select_per_image_mode(self):
        a, b = self.paths()
        legacy = pipeline.options_from_args(self.parse("--image-archive", a, "--image-sbom"))
        self.assertEqual((legacy.image_sbom_formats, legacy.sbom_formats), ([], ["cyclonedx-json"]))
        legacy = pipeline.options_from_args(self.parse("--image-archive", a, "--image-sbom", "--output",
                                                       self.base / "x.spdx.json"))
        self.assertEqual((legacy.image_sbom_formats, legacy.sbom_formats), ([], ["cyclonedx-json", "spdx-json"]))
        for extra, formats in ((("--image-archive", a, "--image-archive", b, "--image-sbom"), ["cyclonedx-json"]),
                               (("--image-archive", a, "--image-sbom", "--image-sbom-format", "spdx-json"),
                                ["cyclonedx-json", "spdx-json"])):
            with self.subTest(extra=extra):
                options = pipeline.options_from_args(self.parse(*extra))
                self.assertEqual((options.image_sbom, options.image_sbom_formats, options.sbom_formats),
                                 (True, formats, []))
        for extra, message in (
                (("--image-archive", a, "--image-sbom-format", "spdx-json"), "--image-sbom-format requires --image-sbom"),
                (("--image-sbom",), "--image-sbom requires at least one image archive"),
                (("--image-archive", a, "--image-archive", b, "--image-select", "sha256:" + "a" * 64),
                 "--image-select requires exactly one archive"),
                (("--image-archive", a, "--image-archive", b, "--image-sbom", "--output", self.base / "x.spdx.json"),
                 "per-image SBOMs are written with --output-dir; SBOM --output files need a single image")):
            with self.subTest(message=message), self.assertRaises(ValueError) as caught:
                pipeline.options_from_args(self.parse(*extra))
            self.assertEqual(str(caught.exception), message)
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as caught:
            self.parse("--image-archive", a, "--sbom", "--image-sbom")
        self.assertEqual(caught.exception.code, 2)
        with mock.patch.object(engines, "run_engines", side_effect=AssertionError("engines started")):
            for options, message in (
                    (ScanOptions(self.repo, engines="none", sbom_formats=["cyclonedx-json"], image_sbom=True,
                                 image_sbom_formats=["cyclonedx-json"], image_archive=[a]),
                     "image_sbom_formats cannot be combined with sbom_formats or inventory"),
                    (ScanOptions(self.repo, engines="none", image_sbom_formats=["cyclonedx-json"], image_archive=[a]),
                     "image_sbom_formats requires image_sbom and an image archive"),
                    (ScanOptions(self.repo, engines="none", image_sbom=True, image_sbom_formats=[CANARY],
                                 image_archive=[a]), "unsupported image SBOM format")):
                with self.subTest(message=message), self.assertRaises(ValueError) as caught:
                    pipeline.execute(options)
                self.assertEqual(str(caught.exception), message)

    def test_file_names_and_errors(self):
        digest = "sha256:" + "b" * 64
        self.assertEqual(sbom.image_file_name(digest, "cyclonedx-json"), "sbom-image-" + "b" * 64 + ".cdx.json")
        self.assertEqual(sbom.image_file_name(digest, "spdx-json"), "sbom-image-" + "b" * 64 + ".spdx.json")
        self.assertEqual(reports.format_for_path(Path(sbom.image_file_name(digest, "spdx-json"))), "sbom:spdx-json")


class InventoryTests(Fixture):
    def test_inventory_per_image_in_one_scan(self):
        with self.fakes() as syft:
            result = self.execute(fail_on="none")
        report = validate(result.report)
        self.assertEqual(result.exit_code, 0)
        self.assertEqual(report["errors"], [])
        amd64, arm64 = rows(report)["linux/amd64"], rows(report)["linux/arm64"]
        for ordinal, (row, arch) in enumerate(((amd64, "amd64"), (arm64, "arm64")), 1):
            path, digest, files = self.archives[arch]
            manifest = json.loads(files["blobs/sha256/" + digest[7:]])
            self.assertEqual((row["input"], row["image_digest"], row["config_digest"], row["identity"], row["status"]),
                             (ordinal, digest, manifest["config"]["digest"], "manifest", "complete"))
            self.assertEqual(row["tool"], {"name": "syft", "version": "1.32.0"})
            self.assertEqual([export["format"] for export in row["exports"]], ["cyclonedx-json", "spdx-json"])
            for export in row["exports"]:
                self.assertEqual(export["name"], sbom.image_file_name(digest, export["format"]))
                self.assertEqual(export["sha256"], hashlib.sha256(result.image_sboms[export["name"]]).hexdigest())
            self.assertNotIn("index_digest", row)
        self.assertEqual(sorted(syft.scans), sorted([(self.archives["amd64"][1], "amd64"),
                                                     (self.archives["arm64"][1], "arm64")]))
        self.assertEqual(syft.versions, 1)
        self.assertNotIn("inventory", report)
        self.assertEqual([row["sbom"] for row in report["image_archives"]], ["complete", "complete"])
        self.assertEqual(result.sboms, {})
        self.assertEqual(len(result.image_sboms), 4)
        self.assertNotIn(CANARY, json.dumps(report))
        self.assertFalse(any(CANARY.encode() in data for data in result.image_sboms.values()))

    def test_distinct_targets_and_equivalent_exports(self):
        path, digest, files = self.archives["amd64"]
        directory = self.base / "layout"
        for name, raw in files.items():
            (directory / name).parent.mkdir(parents=True, exist_ok=True)
            (directory / name).write_bytes(raw)
        with self.fakes() as syft:
            report = validate(self.execute([path, directory]).report)
        self.assertEqual([row["image_digest"] for row in report["image_inventories"]], [digest])
        self.assertEqual(len(syft.scans), 1)

        # A docker save of the same configuration is a different image identity with the same config digest.
        manifest = json.loads(files["blobs/sha256/" + digest[7:]])
        config, layer = manifest["config"]["digest"][7:], manifest["layers"][0]["digest"][7:]
        save = self.base / "save.tar"
        entry = {"Config": config + ".json", "RepoTags": ["demo:1"], "Layers": ["a/layer.tar"]}
        _tar(save, [("manifest.json", _bytes([entry])), (entry["Config"], files["blobs/sha256/" + config]),
                    ("a/layer.tar", files["blobs/sha256/" + layer])])
        with self.fakes() as syft:
            report = validate(self.execute([path, save]).report)
        oci, docker = report["image_inventories"]
        self.assertEqual((oci["identity"], docker["identity"]), ("manifest", "config"))
        self.assertEqual(oci["config_digest"], docker["config_digest"])
        self.assertNotEqual(oci["image_digest"], docker["image_digest"])
        self.assertEqual(len(syft.scans), 2)
        for row in (oci, docker):
            own = {hit["fingerprint"] for hit in report["findings"] if hit.get("image_digest") == row["image_digest"]}
            linked = {fp for item in row["components"] for fp in item["observations"] + item["ambiguous_observations"]}
            self.assertTrue(linked)
            self.assertLessEqual(linked, own)

        # CycloneDX alone and CycloneDX with SPDX give the same inventory and links; only exports differ.
        def stable(report):
            return ([{key: value for key, value in row.items() if key != "exports"}
                     for row in report["image_inventories"]],
                    sorted((hit["fingerprint"], hit.get("inventory_components")) for hit in report["findings"]))

        with self.fakes():
            both = self.execute().report
            again = self.execute().report
            cyclonedx = self.execute(formats=["cyclonedx-json"]).report
        self.assertEqual(stable(both), stable(cyclonedx))
        self.assertEqual([[e["format"] for e in row["exports"]] for row in cyclonedx["image_inventories"]],
                         [["cyclonedx-json"], ["cyclonedx-json"]])
        # Syft serial numbers differ between runs: the hashes identify this run's bytes, components stay equal.
        self.assertEqual(stable(both), stable(again))
        self.assertNotEqual([row["exports"] for row in both["image_inventories"]],
                            [row["exports"] for row in again["image_inventories"]])


class CorrelationTests(Fixture):
    def test_scoped_correlation_and_ambiguity(self):
        with self.fakes():
            report = validate(self.execute().report)
        by_platform = rows(report)
        amd64, arm64 = by_platform["linux/amd64"], by_platform["linux/arm64"]
        # Repeated package: each widget finding links only to its own image's component.
        for row in (amd64, arm64):
            hit, = [h for h in hits(report, "CVE-2099-0001") if h["image_digest"] == row["image_digest"]]
            position, item = component(row, WIDGET)
            self.assertEqual(hit["inventory_components"], [position])
            self.assertEqual(item["observations"], [hit["fingerprint"]])
        # Version difference.
        six_old, = hits(report, "CVE-2099-0002")
        six_new, = hits(report, "CVE-2099-0003")
        self.assertEqual(six_old["inventory_components"], [component(amd64, "pkg:pypi/six@1.15.0")[0]])
        self.assertEqual(six_new["inventory_components"], [component(arm64, "pkg:pypi/six@1.16.0")[0]])
        # Ambiguity: two arch variants and no arch on the finding.
        libfoo, = hits(report, "CVE-2099-0004")
        self.assertEqual(libfoo["inventory_components"], [])
        for arch in ("amd64", "i386"):
            _, item = component(arm64, f"pkg:deb/debian/libfoo@1.0?arch={arch}&distro=debian-12")
            self.assertEqual((item["observations"], item["ambiguous_observations"]), ([], [libfoo["fingerprint"]]))
        self.assertEqual(arm64["ambiguous_findings"], [libfoo["fingerprint"]])
        self.assertEqual(arm64["correlation"], {"matched": 4, "ambiguous": 1, "unmatched": 0})
        self.assertEqual(amd64["correlation"], {"matched": 2, "ambiguous": 0, "unmatched": 0})
        # Distro spelled differently: arch alone breaks the tie.
        libbar, = hits(report, "CVE-2099-0005")
        self.assertEqual(libbar["inventory_components"],
                         [component(arm64, "pkg:deb/debian/libbar@2.0?arch=amd64&distro=debian-12")[0]])
        # A single candidate matches despite the distro spelling.
        libbaz, = hits(report, "CVE-2099-0006")
        self.assertEqual(libbaz["inventory_components"],
                         [component(arm64, "pkg:deb/debian/libbaz@3.0?arch=arm64&distro=debian-12")[0]])

    def test_arch_breaks_a_tie_between_epoch_versions(self):
        # The recorded version keeps the epoch that the PURL carries as a qualifier.
        digest = "sha256:" + "a" * 64
        purl = "pkg:deb/debian/zlib1g@1.2.13?arch={}&epoch=1"
        row = {"image_digest": digest, "components": [
            {"name": "zlib1g", "version": "1:1.2.13", "purl": purl.format(arch), "licenses": [], "direct": None,
             "observations": []} for arch in ("amd64", "i386")]}
        hit = {"fingerprint": "1" * 64, "image_digest": digest, "risk_type": "vulnerability",
               "package": {"purl": purl.format("amd64"), "version": "1:1.2.13"}}
        bare = {"fingerprint": "2" * 64, "image_digest": digest, "risk_type": "vulnerability",
                "package": {"purl": "pkg:deb/debian/zlib1g@1.2.13?epoch=1", "version": "1:1.2.13"}}
        triage.relink_image(row, [hit, bare])
        self.assertEqual(hit["inventory_components"], [0])
        self.assertEqual(bare["inventory_components"], [])
        self.assertEqual(row["correlation"], {"matched": 1, "ambiguous": 1, "unmatched": 0})

    def test_unmatched_and_foreign_findings(self):
        row = {"image_digest": "sha256:" + "a" * 64, "components": [
            {"name": "widget", "version": "1.0.0", "purl": WIDGET, "licenses": [], "direct": None,
             "observations": ["stale"]}]}
        own = {"fingerprint": "1" * 64, "image_digest": row["image_digest"], "risk_type": "vulnerability",
               "package": {"purl": "pkg:pypi/other@1.0.0", "version": "1.0.0"}}
        foreign = {"fingerprint": "2" * 64, "image_digest": "sha256:" + "b" * 64, "risk_type": "vulnerability",
                   "package": {"purl": WIDGET, "version": "1.0.0"}, "inventory_components": [7]}
        triage.relink_image(row, [own, foreign])
        self.assertEqual(own["inventory_components"], [])
        self.assertEqual(foreign["inventory_components"], [7])  # untouched: another image
        self.assertEqual(row["correlation"], {"matched": 0, "ambiguous": 0, "unmatched": 1})
        self.assertEqual(row["components"][0]["observations"], [])

    def test_tiebreak_that_rules_out_every_candidate_is_unmatched(self):
        digest = "sha256:" + "a" * 64

        def libfoo(*arches):
            return {"image_digest": digest, "components": [
                {"name": "libfoo", "version": "1.0", "purl": f"pkg:deb/debian/libfoo@1.0?arch={arch}&distro=debian-12",
                 "licenses": [], "direct": None, "observations": []} for arch in arches]}

        def finding():
            return {"fingerprint": "4" * 64, "image_digest": digest, "risk_type": "vulnerability",
                    "package": {"purl": "pkg:deb/debian/libfoo@1.0?arch=arm64&distro=debian-12.4", "version": "1.0"}}

        row, hit = libfoo("amd64", "i386"), finding()
        triage.relink_image(row, [hit])
        self.assertEqual(hit["inventory_components"], [])
        self.assertEqual(row["correlation"], {"matched": 0, "ambiguous": 0, "unmatched": 1})
        self.assertEqual(row["ambiguous_findings"], [])
        for item in row["components"]:
            self.assertEqual((item["observations"], item["ambiguous_observations"]), ([], []))
        # A single identity is linked without comparing qualifiers, as for the checkout inventory.
        row, hit = libfoo("amd64"), finding()
        triage.relink_image(row, [hit])
        self.assertEqual(hit["inventory_components"], [0])
        self.assertEqual(row["correlation"], {"matched": 1, "ambiguous": 0, "unmatched": 0})

    def test_relink_keeps_foreign_license_links(self):
        inventory = {"format": "cyclonedx", "spec_version": "1.6", "components": [
            {"name": "widget", "version": "1.0.0", "purl": WIDGET, "licenses": ["MIT"], "direct": None,
             "observations": []}]}
        image_license = {"fingerprint": "3" * 64, "risk_type": "license", "image_digest": "sha256:" + "c" * 64,
                         "package": {"purl": WIDGET, "version": "1.0.0"}, "inventory_components": [5]}
        own_license = {"fingerprint": "4" * 64, "risk_type": "license", "package": {"purl": WIDGET, "version": "1.0.0"},
                       "inventory_components": [0]}
        triage.relink(inventory, [image_license, own_license])
        self.assertEqual(image_license["inventory_components"], [5])
        self.assertEqual(inventory["components"][0]["observations"], ["4" * 64])

    def test_inventory_components_matches_link_inventory(self):
        doc = {"bomFormat": "CycloneDX", "specVersion": "1.5", "metadata": {"component": {"bom-ref": "root"}},
               "dependencies": [{"ref": "root", "dependsOn": ["a"]}],
               "components": [{"name": "a", "version": "1", "purl": "pkg:npm/a@1", "bom-ref": "a",
                               "components": [{"name": "b", "version": "2", "purl": "pkg:npm/b@2", "bom-ref": "b"}]}]}
        spec, components = triage.inventory_components(copy.deepcopy(doc))
        linked = triage.link_inventory(copy.deepcopy(doc), [])
        self.assertEqual(linked, {"format": "cyclonedx", "spec_version": spec, "components": components})
        self.assertEqual([c["direct"] for c in components], [True, False])
        with self.assertRaisesRegex(ValueError, "^component limit$"):
            triage.inventory_components(doc, limit=1)
        with mock.patch.object(triage, "COMPONENT_LIMIT", 1), self.assertRaisesRegex(ValueError, "^component limit$"):
            triage.inventory_components(doc)

    def test_purl_identity(self):
        self.assertEqual(purl_identity("pkg:deb/debian/libfoo@1.0?distro=debian-12&arch=amd64", "1.0"),
                         ("pkg:deb/debian/libfoo@1.0", (("arch", b"amd64"), ("distro", b"debian-12")), (b"",)))
        self.assertIsNone(purl_identity("pkg:deb/debian/libfoo@1.0?arch=amd64&arch=i386", "1.0"))
        self.assertIsNone(purl_identity("pkg:deb/debian/libfoo@1.0", "2.0"))
        self.assertIsNone(purl_identity(None, "1.0"))
        # A lone surrogate cannot be percent-decoded.
        self.assertIsNone(purl_identity("pkg:deb/debian/libfoo@1.0?distro=\ud800", "1.0"))
        self.assertIsNone(purl_identity("pkg:deb/debian/libfoo@1.0#\udcff", "1.0"))


class LicenseTests(Fixture):
    POLICY = {"version": 1, "fail_on": "none", "licenses": {"deny": ["MIT"]}}

    def test_license_evidence_per_image(self):
        rules = self.base / "policy.json"
        rules.write_text(json.dumps(self.POLICY), encoding="utf-8")
        with self.fakes():
            result = self.execute(policy=rules)
        report = validate(result.report)
        licensed = [hit for hit in report["findings"] if hit.get("risk_type") == "license"]
        self.assertEqual(len(licensed), 2)
        self.assertEqual(len({hit["fingerprint"] for hit in licensed}), 2)
        for row in report["image_inventories"]:
            hit, = [h for h in licensed if h["image_digest"] == row["image_digest"]]
            position, item = component(row, WIDGET)
            self.assertEqual(hit["fingerprint"], fingerprint(["crab-license", WIDGET, "MIT", row["image_digest"]]))
            self.assertEqual(hit["inventory_components"], [position])
            self.assertIn(hit["fingerprint"], item["observations"])
        again = policy.reevaluate(report, policy=rules)
        self.assertEqual((again["findings"], again["image_inventories"], again["policy"]),
                         (report["findings"], report["image_inventories"], report["policy"]))

        saved = self.base / "report.json"
        saved.write_text(json.dumps(report), encoding="utf-8")
        status, stdout, stderr = self.cli("gate", saved, "--policy", rules)
        self.assertEqual(status, result.exit_code, stderr)
        self.assertEqual(json.loads(stdout), report["policy"])

        # A crafted report with the legacy inventory of the same image does not repeat its license findings.
        crafted = copy.deepcopy(report)
        row = crafted["image_inventories"][0]
        crafted["inventory"] = {"format": "cyclonedx", "spec_version": "1.6", "image_digest": row["image_digest"],
                                "components": copy.deepcopy(row["components"])}
        for item in crafted["inventory"]["components"]:
            del item["ambiguous_observations"]
        again = policy.reevaluate(crafted, policy=rules)
        self.assertEqual(len([hit for hit in again["findings"] if hit.get("risk_type") == "license"]), 2)


class FailureTests(Fixture):
    def test_unavailable_syft(self):
        empty = self.base / "empty"
        empty.mkdir()
        discover = mock.Mock(wraps=engines.discover)
        with mock.patch.dict(os.environ, {"CRAB_ENGINE_DIR": str(empty), "PATH": str(empty)}), \
                mock.patch.object(engines, "run_engines", fake_trivy(self)), \
                mock.patch.object(engines, "discover", discover):
            result = self.execute()
        report = validate(result.report)
        self.assertEqual([(row["status"], row["reason"]) for row in report["image_inventories"]],
                         [("failed", "sbom_not_installed")] * 2)
        self.assertEqual([call.args[0] for call in discover.call_args_list], ["syft"])
        self.assertEqual(report["errors"], [{"producer": "syft", "reason": "sbom_not_installed"}])
        self.assertEqual([(row["packages"], row["sbom"]) for row in report["image_archives"]],
                         [("complete", "failed")] * 2)
        self.assertTrue(hits(report, "CVE-2099-0001"))
        self.assertEqual(result.exit_code, 2)
        self.assertEqual(result.image_sboms, {})

    def test_strict_manifest_integrity_failure(self):
        manifest = object()
        trusted = integrity.Trusted(executable=self.base / "syft")
        refused = integrity.IntegrityError("integrity_failed", "engine integrity: syft changed")
        # The version probe's guard refuses Syft: the scan still returns a report.
        # Or the guard refuses the first scan: the second image is not tried with the same installation.
        for sequence, versions in (([trusted, refused], 0), ([trusted, trusted, trusted, refused], 1)):
            with self.subTest(versions=versions), self.fakes() as syft, \
                    mock.patch.object(engines, "verify_engine", side_effect=sequence) as verify:
                result = self.execute(engine_manifest=manifest)
            report = validate(result.report)
            self.assertEqual([(row["status"], row["reason"]) for row in report["image_inventories"]],
                             [("failed", "sbom_integrity_failed")] * 2)
            self.assertEqual((syft.versions, syft.scans), (versions, []))
            self.assertEqual(verify.call_count, len(sequence))
            self.assertEqual(report["errors"], [{"producer": "syft", "reason": "sbom_integrity_failed"}])
            self.assertEqual(result.exit_code, 2)

    def test_setup_flag(self):
        target = self.repo
        with mock.patch.object(engines, "discover", return_value=(None, "not_installed")):
            with self.assertRaises(sbom.SbomError) as caught:
                sbom.syft_version(target)
            self.assertEqual((caught.exception.reason, caught.exception.setup), ("sbom_not_installed", True))
        refused = integrity.IntegrityError("not_in_manifest", "engine integrity: syft is not a pinned engine")
        with mock.patch.object(engines, "verify_engine", side_effect=refused), self.assertRaises(sbom.SbomError) as caught:
            sbom.generate(target, manifest=object())
        self.assertEqual((caught.exception.reason, caught.exception.setup), ("sbom_not_in_manifest", True))
        archive = mock.Mock(archive=self.base / "image-1.tar", digest="sha256:" + "a" * 64)
        for outcome, reason in ((engines.Outcome(1), "sbom_failed"), (engines.Outcome(None, True), "sbom_timeout")):
            with mock.patch.object(engines, "discover", return_value=(self.base / "syft", None)), \
                    mock.patch.object(engines, "run_isolated", return_value=outcome), \
                    self.assertRaises(sbom.SbomError) as caught:
                sbom.generate(target, archive=archive)
            self.assertEqual((caught.exception.reason, caught.exception.setup), (reason, False))
        with mock.patch.object(engines, "discover", return_value=(self.base / "syft", None)), \
                mock.patch.object(engines, "run_isolated", side_effect=FakeSyft(self)):
            self.assertEqual(sbom.syft_version(target), "1.32.0")
        with mock.patch.object(engines, "discover", return_value=(self.base / "syft", None)), \
                mock.patch.object(engines, "run_isolated", return_value=engines.Outcome(1)):
            self.assertIsNone(sbom.syft_version(target))

    def test_per_image_failures_and_limits(self):
        with self.fakes(fail={"arm64"}):
            result = self.execute()
        report = validate(result.report)
        self.assertEqual([(row["platform"], row["status"], row.get("reason")) for row in report["image_inventories"]],
                         [("linux/amd64", "complete", None), ("linux/arm64", "failed", "sbom_failed")])
        self.assertEqual(report["errors"], [{"producer": "syft", "reason": "sbom_failed"}])
        self.assertEqual(result.exit_code, 2)
        self.assertEqual(len(result.image_sboms), 2)

        with self.fakes(), mock.patch.object(triage, "COMPONENT_LIMIT", 3):
            report = validate(self.execute().report)
        self.assertEqual([(row["status"], row.get("reason")) for row in report["image_inventories"]],
                         [("complete", None), ("failed", "image_inventory_limit")])

        with self.fakes(), mock.patch.object(pipeline, "IMAGE_SBOM_BYTES", 100):
            report = validate(self.execute().report)
        self.assertEqual({row.get("reason") for row in report["image_inventories"]}, {"image_sbom_total_limit"})

        with self.fakes(components=[("widget", "1.0.0", 7, [])]):
            report = validate(self.execute().report)
        self.assertEqual({row.get("reason") for row in report["image_inventories"]}, {"image_inventory_invalid"})

        with self.fakes() as syft, mock.patch.object(triage, "IMAGE_INVENTORY_LIMIT", 1):
            result = self.execute()
        report = validate(result.report)
        self.assertEqual(len(report["image_inventories"]), 1)
        self.assertEqual([row["sbom"] for row in report["image_archives"]], ["complete", "failed"])
        self.assertEqual(report["errors"], [{"producer": "syft", "reason": "image_inventory_count_limit"}])
        self.assertEqual(len(syft.scans), 1)

        windows = self.base / "windows.tar"
        write_image_archive(windows, "1000", os_name="windows")
        with self.fakes() as syft:
            report = validate(self.execute([self.paths("amd64")[0], windows]).report)
        self.assertEqual([(row["status"], row.get("reason")) for row in report["image_inventories"]],
                         [("complete", None), ("skipped", "image_platform_unsupported")])
        self.assertEqual([row["sbom"] for row in report["image_archives"]], ["complete", "skipped"])
        self.assertEqual(len(syft.scans), 1)
        self.assertNotIn("syft", {error.get("producer") for error in report["errors"]})


class OutputTests(Fixture):
    def scan_args(self, out, *extra):
        a, b = self.paths()
        return ("--image-archive", a, "--image-archive", b, "--image-sbom", "--image-sbom-format", "spdx-json",
                "--engines", "trivy-image", "--offline", "--fail-on", "none", "--cache-dir", self.cache, *extra)

    def test_scan_and_ci_write_per_image_sboms(self):
        out = self.base / "out"
        with self.fakes():
            status, stdout, stderr = self.cli("scan", self.repo, *self.scan_args(out, "--output-dir", out))
        self.assertEqual(status, 0, stderr)
        report = validate(json.loads((out / "report.json").read_text(encoding="utf-8")))
        self.assertEqual(report["errors"], [])
        self.assertFalse((out / "sbom.cdx.json").exists())
        names = sorted(path.name for path in out.glob("sbom-image-*"))
        expected = sorted(export["name"] for row in report["image_inventories"] for export in row["exports"])
        self.assertEqual(names, expected)
        self.assertEqual(len(names), 4)
        for row in report["image_inventories"]:
            for export in row["exports"]:
                self.assertEqual(hashlib.sha256((out / export["name"]).read_bytes()).hexdigest(), export["sha256"])
        for path in out.iterdir():
            self.assertNotIn(CANARY.encode(), path.read_bytes(), path.name)
        self.assertNotIn(CANARY, stdout + stderr)
        saved = out / "report.json"
        for suffix in ("json", "md", "html", "sarif", "csv"):
            rendered = self.base / f"rendered.{suffix}"
            status, stdout, stderr = self.cli("report", saved, "--output", rendered)
            self.assertEqual(status, 0, stderr)
            self.assertNotIn(CANARY.encode(), rendered.read_bytes(), suffix)
            self.assertNotIn(CANARY, stdout + stderr)

        ci_out = self.base / "ci"
        with self.fakes():
            status, stdout, stderr = self.cli("ci", self.repo, *self.scan_args(ci_out, "--output-dir", ci_out))
        self.assertEqual(status, 0, stderr)
        run = json.loads((ci_out / "crab-run.json").read_text(encoding="utf-8"))
        report = validate(json.loads((ci_out / "report.json").read_text(encoding="utf-8")))
        for row in report["image_inventories"]:
            for export in row["exports"]:
                self.assertIn(export["name"], run["outputs"])
                self.assertEqual(hashlib.sha256((ci_out / export["name"]).read_bytes()).hexdigest(), export["sha256"])
        lines = [line for line in stdout.splitlines() if line.startswith("Image inventory ")]
        self.assertEqual(lines, [
            f"Image inventory {self.archives['amd64'][1]} (linux/amd64): complete; syft 1.32.0; "
            "2 components, 2 with findings, 0 ambiguous findings",
            f"Image inventory {self.archives['arm64'][1]} (linux/arm64): complete; syft 1.32.0; "
            "7 components, 4 with findings, 1 ambiguous findings"])
        for name in ("widget", "libfoo", CANARY):
            self.assertNotIn(name, "\n".join(lines))
        self.assertNotIn(CANARY, stdout + stderr)

        # A Syft failure for one image makes both commands exit 2.
        for command in ("scan", "ci"):
            folder = self.base / f"failed-{command}"
            with self.subTest(command=command), self.fakes(fail={"arm64"}):
                status, stdout, stderr = self.cli(command, self.repo, *self.scan_args(folder, "--output-dir", folder))
                self.assertEqual(status, 2, stderr)
            if command == "ci":
                self.assertIn(f"Image inventory {self.archives['arm64'][1]} (linux/arm64): failed (sbom_failed)",
                              stdout)

        # Without --output-dir, no SBOM file is written.
        single = self.base / "single"
        single.mkdir()
        with self.fakes():
            status, _, stderr = self.cli("scan", self.repo, *self.scan_args(single, "--output", single / "r.json"))
        self.assertEqual(status, 0, stderr)
        self.assertEqual([path.name for path in single.iterdir()], ["r.json"])

    def test_gate_rejects_malformed_image_inventory(self):
        with self.fakes():
            report = validate(self.execute().report)
        cases = {"components": lambda row: row.pop("components"),
                 "purl": lambda row: row["components"][0].update(purl=7),
                 "missing purl key": lambda row: row["components"][0].pop("purl"),
                 "missing version key": lambda row: row["components"][0].pop("version"),
                 "digest": lambda row: row.update(image_digest=CANARY),
                 "duplicate": None}
        for name, change in cases.items():
            crafted = copy.deepcopy(report)
            if change is None:
                crafted["image_inventories"].append(copy.deepcopy(crafted["image_inventories"][0]))
            else:
                change(crafted["image_inventories"][0])
            path = self.base / f"{name}.json"
            path.write_text(json.dumps(crafted), encoding="utf-8")
            for command in ("gate", "remediation", "report"):
                with self.subTest(case=name, command=command):
                    status, stdout, stderr = self.cli(command, path)
                    self.assertEqual(status, 2)
                    self.assertNotIn("Traceback", stderr)
                    self.assertNotIn(CANARY, stdout + stderr)
                    if command != "remediation":
                        self.assertIn("invalid image inventory", stderr)

    def test_gate_joins_package_urls_it_cannot_decode(self):
        # A lone surrogate in a component's package URL cannot be percent-decoded. The component now joins as an
        # unparsed package URL; gate and scan raised UnicodeEncodeError instead.
        with self.fakes():
            report = validate(self.execute().report)
        path = self.base / "saved.json"
        path.write_text(json.dumps(report), encoding="utf-8")
        status = self.cli("gate", path)[0]
        hit = next(hit for hit in report["findings"] if hit.get("inventory_components"))
        row, = [row for row in report["image_inventories"] if row["image_digest"] == hit["image_digest"]]
        row["components"][hit["inventory_components"][0]]["purl"] += "#\udcff"
        path.write_text(json.dumps(report), encoding="utf-8")
        self.assertEqual(self.cli("gate", path)[0], status)


class PlatformTests(Fixture):
    """With #86's --image-platform: one inventory per child of an image index."""

    def test_inventory_per_platform(self):
        path = self.base / "index.tar"
        digests = multi_platform_layout(path, missing=False)
        with self.fakes() as syft:
            result = pipeline.execute(ScanOptions(self.repo, engines="trivy-image", image_archive=[path],
                                                  image_platforms=["all"], image_sbom=True,
                                                  image_sbom_formats=["cyclonedx-json"], cache_dir=self.cache))
        report = validate(result.report)
        self.assertEqual([(row["image_digest"], row["index_digest"], row["status"])
                          for row in report["image_inventories"]],
                         [(digests["amd64"], digests["index"], "complete"),
                          (digests["arm64"], digests["index"], "complete")])
        self.assertEqual(sorted(syft.scans), sorted([(digests["amd64"], "amd64"), (digests["arm64"], "arm64")]))
        self.assertEqual(len(result.image_sboms), 2)

        parser = argparse.ArgumentParser()
        pipeline.add_scan_arguments(parser)
        options = pipeline.options_from_args(parser.parse_args([
            str(self.repo), "--engines", "none", "--image-archive", str(path), "--image-sbom",
            "--image-platform", "linux/amd64"]))
        self.assertEqual((options.image_sbom_formats, options.sbom_formats), ([], ["cyclonedx-json"]))
        options = pipeline.options_from_args(parser.parse_args([
            str(self.repo), "--engines", "none", "--image-archive", str(path), "--image-sbom",
            "--image-platform", "all"]))
        self.assertEqual((options.image_sbom_formats, options.sbom_formats), (["cyclonedx-json"], []))


# One deb release in both images, each spelled with its own platform's arch and Trivy's distro point release.
LIBZ = {arch: ("CVE-2099-0007", "os-pkgs", "debian", "libz", "1.2",
               f"pkg:deb/debian/libz@1.2?arch={arch}&distro=debian-12.4") for arch in ("amd64", "arm64")}
# An advisory for a package that the amd64 SBOM does not list.
LIBQUX = ("CVE-2099-0008", "os-pkgs", "debian", "libqux", "0.1",
          "pkg:deb/debian/libqux@0.1?arch=amd64&distro=debian-12.4")


class RemediationTests(Fixture):
    """remediation --images: image package advisories grouped by package release across images (#87)."""

    def setUp(self):
        super().setUp()
        trivy = {"amd64": TRIVY["amd64"] + [LIBZ["amd64"], LIBQUX], "arm64": TRIVY["arm64"] + [LIBZ["arm64"]]}
        syft = {arch: SYFT[arch] + [("libz", "1.2", f"pkg:deb/debian/libz@1.2?arch={arch}&distro=debian-12", [])]
                for arch in ("amd64", "arm64")}
        for table, value in ((TRIVY, trivy), (SYFT, syft)):
            patcher = mock.patch.dict(table, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def work(self, report, **options):
        doc = remediation.worklist(report, [], **options)
        if WORK_VALIDATOR is not None:
            WORK_VALIDATOR.validate(doc)
        return doc

    def entries(self, doc):
        return {(entry["package"]["name"], entry["package"]["version"]): entry for entry in doc["image_packages"]}

    def test_remediation_groups_image_upgrades(self):
        with self.fakes():
            report = validate(self.execute().report)
        amd64, arm64 = self.archives["amd64"][1], self.archives["arm64"][1]
        doc = self.work(report, images=True)
        entries = self.entries(doc)
        self.assertEqual(sorted(entries), [("libbar", "2.0"), ("libbaz", "3.0"), ("libfoo", "1.0"), ("libqux", "0.1"),
                                           ("libz", "1.2"), ("six", "1.15.0"), ("six", "1.16.0"), ("widget", "1.0.0")])
        self.assertEqual(len(doc["image_packages"]), len(entries))
        self.assertEqual(doc["packages"], [])  # image findings stay outside the manifest worklist

        # One package release in two images: one entry, both platforms, one Trivy change for manual review.
        widget = entries[("widget", "1.0.0")]
        self.assertEqual(widget["images"], [
            {"image_digest": amd64, "platform": "linux/amd64", "purl": WIDGET, "inventory": "matched"},
            {"image_digest": arm64, "platform": "linux/arm64", "purl": WIDGET, "inventory": "matched"}])
        change, = widget["changes"]
        self.assertEqual((change["status"], change["reported_version"], change["reasons"]),
                         ("manual_review", "1.0.1", ["trivy_release_line_unknown"]))
        advisory, = change["advisories"]
        self.assertEqual(advisory["ids"], ["CVE-2099-0001"])
        own = {hit["fingerprint"]: hit["image_digest"] for hit in hits(report, "CVE-2099-0001")}
        self.assertEqual({f["fingerprint"]: f["image_digest"] for f in advisory["findings"]}, own)
        self.assertEqual(sorted(own.values()), sorted([amd64, arm64]))

        # Arch-qualified OS package URLs of one release: one entry, each image keeps its own package URL.
        libz = entries[("libz", "1.2")]
        self.assertEqual([(image["image_digest"], image["purl"], image["inventory"]) for image in libz["images"]],
                         sorted([(amd64, LIBZ["amd64"][5], "matched"), (arm64, LIBZ["arm64"][5], "matched")]))
        self.assertEqual(len(libz["changes"]), 1)

        # Versions differ: two entries. Ambiguous and unmatched joins are reported, never as matched.
        self.assertEqual([image["image_digest"] for image in entries[("six", "1.15.0")]["images"]], [amd64])
        self.assertEqual([image["image_digest"] for image in entries[("six", "1.16.0")]["images"]], [arm64])
        self.assertEqual([image["inventory"] for image in entries[("libfoo", "1.0")]["images"]],
                         ["ambiguous_component"])
        self.assertEqual([image["inventory"] for image in entries[("libqux", "0.1")]["images"]],
                         ["unmatched_component"])

        # Without --images the document has no image section, exactly as before.
        plain = self.work(report)
        self.assertNotIn("image_packages", plain)
        self.assertEqual(plain, {key: value for key, value in doc.items() if key != "image_packages"})
        self.assertNotIn("Container image packages", remediation.markdown(plain))

        # Saved report through the CLI, in both formats.
        saved = self.base / "report.json"
        saved.write_text(json.dumps(report), encoding="utf-8")

        def export(*extra):
            output = self.base / "work.out"
            status, stdout, stderr = self.cli("remediation", saved, *extra, "--output", output)
            self.assertEqual((status, stdout), (0, ""), stderr)
            self.assertNotIn(CANARY, stderr)
            return output.read_text(encoding="utf-8")

        self.assertEqual(json.loads(export("--images")), doc)
        text = export("--images", "--format", "markdown")
        self.assertIn("## Container image packages", text)
        self.assertIn(f"| {amd64} | linux/amd64 | — | pkg:deb/debian/libz\\@1.2?arch=amd64&amp;distro=debian-12.4 "
                      "| matched |", text)
        self.assertIn("| ambiguous component |", text)
        self.assertNotIn(CANARY, text)
        self.assertNotIn("image_packages", json.loads(export()))

    def test_inventory_status_without_or_with_a_legacy_inventory(self):
        # A failed image inventory leaves that image's findings without inventory evidence.
        with self.fakes(fail={"arm64"}):
            report = validate(self.execute().report)
        widget = self.entries(self.work(report, images=True))[("widget", "1.0.0")]
        self.assertEqual(sorted((image["platform"], image["inventory"]) for image in widget["images"]),
                         [("linux/amd64", "matched"), ("linux/arm64", "not_supplied")])

        # Without any SBOM, the platform still comes from image_archives.
        with self.fakes():
            report = validate(pipeline.execute(ScanOptions(self.repo, engines="trivy-image", image_archive=self.paths(),
                                                           cache_dir=self.cache)).report)
        self.assertNotIn("image_inventories", report)
        widget = self.entries(self.work(report, images=True))[("widget", "1.0.0")]
        self.assertEqual(sorted((image["platform"], image["inventory"]) for image in widget["images"]),
                         [("linux/amd64", "not_supplied"), ("linux/arm64", "not_supplied")])

        # The single-image SBOM (legacy --image-sbom) is that image's inventory.
        with self.fakes():
            report = validate(pipeline.execute(ScanOptions(
                self.repo, engines="trivy-image", image_archive=self.paths("amd64"), image_sbom=True,
                sbom_formats=["cyclonedx-json"], cache_dir=self.cache)).report)
        self.assertEqual(report["inventory"]["image_digest"], self.archives["amd64"][1])
        entries = self.entries(self.work(report, images=True))
        self.assertEqual([image["inventory"] for image in entries[("widget", "1.0.0")]["images"]], ["matched"])
        self.assertEqual([image["inventory"] for image in entries[("libqux", "0.1")]["images"]],
                         ["unmatched_component"])

    def test_legacy_inventory_join_status_matches_per_image_mode(self):
        # The legacy join links every arch variant of a release; remediation judges those links as a per-image
        # inventory does, so a tie the qualifiers cannot break is ambiguous, never matched.
        def statuses(**options):
            with self.fakes():
                report = validate(pipeline.execute(ScanOptions(
                    self.repo, engines="trivy-image", image_archive=self.paths("arm64"), image_sbom=True,
                    cache_dir=self.cache, **options)).report)
            entries = self.entries(self.work(report, images=True))
            return report, {name: [image["inventory"] for image in entries[(name, version)]["images"]]
                            for name, version in (("libfoo", "1.0"), ("libbar", "2.0"), ("widget", "1.0.0"))}

        legacy, found = statuses(sbom_formats=["cyclonedx-json"])
        libfoo, = hits(legacy, "CVE-2099-0004")
        self.assertEqual(len(libfoo["inventory_components"]), 2)  # amd64 and i386, as before #87
        self.assertEqual(found, {"libfoo": ["ambiguous_component"], "libbar": ["matched"], "widget": ["matched"]})
        self.assertEqual(statuses(image_sbom_formats=["cyclonedx-json"])[1], found)

    def test_inventory_status_ignores_stored_links(self):
        # A saved report is untrusted: the status comes from the inventory's components, never from the
        # links or ambiguity lists the report stores.
        def status(report, name, version):
            entries = self.entries(self.work(validate(report), images=True))
            return [image["inventory"] for image in entries[(name, version)]["images"]]

        def scan(arch, **options):
            with self.fakes():
                return validate(pipeline.execute(ScanOptions(
                    self.repo, engines="trivy-image", image_archive=self.paths(arch), image_sbom=True,
                    cache_dir=self.cache, **options)).report)

        def components(report):
            return (report["image_inventories"][0] if "image_inventories" in report else report["inventory"])[
                "components"]

        for mode, options in (("per-image", {"image_sbom_formats": ["cyclonedx-json"]}),
                              ("legacy", {"sbom_formats": ["cyclonedx-json"]})):
            amd64, arm64 = scan("amd64", **options), scan("arm64", **options)  # libqux is in amd64, libfoo in arm64.
            unrelated = next(position for position, component in enumerate(components(amd64))
                             if component["name"] == "widget")
            # Out of range; in range but another package.
            for links in ([len(components(amd64)) + 99999], [unrelated]):
                with self.subTest(mode=mode, links=links):
                    crafted = copy.deepcopy(amd64)
                    libqux, = hits(crafted, "CVE-2099-0008")
                    self.assertEqual(libqux["inventory_components"], [])
                    libqux["inventory_components"] = links
                    self.assertEqual(status(crafted, "libqux", "0.1"), ["unmatched_component"])
            with self.subTest(mode=mode, links="removed"):
                crafted = copy.deepcopy(arm64)
                for hit in hits(crafted, "CVE-2099-0004") + hits(crafted, "CVE-2099-0001"):
                    hit["inventory_components"] = []
                self.assertEqual(status(crafted, "libfoo", "1.0"), ["ambiguous_component"])
                self.assertEqual(status(crafted, "widget", "1.0.0"), ["matched"])
        per_image = scan("arm64", image_sbom_formats=["cyclonedx-json"])
        # Nor does a stored ambiguity list change a join the components settle.
        crafted = copy.deepcopy(per_image)
        widget, = hits(crafted, "CVE-2099-0001")
        crafted["image_inventories"][0]["ambiguous_findings"] = [widget["fingerprint"]]
        self.assertEqual(status(crafted, "widget", "1.0.0"), ["matched"])
        crafted["image_inventories"][0]["ambiguous_findings"] = []
        self.assertEqual(status(crafted, "libfoo", "1.0"), ["ambiguous_component"])

    def test_index_digest(self):
        path = self.base / "index.tar"
        digests = multi_platform_layout(path, missing=False)
        with self.fakes():
            report = validate(pipeline.execute(ScanOptions(
                self.repo, engines="trivy-image", image_archive=[path], image_platforms=["all"], image_sbom=True,
                image_sbom_formats=["cyclonedx-json"], cache_dir=self.cache)).report)
        widget = self.entries(self.work(report, images=True))[("widget", "1.0.0")]
        self.assertEqual([(image["image_digest"], image.get("index_digest")) for image in widget["images"]],
                         sorted([(digests["amd64"], digests["index"]), (digests["arm64"], digests["index"])]))

    def test_markdown_escapes_image_cells(self):
        with self.fakes():
            report = validate(self.execute().report)
        for row in report["image_inventories"] + report["image_archives"]:
            row["platform"] = "linux/amd64|<b>@x</b>"
        text = remediation.markdown(self.work(report, images=True))
        self.assertNotIn("<b>", text)
        self.assertIn("linux/amd64\\|&lt;b&gt;\\@x&lt;/b&gt;", text)
        # --images on a report without image package advisories says so.
        report["findings"] = [hit for hit in report["findings"] if "image_digest" not in hit]
        doc = self.work(report, images=True)
        self.assertEqual(doc["image_packages"], [])
        self.assertIn("## Container image packages", remediation.markdown(doc))
        self.assertIn("No container image package advisories in the report.", remediation.markdown(doc))

    def test_image_scope(self):
        def package(purl, version="1.2", ecosystem="debian", name="libz"):
            return {"ecosystem": ecosystem, "name": name, "version": version, "purl": purl}

        amd64 = package("pkg:deb/debian/libz@1.2?arch=amd64&distro=debian-12.4")
        arm64 = package("pkg:deb/debian/libz@1.2?distro=debian-12.5&arch=arm64")
        self.assertNotEqual(package_scope(amd64), package_scope(arm64))
        self.assertEqual(image_scope(amd64), image_scope(arm64))
        self.assertEqual(image_scope(amd64), image_scope(package("pkg:deb/debian/libz@1.2")))
        # Other qualifiers, versions and subpaths still distinguish packages.
        for other in (package("pkg:deb/debian/libz@1.2?arch=amd64&epoch=1"),
                      package("pkg:deb/debian/libz@1.3", "1.3"), package("pkg:deb/debian/libz@1.2#lib"),
                      package("pkg:deb/ubuntu/libz@1.2")):
            with self.subTest(other=other["purl"]):
                self.assertNotEqual(image_scope(amd64), image_scope(other))
        self.assertEqual(image_scope(package("pkg:rpm/redhat/libz@1.2?arch=x86_64&epoch=1", ecosystem="redhat")),
                         image_scope(package("pkg:rpm/redhat/libz@1.2?arch=aarch64&epoch=1", ecosystem="redhat")))
        # `distro` is dropped whole: the same name and version in two distribution releases is one scope.
        self.assertEqual(
            image_scope(package("pkg:apk/alpine/scanelf@1.3.7-r1?arch=x86_64&distro=3.18.4", "1.3.7-r1", "alpine",
                                "scanelf")),
            image_scope(package("pkg:apk/alpine/scanelf@1.3.7-r1?arch=x86_64&distro=3.19.1", "1.3.7-r1", "alpine",
                                "scanelf")))
        # Without a valid package URL the scope stays exact.
        for opaque in (package(None), package("pkg:deb/debian/libz@9.9?arch=amd64")):
            with self.subTest(purl=opaque["purl"]):
                self.assertEqual(image_scope(opaque), package_scope(opaque))
                self.assertEqual(image_scope(opaque)[0], "opaque")


if __name__ == "__main__":
    unittest.main()
