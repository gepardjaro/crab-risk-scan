"""Engine discovery policy (#93): managed and strict discovery, approval before every probe and launch.

The synthetic engines of test_engine_integrity append their first argument to a marker file, so each test
proves which probes and scans ran. Decoys on PATH and in CRAB_ENGINE_DIR write to the decoy marker.
"""
import argparse
import contextlib
import hashlib
import io
import json
import os
import shutil
import signal
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import jsonschema

from crab_risk_scan import enginepolicy, engines, pipeline
from crab_risk_scan import worker as worker_module
from crab_risk_scan.pipeline import ScanOptions

from test_engine_integrity import (CANARY, GITLEAKS, SYFT, Installation, executable, link, marks,
                                   owned_by_another_user, program)

POSIX = os.name == "posix"
SCHEMA = json.loads((Path(enginepolicy.__file__).parent / "schemas" / "engine-policy-v1.schema.json")
                    .read_text(encoding="utf-8"))
UNAPPROVED, ESCAPES, UNPROTECTED = enginepolicy.UNAPPROVED, enginepolicy.ESCAPES, enginepolicy.UNPROTECTED


def symlink(source, destination, *, directory=False):
    try:
        os.symlink(source, destination, target_is_directory=directory)
    except OSError:
        raise unittest.SkipTest("cannot create symbolic links here")


class PolicyCase(Installation):
    """Installation plus an approved root, decoys for every engine used here and no system engine policy."""

    def setUp(self):
        super().setUp()
        if POSIX:
            self.addCleanup(os.umask, os.umask(0o022))
        os.environ.pop(enginepolicy.ENVIRONMENT, None)
        self.system = None
        patcher = mock.patch.object(enginepolicy, "system_policy_path", side_effect=lambda: self.system)
        patcher.start()
        self.addCleanup(patcher.stop)
        for tool in ("trivy", "osv", "pathcheck"):
            self.markers[tool] = self.base / f"{tool}.log"
        for tool in ("trivy", "osv-scanner"):
            decoy = self.base / "decoys" / engines.executable_name(tool)
            decoy.write_bytes(executable(program(self.markers["decoy"], "0.0.1")))
            decoy.chmod(0o755)
        self.root = self.base / "approved"
        (self.root / "bin").mkdir(parents=True)
        self.count = 0

    def place(self, tool, source, root=None, name=None):
        path = (root or self.root) / "bin" / (name or engines.executable_name(tool))
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(executable(source))
        path.chmod(0o755)
        return path

    def gitleaks(self, root=None, version="8.28.0"):
        return self.place("gitleaks", program(self.markers["gitleaks"], version, GITLEAKS), root)

    def policy(self, document, folder=None):
        self.count += 1
        path = (folder or self.base) / f"policy-{self.count}.json"
        path.write_text(json.dumps(document), encoding="utf-8")
        return path

    def managed(self, roots=None, **extra):
        roots = [self.root] if roots is None else roots
        return self.policy({"version": 1, "discovery": "managed", "roots": [str(root) for root in roots], **extra})

    def strict(self, roots=None, **extra):
        roots = [self.root] if roots is None else roots
        return self.policy({"version": 1, "discovery": "strict", "roots": [str(root) for root in roots], **extra})

    def run_scan(self, *policies, engines_value="gitleaks", extra=()):
        flags = [value for path in policies for value in ("--engine-policy", path)]
        return self.scan(None, *flags, *extra, engines_value=engines_value)

    def outcome(self, report, producer="gitleaks"):
        entry = self.imported(report, producer)
        return entry["status"], entry.get("reason")

    def clear(self):
        for marker in self.markers.values():
            marker.unlink(missing_ok=True)


class CompatibilityTests(PolicyCase):
    def test_without_a_policy_discovery_and_reports_are_unchanged(self):
        code, report, _ = self.run_scan(engines_value="auto")
        before = marks(self.markers["decoy"])
        self.assertIn("dir", before)  # today's discovery: CRAB_ENGINE_DIR and PATH
        self.clear()
        auto = self.policy({"version": 1, "discovery": "auto"})
        again, with_auto, _ = self.run_scan(auto, engines_value="auto")
        self.assertEqual(marks(self.markers["decoy"]), before)
        self.assertEqual((again, with_auto["imports"], with_auto["errors"], with_auto["findings"]),
                         (code, report["imports"], report["errors"], report["findings"]))
        parser = argparse.ArgumentParser()
        pipeline.add_scan_arguments(parser)
        self.assertIs(pipeline.options_from_args(parser.parse_args([str(self.target)])).engine_policy,
                      enginepolicy.NO_POLICY)

    def test_manifest_only_strict_mode_is_unchanged_and_an_auto_policy_keeps_it(self):
        _, manifest, _ = self.install(["gitleaks"], self.root / "engines")
        code, report, _ = self.scan(manifest)
        self.assertEqual((code, self.outcome(report)), (1, ("complete", None)))
        auto = self.policy({"version": 1, "discovery": "auto"})
        code, report, _ = self.scan(manifest, "--engine-policy", auto)
        self.assertEqual((code, self.outcome(report)), (1, ("complete", None)))
        self.assertEqual(marks(self.markers["gitleaks"]), ["version", "dir"] * 2)
        self.assertEqual(marks(self.markers["decoy"]), [])


class ManagedDiscoveryTests(PolicyCase):
    def test_only_approved_installations_run_and_path_decoys_never_do(self):
        self.gitleaks()
        policy = self.managed()
        code, report, stderr = self.run_scan(policy)
        self.assertEqual((code, self.outcome(report)), (1, ("complete", None)), stderr)
        self.assertEqual(marks(self.markers["gitleaks"]), ["version", "dir"])
        self.assertEqual(marks(self.markers["decoy"]), [])
        # An explicit path outside the roots is refused, and never replaced by the approved installation.
        outside = self.base / f"outside-{CANARY}"
        explicit = self.place("gitleaks", program(self.markers["decoy"], "8.28.0"), outside)
        self.clear()
        code, report, stderr = self.run_scan(policy, extra=("--engine-path", f"gitleaks={explicit}"))
        self.assertEqual((code, self.outcome(report)), (2, ("failed", UNAPPROVED)))
        self.assertEqual((marks(self.markers["gitleaks"]), marks(self.markers["decoy"])), ([], []))
        self.assertNotIn(CANARY, stderr + json.dumps(report))
        # An engine found only on PATH: skipped under auto (incomplete coverage), failed when named.
        code, report, _ = self.run_scan(policy, engines_value="auto")
        self.assertEqual((code, self.outcome(report, "bandit")), (1, ("skipped", UNAPPROVED)))
        code, report, _ = self.run_scan(policy, engines_value="bandit")
        self.assertEqual((code, self.outcome(report, "bandit")), (2, ("failed", UNAPPROVED)))
        self.assertEqual(marks(self.markers["decoy"]), [])

    def test_engine_child_path_holds_only_approved_and_system_folders(self):
        record = self.base / "path.txt"
        body = f"if args[:1] == ['dir']:\n    open({str(record)!r}, 'w').write(os.environ.get('PATH', ''))\n"
        self.place("gitleaks", program(self.markers["gitleaks"], "8.28.0", body + GITLEAKS))
        code, _, stderr = self.run_scan(self.managed([self.base / "other", self.root]))
        self.assertEqual(code, 1, stderr)
        approved = [str(self.base / "other" / "bin"), str(self.root / "bin")]
        if os.name == "nt":
            system = os.environ.get("SYSTEMROOT", r"C:\Windows")
            expected = [*approved, os.path.join(system, "System32"), system]
        else:
            expected = [*approved, *os.defpath.split(os.pathsep)]
        self.assertEqual(record.read_text(encoding="utf-8").split(os.pathsep), expected)

    def test_disjoint_empty_and_nested_roots_intersect(self):
        self.gitleaks()
        self.system = self.managed([self.base])
        self.assertEqual(self.run_scan(self.managed([self.root]))[0], 1)  # nested roots
        cases = {"disjoint": (self.managed(), self.managed([self.base / "elsewhere"])),
                 "empty": (None, self.managed([])),
                 "auto cannot widen": (self.managed([]), self.policy({"version": 1, "discovery": "auto"}))}
        for case, (system, policy) in cases.items():
            with self.subTest(case):
                self.clear()
                self.system = system
                code, report, _ = self.run_scan(policy)
                self.assertEqual((code, self.outcome(report)), (2, ("failed", UNAPPROVED)))
                self.assertEqual((marks(self.markers["gitleaks"]), marks(self.markers["decoy"])), ([], []))
        self.system = None
        loaded = enginepolicy.load([self.managed([self.base]), self.managed([self.root])], environ={})
        self.assertEqual((loaded.mode, len(loaded.roots)), ("managed", 2))

    def test_versions_are_checked_after_a_probe_of_an_approved_executable(self):
        self.gitleaks()
        for engines_value in ("gitleaks", "auto"):
            with self.subTest(engines=engines_value):
                self.clear()
                code, report, _ = self.run_scan(self.managed(versions={"gitleaks": ["9.9.9"]}),
                                                engines_value=engines_value)
                self.assertEqual((code, self.outcome(report)), (2, ("failed", "version_not_approved")))
                self.assertEqual(marks(self.markers["gitleaks"]), ["version"])  # probed, never scanned
        self.clear()
        code, report, _ = self.run_scan(self.managed(versions={"gitleaks": ["8.28.0"]}))
        self.assertEqual((code, marks(self.markers["gitleaks"])), (1, ["version", "dir"]))
        # A `versions` object approves only the tools it lists.
        self.clear()
        code, report, _ = self.run_scan(self.managed(versions={}))
        self.assertEqual((code, self.outcome(report)), (2, ("failed", "version_not_approved")))

    def test_unreadable_required_version_fails_even_under_auto(self):
        self.gitleaks(version="unavailable")
        policy = self.managed(versions={"gitleaks": ["8.28.0"]})
        for selection in ("auto", "gitleaks"):
            with self.subTest(selection=selection):
                self.clear()
                code, report, _ = self.run_scan(policy, engines_value=selection)
                self.assertEqual((code, self.outcome(report)), (2, ("failed", "version_unknown")))
                self.assertEqual(marks(self.markers["gitleaks"]), ["version"])

        out = self.base / "ci"
        code, _, _ = self.run_cli("ci", self.target, "--engines", "auto", "--engine-policy", policy,
                                  "--output-dir", out, "--no-fail")
        report = json.loads((out / "report.json").read_text(encoding="utf-8"))
        self.assertEqual((code, self.outcome(report)), (2, ("failed", "version_unknown")))

    def test_auto_skips_missing_engine_even_with_required_version(self):
        policy = self.managed(versions={"gitleaks": ["8.28.0"]})
        with mock.patch.dict(os.environ, {"CRAB_ENGINE_DIR": "", "PATH": ""}):
            code, report, _ = self.run_scan(policy, engines_value="auto")
        self.assertEqual((code, self.outcome(report)), (0, ("skipped", "not_installed")))

    def test_selection_aliases_follow_tool_names(self):
        self.place("osv-scanner", program(self.markers["osv"], "2.7.1"))
        (self.target / "requirements.txt").write_text("requests==2.0.0\n", encoding="utf-8")
        with self.assertRaisesRegex(enginepolicy.PolicyError, "versions"):
            enginepolicy.load([self.managed(versions={"osv": ["2.7.1"]})], environ={})
        code, report, _ = self.run_scan(self.managed(versions={"osv-scanner": ["2.7.1"]}), engines_value="osv")
        # Approved and probed; the offline database is missing in this test, so the scan itself does not start.
        self.assertEqual((code, self.outcome(report, "osv")), (2, ("failed", "database_missing")))
        code, report, _ = self.run_scan(self.managed(versions={"osv-scanner": ["9.9.9"]}), engines_value="osv")
        self.assertEqual(self.outcome(report, "osv"), ("failed", "version_not_approved"))
        self.assertEqual(marks(self.markers["osv"]), ["--version"] * 2)
        self.assertEqual(marks(self.markers["decoy"]), [])

    def test_a_directory_link_or_junction_out_of_a_root_is_refused_even_under_auto(self):
        outside = self.base / f"outside-{CANARY}"
        self.gitleaks(outside)
        shutil.rmtree(self.root / "bin")
        link(outside / "bin", self.root / "bin", directory=True)
        for engines_value in ("auto", "gitleaks"):
            code, report, stderr = self.run_scan(self.managed(), engines_value=engines_value)
            self.assertEqual((code, self.outcome(report)), (2, ("failed", ESCAPES)))
            self.assertNotIn(CANARY, stderr + json.dumps(report))
        self.assertEqual((marks(self.markers["gitleaks"]), marks(self.markers["decoy"])), ([], []))
        # A root that is itself a link or junction is not canonical: the policy is invalid.
        aliased = self.base / "aliased"
        link(self.root, aliased, directory=True)
        with self.assertRaisesRegex(enginepolicy.PolicyError, "roots"):
            enginepolicy.load([self.managed([aliased])], environ={})

    def test_a_change_after_the_probe_is_caught_before_the_scan(self):
        self.gitleaks()
        outside = self.base / f"moved-{CANARY}"
        probe = engines.tool_version

        def probe_then_relink(*args, **kwargs):
            version = probe(*args, **kwargs)
            outside.mkdir()
            (self.root / "bin").rename(outside / "bin")
            link(outside / "bin", self.root / "bin", directory=True)
            return version

        with mock.patch.object(engines, "tool_version", probe_then_relink):
            code, report, stderr = self.run_scan(self.managed())
        self.assertEqual((code, self.outcome(report)), (2, ("failed", ESCAPES)))
        self.assertEqual(marks(self.markers["gitleaks"]), ["version"])
        self.assertNotIn(CANARY, stderr + json.dumps(report))

    @unittest.skipUnless(POSIX, "POSIX symbolic links")
    def test_file_links_must_stay_inside_their_root(self):
        outside = self.base / "outside"
        real = self.gitleaks(outside)
        name = engines.executable_name("gitleaks")
        symlink(real, self.root / "bin" / name)
        code, report, _ = self.run_scan(self.managed(), engines_value="auto")
        self.assertEqual((code, self.outcome(report)), (2, ("failed", ESCAPES)))
        self.assertEqual(marks(self.markers["gitleaks"]), [])
        # Homebrew-style: bin/x -> ../Cellar/x/bin/x inside the same root is approved.
        (self.root / "bin" / name).unlink()
        self.gitleaks(self.root / "Cellar" / "gitleaks")
        symlink(Path("..") / "Cellar" / "gitleaks" / "bin" / name, self.root / "bin" / name)
        code, report, stderr = self.run_scan(self.managed())
        self.assertEqual((code, self.outcome(report)), (1, ("complete", None)), stderr)
        self.assertEqual(marks(self.markers["gitleaks"]), ["version", "dir"])

    @unittest.skipUnless(POSIX, "POSIX ownership and modes")
    def test_installations_others_can_change_are_refused(self):
        executable_path = self.gitleaks()
        policy = self.managed()
        for folder in (self.root / "bin",):
            folder.chmod(0o775)
            try:
                code, report, _ = self.run_scan(policy, engines_value="auto")
                self.assertEqual((code, self.outcome(report)), (2, ("failed", UNPROTECTED)))
            finally:
                folder.chmod(0o755)
        with owned_by_another_user(executable_path):
            code, report, _ = self.run_scan(policy)
        self.assertEqual((code, self.outcome(report)), (2, ("failed", UNPROTECTED)))
        self.assertEqual(marks(self.markers["gitleaks"]), [])
        # A refused candidate in an earlier root does not hide an approved one in a later root.
        second = self.base / "second"
        self.gitleaks(second)
        (self.root / "bin").chmod(0o775)
        try:
            code, report, stderr = self.run_scan(self.managed([self.root, second]))
        finally:
            (self.root / "bin").chmod(0o755)
        self.assertEqual((code, self.outcome(report)), (1, ("complete", None)), stderr)
        # A pip engine's virtual environment is part of its installation.
        self.place("bandit", program(self.markers["bandit"], "1.9.4"))
        venv = self.root / "venvs" / "bandit"
        venv.mkdir(parents=True)
        venv.chmod(0o777)
        code, report, _ = self.run_scan(policy, engines_value="bandit")
        self.assertEqual(self.outcome(report, "bandit"), ("failed", UNPROTECTED))
        self.assertEqual(marks(self.markers["bandit"]), [])

    @unittest.skipUnless(POSIX, "POSIX ownership and modes")
    def test_an_unprotected_system_policy_is_refused(self):
        self.system = self.managed()
        self.system.chmod(0o664)
        with self.assertRaisesRegex(enginepolicy.PolicyError, "writable by group or others"):
            enginepolicy.load(environ={})
        code, report, stderr = self.run_scan()
        self.assertEqual((code, report), (2, None))
        self.assertIn("system engine policy", stderr)

    def test_powershell_uses_only_the_managed_layout(self):
        version = self.lock["engines"]["psscriptanalyzer"]["version"]
        pwsh = "pwsh.exe" if os.name == "nt" else "pwsh"
        module = self.root / "modules" / "PSScriptAnalyzer" / version / "PSScriptAnalyzer.psd1"
        empty = self.base / "empty"
        empty.mkdir()
        os.environ.update(PATH=str(empty), CRAB_ENGINE_DIR="")
        policy = enginepolicy.load([self.managed()], environ={})
        rows = {row["name"]: row for row in engines.describe(policy=policy)}
        self.assertEqual(rows["psscriptanalyzer"]["status"], "not_installed")
        self.place("psscriptanalyzer", program(self.markers["pwsh"], version), name=pwsh)
        self.assertEqual({row["name"]: row for row in engines.describe(policy=policy)}["psscriptanalyzer"]["status"],
                         "not_installed")  # pwsh alone: the module is never taken from the user's folders
        module.parent.mkdir(parents=True)
        module.write_text(f"@{{ ModuleVersion = '{version}' }}\n", encoding="utf-8")
        row = {row["name"]: row for row in engines.describe(policy=policy)}["psscriptanalyzer"]
        self.assertEqual((row["status"], row["path"]), ("ok", str(self.root / "bin" / pwsh)))
        self.assertEqual(marks(self.markers["pwsh"]), ["-NoLogo"])


class StrictAndManifestTests(PolicyCase):
    def test_strict_uses_the_policy_manifest_and_needs_one(self):
        _, manifest, _ = self.install(["gitleaks"], self.root / "engines")
        code, report, stderr = self.run_scan(self.strict(manifest=str(manifest)))
        self.assertEqual((code, self.outcome(report)), (1, ("complete", None)), stderr)
        code, report, _ = self.scan(manifest, "--engine-policy", self.strict())
        self.assertEqual(code, 1)
        self.clear()
        code, report, stderr = self.run_scan(self.strict(), engines_value="none")
        self.assertEqual((code, report), (2, None))
        self.assertIn("strict engine policy requires an engine manifest", stderr)
        self.assertEqual(marks(self.markers["decoy"]), [])

    def test_conflicting_manifests_and_unapproved_installations_are_configuration_errors(self):
        _, first, _ = self.install(["gitleaks"], self.root / "engines")
        _, second, _ = self.install(["gitleaks"], self.root / "other", self.base / "other.json")
        self.clear()
        code, report, stderr = self.scan(second, "--engine-policy", self.strict(manifest=str(first)))
        self.assertEqual((code, report), (2, None))
        self.assertIn("another manifest", stderr)
        code, _, stderr = self.run_scan(self.strict(manifest=str(first)), self.strict(manifest=str(second)))
        self.assertEqual(code, 2)
        self.assertIn("different engine manifests", stderr)
        # Managed roots constrain an existing #92 manifest.
        code, report, _ = self.scan(first, "--engine-policy", self.managed())
        self.assertEqual((code, self.outcome(report)), (1, ("complete", None)))
        code, report, stderr = self.scan(first, "--engine-policy", self.managed([self.base / "elsewhere"]))
        self.assertEqual((code, report), (2, None))
        self.assertIn("outside the approved roots", stderr)
        self.assertEqual(marks(self.markers["gitleaks"]), ["version", "dir"])
        self.assertEqual(marks(self.markers["decoy"]), [])

    def test_strict_versions_are_checked_before_and_after_the_probe(self):
        _, manifest, _ = self.install(["gitleaks"], self.root / "engines")
        self.clear()
        code, report, _ = self.run_scan(self.strict(manifest=str(manifest), versions={"gitleaks": ["9.9.9"]}))
        self.assertEqual((code, self.outcome(report)), (2, ("failed", "version_not_approved")))
        self.assertEqual(marks(self.markers["gitleaks"]), [])  # nothing ran
        document = json.loads(manifest.read_text(encoding="utf-8"))
        document["engines"]["gitleaks"]["version"] = "8.27.0"
        edited = self.base / "edited.json"
        edited.write_text(json.dumps(document), encoding="utf-8")
        code, report, _ = self.run_scan(self.strict(manifest=str(edited)))
        self.assertEqual(self.outcome(report), ("failed", "manifest_invalid"))
        self.assertEqual(marks(self.markers["gitleaks"]), [])
        # The installed engine reports another version than the pinned and recorded one.
        source = program(self.markers["gitleaks"], "8.27.0", GITLEAKS)
        self.lock["engines"]["gitleaks"] = self.publish("gitleaks", source, "8.28.0")
        _, mismatched, _ = self.install(["gitleaks"], self.root / "mismatch", self.base / "mismatch.json")
        code, report, _ = self.run_scan(self.strict(manifest=str(mismatched)))
        self.assertEqual((code, self.outcome(report)), (2, ("failed", "version_mismatch")))
        self.assertEqual(marks(self.markers["gitleaks"]), ["version"])
        # Without a policy, #92 behaviour is unchanged: the probe is not compared.
        self.assertEqual(self.scan(mismatched)[0], 1)


class SbomAndDatabaseTests(PolicyCase):
    def errors(self, report):
        return {(error.get("producer"), error["reason"]) for error in report["errors"]}

    def test_syft_follows_the_policy_with_engines_none_and_the_sbom_command(self):
        policy = self.managed()
        code, report, stderr = self.run_scan(policy, engines_value="none", extra=("--sbom",))
        self.assertEqual(code, 2, stderr)
        self.assertIn(("syft", "sbom_" + UNAPPROVED), self.errors(report))
        self.assertEqual(self.run_cli("sbom", self.target, "--engine-policy", policy)[0], 2)
        self.assertEqual((marks(self.markers["syft"]), marks(self.markers["decoy"])), ([], []))
        self.place("syft", program(self.markers["syft"], "1.32.0", SYFT))
        code, report, stderr = self.run_scan(policy, engines_value="none", extra=("--sbom",))
        self.assertIn(code, (0, 1), stderr)
        self.assertEqual(self.run_cli("sbom", self.target, "--engine-policy", policy, "--output",
                                      self.base / "inventory.cdx.json")[0], 0)
        self.assertEqual(marks(self.markers["syft"]), ["scan", "scan"])
        code, report, _ = self.run_scan(self.managed(versions={"syft": ["9.9.9"]}), engines_value="none",
                                        extra=("--sbom",))
        self.assertIn(("syft", "sbom_version_not_approved"), self.errors(report))
        self.assertEqual(marks(self.markers["syft"]), ["scan", "scan", "version"])
        self.assertEqual(marks(self.markers["decoy"]), [])

    def test_single_and_multi_image_inventories_and_archive_trivy(self):
        from test_image_config import write_image_archive

        first, second = self.base / "first.tar", self.base / "second.tar"
        write_image_archive(first, "1000")
        write_image_archive(second, "0")
        policy = self.managed()
        code, report, _ = self.run_scan(policy, engines_value="none",
                                        extra=("--image-archive", first, "--image-sbom"))
        self.assertEqual(code, 2)
        self.assertIn(("syft", "sbom_" + UNAPPROVED), self.errors(report))
        out = self.base / "multi"
        code, _, stderr = self.run_cli("scan", self.target, "--engines", "none", "--engine-policy", policy,
                                       "--image-archive", first, "--image-archive", second, "--image-sbom",
                                       "--output-dir", out)
        self.assertEqual(code, 2, stderr)
        report = json.loads((out / "report.json").read_text(encoding="utf-8"))
        self.assertEqual({row["reason"] for row in report["image_inventories"]}, {"sbom_" + UNAPPROVED})
        # Archive Trivy under auto: found only on PATH, skipped like an engine that is not installed.
        code, report, _ = self.run_scan(policy, engines_value="auto", extra=("--image-archive", first))
        self.assertEqual(self.outcome(report, "trivy-image"), ("skipped", UNAPPROVED))
        self.assertEqual(report["image_archives"][0]["packages"], "skipped")
        self.assertEqual(marks(self.markers["decoy"]), [])

    def test_database_update_runs_only_an_approved_trivy(self):
        policy = self.managed()
        code, stdout, _ = self.run_cli("db", "update", self.target, "--cache-dir", self.base / "cache",
                                       "--engine-policy", policy)
        self.assertEqual(code, 2)
        self.assertIn(f"trivy: failed {UNAPPROVED}", stdout)
        self.place("trivy", program(self.markers["trivy"], "0.76.2"))
        code, stdout, stderr = self.run_cli("db", "update", self.target, "--cache-dir", self.base / "cache",
                                            "--engine-policy", policy)
        self.assertEqual(code, 0, stdout + stderr)
        self.assertEqual(marks(self.markers["trivy"]), ["image", "image"])
        code, stdout, _ = self.run_cli("db", "update", self.target, "--cache-dir", self.base / "cache",
                                       "--engine-policy", self.managed(versions={"trivy": ["9.9.9"]}))
        self.assertEqual(code, 2)
        self.assertEqual(marks(self.markers["trivy"]), ["image", "image", "--version"])
        self.assertEqual(marks(self.markers["decoy"]), [])

    def test_engines_listing_reports_refused_engines(self):
        policy = self.managed()
        code, stdout, _ = self.run_cli("engines", "--json", "--engine-policy", policy)
        rows = {row["name"]: row["status"] for row in json.loads(stdout)}
        self.assertEqual((code, rows["gitleaks"], rows["opengrep"]), (2, UNAPPROVED, "not_installed"))
        self.gitleaks()
        empty = self.base / "empty"
        empty.mkdir()
        with mock.patch.dict(os.environ, {"PATH": str(empty), "CRAB_ENGINE_DIR": ""}):
            code, stdout, _ = self.run_cli("engines", "--json", "--engine-policy", policy)
        self.assertEqual((code, {row["name"]: row["status"] for row in json.loads(stdout)}["gitleaks"]), (0, "ok"))
        self.assertEqual(marks(self.markers["decoy"]), [])


class EntryPointTests(PolicyCase):
    def test_scan_ci_and_no_fail_exit_2_when_a_required_engine_is_blocked(self):
        policy = self.managed([])
        code, report, _ = self.run_scan(policy)
        self.assertEqual((code, self.outcome(report)), (2, ("failed", UNAPPROVED)))
        for flags in ((), ("--no-fail",)):
            with self.subTest(flags=flags):
                out = self.base / f"ci{len(flags)}"
                code, stdout, _ = self.run_cli("ci", self.target, "--engines", "gitleaks", "--engine-policy", policy,
                                               "--output-dir", out, *flags)
                run = json.loads((out / "crab-run.json").read_text(encoding="utf-8"))
                report = json.loads((out / "report.json").read_text(encoding="utf-8"))
                self.assertEqual((code, run["exit_code"], self.outcome(report)), (2, 2, ("failed", UNAPPROVED)))
                self.assertIn("Engine policy: managed", stdout)
        self.assertEqual(marks(self.markers["decoy"]), [])

    def test_invalid_policies_and_policies_in_the_checkout_are_refused(self):
        invalid = self.policy({"version": 1, "discovery": "managed", "roots": [], CANARY: 1})
        code, report, stderr = self.run_scan(invalid)
        self.assertEqual((code, report), (2, None))
        self.assertIn("--engine-policy 1: has an unknown key", stderr)
        self.assertNotIn(CANARY, stderr)
        inside = self.policy({"version": 1, "discovery": "auto"}, folder=self.target)
        code, report, stderr = self.run_scan(inside)
        self.assertEqual((code, report), (2, None))
        self.assertIn("inside the scanned directory", stderr)
        workspace = self.base / "workspace"
        workspace.mkdir()
        in_workspace = self.policy({"version": 1, "discovery": "auto"}, folder=workspace)
        for policy in (invalid, in_workspace):
            out = self.base / f"ci-{policy.stem}"
            with mock.patch.dict(os.environ, {"GITHUB_ACTIONS": "true", "GITHUB_WORKSPACE": str(workspace)}):
                code, _, stderr = self.run_cli("ci", self.target, "--engines", "none", "--engine-policy", policy,
                                               "--output-dir", out)
            run = json.loads((out / "crab-run.json").read_text(encoding="utf-8"))
            self.assertEqual((code, run["scan_error"], run["exit_code"]), (2, "engine_policy_invalid", 2))
            self.assertNotIn(CANARY, stderr)
        with mock.patch.dict(os.environ, {enginepolicy.ENVIRONMENT: "relative.json"}):
            self.assertEqual(self.run_scan()[0], 2)
        for path in (r"\\server\share\policy.json", "//server/share/policy.json"):
            with self.subTest(path=path), self.assertRaisesRegex(enginepolicy.PolicyError, "network and device"):
                enginepolicy.load([path], environ={})

    def test_policy_documents_are_strict(self):
        root = str(self.root)
        cases = {
            "duplicate key": '{"version": 1, "discovery": "auto", "discovery": "managed"}',
            "NaN": '{"version": 1, "discovery": "managed", "roots": [], "versions": {"gitleaks": [NaN]}}',
            "too large": json.dumps({"version": 1, "discovery": "auto", "x": "a" * 70000}),
            "boolean version": '{"version": true, "discovery": "auto"}',
            "auto with roots": json.dumps({"version": 1, "discovery": "auto", "roots": [root]}),
            "managed without roots": '{"version": 1, "discovery": "managed"}',
            "relative root": '{"version": 1, "discovery": "managed", "roots": ["engines"]}',
            "unnormalized root": json.dumps({"version": 1, "discovery": "managed", "roots": [root + os.sep + ".."]}),
            "too many roots": json.dumps({"version": 1, "discovery": "managed", "roots": [root] * 65}),
            "manifest outside strict": json.dumps({"version": 1, "discovery": "managed", "roots": [],
                                                   "manifest": str(self.base / "m.json")}),
            "bad digest": '{"version": 1, "discovery": "managed", "roots": [], "mojo_grammar": ["ABC"]}',
        }
        validator = jsonschema.Draft202012Validator(SCHEMA)
        for case, text in cases.items():
            with self.subTest(case):
                path = self.base / "case.json"
                path.write_text(text, encoding="utf-8")
                with self.assertRaises(enginepolicy.PolicyError):
                    enginepolicy.load([path], environ={})
                if case not in ("duplicate key", "NaN", "relative root", "unnormalized root"):
                    self.assertFalse(validator.is_valid(json.loads(text)))
        valid = [{"version": 1, "discovery": "auto"},
                 {"version": 1, "discovery": "managed", "roots": [root], "versions": {"trivy": ["0.76.2"]},
                  "mojo_grammar": ["a" * 64]},
                 {"version": 1, "discovery": "strict", "roots": [], "manifest": str(self.base / "m.json"),
                  "versions": {tool: [] for tool in engines.TOOLS}}]
        for document in valid:
            validator.validate(document)
            enginepolicy.load([self.policy(document)], environ={})
        policy = enginepolicy.load([self.managed()], environ={})
        self.assertEqual(policy.approve(r"\\server\share\bin\gitleaks.exe"), UNAPPROVED)
        self.assertEqual(policy.approve("//server/share/bin/gitleaks"), UNAPPROVED)

    def test_direct_execute_follows_the_system_and_environment_policies(self):
        self.system = self.managed([])
        options = ScanOptions(self.target, engines="gitleaks", cache_dir=self.base / "cache")
        result = pipeline.execute(options)
        self.assertEqual((result.exit_code, self.outcome(result.report)), (2, ("failed", UNAPPROVED)))
        self.system = None
        with mock.patch.dict(os.environ, {enginepolicy.ENVIRONMENT: str(self.strict())}), \
                self.assertRaisesRegex(enginepolicy.PolicyError, "requires an engine manifest"):
            pipeline.execute(options)
        self.assertEqual(marks(self.markers["decoy"]), [])

    def test_mojo_grammar_is_pinned_and_loaded_from_a_private_copy(self):
        (self.target / "app.mojo").write_text("fn main():\n    pass\n", encoding="utf-8")
        grammar = self.base / "grammar.so"
        grammar.write_bytes(b"synthetic grammar")
        loaded = []

        def mojo(source, path):
            path = Path(path)
            loaded.append((path, path.read_bytes(), path.parent.stat().st_mode & 0o777))
            return iter(())

        def run(policy):
            with mock.patch.object(pipeline, "mojo", mojo), \
                    mock.patch.object(pipeline, "_not_installed", return_value=False):
                return self.run_scan(policy, engines_value="none", extra=("--mojo-grammar", grammar))

        code, _, stderr = run(self.managed())
        self.assertEqual(code, 2)
        self.assertIn("requires approved digests", stderr)
        code, _, stderr = run(self.managed(mojo_grammar=["0" * 64]))
        self.assertEqual(code, 2)
        self.assertIn("does not match an approved digest", stderr)
        self.assertEqual(loaded, [])
        code, report, stderr = run(self.managed(mojo_grammar=[hashlib.sha256(b"synthetic grammar").hexdigest()]))
        self.assertIn(code, (0, 1), stderr)
        (path, data, mode), = loaded
        self.assertNotEqual(path, grammar)
        self.assertEqual(data, b"synthetic grammar")
        self.assertFalse(path.exists())
        if POSIX:
            self.assertEqual(mode, 0o700)

    def test_worker_resolves_relative_policies_and_the_child_enforces_them(self):
        policy = self.managed([])
        workers = []

        def claim(worker):
            workers.append(worker)

        args = SimpleNamespace(server="http://127.0.0.1:9", token="crab_x", allow_insecure_server=False, name="unit",
                               once=True, poll_interval=1, allow_git=False, scan_root=[], git_host=[], timeout=120,
                               engine_manifest=None, network_policy=[], engine_policy=[Path(policy.name)])
        self.addCleanup(signal.signal, signal.SIGTERM, signal.getsignal(signal.SIGTERM))
        previous = os.getcwd()
        os.chdir(self.base)
        try:
            with mock.patch.object(worker_module.Worker, "claim", claim), \
                    mock.patch.object(worker_module.netpolicy, "load", return_value=worker_module.netpolicy.NO_POLICY):
                self.assertEqual(worker_module.run(args), 0)
                args.engine_policy = [Path(self.policy({"version": 1}).name)]
                with contextlib.redirect_stderr(io.StringIO()) as stderr:
                    self.assertEqual(worker_module.run(args), 2)
                self.assertIn("discovery", stderr.getvalue())
        finally:
            os.chdir(previous)
        unit, = workers
        self.assertEqual(unit.engine_policies, (policy,))
        workdir = Path(tempfile.mkdtemp(dir=self.base))
        out = workdir / "out"
        out.mkdir()
        command = unit.command(self.target, out, {"engines": "gitleaks"})
        self.assertEqual(command[command.index("--engine-policy") + 1], str(policy))
        code, _ = unit.run_scan(command, workdir, SimpleNamespace(cancelled=threading.Event()))
        report = json.loads((out / "report.json").read_text(encoding="utf-8"))
        self.assertEqual((code, self.outcome(report)), (2, ("failed", UNAPPROVED)))
        self.assertEqual(marks(self.markers["decoy"]), [])


if __name__ == "__main__":
    unittest.main()
