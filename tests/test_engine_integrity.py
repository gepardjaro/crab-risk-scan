"""Engine integrity manifests: generation from verified installations and strict-mode verification.

Synthetic engines are small Python programs packaged as executables. Each appends its first argument
to a marker file, so the tests can prove which probes and scans ran, and that nothing ran at all.
"""
import base64
import contextlib
import hashlib
import io
import json
import os
import platform
import shutil
import stat
import sys
import tempfile
import threading
import unittest
import zipfile
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

import jsonschema

from crab_risk_scan import __main__ as cli
from crab_risk_scan import engines, integrity
from crab_risk_scan import worker as worker_module
from crab_risk_scan.reports.files import UnsafeOutputError

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = json.loads((ROOT / "crab_risk_scan/schemas/report-v3.schema.json").read_text(encoding="utf-8"))
CANARY = "CRAB_SYNTHETIC_CANARY_92"

GITLEAKS = '''
if args[:1] == ["dir"]:
    target = args[1]
    with open(args[args.index("--report-path") + 1], "w", encoding="utf-8") as stream:
        json.dump([{"RuleID": "generic-api-key", "File": os.path.join(target, "config", "app.env"),
                    "StartLine": 1, "EndLine": 1, "StartColumn": 1, "EndColumn": 12}], stream)
    raise SystemExit(99)
'''
SYFT = '''
for index, value in enumerate(args):
    if value == "-o":
        kind, path = args[index + 1].split("=", 1)
        document = ({"bomFormat": "CycloneDX", "specVersion": "1.6", "components": []} if kind == "cyclonedx-json"
                    else {"spdxVersion": "SPDX-2.3", "packages": []})
        with open(path, "w", encoding="utf-8") as stream:
            json.dump(document, stream)
'''
BANDIT = '''
if "-o" in args:
    with open(args[args.index("-o") + 1], "w", encoding="utf-8") as stream:
        json.dump({"results": [], "errors": []}, stream)
'''


def program(marker, version, body=""):
    return (f"import json, os, sys\n"
            f"with open({str(marker)!r}, 'a', encoding='utf-8') as stream:\n"
            f"    stream.write((sys.argv[1] if len(sys.argv) > 1 else '-') + '\\n')\n"
            f"args = sys.argv[1:]\n"
            f"if args[:1] in (['version'], ['--version']) or '-Command' in args:\n"
            f"    print({version!r})\n"
            f"    raise SystemExit(0)\n" + body)


def executable(source):
    """A native executable that runs `source`: a shebang script on POSIX, a pip-style launcher on Windows."""
    if os.name != "nt":
        return f"#!{sys.executable}\n{source}".encode()
    import pip

    stub = Path(pip.__file__).parent / "_vendor" / "distlib" / (
        "t64-arm.exe" if platform.machine().lower() in ("arm64", "aarch64") else "t64.exe")
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as bundle:
        bundle.writestr("__main__.py", source)
    return stub.read_bytes() + f'#!"{sys.executable}"\r\n'.encode() + archive.getvalue()


def append(path):
    with path.open("ab") as stream:
        stream.write(b"\0")


def marks(marker):
    return marker.read_text(encoding="utf-8").split() if marker.exists() else []


def flip(path):
    data = bytearray(path.read_bytes())
    data[len(data) // 2] ^= 1
    path.write_bytes(bytes(data))


def link(source, destination, *, directory=False):
    """A symbolic link, or a junction for directories on Windows without the symlink privilege."""
    try:
        os.symlink(source, destination, target_is_directory=directory)
    except OSError:
        if not (directory and os.name == "nt"):
            raise unittest.SkipTest("cannot create symbolic links here")
        import _winapi

        _winapi.CreateJunction(str(source), str(destination))


class Installation(unittest.TestCase):
    """A loopback release server, a lock that pins the synthetic engines and a fresh installation."""

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.base = Path(folder.name).resolve()
        if os.name == "posix":
            os.chmod(self.base, 0o700)
        self.files = self.base / "release"
        self.files.mkdir()
        class Quiet(SimpleHTTPRequestHandler):
            def log_message(self, *args):
                pass

        handler = partial(Quiet, directory=str(self.files))
        server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        self.url = f"http://127.0.0.1:{server.server_address[1]}"
        self.platform = engines.current_platform()
        self.markers = {tool: self.base / f"{tool}.log" for tool in ("gitleaks", "syft", "decoy", "pwsh", "bandit")}
        self.lock = engines.load_lock()
        gitleaks = program(self.markers["gitleaks"], "8.28.0", GITLEAKS)
        self.lock["engines"]["gitleaks"] = self.publish("gitleaks", gitleaks, "8.28.0")
        self.lock["engines"]["syft"] = self.publish("syft", program(self.markers["syft"], "1.32.0", SYFT), "1.32.0")
        self.target = self.base / "target"
        (self.target / "config").mkdir(parents=True)
        (self.target / "config" / "app.env").write_text(f"token = {CANARY}\n", encoding="utf-8")
        (self.target / "app.py").write_text("print('hello')\n", encoding="utf-8")
        decoys = self.base / "decoys"
        decoys.mkdir()
        for tool in ("gitleaks", "syft", "bandit"):
            path = decoys / engines.executable_name(tool)
            path.write_bytes(executable(program(self.markers["decoy"], "0.0.1")))
            path.chmod(0o755)
        environ = {key: value for key, value in os.environ.items() if key != integrity.ENVIRONMENT}
        environ.update(CRAB_ENGINE_DIR=str(decoys), PATH=str(decoys) + os.pathsep + os.environ.get("PATH", ""))
        patcher = mock.patch.dict(os.environ, environ, clear=True)
        patcher.start()
        self.addCleanup(patcher.stop)
        patcher = mock.patch.object(engines, "load_lock", side_effect=lambda *args: json.loads(json.dumps(self.lock)))
        patcher.start()
        self.addCleanup(patcher.stop)

    def publish(self, tool, source, version, name=None):
        data = executable(source)
        name = name or f"{tool}-{version}-{hashlib.sha256(data).hexdigest()[:8]}"
        (self.files / name).write_bytes(data)
        asset = {"url": f"{self.url}/{name}", "sha256": hashlib.sha256(data).hexdigest(), "format": "binary"}
        return {"version": version, "install": "download", "assets": {self.platform: asset}}

    def install(self, names, dest=None, manifest=None, **kwargs):
        dest = dest or self.base / "engines"
        manifest = manifest or self.base / "engines-manifest.json"
        lines = []
        results = engines.install(dest, names, lock=self.lock, opener=lambda url, timeout: urllib_open(url, timeout),
                                  manifest=manifest, log=lines.append, **kwargs)
        self.assertTrue(all(status == "installed" for _, status, _ in results), results)
        return dest, manifest, lines

    def run_cli(self, *argv):
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            try:
                code = cli.main([str(value) for value in argv])
            except SystemExit as exc:
                code = exc.code
        return code, stdout.getvalue(), stderr.getvalue()

    def scan(self, manifest, *extra, engines_value="gitleaks"):
        output = self.base / f"report-{len(list(self.base.glob('report-*.json')))}.json"
        code, stdout, stderr = self.run_cli("scan", self.target, "--engines", engines_value, "--cache-dir",
                                            self.base / "cache", "--output", output,
                                            *(("--engine-manifest", manifest) if manifest else ()), *extra)
        report = json.loads(output.read_text(encoding="utf-8")) if output.exists() else None
        return code, report, stderr

    @staticmethod
    def imported(report, producer):
        return next(item for item in report["imports"] if item["producer"] == producer)


def urllib_open(url, timeout):
    import urllib.request

    return urllib.request.build_opener(urllib.request.ProxyHandler({})).open(url, timeout=timeout)


class GenerationAndStrictScanTests(Installation):
    def test_installer_records_what_it_wrote_and_strict_scans_run_only_verified_engines(self):
        dest, manifest, lines = self.install(["gitleaks", "syft"])
        self.assertIn(f"manifest: written {manifest} (2 engines)", lines)
        document = json.loads(manifest.read_text(encoding="utf-8"))
        self.assertEqual((document["kind"], document["version"], document["platform"], document["installation"]),
                         ("crab-engine-manifest", 1, self.platform, str(dest)))
        gitleaks = f"bin/{engines.executable_name('gitleaks')}"
        self.assertEqual(document["engines"]["gitleaks"]["files"][gitleaks]["sha256"],
                         hashlib.sha256((dest / gitleaks).read_bytes()).hexdigest())
        self.assertEqual(sorted(document["bin"]), sorted(os.listdir(dest / "bin")))

        code, report, stderr = self.scan(manifest)
        self.assertEqual(code, 1, stderr)
        jsonschema.Draft202012Validator(SCHEMA).validate(report)
        self.assertEqual(self.imported(report, "gitleaks")["status"], "complete")
        self.assertEqual(marks(self.markers["gitleaks"]), ["version", "dir"])
        self.assertEqual(marks(self.markers["decoy"]), [])
        strict = sorted(finding["fingerprint"] for finding in report["findings"])
        # A second strict run still verifies: running an engine leaves its installation unchanged.
        code, again, _ = self.scan(manifest)
        self.assertEqual((code, sorted(f["fingerprint"] for f in again["findings"])), (1, strict))
        # The same engine outside strict mode produces the same findings.
        code, ordinary, _ = self.scan(None, "--engine-path", f"gitleaks={dest / gitleaks}")
        self.assertEqual(sorted(f["fingerprint"] for f in ordinary["findings"]), strict)

        code, stdout, _ = self.run_cli("engines", "--engine-manifest", manifest, "--json")
        rows = {row["name"]: row["status"] for row in json.loads(stdout)}
        self.assertEqual(code, 0)
        self.assertEqual(rows, {tool: "ok" if tool in ("gitleaks", "syft") else "not_in_manifest"
                                for tool in engines.TOOLS})

    def test_changed_components_never_run_and_have_no_fallback(self):
        name = engines.executable_name("gitleaks")
        cases = {
            "same-size change": lambda dest: flip(dest / "bin" / name),
            "appended byte": lambda dest: append(dest / "bin" / name),
            "planted library": lambda dest: (dest / "bin" / f"version-{CANARY}.dll").write_bytes(b"MZ"),
            "missing executable": lambda dest: (dest / "bin" / name).unlink(),
        }
        if os.name == "posix":
            cases["world-writable executable"] = lambda dest: (dest / "bin" / name).chmod(0o777)
            cases["group-writable executable"] = lambda dest: (dest / "bin" / name).chmod(0o775)

            def substitute(dest):
                copy = self.base / f"copy-{CANARY}"
                shutil.copy2(dest / "bin" / name, copy)
                (dest / "bin" / name).unlink()
                os.symlink(copy, dest / "bin" / name)
            cases["executable replaced by a link to an identical copy"] = substitute

        def relocated(dest):
            moved = dest.with_name("moved")
            dest.rename(moved)
            link(moved, dest, directory=True)
        cases["installation folder replaced by a link"] = relocated

        def bin_relocated(dest):
            copy = self.base / f"bin-copy-{CANARY}"
            shutil.copytree(dest / "bin", copy, symlinks=True)
            shutil.rmtree(dest / "bin")
            link(copy, dest / "bin", directory=True)
        cases["bin folder replaced by a link to an identical copy"] = bin_relocated
        for index, (case, tamper) in enumerate(cases.items()):
            with self.subTest(case):
                dest, manifest, _ = self.install(["gitleaks"], self.base / f"engines-{index}",
                                                 self.base / f"manifest-{index}.json")
                tamper(dest)
                for marker in self.markers.values():
                    marker.unlink(missing_ok=True)
                code, report, stderr = self.scan(manifest)
                self.assertEqual(code, 2, stderr)
                self.assertEqual((self.imported(report, "gitleaks")["status"],
                                  self.imported(report, "gitleaks")["reason"]), ("failed", "integrity_failed"))
                self.assertEqual((marks(self.markers["gitleaks"]), marks(self.markers["decoy"])), ([], []))
                self.assertIn("engines install --manifest", stderr)
                self.assertNotIn(CANARY, stderr + json.dumps(report))
                for flags in (("--json",), ()):
                    code, stdout, stderr = self.run_cli("engines", "--engine-manifest", manifest, *flags)
                    self.assertEqual(code, 2)
                    self.assertIn("integrity_failed", stdout)
                    self.assertNotIn(CANARY, stdout + stderr)
                self.assertEqual(marks(self.markers["gitleaks"]), [])

    def test_a_change_after_the_probe_is_caught_before_the_scan(self):
        dest, manifest, _ = self.install(["gitleaks"])
        probe = engines.tool_version

        def probe_then_tamper(*args, **kwargs):
            version = probe(*args, **kwargs)
            flip(dest / "bin" / engines.executable_name("gitleaks"))
            return version

        with mock.patch.object(engines, "tool_version", probe_then_tamper):
            code, report, _ = self.scan(manifest)
        self.assertEqual((code, self.imported(report, "gitleaks")["reason"]), (2, "integrity_failed"))
        self.assertEqual(marks(self.markers["gitleaks"]), ["version"])

    def test_unrecorded_and_outdated_engines(self):
        _, manifest, _ = self.install(["syft"])
        code, report, _ = self.scan(manifest, engines_value="auto")
        self.assertEqual((self.imported(report, "gitleaks")["status"], self.imported(report, "gitleaks")["reason"]),
                         ("skipped", "not_in_manifest"))
        code, report, _ = self.scan(manifest)
        self.assertEqual((code, self.imported(report, "gitleaks")["status"]), (2, "failed"))
        _, manifest, _ = self.install(["gitleaks"], self.base / "second", self.base / "second.json")
        self.lock["engines"]["gitleaks"]["version"] = "8.29.0"
        code, report, stderr = self.scan(manifest)
        self.assertEqual((code, self.imported(report, "gitleaks")["reason"]), (2, "manifest_outdated"))
        self.assertEqual(marks(self.markers["gitleaks"]), [])
        self.assertEqual(marks(self.markers["decoy"]), [])

    @unittest.skipUnless(os.name == "posix", "POSIX ownership and modes")
    def test_folder_protection_is_rechecked_at_every_launch(self):
        above = self.base / "above"
        above.mkdir(mode=0o700)
        previous = os.umask(0o002)
        try:
            # Folders the installer creates stay protected even when the umask grants group write access.
            dest, manifest, _ = self.install(["gitleaks"], above / "engines", self.base / "protected.json")
        finally:
            os.umask(previous)
        self.assertEqual(self.scan(manifest)[0], 1)
        for folder, mode in ((dest / "bin", 0o775), (dest / "bin", 0o757), (dest, 0o775), (above, 0o770)):
            with self.subTest(folder=folder.name, mode=oct(mode)):
                original = folder.stat().st_mode & 0o7777
                folder.chmod(mode)
                try:
                    self.markers["gitleaks"].unlink(missing_ok=True)
                    code, report, stderr = self.scan(manifest)
                    self.assertEqual((code, self.imported(report, "gitleaks")["reason"]), (2, "integrity_failed"))
                    self.assertIn("can be changed by other users", stderr)
                    self.assertEqual(marks(self.markers["gitleaks"]), [])
                finally:
                    folder.chmod(original)
                self.assertEqual(self.scan(manifest)[0], 1)
        self.assertEqual(marks(self.markers["decoy"]), [])

    def test_auto_skips_an_unrecorded_archive_engine(self):
        from test_image_config import write_image_archive

        _, manifest, _ = self.install(["syft"])
        archive = self.base / "image.tar"
        write_image_archive(archive, "1000")
        code, report, _ = self.scan(manifest, "--image-archive", archive, engines_value="auto")
        entry = self.imported(report, "trivy-image")
        self.assertEqual((code, entry["status"], entry["reason"]), (0, "skipped", "not_in_manifest"))
        self.assertEqual(report["image_archives"][0]["packages"], "skipped")


class ManifestTests(Installation):
    def test_invalid_manifests_never_reach_execution(self):
        _, manifest, _ = self.install(["gitleaks"])
        valid = json.loads(manifest.read_text(encoding="utf-8"))
        name = f"bin/{engines.executable_name('gitleaks')}"

        def variant(change):
            document = json.loads(json.dumps(valid))
            change(document)
            return json.dumps(document)

        cases = {
            "not JSON": "{",
            "duplicate key": manifest.read_text(encoding="utf-8").replace('"kind":', f'"kind": "x", "kind":', 1),
            "another kind": variant(lambda d: d.update(kind="other")),
            "another version": variant(lambda d: d.update(version=2)),
            "another platform": variant(lambda d: d.update(platform="other-arch")),
            "relative installation": variant(lambda d: d.update(installation="engines")),
            "unexpected field": variant(lambda d: d.update({CANARY: 1})),
            "parent path": variant(lambda d: d["engines"]["gitleaks"]["files"].update(
                {"bin/../gitleaks": d["engines"]["gitleaks"]["files"].pop(name)})),
            "truncated digest": variant(lambda d: d["engines"]["gitleaks"]["files"][name].update(
                sha256=d["engines"]["gitleaks"]["files"][name]["sha256"][:-1])),
            "uncovered virtual environment": variant(lambda d: d["engines"]["gitleaks"]["trees"].update(
                {"venvs/gitleaks": {}})),
        }
        for index, (case, text) in enumerate(cases.items()):
            with self.subTest(case):
                path = self.base / f"invalid-{index}.json"
                path.write_text(text, encoding="utf-8")
                code, report, stderr = self.scan(path)
                self.assertEqual(code, 2, case)
                if report is not None:
                    self.assertEqual(self.imported(report, "gitleaks")["reason"], "manifest_invalid")
                self.assertNotIn(CANARY, stderr)
        inside = self.target / "engines-manifest.json"
        shutil.copyfile(manifest, inside)
        self.assertEqual(self.scan(inside)[0], 2)
        inside.unlink()
        if os.name == "posix":
            linked = self.base / "linked.json"
            os.symlink(manifest, linked)
            self.assertEqual(self.scan(linked)[0], 2)
        self.assertEqual(self.run_cli("scan", self.target, "--engine-manifest", manifest, "--engine-path",
                                      f"gitleaks={self.base / 'engines' / name}")[0], 2)
        out = self.base / "ci-out"
        code, _, stderr = self.run_cli("ci", self.target, "--engines", "gitleaks", "--output-dir", out,
                                       "--engine-manifest", self.base / "invalid-0.json")
        self.assertEqual(code, 2, stderr)
        self.assertEqual(json.loads((out / "crab-run.json").read_text(encoding="utf-8"))["scan_error"],
                         "manifest_invalid")
        self.assertEqual((marks(self.markers["gitleaks"]), marks(self.markers["decoy"])), ([], []))

    @unittest.skipUnless(os.name == "posix", "POSIX ownership and modes")
    def test_a_manifest_others_can_replace_is_refused(self):
        _, manifest, _ = self.install(["gitleaks"])
        os.chmod(manifest.parent, 0o777)
        self.addCleanup(os.chmod, manifest.parent, 0o700)
        self.assertEqual(self.scan(manifest)[0], 2)
        self.assertEqual(marks(self.markers["gitleaks"]), [])

    def test_refresh_keeps_verified_engines_and_the_old_manifest_on_failure(self):
        dest, manifest, _ = self.install(["gitleaks"])
        self.install(["syft"])
        self.assertEqual(set(json.loads(manifest.read_text(encoding="utf-8"))["engines"]), {"gitleaks", "syft"})
        before = manifest.read_bytes()
        flip(dest / "bin" / engines.executable_name("gitleaks"))
        with self.assertRaisesRegex(engines.EngineError, "gitleaks no longer matches"):
            self.install(["syft"])
        self.assertEqual(manifest.read_bytes(), before)
        legacy = self.base / "legacy"
        (legacy / "bin").mkdir(parents=True)
        (legacy / "bin" / "unowned-tool").write_bytes(b"x")
        with self.assertRaisesRegex(engines.EngineError, "manifest not written"):
            self.install(["syft"], legacy, self.base / "legacy.json")
        self.assertFalse((self.base / "legacy.json").exists())

    def test_staging_rules_and_limits(self):
        with self.assertRaisesRegex(engines.EngineError, "native"):
            foreign = next(key for key in engines.PLATFORMS if key != self.platform)
            engines.install(self.base / "e", ["gitleaks"], foreign, lock=self.lock, manifest=self.base / "m.json",
                            log=lambda line: None)
        with self.assertRaisesRegex(engines.EngineError, "bin, venvs or modules"):
            engines.install(self.base / "e", ["gitleaks"], lock=self.lock, manifest=self.base / "e" / "bin" / "m.json",
                            log=lambda line: None)
        dest, manifest, _ = self.install(["gitleaks"])
        loaded = integrity.load(manifest, platform=self.platform)
        with mock.patch.object(integrity, "HASH_LIMIT", 16), \
                self.assertRaisesRegex(integrity.IntegrityError, "size limit"):
            engines.verify_engine(loaded, "gitleaks")
        tree = self.base / "tree"
        for index in range(3):
            (tree / str(index)).mkdir(parents=True)
        with mock.patch.object(integrity, "ENTRY_LIMIT", 2), \
                self.assertRaisesRegex(integrity.IntegrityError, "entry limit"):
            integrity.snapshot(tree)
        if os.name == "posix":
            shared = self.base / "shared"
            shared.mkdir(mode=0o777)
            os.chmod(shared, 0o777)
            with self.assertRaisesRegex(engines.EngineError, "other users"):
                engines.install(shared / "engines", ["gitleaks"], lock=self.lock, manifest=self.base / "s.json",
                                log=lambda line: None)


class ManifestLocationTests(Installation):
    @unittest.skipUnless(os.name == "posix", "POSIX modes")
    def test_manifest_is_readable_by_everyone_whatever_the_umask(self):
        for umask in (0o077, 0o002):
            with self.subTest(umask=oct(umask)):
                previous = os.umask(umask)
                try:
                    _, manifest, _ = self.install(["gitleaks"], manifest=self.base / f"m-{umask:o}.json")
                finally:
                    os.umask(previous)
                self.assertEqual(stat.S_IMODE(os.stat(manifest).st_mode), 0o644)
                self.assertEqual([p.name for p in self.base.iterdir() if p.name.startswith(".crab-")], [])

    def test_a_link_in_the_working_directory_or_a_missing_folder_is_refused_before_installing(self):
        checkout, elsewhere = self.base / "checkout", self.base / "elsewhere"
        checkout.mkdir()
        elsewhere.mkdir()
        try:
            os.symlink(elsewhere, checkout / "ci", target_is_directory=True)
        except (OSError, NotImplementedError) as exc:
            self.skipTest(f"cannot create symbolic links here: {exc}")
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(checkout)
        (checkout / "afile").write_text("x")
        for manifest, message in ((Path("ci") / "engines.json", "link or junction inside the working directory"),
                                  (self.base / "missing" / "engines.json", "FileNotFoundError"),
                                  (Path("afile") / "engines.json", "is not a directory")):
            with self.subTest(manifest=str(manifest)), self.assertRaisesRegex(engines.EngineError, message):
                engines.install(self.base / "engines", ["gitleaks"], lock=self.lock, manifest=manifest,
                                opener=lambda url, timeout: self.fail("downloaded before the manifest was checked"),
                                log=lambda line: None)
        self.assertEqual(list(elsewhere.iterdir()), [])
        self.assertFalse((self.base / "missing").exists())

    def test_a_refused_write_is_reported_without_a_traceback(self):
        with mock.patch.object(engines, "_manifest_location"), \
                mock.patch("crab_risk_scan.reports.files.atomic_write",
                           side_effect=UnsafeOutputError("x: is a link", "link")), \
                self.assertRaisesRegex(engines.EngineError, "manifest not written: the manifest must not pass through a link"):
            self.install(["gitleaks"])
        self.assertFalse((self.base / "engines-manifest.json").exists())


class SbomTests(Installation):
    def test_strict_inventory_and_a_refused_syft_keep_the_report(self):
        dest, manifest, _ = self.install(["syft"])
        out = self.base / "out"
        argv = ("scan", self.target, "--engines", "none", "--engine-manifest", manifest,
                "--output", out / "inventory.cdx.json", "--output", out / "report.json")
        code, _, stderr = self.run_cli(*argv)
        self.assertIn(code, (0, 1), stderr)
        inventory = (out / "inventory.cdx.json").read_bytes()
        self.assertEqual(marks(self.markers["syft"]), ["scan"])
        flip(dest / "bin" / engines.executable_name("syft"))
        (out / "report.json").unlink()
        code, _, stderr = self.run_cli(*argv)
        self.assertEqual(code, 2)
        report = json.loads((out / "report.json").read_text(encoding="utf-8"))
        self.assertIn({"producer": "syft", "reason": "sbom_integrity_failed"},
                      [{key: error.get(key) for key in ("producer", "reason")} for error in report["errors"]])
        self.assertEqual((out / "inventory.cdx.json").read_bytes(), inventory)
        code, _, stderr = self.run_cli("sbom", self.target, "--engine-manifest", manifest)
        self.assertEqual(code, 2)
        self.assertIn("engines install --manifest", stderr)
        self.assertEqual(self.run_cli("sbom", self.target, "--engine-manifest", manifest, "--syft",
                                      dest / "bin" / engines.executable_name("syft"))[0], 2)
        self.assertEqual(marks(self.markers["syft"]), ["scan"])
        self.assertEqual(marks(self.markers["decoy"]), [])


class PowerShellTests(Installation):
    def module_installation(self):
        nupkg = io.BytesIO()
        with zipfile.ZipFile(nupkg, "w") as bundle:
            bundle.writestr("PSScriptAnalyzer.psd1", "@{ ModuleVersion = '1.24.0' }\n")
            bundle.writestr("en-US/about_PSScriptAnalyzer.help.txt", "help\n")
        (self.files / "pssa.nupkg").write_bytes(nupkg.getvalue())
        self.lock["engines"]["psscriptanalyzer"] = {
            "version": "1.24.0", "install": "module", "module": "PSScriptAnalyzer", "requires": "pwsh",
            "assets": {"any": {"url": f"{self.url}/pssa.nupkg", "sha256": hashlib.sha256(nupkg.getvalue()).hexdigest(),
                               "format": "zip"}}}
        runtime = self.base / "powershell"
        runtime.mkdir()
        pwsh = runtime / ("pwsh.exe" if os.name == "nt" else "pwsh")
        pwsh.write_bytes(executable(program(self.markers["pwsh"], "1.24.0")))
        pwsh.chmod(0o755)
        (runtime / "System.Management.Automation.dll").write_bytes(b"MZ")
        return runtime, pwsh

    def test_module_and_runtime_are_recorded_and_verified(self):
        runtime, pwsh = self.module_installation()
        _, manifest, lines = self.install(["psscriptanalyzer"], self.base / "unrecorded", self.base / "none.json")
        self.assertTrue(any("pass --pwsh" in line for line in lines))
        dest, manifest, _ = self.install(["psscriptanalyzer"], pwsh=pwsh)
        record = json.loads(manifest.read_text(encoding="utf-8"))["engines"]["psscriptanalyzer"]
        self.assertEqual((record["runtime"]["root"], record["runtime"]["executable"]), (str(runtime), pwsh.name))
        self.assertIn("PSScriptAnalyzer.psd1", record["trees"]["modules/PSScriptAnalyzer/1.24.0"])
        loaded = integrity.load(manifest, platform=self.platform)
        rows = {row["name"]: row for row in engines.describe(manifest=loaded)}
        self.assertEqual((rows["psscriptanalyzer"]["status"], rows["psscriptanalyzer"]["path"]), ("ok", str(pwsh)))
        self.assertEqual(marks(self.markers["pwsh"]), ["-NoLogo"])
        for tamper in (lambda: (runtime / f"planted-{CANARY}.dll").write_bytes(b"MZ"),
                       lambda: flip(dest / "modules" / "PSScriptAnalyzer" / "1.24.0" / "PSScriptAnalyzer.psd1")):
            tamper()
            with self.assertRaises(integrity.IntegrityError) as caught:
                engines.verify_engine(loaded, "psscriptanalyzer")
            self.assertEqual(caught.exception.reason, "integrity_failed")
            self.assertNotIn(CANARY, str(caught.exception))
            with contextlib.redirect_stderr(io.StringIO()) as stderr:
                rows = {row["name"]: row["status"] for row in engines.describe(manifest=loaded)}
            self.assertEqual(rows["psscriptanalyzer"], "integrity_failed")
            self.assertNotIn(CANARY, stderr.getvalue())
        self.assertEqual(marks(self.markers["pwsh"]), ["-NoLogo"])

    def test_tree_roots_and_the_folders_above_them_are_rechecked(self):
        runtime, pwsh = self.module_installation()
        dest, manifest, _ = self.install(["psscriptanalyzer"], pwsh=pwsh)
        loaded = integrity.load(manifest, platform=self.platform)
        engines.verify_engine(loaded, "psscriptanalyzer")
        module = dest / "modules" / "PSScriptAnalyzer"

        def refused(problem):
            with self.assertRaises(integrity.IntegrityError) as caught:
                engines.verify_engine(loaded, "psscriptanalyzer")
            self.assertEqual(caught.exception.reason, "integrity_failed")
            self.assertIn(problem, str(caught.exception))
            self.assertNotIn(CANARY, str(caught.exception))

        if os.name == "posix":
            for folder in (module / "1.24.0", module, dest / "modules", runtime):
                with self.subTest(folder=folder.name):
                    original = folder.stat().st_mode & 0o7777
                    folder.chmod(0o775)
                    try:
                        refused("can be changed by other users")
                    finally:
                        folder.chmod(original)
                    engines.verify_engine(loaded, "psscriptanalyzer")
        # An identical copy behind a link still moves the files out of the protected installation.
        copy = self.base / f"module-copy-{CANARY}"
        shutil.copytree(module, copy)
        shutil.rmtree(module)
        link(copy, module, directory=True)
        refused("was replaced by a link")
        self.assertEqual(marks(self.markers["pwsh"]), [])

    @unittest.skipUnless(os.name == "posix", "POSIX ownership and modes")
    def test_files_and_nested_folders_others_can_change_are_refused(self):
        runtime, pwsh = self.module_installation()
        previous = os.umask(0o002)
        try:
            # Nested module folders the installer creates stay protected even under a group-writable umask.
            dest, manifest, _ = self.install(["psscriptanalyzer"], pwsh=pwsh)
        finally:
            os.umask(previous)
        loaded = integrity.load(manifest, platform=self.platform)
        engines.verify_engine(loaded, "psscriptanalyzer")
        module = dest / "modules" / "PSScriptAnalyzer" / "1.24.0"
        entries = {"nested module folder": (module / "en-US", 0o775),
                   "module file": (module / "PSScriptAnalyzer.psd1", 0o664),
                   "nested module file": (module / "en-US" / "about_PSScriptAnalyzer.help.txt", 0o664),
                   "runtime file": (runtime / "System.Management.Automation.dll", 0o664),
                   "runtime executable": (pwsh, 0o775)}
        for case, (path, mode) in entries.items():
            with self.subTest(case):
                original = path.stat().st_mode & 0o7777
                path.chmod(mode)
                try:
                    with self.assertRaises(integrity.IntegrityError) as caught:
                        engines.verify_engine(loaded, "psscriptanalyzer")
                    self.assertEqual(caught.exception.reason, "integrity_failed")
                    self.assertIn("can be changed by other users", str(caught.exception))
                finally:
                    path.chmod(original)
                engines.verify_engine(loaded, "psscriptanalyzer")
        for case, path in {"module folder": module / "en-US", "module file": module / "PSScriptAnalyzer.psd1",
                           "runtime file": runtime / "System.Management.Automation.dll"}.items():
            with self.subTest(f"{case} owned by another user"), owned_by_another_user(path):
                with self.assertRaises(integrity.IntegrityError) as caught:
                    engines.verify_engine(loaded, "psscriptanalyzer")
                self.assertIn("can be changed by other users", str(caught.exception))
        engines.verify_engine(loaded, "psscriptanalyzer")
        self.assertEqual(marks(self.markers["pwsh"]), [])

    @unittest.skipUnless(os.name == "posix", "POSIX ownership and modes")
    def test_an_executable_owned_by_another_user_is_refused(self):
        dest, manifest, _ = self.install(["gitleaks"])
        loaded = integrity.load(manifest, platform=self.platform)
        engines.verify_engine(loaded, "gitleaks")
        with owned_by_another_user(dest / "bin" / engines.executable_name("gitleaks")):
            with self.assertRaises(integrity.IntegrityError) as caught:
                engines.verify_engine(loaded, "gitleaks")
        self.assertEqual(caught.exception.reason, "integrity_failed")
        self.assertIn("executable can be changed by other users", str(caught.exception))


class InterpreterLinkTests(unittest.TestCase):
    """A virtual environment's link to its base interpreter leaves the tree: the target runs with the engine."""

    @unittest.skipUnless(os.name == "posix", "POSIX ownership, modes and links")
    def test_an_interpreter_link_target_others_can_change_is_refused(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        base = Path(folder.name).resolve()
        os.chmod(base, 0o700)
        interpreter = base / "python" / "bin" / "python3"
        interpreter.parent.mkdir(parents=True, mode=0o755)
        interpreter.parent.parent.chmod(0o755)
        interpreter.write_bytes(b"#!/bin/sh\n")
        interpreter.chmod(0o755)
        venv = base / "venv"
        (venv / "bin").mkdir(parents=True, mode=0o755)
        venv.chmod(0o755)
        os.symlink(interpreter, venv / "bin" / "python")
        tree = integrity.snapshot(venv)
        self.assertEqual(tree["bin/python"]["resolved"], str(interpreter))

        def check():
            integrity._check_tree(integrity._failure("bandit"), "virtual environment", venv, tree, integrity.Budget())

        check()
        for path, mode in ((interpreter, 0o775), (interpreter.parent, 0o775), (interpreter.parent.parent, 0o777)):
            with self.subTest(path=path.name, mode=oct(mode)):
                original = path.stat().st_mode & 0o7777
                path.chmod(mode)
                try:
                    with self.assertRaises(integrity.IntegrityError) as caught:
                        check()
                    self.assertIn("links to a file that can be changed by other users", str(caught.exception))
                finally:
                    path.chmod(original)
                check()
        with owned_by_another_user(interpreter), self.assertRaises(integrity.IntegrityError):
            check()
        check()


@contextlib.contextmanager
def owned_by_another_user(path):
    """Report `path` as owned by an account that is neither root nor this user. Changing the owner for real
    needs root, so the test replaces the uid in what os.lstat returns for that one path."""
    real = os.lstat
    stranger = 65534 if os.geteuid() != 65534 else 65533

    def lstat(candidate, *args, **kwargs):
        info = real(candidate, *args, **kwargs)
        if os.path.abspath(candidate) != os.path.abspath(path):
            return info
        values = list(info[:10])
        values[4] = stranger
        return os.stat_result(values)

    with mock.patch.object(integrity.os, "lstat", lstat):
        yield


class PipEngineTests(Installation):
    def test_virtual_environment_is_recorded_and_verified(self):
        wheels = self.base / "wheels"
        wheels.mkdir()
        source = "import json, os, sys\n\ndef main():\n" + "".join(
            f"    {line}\n" for line in program(self.markers["bandit"], "1.9.4", BANDIT).splitlines()[1:])
        wheel = build_wheel(wheels, "bandit", "1.9.4", "crabfakebandit", source)
        requirements = self.base / "bandit-requirements.txt"
        requirements.write_text(f"bandit==1.9.4 --hash=sha256:{hashlib.sha256(wheel.read_bytes()).hexdigest()}\n",
                                encoding="utf-8")
        with mock.patch.object(engines, "pip_requirements", return_value=requirements), \
                mock.patch.dict(os.environ, {"PIP_NO_INDEX": "1", "PIP_FIND_LINKS": str(wheels)}):
            try:
                dest, manifest, _ = self.install(["bandit"])
            except engines.EngineError as exc:
                # Hosts whose base interpreter others can change (GitHub's Ubuntu runners make
                # /opt/hostedtoolcache writable by everyone) cannot record a pip engine for strict mode.
                if integrity.protected(os.path.realpath(getattr(sys, "_base_executable", sys.executable))):
                    raise
                self.assertIn("virtual environment links to a file that can be changed by other users", str(exc))
                self.skipTest("the base interpreter of this host can be changed by other users")
            record = json.loads(manifest.read_text(encoding="utf-8"))["engines"]["bandit"]
            tree = record["trees"]["venvs/bandit"]
            self.assertTrue(any(path.endswith("crabfakebandit.py") for path in tree))
            self.assertTrue(any(path.endswith("pyvenv.cfg") for path in tree))
            for _ in range(2):
                code, report, stderr = self.scan(manifest, engines_value="bandit")
                self.assertEqual(self.imported(report, "bandit")["status"], "complete", stderr)
            self.assertEqual(marks(self.markers["bandit"]), ["--version", "-r"] * 2)
            module = next(dest.glob("venvs/bandit/**/site-packages/crabfakebandit.py"))
            for tamper in (lambda: (module.parent / f"evil-{CANARY}.pth").write_text("import os\n"),
                           lambda: flip(module)):
                tamper()
                code, report, stderr = self.scan(manifest, engines_value="bandit")
                self.assertEqual((code, self.imported(report, "bandit")["reason"]), (2, "integrity_failed"))
                self.assertIn("virtual environment", stderr)
                self.assertNotIn(CANARY, stderr)
                (module.parent / f"evil-{CANARY}.pth").unlink(missing_ok=True)
            self.assertEqual(marks(self.markers["bandit"]), ["--version", "-r"] * 2)
            self.assertEqual(marks(self.markers["decoy"]), [])


def build_wheel(folder, name, version, module, source):
    info = f"{name}-{version}.dist-info"
    files = {f"{module}.py": source.encode(),
             f"{info}/METADATA": f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n".encode(),
             f"{info}/WHEEL": b"Wheel-Version: 1.0\nGenerator: crab-test\nRoot-Is-Purelib: true\nTag: py3-none-any\n",
             f"{info}/entry_points.txt": f"[console_scripts]\n{name} = {module}:main\n".encode()}

    def digest(data):
        return base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()

    files[f"{info}/RECORD"] = ("".join(f"{path},sha256={digest(data)},{len(data)}\n" for path, data in files.items())
                               + f"{info}/RECORD,,\n").encode()
    wheel = folder / f"{name}-{version}-py3-none-any.whl"
    with zipfile.ZipFile(wheel, "w") as bundle:
        for path, data in files.items():
            bundle.writestr(path, data)
    return wheel


class WorkerTests(Installation):
    def test_worker_validates_and_forwards_the_manifest(self):
        _, manifest, _ = self.install(["gitleaks"])
        unit = worker_module.Worker(None, "unit", engine_manifest=str(manifest), stream=io.StringIO())
        command = unit.command(self.target, self.base / "out", {})
        self.assertEqual(command[command.index("--engine-manifest") + 1], str(manifest))
        invalid = self.base / "invalid.json"
        invalid.write_text("{", encoding="utf-8")
        args = SimpleArgs(server="http://127.0.0.1:9", token="crab_x", name="unit", once=True, poll_interval=1,
                          allow_git=False, scan_root=[], git_host=[], timeout=10, engine_manifest=invalid,
                          network_policy=[], engine_policy=[])
        with contextlib.redirect_stderr(io.StringIO()) as stderr:
            self.assertEqual(worker_module.run(args), 2)
        self.assertIn("engine manifest", stderr.getvalue())


class SimpleArgs:
    def __init__(self, **values):
        self.__dict__.update(values)


if __name__ == "__main__":
    unittest.main()
