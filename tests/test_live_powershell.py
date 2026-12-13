"""Run the pinned PSScriptAnalyzer through `scan` under the host's PowerShell execution policy.

Requires pwsh on PATH and the pinned module from `crab-risk-scan engines install`. The Windows unit job
installs only that module and sets CRAB_TEST_PSSA_ENGINE_DIR to the absolute `bin` folder; with that
variable set, missing prerequisites fail instead of skipping. A full CRAB_ENGINE_DIR installation also works.
"""
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from crab_risk_scan import engines
from test_pipeline import cli

STAGED = os.getenv("CRAB_TEST_PSSA_ENGINE_DIR")
ENGINE_DIR = STAGED or os.getenv("CRAB_ENGINE_DIR")
VERSION = engines.load_lock()["engines"]["psscriptanalyzer"]["version"]
WINDOWS = os.name == "nt"
PLAIN = "param([string] $Password)\n"
SECURE = "param([SecureString] $Password)\n"


def native_policy(env):
    """Effective execution policy reported by pwsh itself for the given environment."""
    run = subprocess.run(["pwsh", "-NoLogo", "-NoProfile", "-NonInteractive", "-Command",
                          "(Get-ExecutionPolicy).ToString()"], capture_output=True, text=True, env=env, timeout=120)
    return run.stdout.strip()


@unittest.skipUnless(ENGINE_DIR, "requires the pinned PSScriptAnalyzer from `engines install`")
class PowerShellPolicyLiveTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.bin = Path(ENGINE_DIR)
        cls.manifest = cls.bin.parent / "modules" / "PSScriptAnalyzer" / VERSION / "PSScriptAnalyzer.psd1"
        if not (cls.bin.is_absolute() and shutil.which("pwsh") and cls.manifest.is_file()):
            raise AssertionError("pwsh on PATH and the pinned module under an absolute engine directory are required")

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name).resolve()
        self.target = self.base / "checkout"
        self.target.mkdir()
        self.markers = self.base / "markers"
        self.markers.mkdir()

    def environment(self, **values):
        env = {k: v for k, v in os.environ.items() if k.upper() != "PSEXECUTIONPOLICYPREFERENCE"}
        env["CRAB_ENGINE_DIR"] = str(self.bin)
        if WINDOWS:
            # The operator's explicit Process-scope choice; outside Windows PowerShell ignores it.
            env["PSExecutionPolicyPreference"] = "RemoteSigned"
        env.update(values)
        return {k: v for k, v in env.items() if v is not None}

    def scan(self, status, **env):
        run = cli("scan", self.target, "--engines", "psscriptanalyzer", "--format", "json",
                  env=self.environment(**env))
        self.assertEqual(run.returncode, status, run.stderr + run.stdout[:3000])
        report = json.loads(run.stdout)
        entry, = report["imports"]
        self.assertEqual((entry["producer"], entry["origin"], entry["producer_version"]),
                         ("psscriptanalyzer", "engine", VERSION))
        return run, report, entry

    def hits(self, report):
        return {(f["rule"], f["path"]) for f in report["findings"] if f["producer"] == "psscriptanalyzer"}

    def standalone(self, *rules):
        """Exercise the documented exporter without CRAB's engine launcher."""
        output = self.base / "export.json"
        selection = [",".join(rules)] if rules else []
        run = subprocess.run(["pwsh", "-NoProfile", "-NonInteractive", "-File", str(engines.PSSA_SCRIPT),
                              str(self.target), str(output), *selection, "-ModuleManifest", str(self.manifest)],
                             env=self.environment(), cwd=self.base, capture_output=True, text=True, timeout=120)
        self.assertEqual(run.returncode, 0, run.stderr)
        raw = output.read_text(encoding="utf-8")
        self.assertNotIn("private_canary", raw + run.stdout + run.stderr)
        return [(row["RuleName"], self.target / row["ScriptPath"]) for row in json.loads(raw)]

    def test_clean_script_completes(self):
        (self.target / "hello.ps1").write_text("Write-Output 'hello'\n")
        _, report, entry = self.scan(0)
        self.assertEqual(entry["status"], "complete")
        self.assertEqual(report["errors"], [])

    def test_literal_target_and_script_names(self):
        # A wildcard search for checkout[12] would scan checkout1, outside the target.
        self.target = self.target.rename(self.base / "checkout[12]")
        sibling = self.base / "checkout1"
        sibling.mkdir()
        (sibling / "outside.ps1").write_text(PLAIN)
        script = self.target / "nested[1]" / "plain[2].ps1"
        script.parent.mkdir()
        script.write_text(PLAIN)
        _, report, entry = self.scan(1)
        self.assertEqual(entry["status"], "complete")
        self.assertEqual(self.hits(report), {("PSAvoidUsingPlainTextForPassword", "nested[1]/plain[2].ps1")})
        self.assertEqual(self.standalone(), [("PSAvoidUsingPlainTextForPassword", script)])

    def test_only_regular_powershell_inputs_outside_version_control_metadata(self):
        for name in (".git/config.ps1", ".hg/sub/ignored.ps1", ".svn/ignored.ps1", "other.txt"):
            path = self.target / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(PLAIN)
        if hasattr(os, "mkfifo"):
            os.mkfifo(self.target / "pipe.ps1")
        for name in ("script.PS1", "module.psm1", "data.psd1"):
            (self.target / name).write_text(PLAIN)
        self.assertCountEqual(self.standalone(), [("PSAvoidUsingPlainTextForPassword", self.target / name)
                                                  for name in ("script.PS1", "module.psm1", "data.psd1")])

    @unittest.skipIf(WINDOWS, "backslash is a directory separator on Windows")
    def test_unix_backslash_cannot_select_another_file(self):
        (self.target / r"sub\plain.ps1").write_text(SECURE)
        (self.target / "sub").mkdir()
        (self.target / "sub/plain.ps1").write_text(PLAIN)
        _, report, entry = self.scan(2)
        self.assertEqual((entry["status"], entry["reason"]), ("failed", "exit_status"))
        self.assertFalse(self.hits(report))

    def test_file_and_directory_links_and_loops_are_skipped(self):
        script = self.target / "scripts" / "real.ps1"
        script.parent.mkdir()
        script.write_text(PLAIN)
        outside = self.base / "outside"
        outside.mkdir()
        (outside / "other.ps1").write_text(PLAIN)
        try:
            (self.target / "linked.ps1").symlink_to(outside / "other.ps1")
            (self.target / "linked").symlink_to(outside, target_is_directory=True)
            (script.parent / "loop").symlink_to(script.parent, target_is_directory=True)
        except (OSError, NotImplementedError):
            self.skipTest("symbolic links are not available")
        _, report, entry = self.scan(1)
        self.assertEqual(entry["status"], "complete")
        self.assertEqual(self.hits(report), {("PSAvoidUsingPlainTextForPassword", "scripts/real.ps1")})
        self.assertEqual(len(report["findings"]), 1)
        self.assertEqual(self.standalone(), [("PSAvoidUsingPlainTextForPassword", script)])

    def test_in_script_suppression_does_not_hide_findings(self):
        rule = "PSAvoidUsingInvokeExpression"
        source = "param()\nInvoke-Expression $private_canary\n"
        (self.target / "plain.ps1").write_text(source)
        (self.target / "suppressed.ps1").write_text(
            f"[Diagnostics.CodeAnalysis.SuppressMessageAttribute('{rule}', '')]\n" + source)
        run, report, entry = self.scan(1)
        self.assertEqual(entry["status"], "complete")
        self.assertEqual(self.hits(report), {(rule, "plain.ps1"), (rule, "suppressed.ps1")})
        self.assertEqual((report["policy"]["actionable"], report["policy"]["suppressed"]), (2, 0))
        self.assertNotIn("private_canary", run.stdout + run.stderr)
        self.assertCountEqual(self.standalone(rule), [(rule, self.target / "plain.ps1"),
                                                      (rule, self.target / "suppressed.ps1")])

    def test_target_cannot_replace_the_trusted_analyzer(self):
        (self.target / "plain.ps1").write_text(PLAIN)
        (self.target / "secure.ps1").write_text(SECURE)
        (self.target / "PSScriptAnalyzerSettings.psd1").write_text("@{ ExcludeRules = @('*') }\n")

        def marker(name):
            return f"Set-Content -LiteralPath '{self.markers / name}' -Value ran\n"

        (self.target / engines.PSSA_SCRIPT.name).write_text(marker("exporter"))
        module = self.target / "Modules" / "PSScriptAnalyzer" / VERSION
        module.mkdir(parents=True)
        (module / "PSScriptAnalyzer.psd1").write_text(
            f"@{{ RootModule = 'PSScriptAnalyzer.psm1'; ModuleVersion = '{VERSION}'; FunctionsToExport = '*' }}\n")
        (module / "PSScriptAnalyzer.psm1").write_text(
            marker("module") + "function Invoke-ScriptAnalyzer { " + marker("analyzer") + " }\n")
        hostile = os.pathsep.join([str(self.target / "Modules"), str(self.target)])
        _, report, entry = self.scan(1, PSModulePath=hostile,
                                     PATH=os.pathsep.join([str(self.target), os.environ.get("PATH", "")]))
        self.assertEqual(entry["status"], "complete")
        self.assertEqual(self.hits(report), {("PSAvoidUsingPlainTextForPassword", "plain.ps1")})
        self.assertEqual(sorted(p.name for p in self.markers.iterdir()), [])

    @unittest.skipUnless(WINDOWS, "PowerShell enforces execution policies only on Windows")
    def test_policy_that_refuses_the_exporter_fails_coverage(self):
        (self.target / "plain.ps1").write_text(PLAIN)
        run, report, entry = self.scan(2, PSExecutionPolicyPreference="AllSigned")
        self.assertEqual((entry["status"], entry["reason"]), ("failed", "execution_policy"))
        self.assertIn({"input": 1, "producer": "psscriptanalyzer", "reason": "producer_failed"}, report["errors"])
        self.assertEqual(self.hits(report), set())
        self.assertNotIn(str(self.target), run.stdout + run.stderr)
        self.assertNotIn("SecurityError", run.stdout + run.stderr)

    @unittest.skipUnless(WINDOWS, "PowerShell enforces execution policies only on Windows")
    def test_current_user_policy_applies_like_native_pwsh(self):
        profile = self.base / "profile"
        documents = engines._documents_folder({**os.environ, "USERPROFILE": str(profile)})
        if documents is None or not documents.is_relative_to(profile):
            self.skipTest("the Documents folder of this account does not follow USERPROFILE")
        (documents / "PowerShell").mkdir(parents=True)
        (documents / "PowerShell" / "powershell.config.json").write_text(
            '{"Microsoft.PowerShell:ExecutionPolicy": "Restricted"}')
        (self.target / "plain.ps1").write_text(PLAIN)
        current_user = self.environment(USERPROFILE=str(profile), PSExecutionPolicyPreference=None)
        self.assertEqual(native_policy(current_user), "Restricted")
        _, _, entry = self.scan(2, USERPROFILE=str(profile), PSExecutionPolicyPreference=None)
        self.assertEqual((entry["status"], entry["reason"]), ("failed", "execution_policy"))
        # The Process scope still takes precedence over CurrentUser, as in a native session.
        _, report, entry = self.scan(1, USERPROFILE=str(profile))
        self.assertEqual(entry["status"], "complete")
        self.assertEqual(self.hits(report), {("PSAvoidUsingPlainTextForPassword", "plain.ps1")})

    @unittest.skipUnless(WINDOWS, "PowerShell enforces execution policies only on Windows")
    def test_ambient_policy_matches_native_pwsh(self):
        (self.target / "plain.ps1").write_text(PLAIN)
        ambient = self.environment(PSExecutionPolicyPreference=os.environ.get("PSExecutionPolicyPreference"))
        policy = native_policy(ambient)
        allowed = policy in ("RemoteSigned", "Unrestricted", "Bypass")
        _, _, entry = self.scan(1 if allowed else 2,
                                PSExecutionPolicyPreference=os.environ.get("PSExecutionPolicyPreference"))
        self.assertEqual((entry["status"], entry.get("reason")),
                         ("complete", None) if allowed else ("failed", "execution_policy"), policy)

    def run_exporter(self, script=None, manifest=None):
        """Run the engine in process with a replaced exporter or manifest path."""
        (self.target / "plain.ps1").write_text(PLAIN)
        env = {"CRAB_ENGINE_DIR": str(self.bin)}
        if WINDOWS:
            env["PSExecutionPolicyPreference"] = "RemoteSigned"
        with mock.patch.dict(os.environ, env), \
                mock.patch.object(engines, "PSSA_SCRIPT", script or engines.PSSA_SCRIPT), \
                engines.private_workspace(self.target) as work:
            executable, _ = engines.discover("psscriptanalyzer", target=self.target)
            ctx = engines.Context("psscriptanalyzer", executable, self.target, work, work.root / "report.json",
                                  engines.inventory(self.target), self.base / "cache", True, None, VERSION,
                                  manifest or self.manifest)
            return engines.run_engine(engines.REGISTRY["psscriptanalyzer"], ctx, 300), ctx.report.is_file()

    def test_unrelated_exporter_failure_is_not_reported_as_policy(self):
        self.assertEqual(self.run_exporter(manifest=self.base / "missing" / "PSScriptAnalyzer.psd1"),
                         (("failed", "exit_status"), False))

    def test_package_path_with_wildcard_characters(self):
        folder = self.base / "site [packages]"
        folder.mkdir()
        script = folder / engines.PSSA_SCRIPT.name
        shutil.copyfile(engines.PSSA_SCRIPT, script)
        self.assertEqual(self.run_exporter(script=script), (("complete", None), True))

    def test_missing_exporter_does_not_fall_back_to_a_target_script(self):
        (self.target / engines.PSSA_SCRIPT.name).write_text(
            f"Set-Content -LiteralPath '{self.markers / 'exporter'}' -Value ran\n")
        missing = self.base / "package" / engines.PSSA_SCRIPT.name
        self.assertEqual(self.run_exporter(script=missing), (("failed", "exit_status"), False))
        self.assertEqual(list(self.markers.iterdir()), [])
