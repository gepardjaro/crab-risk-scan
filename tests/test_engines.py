import argparse
import contextlib
import errno
import functools
import hashlib
import http.server
import io
import json
import os
import re
import shutil
import signal
import stat
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import unittest
import zipfile
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from crab_risk_scan import engines, pipeline, runner
from crab_risk_scan.pipeline import ScanOptions
from crab_risk_scan import rules
from test_output_safety import symlink


def context(engine, target, work, **overrides):
    files = engines.inventory(target)
    values = dict(engine=engine, executable=Path(sys.executable), target=target, work=work,
                  report=work.root / "report.json", files=files, cache_dir=work.root / "cache", offline=True,
                  image=None, version="1.0.0")
    values.update(overrides)
    return engines.Context(**values)


def alive(pid):
    """Whether `pid` runs; a zombie waiting to be reaped counts as gone."""
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    with contextlib.suppress(OSError, IndexError):
        stat_line = Path(f"/proc/{pid}/stat").read_text()
        return stat_line.rsplit(")", 1)[1].split()[0] != "Z"
    return True


def gone_within(pid, seconds=10):
    deadline = time.monotonic() + seconds
    while alive(pid):
        if time.monotonic() > deadline:
            return False
        time.sleep(0.05)
    return True


def kill_quietly(*pids):
    for pid in pids:
        with contextlib.suppress(OSError):
            os.kill(pid, signal.SIGKILL)


class Folder(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name).resolve()
        self.target = self.base / "repo"
        self.target.mkdir()

    def workspace(self):
        stack = engines.private_workspace(self.target)
        work = stack.__enter__()
        self.addCleanup(stack.__exit__, None, None, None)
        return work


class CommandTests(Folder):
    def test_checkov_install_python_boundary(self):
        for version in ((3, 11, 4), (3, 11, 5)):
            with self.subTest(version=version), mock.patch.object(sys, "version_info", version), \
                    mock.patch.object(engines, "pip_requirements", side_effect=RuntimeError("lock reached")):
                if version < (3, 11, 5):
                    with self.assertRaisesRegex(engines.EngineError, "Checkov requires Python 3.11.5"):
                        engines._install_pip("checkov", {}, self.base)
                else:
                    with self.assertRaisesRegex(RuntimeError, "lock reached"):
                        engines._install_pip("checkov", {}, self.base)
                with self.assertRaisesRegex(RuntimeError, "lock reached"):
                    engines._install_pip("bandit", {}, self.base)

    def build(self, name, **overrides):
        work = self.workspace()
        ctx = context(name, self.target, work, **overrides)
        return ctx, engines.REGISTRY[name].build(ctx)

    def assert_private(self, ctx, argv):
        # Reports and configuration files live in the private workspace, never in the target.
        for value in argv:
            if value.startswith(str(ctx.work.root)):
                self.assertFalse(Path(value).resolve().is_relative_to(self.target))

    def test_opengrep(self):
        (self.target / "app.ts").write_text("x")
        ctx, (command,) = self.build("opengrep")
        argv = command.argv
        self.assertEqual(argv[1], "scan")
        self.assertEqual(argv[argv.index("--config") + 1], engines.RULE_PACK.name)
        self.assertEqual((ctx.work.cwd / engines.RULE_PACK.name).read_bytes(), engines.RULE_PACK.read_bytes())
        self.assertEqual(argv[argv.index("--output") + 1], str(ctx.report))
        for flag in ("--json", "--no-git-ignore", "--disable-nosem", "--x-ignore-semgrepignore-files"):
            self.assertIn(flag, argv)
        self.assertEqual(argv[-1], str(self.target))
        self.assert_private(ctx, argv)

    def test_bandit_ignores_target_configuration(self):
        (self.target / ".bandit").write_text("[bandit]\nskips = B323\n")
        ctx, (command,) = self.build("bandit")
        argv = command.argv
        ini = Path(argv[argv.index("--ini") + 1])
        self.assertTrue(ini.is_relative_to(ctx.work.cwd))
        self.assertEqual(ini.read_text(), "[bandit]\n")
        self.assertIn("--ignore-nosec", argv)
        self.assertEqual(argv[argv.index("-r") + 1], str(self.target))

    def test_gitleaks(self):
        ctx, (command,) = self.build("gitleaks")
        argv = command.argv
        config = Path(argv[argv.index("--config") + 1])
        self.assertIn("useDefault = true", config.read_text())
        for flag in ("--redact", "--ignore-gitleaks-allow"):
            self.assertIn(flag, argv)
        self.assertEqual(argv[argv.index("--exit-code") + 1], "99")
        self.assertEqual(argv[argv.index("--gitleaks-ignore-path") + 1], str(ctx.work.cwd))
        self.assertEqual(argv[argv.index("--report-path") + 1], str(ctx.report))

    def test_checkov_frameworks_and_offline(self):
        (self.target / "main.tf").write_text("x")
        (self.target / "Dockerfile").write_text("FROM scratch")
        ctx, (command,) = self.build("checkov")
        argv = command.argv
        frameworks = argv[argv.index("--framework") + 1:argv.index("--output")]
        self.assertEqual(frameworks, ["terraform", "dockerfile"])
        for flag in ("--skip-download", "--soft-fail", "--compact", "--quiet"):
            self.assertIn(flag, argv)
        # A separate "--directory" token would make Checkov load the target's .checkov.yaml.
        self.assertIn(f"--directory={self.target}", argv)
        self.assertNotIn("--directory", argv)
        self.assertTrue(Path(argv[argv.index("--config-file") + 1]).is_relative_to(ctx.work.cwd))
        self.assertEqual(command.stdout, ctx.report)

    def test_checkov_helm_framework_only_online(self):
        # Regression (security review F18): `helm template --dependency-update` downloads chart
        # dependencies and writes them into the target, so offline scans must not select helm.
        (self.target / "Chart.yaml").write_text("apiVersion: v2\nname: demo\nversion: 1.0.0\n")
        (self.target / "main.tf").write_text("x")
        files = engines.inventory(self.target)
        self.assertNotIn("helm", engines.checkov_frameworks(files))
        self.assertIn("helm", engines.checkov_frameworks(files, online=True))
        _, (command,) = self.build("checkov")
        self.assertNotIn("helm", command.argv)
        self.assertIn("kubernetes", command.argv)

    def test_shellcheck_norc_and_batches(self):
        for index in range(engines.SHELLCHECK_BATCH + 3):
            (self.target / f"s{index:03}.sh").write_text("echo $HOME\n")
        (self.target / "notes.txt").write_text("x")
        ctx, commands = self.build("shellcheck")
        self.assertEqual(len(commands), 2)
        for command in commands:
            self.assertIn("--norc", command.argv)
            self.assertNotIn("-x", command.argv)
            self.assertTrue(command.stdout.is_relative_to(ctx.work.output))
        files = [a for c in commands for a in c.argv[c.argv.index("--") + 1:]]
        self.assertEqual(len(files), engines.SHELLCHECK_BATCH + 3)
        self.assertTrue(all(Path(f).is_relative_to(self.target) and f.endswith(".sh") for f in files))

    def test_shellcheck_selects_shebang_only_scripts(self):
        # Issue #163: extensionless scripts with only a shell shebang reach ShellCheck.
        selected = {
            "hooks/pre-commit": b"#!/usr/bin/env bash\necho $HOME\n",
            "run": b"#!/bin/sh -e\n", "sp": b"#! /bin/sh\n", "d": b"#!/bin/dash\n", "k": b"#!/usr/bin/ksh\n",
            "envs": b"#!/usr/bin/env -S bash -e\n", "envsp": b"#!/usr/bin/env -Sbash\n",
            "envu": b"#!/usr/bin/env -u X bash\n", "envv": b"#!/usr/bin/env A=1 bash\n",
            "nonascii": "#!/bin/bash # \u00e9\n".encode(), "crlf": b"#!/bin/sh\r\necho\r\n",
            ".hook": b"#!/bin/sh\n", "a.sh": b"echo\n", "b.bats": b"x\n",
            # Dotted names without a shell suffix are probed too.
            "hooks/pre-commit.legacy": b"#!/bin/bash\n", "deploy.prod": b"#!/bin/sh\n", "install-1.2": b"#!/bin/sh\n",
        }
        rejected = {
            "py": b"#!/usr/bin/env python3\n", "z": b"#!/bin/zsh\n", "bb": b"#!/bin/busybox sh\n",
            "plain": b"echo $HOME\n", "empty": b"", "late": b"\n#!/bin/sh\n", "bom": b"\xef\xbb\xbf#!/bin/sh\n",
            "lead": b" #!/bin/sh\n", "long": b"#!/bin/sh" + b" " * engines.SHEBANG_LIMIT + b"\n",
            "notes.txt": b"#!/bin/sh\n", "bare": b"#!\n", "envonly": b"#!/usr/bin/env\n",
            "tool.py": b"#!/bin/sh\n", "data.json": b"#!/bin/sh\n", "legacy.zsh": b"#!/bin/bash\n",
            "config.prod": b"key=value\n",
        }
        for name, data in {**selected, **rejected}.items():
            (self.target / name).parent.mkdir(parents=True, exist_ok=True)
            (self.target / name).write_bytes(data)
        ctx, (command,) = self.build("shellcheck")
        argv = command.argv[command.argv.index("--") + 1:]
        expected = [p for p in engines.inventory(self.target).paths if p in selected]
        self.assertEqual(sorted(expected), sorted(selected))
        self.assertEqual(argv, [str(self.target / p) for p in expected])

    def test_psscriptanalyzer(self):
        # Regression (#95): the run must not override the host execution policy on any platform.
        manifest = self.base / "trusted" / "PSScriptAnalyzer.psd1"
        ctx, (command,) = self.build("psscriptanalyzer", module_manifest=manifest)
        self.assertEqual(command.argv, [str(ctx.executable), "-NoLogo", "-NoProfile", "-NonInteractive", "-Command",
                                        engines.PSSA_COMMAND])
        self.assertNotIn("executionpolicy", " ".join(command.argv).lower())
        self.assertNotIn("bypass", " ".join(command.argv).lower())
        self.assertTrue(engines.PSSA_SCRIPT.is_file())
        with mock.patch.dict(os.environ):
            os.environ.pop("PSExecutionPolicyPreference", None)
            env = engines.REGISTRY["psscriptanalyzer"].env(ctx)
        self.assertEqual(env, {"CRAB_PSSA_SCRIPT": str(engines.PSSA_SCRIPT), "CRAB_PSSA_SOURCE": str(self.target),
                               "CRAB_PSSA_REPORT": str(ctx.report), "CRAB_PSSA_RULES": ",".join(engines.PSSA_RULES),
                               "CRAB_PSSA_MANIFEST": str(manifest)})
        self.assertIn("PSAvoidUsingPlainTextForPassword", env["CRAB_PSSA_RULES"].split(","))
        self.assert_private(ctx, [env["CRAB_PSSA_REPORT"]])
        # Target paths reach pwsh only as variable values, never as command text.
        for name in ("CRAB_PSSA_SCRIPT", "CRAB_PSSA_SOURCE", "CRAB_PSSA_REPORT", "CRAB_PSSA_RULES",
                     "CRAB_PSSA_MANIFEST"):
            self.assertIn(f"$env:{name}", engines.PSSA_COMMAND)

    def test_pssa_forwards_the_process_execution_policy_unchanged(self):
        ctx, _ = self.build("psscriptanalyzer", module_manifest=self.base / "PSScriptAnalyzer.psd1")
        for value in ("AllSigned", "Undefined", "not-a-policy"):
            with self.subTest(value=value), mock.patch.dict(os.environ, {"PSExecutionPolicyPreference": value}):
                # pwsh parses the value itself: an invalid or Undefined value means Restricted there too.
                self.assertEqual(engines.REGISTRY["psscriptanalyzer"].env(ctx)["PSExecutionPolicyPreference"],
                                 value)
                self.assertNotIn("PSEXECUTIONPOLICYPREFERENCE",
                                 {k.upper() for k in engines.isolated_env(self.workspace())})

    def test_pssa_probe_and_scan_use_only_the_installed_manifest(self):
        version = engines.load_lock()["engines"]["psscriptanalyzer"]["version"]
        relative = Path("PSScriptAnalyzer") / version / "PSScriptAnalyzer.psd1"
        trusted = self.base / "tools" / "modules" / relative
        shadow = self.target / relative
        for path in (trusted, shadow):
            path.parent.mkdir(parents=True)
            path.write_text("@{}")
        # Target-provided exporter and analyzer settings must not be selected either.
        (self.target / engines.PSSA_SCRIPT.name).write_text("exit 0\n")
        (self.target / "PSScriptAnalyzerSettings.psd1").write_text("@{ ExcludeRules = @('*') }\n")
        with mock.patch.dict(os.environ, {"CRAB_ENGINE_DIR": str(self.base / "tools/bin"),
                                          "PSModulePath": str(self.target), "PSMODULEPATH": str(self.target)}):
            manifest = engines.pssa_manifest(self.target)
            self.assertEqual(manifest, trusted)
            with mock.patch.object(engines, "probe", return_value=version) as probe:
                self.assertEqual(engines.tool_version("psscriptanalyzer", "pwsh", target=self.target,
                                                      module_manifest=manifest), version)
                self.assertEqual(probe.call_args.kwargs["env"], {"CRAB_PSSA_MANIFEST": str(trusted)})
            ctx, (command,) = self.build("psscriptanalyzer", module_manifest=manifest)
            env = engines.REGISTRY["psscriptanalyzer"].env(ctx)
            self.assertEqual(env["CRAB_PSSA_MANIFEST"], str(trusted))
            self.assertEqual(env["CRAB_PSSA_SCRIPT"], str(engines.PSSA_SCRIPT))
            self.assertFalse(engines.PSSA_SCRIPT.is_relative_to(self.target))
            inside = [value for value in [*command.argv, *env.values()] if Path(value).is_absolute()
                      and Path(value).resolve().is_relative_to(self.target)]
            self.assertEqual(inside, [str(self.target)])
            self.assertNotIn("PSMODULEPATH", {k.upper() for k in engines.isolated_env(self.workspace())})
            trusted.unlink()
            try:
                trusted.symlink_to(shadow)
            except OSError as exc:
                self.skipTest(f"symlinks unavailable: {exc}")
            self.assertNotEqual(engines.pssa_manifest(self.target), shadow.resolve())

    def test_trivy_offline_flags(self):
        ctx, (command,) = self.build("trivy")
        argv = command.argv
        self.assertEqual(argv[1], "filesystem")
        self.assertEqual(argv[argv.index("--cache-dir") + 1], str(ctx.cache_dir / "trivy"))
        for flag in ("--skip-db-update", "--skip-java-db-update", "--offline-scan", "--skip-version-check"):
            self.assertIn(flag, argv)
        self.assertIn("--include-dev-deps", argv)
        self.assertEqual(argv[argv.index("--pkg-types") + 1], "library")
        self.assertEqual(argv[argv.index("--scanners") + 1], "vuln")
        self.assertTrue(Path(argv[argv.index("--config") + 1]).is_relative_to(ctx.work.cwd))
        self.assertTrue(Path(argv[argv.index("--ignorefile") + 1]).is_relative_to(ctx.work.cwd))
        online = self.build("trivy", offline=False)[1][0].argv
        self.assertIn("--include-dev-deps", online)
        self.assertNotIn("--skip-db-update", online)
        self.assertNotIn("--offline-scan", online)

    def test_trivy_image_uses_local_sources_offline(self):
        ctx, (command,) = self.build("trivy-image", image="registry.example/app:1")
        argv = command.argv
        self.assertEqual(argv[1], "image")
        self.assertNotIn("--include-dev-deps", argv)
        self.assertEqual(argv[-2:], ["--", "registry.example/app:1"])
        self.assertEqual(argv[argv.index("--image-src") + 1], "docker,containerd,podman")
        self.assertEqual(argv[argv.index("--pkg-types") + 1], "os,library")

    def test_osv_offline_and_config(self):
        ctx, (command,) = self.build("osv-scanner")
        argv = command.argv
        self.assertEqual(argv[1:3], ["scan", "source"])
        self.assertIn("--offline-vulnerabilities", argv)
        self.assertIn("--no-resolve", argv)
        online = self.build("osv-scanner", offline=False)[1][0].argv
        for flag in ("--all-packages", "--no-ignore"):
            with self.subTest(flag=flag):
                self.assertIn(flag, argv)
                self.assertIn(flag, online)
        self.assertTrue(Path(argv[argv.index("--config") + 1]).is_relative_to(ctx.work.cwd))
        env = engines.REGISTRY["osv-scanner"].env(ctx)
        self.assertEqual(env["OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY"], str(ctx.cache_dir / "osv"))


class ClassificationTests(unittest.TestCase):
    def test_exit_statuses(self):
        cases = {
            "opengrep": {0: "complete", 1: "failed", 2: "failed"},
            "bandit": {0: "complete", 1: "complete", 2: "failed"},
            "gitleaks": {0: "complete", 99: "complete", 1: "failed"},
            "checkov": {0: "complete", 1: "failed", 2: "failed"},
            "shellcheck": {0: "complete", 1: "complete", 2: "partial", 3: "failed", 4: "failed"},
            "psscriptanalyzer": {0: "complete", 1: "failed"},
            "trivy": {0: "complete", 1: "failed"},
            "trivy-image": {0: "complete", 1: "failed"},
            "osv-scanner": {0: "complete", 1: "complete", 127: "failed", 128: "skipped", 129: "failed"},
        }
        for name, expected in cases.items():
            for code, status in expected.items():
                with self.subTest(engine=name, code=code):
                    self.assertEqual(engines.REGISTRY[name].classify(code), status)

    def test_selection(self):
        self.assertEqual(engines.parse_selection("auto"), "auto")
        self.assertEqual(engines.parse_selection("bandit, gitleaks,bandit"), "bandit,gitleaks")
        self.assertEqual(engines.selected("gitleaks,bandit"), ["bandit", "gitleaks"])
        self.assertEqual(engines.selected("none"), [])
        with self.assertRaises(ValueError):
            engines.parse_selection("semgrep")
        with self.assertRaises(ValueError):
            engines.parse_selection("trivy-image")
        self.assertEqual(engines.parse_selection("trivy-image", image="app:1"), "trivy-image")

    def test_selection_aliases_and_keywords(self):
        self.assertEqual(engines.parse_selection("osv"), "osv-scanner")
        self.assertEqual(engines.parse_selection("trivy,osv,osv-scanner"), "trivy,osv-scanner")
        self.assertEqual(engines.parse_selection("osv,trivy"), "osv-scanner,trivy")
        self.assertEqual(engines.selected(engines.parse_selection("osv")), ["osv-scanner"])
        with self.assertRaises(ValueError) as raised:
            engines.parse_selection("semgrep")
        for name in (*engines.ENGINES, "osv is accepted for osv-scanner"):
            self.assertIn(name, str(raised.exception))
        for value in ("auto,trivy", "none,bandit", "bandit,all"):
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, "cannot be combined"):
                engines.parse_selection(value)
        self.assertEqual(engines.normalize_names("trivy-image"), "trivy-image")
        with self.assertRaisesRegex(ValueError, "requires --image"):
            engines.parse_selection("trivy-image")


class DiscoveryTests(Folder):
    def test_native_and_checkov_discover_each_dockerfile_name(self):
        for name, expected in (("Dockerfile", True), ("Dockerfile.prod", True), ("build.Dockerfile", True),
                               ("DockerfileBackup", False), ("Dockerfile.dockerignore", False)):
            with self.subTest(name=name):
                path = self.target / name
                path.touch()
                self.assertEqual(rules.is_dockerfile(path), expected)
                self.assertEqual("dockerfile" in engines.checkov_frameworks(engines.inventory(self.target)), expected)
                path.unlink()

    def test_native_final_user_evidence(self):
        unknown, inherited = ["dockerfile_user_unknown"], ["dockerfile_user_inherited"]
        for commands, outcome in (("USER root", "root"), ("USER 0:1000", "root"), ("USER 00", "root"),
                                  ("USER root\nUSER 1000:0", "clean"), ("RUN true", "inherited"),
                                  ("USER root\nFROM base:2", "inherited"),
                                  ("USER app\nFROM base:2 AS final", "inherited"),
                                  ("USER root\nFROM base:2\nUSER app", "clean"), ("ONBUILD USER root", "inherited"),
                                  ("RUN echo \\\n USER root", "inherited"), ("RUN\\\n true", "inherited"),
                                  ("USER root\nUSER ${RUNTIME_USER}", "unknown"),
                                  ("USER ${RUNTIME_USER}\nUSER app", "clean"),
                                  ("USER", "unknown"), ("USER app # note", "unknown"), ("USER \\\n app", "unknown"),
                                  # BuildKit joins the lines first: each of these can be USER root.
                                  ("USER\\\n root", "unknown"), ("US\\\nER root", "unknown"),
                                  ("\\\nUSER root", "unknown"), ("USER 1000\nUS\\\nER root", "unknown"),
                                  # ... unless a later USER or FROM settles it.
                                  ("US\\\nER root\nUSER 1000", "clean"), ("FR\\\nOM base:2\nUSER app", "clean"),
                                  ("US\\\nER root\nFROM base:2", "inherited"),
                                  ("FROM", "unknown"), ("FROM \\\n base:2", "unknown"), ("FROM\nUSER app", "clean"),
                                  ("FROM base:2 \\\n AS final", "inherited"),
                                  ("RUN <<EOF\nUSER root\nEOF", "unknown")):
            with self.subTest(commands=commands):
                hits, reasons = rules.inspect_dockerfile("FROM base:1\n" + commands)
                self.assertEqual([(h.rule, h.line) for h in hits], [("CRAB-CTR-001", 2)] if outcome == "root" else [])
                self.assertEqual(reasons, {"unknown": unknown, "inherited": inherited}.get(outcome, []))

        def root(line):
            return [("CRAB-CTR-001", line)], []

        for source, expected in (
                ("", ([], unknown)), ("# escape=`\n# only comments\n", ([], unknown)), ("USER root\n", ([], unknown)),
                ("# escape=`\nFROM base:1\nUS`\nER root\n", ([], unknown)),
                ("# syntax=docker/dockerfile:1\n# escape=`\nFROM base:1\nRUN echo `\n USER root\n", ([], inherited)),
                # BuildKit trims Unicode spaces around the `#` of a directive, but not every Python whitespace.
                ("#\u00a0escape =\t`\nFROM base:1\nENV MARK=\\\nUSER root\n", root(4)),
                ("\x1c# escape=`\nFROM base:1\nRUN echo `\nUSER root\n", root(4)),
                ("# escape=`\u00a0\nFROM base:1\nENV MARK=\\\nUSER root\n", root(4)),
                ("# escape=`\x1c\nFROM base:1\nENV MARK=\\\nUSER root\n", ([], inherited)),
                ("# note=x" + " " * 2048 + "y\n# escape=`\nFROM base:1\nENV MARK=`\nUSER root\n", root(5)),
                ("FROM base:1\r\nUSER root\r\nFROM base:2\r\n", ([], inherited)),
                # An escaped escape character does not continue the line.
                ("FROM base:1\nENV DIR=C:\\\\\nUSER root\n", root(3)),
                ("# escape=`\nFROM base:1\nENV MARK=``\nUSER root\n", root(4)),
                # Parser directives count only before any other line, even an empty line or a comment.
                ("# note\n# escape=`\nFROM base:1\nENV MARK=`\nUSER root\n", root(5)),
                ("\n# escape=`\nFROM base:1\nRUN echo `\nUSER root\n", root(5)),
                ("ARG A\n# escape=`\nFROM base:1\nRUN echo `\nUSER root\n", root(5)),
                ("FROM base:1\n# escape=`\nRUN echo `\nUSER root\n", root(4))):
            with self.subTest(source=source):
                hits, reasons = rules.inspect_dockerfile(source)
                self.assertEqual(([(h.rule, h.line) for h in hits], reasons), expected)

    def test_truncated_inventory_fails_the_scan_and_gate(self):
        from crab_risk_scan.pipeline import execute
        from crab_risk_scan.policy import exit_status, reevaluate
        (self.target / "a.sh").write_text('#!/bin/sh\necho "$HOME"\n')
        with mock.patch.object(engines, "FILE_LIMIT", 1):
            self.assertFalse(engines.inventory(self.target).truncated)
            (self.target / "b.sh").write_text("echo ok")
            result = execute(ScanOptions(self.target, engines="shellcheck"))
        self.assertEqual(result.exit_code, 2)
        self.assertEqual(result.report["imports"][0]["reason"], "inventory_truncated")
        self.assertEqual(exit_status(reevaluate(result.report)), 2)

    def test_checkov_without_report_preserves_framework_failure_and_offline_skip(self):
        from crab_risk_scan.pipeline import execute
        (self.target / "Chart.yaml").write_text("apiVersion: v2\n")
        (self.target / "other.yaml").write_text("{}\n")
        for limit, reason in ((1, "inventory_truncated"), (2, "not_installed")):
            with self.subTest(reason=reason), mock.patch.object(engines, "FILE_LIMIT", limit), \
                    mock.patch.object(engines, "discover", return_value=(None, "not_installed")):
                result = execute(ScanOptions(self.target, engines="checkov"))
                self.assertEqual(result.exit_code, 2)
                self.assertEqual(result.report["imports"][0]["frameworks"], [
                    {"framework": "cloudformation", "status": "failed", "reason": reason},
                    {"framework": "kubernetes", "status": "failed", "reason": reason},
                    {"framework": "helm", "status": "skipped", "reason": "offline"}])

    def fake(self, folder):
        folder.mkdir(parents=True, exist_ok=True)
        path = folder / engines.executable_name("gitleaks")
        path.write_bytes(b"#!/bin/sh\nexit 0\n")
        path.chmod(0o755)
        return path

    def test_rejects_executables_inside_target(self):
        inside = self.fake(self.target / "bin")
        outside = self.fake(self.base / "trusted")
        self.assertEqual(engines.discover("gitleaks", inside, self.target), (None, "invalid_engine_path"))
        self.assertEqual(engines.discover("gitleaks", outside, self.target), (outside, None))
        with mock.patch.dict(os.environ, {"CRAB_ENGINE_DIR": str(inside.parent), "PATH": str(inside.parent)}):
            self.assertEqual(engines.discover("gitleaks", None, self.target), (None, "not_installed"))
        with mock.patch.dict(os.environ, {"CRAB_ENGINE_DIR": str(inside.parent),
                                          "PATH": os.pathsep.join([str(inside.parent), str(outside.parent)])}):
            self.assertEqual(engines.discover("gitleaks", None, self.target), (outside, None))

    def test_order_and_relative_entries(self):
        first = self.fake(self.base / "engines")
        second = self.fake(self.base / "path")
        with mock.patch.dict(os.environ, {"CRAB_ENGINE_DIR": str(first.parent), "PATH": str(second.parent)}):
            self.assertEqual(engines.discover("gitleaks", None, self.target)[0], first)
        with mock.patch.dict(os.environ, {"CRAB_ENGINE_DIR": "relative", "PATH": "relative"}):
            self.assertEqual(engines.discover("gitleaks", None, self.target), (None, "not_installed"))
        self.assertEqual(engines.discover("gitleaks", Path("relative/gitleaks"), self.target),
                         (None, "invalid_engine_path"))

    def test_missing_engines_are_recorded(self):
        (self.target / "app.py").write_text("x = 1\n")
        empty = self.base / "empty"
        empty.mkdir()
        with mock.patch.dict(os.environ, {"CRAB_ENGINE_DIR": str(empty), "PATH": str(empty)}):
            with tempfile.TemporaryDirectory() as work:
                auto = engines.run_engines(ScanOptions(self.target, engines="auto"), Path(work))
                named = engines.run_engines(ScanOptions(self.target, engines="bandit"), Path(work))
        statuses = {producer: (meta["status"], meta.get("reason"), path) for producer, path, meta in auto}
        self.assertEqual(statuses["bandit"], ("skipped", "not_installed", None))
        self.assertEqual(statuses["gitleaks"], ("skipped", "not_installed", None))
        self.assertEqual(statuses["shellcheck"], ("skipped", "not_applicable", None))
        self.assertEqual(statuses["trivy-image"], ("skipped", "not_applicable", None))
        self.assertEqual([p for p, _, _ in auto], ["opengrep", "bandit", "gitleaks", "checkov", "shellcheck",
                                                   "psscriptanalyzer", "trivy", "trivy-image", "osv"])
        self.assertTrue(all(meta["origin"] == "engine" for _, _, meta in auto))
        self.assertEqual(named, [("bandit", None, {"origin": "engine", "version": None, "rule_pack": "bandit-default",
                                                   "status": "failed", "reason": "not_installed"})])


SHEBANG_CANARY = "CRAB-SHEBANG-CANARY-4d1e"


class ShebangSelectionTests(Folder):
    def write(self, name, data=b"#!/usr/bin/env bash\necho $HOME\n"):
        path = self.target / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return path

    def missing_engines(self):
        empty = self.base / "empty"
        empty.mkdir(exist_ok=True)
        return mock.patch.dict(os.environ, {"CRAB_ENGINE_DIR": str(empty), "PATH": str(empty)})

    def test_applicable_with_only_extensionless_scripts(self):
        self.write("hooks/pre-commit")
        options = ScanOptions(self.target, engines="shellcheck")
        self.assertTrue(engines.REGISTRY["shellcheck"].applicable(engines.inventory(self.target), options))
        with self.missing_engines(), tempfile.TemporaryDirectory() as work:
            named = engines.run_engines(options, Path(work))
            auto = engines.run_engines(ScanOptions(self.target, engines="auto"), Path(work))
        self.assertEqual([(m["status"], m["reason"]) for _, _, m in named], [("failed", "not_installed")])
        statuses = {producer: (meta["status"], meta.get("reason")) for producer, _, meta in auto}
        self.assertEqual(statuses["shellcheck"], ("skipped", "not_installed"))

    def test_probe_is_lazy_and_cached(self):
        self.write("hooks/pre-commit")
        self.write("plain", b"echo\n")
        with mock.patch.object(engines, "_shell_shebang", wraps=engines._shell_shebang) as probe:
            files = engines.inventory(self.target)
            probe.assert_not_called()
            self.assertEqual(files.paths, ["plain", "hooks/pre-commit"])
            self.assertEqual(files.suffixes, {""})
            self.assertEqual(files.names, {"plain", "pre-commit"})
            for _ in range(3):
                self.assertEqual(engines._shellcheck_files(files), ["hooks/pre-commit"])
        self.assertEqual(probe.call_count, 2)
        # Other engines never trigger the probe.
        with mock.patch.object(engines, "_shell_shebang") as probe, self.missing_engines(), \
                tempfile.TemporaryDirectory() as work:
            engines.run_engines(ScanOptions(self.target, engines="bandit"), Path(work))
        probe.assert_not_called()

    def test_probe_rejects_special_and_swapped_files(self):
        path = self.write("hook")
        files = engines.inventory(self.target)
        real_lstat, real_open, real_fstat = os.lstat, os.open, os.fstat

        def device(target, *args, **kwargs):
            result = real_lstat(target, *args, **kwargs)
            if os.fspath(target) == str(path):
                return os.stat_result((stat.S_IFCHR | 0o600, *tuple(result)[1:]))
            return result

        opened = []

        def tracking_open(target, *args, **kwargs):
            if os.fspath(target) == str(path):
                opened.append(target)
            return real_open(target, *args, **kwargs)

        with mock.patch.object(os, "lstat", side_effect=device), mock.patch.object(os, "open", side_effect=tracking_open):
            self.assertFalse(engines._shell_shebang(path))
        self.assertEqual(opened, [])

        def loop(target, *args, **kwargs):
            if os.fspath(target) == str(path):
                raise OSError(errno.ELOOP, "loop")
            return real_open(target, *args, **kwargs)

        with mock.patch.object(os, "open", side_effect=loop):
            self.assertFalse(engines._shell_shebang(path))

        def other_inode(fd):
            values = list(real_fstat(fd))
            values[stat.ST_INO] += 1
            return os.stat_result(values)

        with mock.patch.object(os, "fstat", side_effect=other_inode):
            self.assertFalse(engines._shell_shebang(path))
        self.assertTrue(engines._shell_shebang(path))
        self.assertEqual(engines._shellcheck_files(files), ["hook"])

    @unittest.skipUnless(hasattr(os, "symlink"), "requires symlinks")
    def test_symlinked_scripts_are_not_selected(self):
        outside = self.base / "outside"
        outside.write_bytes(b"#!/bin/sh\n")
        symlink(outside, self.target / "link")
        self.assertFalse(engines._shell_shebang(self.target / "link"))
        self.assertEqual(engines._shellcheck_files(engines.inventory(self.target)), [])

    @unittest.skipUnless(hasattr(os, "mkfifo"), "requires named pipes")
    def test_fifo_does_not_block(self):
        os.mkfifo(self.target / "pipe")
        result = []
        thread = threading.Thread(target=lambda: result.append(engines._shellcheck_files(engines.inventory(self.target))),
                                  daemon=True)
        thread.start()
        thread.join(timeout=5)
        self.assertFalse(thread.is_alive(), "shebang probe blocked on a FIFO")
        self.assertEqual(result, [[]])

    def test_shebang_text_not_in_report(self):
        self.write("hooks/pre-commit", f"#!/bin/sh # {SHEBANG_CANARY}\necho $HOME\n".encode())
        with self.missing_engines():
            result = pipeline.execute(ScanOptions(self.target, engines="shellcheck", cache_dir=self.base / "cache"))
        entry, = result.report["imports"]
        self.assertEqual((entry["producer"], entry["status"], entry["reason"]), ("shellcheck", "failed", "not_installed"))
        self.assertEqual(result.exit_code, 2)
        summary = "\n".join(runner.summary_lines(result.report, exit_code=result.exit_code))
        for text in (json.dumps(result.report), summary):
            self.assertNotIn(SHEBANG_CANARY, text)


class IsolationTests(Folder):
    def test_restricted_environment_and_private_directories(self):
        work = self.workspace()
        out = work.output / "probe.json"
        script = ("import json, os, sys; json.dump({'env': dict(os.environ), 'cwd': os.getcwd(), "
                  "'stdin': sys.stdin.read() if sys.stdin else ''}, sys.stdout)")
        with mock.patch.dict(os.environ, {"CRAB_SYNTHETIC_SECRET": "SYNTHETIC_CANARY", "TRIVY_CONFIG": "x",
                                          "PATH": os.pathsep.join([str(self.target), os.environ["PATH"]])}):
            outcome = engines.run_isolated([sys.executable, "-c", script], work, timeout=60, target=self.target,
                                           stdout=out, env={"EXTRA": "1"})
        self.assertEqual(outcome.returncode, 0)
        data = json.loads(out.read_text())
        self.assertNotIn("CRAB_SYNTHETIC_SECRET", data["env"])
        self.assertNotIn("TRIVY_CONFIG", data["env"])
        self.assertEqual(data["env"]["EXTRA"], "1")
        self.assertEqual(Path(data["env"]["HOME"]), work.home)
        self.assertEqual(Path(data["cwd"]).resolve(), work.cwd.resolve())
        self.assertEqual(data["stdin"], "")
        path = next(v for k, v in data["env"].items() if k.upper() == "PATH")
        self.assertNotIn(str(self.target), path.split(os.pathsep))

    def test_timeout(self):
        work = self.workspace()
        pid_file = self.base / "engine.pid"
        engine = "import os, sys, time; open(sys.argv[1], 'w').write(str(os.getpid())); time.sleep(30)"
        outcome = engines.run_isolated([sys.executable, "-c", engine, str(pid_file)], work, timeout=2)
        self.assertTrue(outcome.timed_out)
        self.assertIsNone(outcome.returncode)
        if os.name != "nt":  # the guard has killed and reaped the engine before run_isolated returns
            self.assertFalse(alive(int(pid_file.read_text())))

    @unittest.skipIf(os.name == "nt", "POSIX engine guard")
    def test_exit_status_passes_through_the_guard(self):
        work = self.workspace()
        for script, code in (("pass", 0), ("raise SystemExit(3)", 3),
                             ("import os, signal; os.kill(os.getpid(), signal.SIGKILL)", -signal.SIGKILL),
                             ("import os, signal; os.kill(os.getpid(), signal.SIGXCPU)", -signal.SIGXCPU)):
            with self.subTest(code=code):
                outcome = engines.run_isolated([sys.executable, "-c", script], work, timeout=60)
                self.assertEqual((outcome.returncode, outcome.timed_out), (code, False))

    @unittest.skipIf(os.name == "nt", "POSIX engine guard")
    def test_launch_failure_raises_oserror(self):
        work = self.workspace()
        with self.assertRaises(FileNotFoundError):
            engines.run_isolated([str(self.base / "missing")], work, timeout=60)
        plain = self.base / "plain"
        plain.write_text("#!/bin/sh\n")
        plain.chmod(0o644)
        with self.assertRaises(PermissionError):
            engines.run_isolated([str(plain)], work, timeout=60)
        with self.assertRaises(OSError) as caught:  # a guard that reports nothing is not an engine exit status
            with mock.patch.object(engines, "GUARD", self.base / "absent_guard.py"):
                engines.run_isolated(["/bin/true"], work, timeout=60)
        self.assertNotIsInstance(caught.exception, FileNotFoundError)

    @unittest.skipIf(os.name == "nt" or not Path("/usr/bin/env").is_file(), "POSIX engine guard")
    def test_guard_keeps_the_engine_environment(self):
        work = self.workspace()
        out = work.output / "env.txt"

        def engine_env(**kwargs):
            engines.run_isolated(["/usr/bin/env"], work, timeout=60, stdout=out, **kwargs)
            return dict(line.split("=", 1) for line in out.read_text().splitlines() if "=" in line)
        # No locale at all: the guard's own Python coerces LC_CTYPE, which must not reach the engine.
        # A loader variable lets CRAB's interpreter start; the engine must not see it either.
        with mock.patch.dict(os.environ, {"LD_LIBRARY_PATH": str(self.base / "lib")}):
            for name in ("LANG", "LC_ALL", "LC_CTYPE"):
                os.environ.pop(name, None)
            self.assertEqual(engine_env(), engines.isolated_env(work))
            self.assertEqual(engine_env(env={"LC_CTYPE": "C", "EXTRA": "1"}),
                             engines.isolated_env(work, extra={"LC_CTYPE": "C", "EXTRA": "1"}))
            # The guard itself sees CRAB's environment: record it, then hand over to the real guard.
            seen = self.base / "guard-env.txt"
            stand_in = self.base / "recording_guard.py"
            stand_in.write_text(f"import os, sys\nopen({str(seen)!r}, 'w').write(os.environ['LD_LIBRARY_PATH'])\n"
                                f"os.execv(sys.executable, [sys.executable, '-I', '-S', {str(engines.GUARD)!r},"
                                " *sys.argv[1:]])\n")
            with mock.patch.object(engines, "GUARD", stand_in):
                self.assertEqual(engine_env(), engines.isolated_env(work))
            self.assertEqual(seen.read_text(), str(self.base / "lib"))

    @unittest.skipIf(os.name == "nt", "POSIX engine guard")
    def test_closed_standard_descriptors_do_not_break_the_guard(self):
        result = self.base / "result.txt"
        driver = ("import os, sys\n"
                  "for fd in (0, 1, 2):\n"
                  "    os.close(fd)\n"
                  "from crab_risk_scan import engines\n"
                  "with engines.private_workspace() as work:\n"
                  "    outcome = engines.run_isolated(['/bin/sh', '-c', 'exit 3'], work, timeout=60)\n"
                  "open(sys.argv[1], 'w').write(str(outcome.returncode))\n")
        subprocess.run([sys.executable, "-c", driver, str(result)], cwd=self.base, timeout=60, check=True,
                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.assertEqual(result.read_text(), "3")

    @unittest.skipIf(os.name == "nt", "POSIX engine guard")
    def test_a_guard_that_does_not_stop_is_killed(self):
        work = self.workspace()
        pid_file = self.base / "guard.pid"
        stand_in = self.base / "stuck_guard.py"
        stand_in.write_text(f"import os, time\nopen({str(pid_file)!r}, 'w').write(str(os.getpid()))\n"
                            "time.sleep(60)\n")
        with mock.patch.object(engines, "GUARD", stand_in), mock.patch.object(engines, "GUARD_STOP_WAIT", 1):
            outcome = engines.run_isolated(["/bin/true"], work, timeout=2)
        self.assertTrue(outcome.timed_out)
        self.assertFalse(alive(int(pid_file.read_text())))

    @unittest.skipIf(os.name == "nt", "POSIX engine guard")
    def test_a_killed_guard_reports_its_signal(self):
        work = self.workspace()
        stand_in = self.base / "killed_guard.py"
        stand_in.write_text("import os, signal\nos.kill(os.getpid(), signal.SIGKILL)\n")
        with mock.patch.object(engines, "GUARD", stand_in):
            outcome = engines.run_isolated(["/bin/true"], work, timeout=60)
        self.assertEqual((outcome.returncode, outcome.timed_out), (-signal.SIGKILL, False))

    @unittest.skipUnless(os.name != "nt" and hasattr(os, "waitid"), "POSIX engine guard with os.waitid")
    def test_processes_left_in_the_engine_group_are_killed(self):
        work = self.workspace()
        pid_file = self.base / "left.pid"
        outcome = engines.run_isolated(["/bin/sh", "-c", f"sleep 60 & echo $! > '{pid_file}'; exit 0"], work,
                                       timeout=60)
        self.assertEqual(outcome.returncode, 0)
        pid = int(pid_file.read_text())
        self.addCleanup(kill_quietly, pid)
        self.assertTrue(gone_within(pid))

    @unittest.skipIf(os.name == "nt", "POSIX signals")
    def test_killing_the_scan_kills_the_engine_and_its_children(self):
        pids = self.base / "engine.pids"
        engine = ("import os, sys, time\n"
                  "child = os.fork()\n"
                  "if child == 0:\n"
                  "    time.sleep(60); os._exit(0)\n"
                  "open(sys.argv[1] + '.tmp', 'w').write(f'{os.getpid()} {child}')\n"
                  "os.replace(sys.argv[1] + '.tmp', sys.argv[1])\n"
                  "time.sleep(60)\n")
        self.run_driver(
            "with engines.private_workspace() as work:\n"
            f"    engines.run_isolated([sys.executable, '-c', {engine!r}, sys.argv[1] + '/engine.pids'], work,\n"
            "                         timeout=120)\n", pids, signum=signal.SIGKILL)
        engine_pid, child = map(int, pids.read_text().split())
        self.addCleanup(kill_quietly, engine_pid, child)
        self.assertTrue(gone_within(engine_pid), "the engine survived the scan")
        self.assertTrue(gone_within(child), "the engine's child survived the scan")

    def run_driver(self, body, ready, signum=signal.SIGTERM):
        """Run `body` in a child with TMPDIR inside the test folder; send `signum` once `ready` exists."""
        temp = self.base / "tmp"
        temp.mkdir()
        driver = "import sys, tempfile, time\nfrom crab_risk_scan import engines\n" + body
        process = subprocess.Popen([sys.executable, "-c", driver, str(self.base)], cwd=self.base,
                                   env=dict(os.environ, TMPDIR=str(temp)))
        try:
            deadline = time.monotonic() + 30
            while not (ready.is_file() and ready.read_text()):
                self.assertLess(time.monotonic(), deadline, "the driver did not get ready")
                self.assertIsNone(process.poll())
                time.sleep(0.05)
            process.send_signal(signum)
            expected = -signal.SIGKILL if signum == signal.SIGKILL else 128 + signum
            self.assertEqual(process.wait(timeout=30), expected)
        finally:
            if process.poll() is None:
                process.kill()
                process.wait()
        return temp

    def assert_gone(self, pid_file):
        with self.assertRaises(ProcessLookupError):
            os.kill(int(pid_file.read_text()), 0)

    @unittest.skipIf(os.name == "nt", "POSIX signals")
    def test_sigterm_stops_the_engine_and_removes_its_workspace(self):
        engine = "import os, sys, time; open(sys.argv[1], 'w').write(str(os.getpid())); time.sleep(60)"
        temp = self.run_driver(
            "with engines.stop_on_signals(), engines.temporary_directory('crab-run-') as run:\n"
            "    with engines.private_workspace(parent=run) as work:\n"
            "        (work.output / 'report.json').write_text('{}')\n"
            f"        engines.run_isolated([sys.executable, '-c', {engine!r}, sys.argv[1] + '/engine.pid'], work,\n"
            "                             timeout=120)\n", self.base / "engine.pid")
        self.assert_gone(self.base / "engine.pid")
        self.assertEqual(list(temp.iterdir()), [])

    @unittest.skipIf(os.name == "nt", "POSIX signals")
    def test_sigterm_while_an_engine_starts_still_stops_it(self):
        # Slow down the child between fork and exec, where Popen() has not returned yet.
        temp = self.run_driver(
            "limits = engines._limits\n"
            "def slow(*args):\n"
            "    apply = limits(*args)\n"
            "    def run():\n"
            "        apply()\n"
            "        import os\n"
            "        open(sys.argv[1] + '/engine.pid', 'w').write(str(os.getpid()))\n"
            "        time.sleep(2)\n"
            "    return run\n"
            "engines._limits = slow\n"
            "with engines.stop_on_signals(), engines.private_workspace() as work:\n"
            "    engines.run_isolated([sys.executable, '-c', 'import time; time.sleep(60)'], work, timeout=120)\n",
            self.base / "engine.pid")
        time.sleep(2.5)  # past the slowed exec
        self.assert_gone(self.base / "engine.pid")
        self.assertEqual(list(temp.iterdir()), [])

    @unittest.skipIf(os.name == "nt", "POSIX signals")
    def test_sigterm_during_cleanup_does_not_cut_it_short(self):
        temp = self.run_driver(
            "cleanup = tempfile.TemporaryDirectory.cleanup\n"
            "def slow(folder):\n"
            "    open(sys.argv[1] + '/removing', 'w').write('1')\n"
            "    time.sleep(1)\n"
            "    cleanup(folder)\n"
            "tempfile.TemporaryDirectory.cleanup = slow\n"
            "with engines.stop_on_signals():\n"
            "    with engines.temporary_directory('crab-run-') as run:\n"  # the outermost tree: nothing retries
            "        open(run + '/report.json', 'w').write('{}')\n"
            "    time.sleep(60)\n", self.base / "removing")
        self.assertEqual(list(temp.iterdir()), [])

    def test_stop_handler_ignores_further_signals_until_the_command_ends(self):
        before = {each: signal.getsignal(each) for each in engines.STOP_SIGNALS}
        with engines.stop_on_signals():
            handler = signal.getsignal(signal.SIGTERM)
            with self.assertRaises(SystemExit) as caught:
                handler(signal.SIGTERM, None)
            self.assertEqual(caught.exception.code, 128 + signal.SIGTERM)
            for each in engines.STOP_SIGNALS:
                self.assertIs(signal.getsignal(each), signal.SIG_IGN)
        self.assertEqual({each: signal.getsignal(each) for each in engines.STOP_SIGNALS}, before)
        with engines.stop_on_signals(), self.assertRaises(KeyboardInterrupt):
            signal.getsignal(signal.SIGINT)(signal.SIGINT, None)
        self.assertEqual({each: signal.getsignal(each) for each in engines.STOP_SIGNALS}, before)

    def test_workspace_outside_target(self):
        with self.assertRaises(engines.EngineError):
            with engines.private_workspace(self.target, parent=self.target):
                pass

    def test_scan_and_ci_refuse_engine_workspace_inside_target(self):
        from crab_risk_scan.__main__ import main

        (self.target / "a.py").write_text("x = 1\n")
        temp = self.target / "private_canary"
        temp.mkdir()
        for command, message in (("scan", "crab-risk-scan scan: error: EngineError\n"),
                                 ("ci", "error: scan failed: EngineError\n")):
            # The version probe must refuse its workspace before launching the executable.
            with (self.subTest(command=command), mock.patch.object(tempfile, "tempdir", str(temp)),
                  mock.patch.object(engines, "run_isolated") as run,
                  contextlib.redirect_stdout(io.StringIO()) as stdout,
                  contextlib.redirect_stderr(io.StringIO()) as stderr):
                out = self.base / command
                single = out.with_suffix(".json")
                status = main([command, str(self.target), "--engines", "gitleaks",
                               "--engine-path", f"gitleaks={sys.executable}", "--cache-dir", str(self.base / "cache"),
                               "--output", str(single), "--output-dir", str(out)])
                run.assert_not_called()
                self.assertEqual((status, stdout.getvalue(), stderr.getvalue()), (2, "", message))
                self.assertEqual(list(temp.iterdir()), [])
                self.assertFalse(single.exists())
                if command == "scan":
                    self.assertFalse(out.exists())
                else:
                    self.assertEqual(list(out.iterdir()), [out / "crab-run.json"])
                    record = (out / "crab-run.json").read_text(encoding="utf-8")
                    self.assertNotIn("private_canary", record)
                    failed = json.loads(record)
                    self.assertEqual((failed["exit_code"], failed["scan_error"], failed["outputs"]),
                                     (2, "EngineError", []))


class QuietHandler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *args):
        pass


class Server:
    def __init__(self, folder):
        handler = functools.partial(QuietHandler, directory=str(folder))
        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        self.url = f"http://127.0.0.1:{self.httpd.server_address[1]}"

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()


class InstallTests(Folder):
    def setUp(self):
        super().setUp()
        self.files = self.base / "served"
        self.files.mkdir()
        self.server = Server(self.files)
        self.addCleanup(self.server.close)
        self.dest = self.base / "engines"
        self.platform = engines.current_platform()

    def publish(self, name, data):
        (self.files / name).write_bytes(data)
        return f"{self.server.url}/{name}", hashlib.sha256(data).hexdigest()

    def zip_bytes(self, members):
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as bundle:
            for name, data in members.items():
                bundle.writestr(name, data)
        return buffer.getvalue()

    def tar_bytes(self, members, *, link=None):
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w:gz") as bundle:
            for name, data in members.items():
                info = tarfile.TarInfo(name)
                info.size = len(data)
                bundle.addfile(info, io.BytesIO(data))
            if link:
                info = tarfile.TarInfo(link)
                info.type = tarfile.SYMTYPE
                info.linkname = "/etc/passwd"
                bundle.addfile(info)
        return buffer.getvalue()

    def lock(self, tool, asset, **extra):
        return {"version": 1, "engines": {tool: dict({"version": "9.9.9", "install": "download",
                                                       "assets": {self.platform: asset}}, **extra)}}

    def install(self, lock, tool):
        return engines.install(self.dest, [tool], self.platform, lock=lock, log=lambda line: None)

    def test_verified_binary_and_archives(self):
        url, digest = self.publish("raw", b"binary")
        (result,) = self.install(self.lock("osv-scanner", {"url": url, "sha256": digest, "format": "binary"}),
                                 "osv-scanner")
        self.assertEqual(result[1], "installed", result)
        self.assertEqual((self.dest / "bin" / engines.executable_name("osv-scanner")).read_bytes(), b"binary")
        url, digest = self.publish("pkg.zip", self.zip_bytes({"dir/gitleaks.exe": b"zip", "lib.dll": b"dll",
                                                              "README": b"x"}))
        asset = {"url": url, "sha256": digest, "format": "zip", "member": "dir/gitleaks.exe", "files": ["lib.dll"]}
        self.assertEqual(self.install(self.lock("gitleaks", asset), "gitleaks")[0][1], "installed")
        self.assertEqual((self.dest / "bin" / engines.executable_name("gitleaks")).read_bytes(), b"zip")
        self.assertTrue((self.dest / "bin" / "lib.dll").is_file())
        self.assertFalse((self.dest / "bin" / "README").exists())
        url, digest = self.publish("pkg.tar.gz", self.tar_bytes({"syft": b"tar", "LICENSE": b"x"}))
        asset = {"url": url, "sha256": digest, "format": "tar.gz", "member": "syft"}
        self.assertEqual(self.install(self.lock("syft", asset), "syft")[0][1], "installed")
        self.assertEqual((self.dest / "bin" / engines.executable_name("syft")).read_bytes(), b"tar")

    def test_checksum_mismatch_installs_nothing(self):
        url, digest = self.publish("raw", b"tampered")
        asset = {"url": url, "sha256": hashlib.sha256(b"original").hexdigest(), "format": "binary"}
        (result,) = self.install(self.lock("trivy", asset), "trivy")
        self.assertEqual(result[1], "failed")
        self.assertIn("SHA-256 mismatch", result[2])
        self.assertFalse((self.dest / "bin" / engines.executable_name("trivy")).exists())
        self.assertEqual(sorted(p.name for p in (self.dest / "bin").iterdir()), [])

    def test_archive_traversal_rejected(self):
        cases = {
            "zip-parent": ("zip", self.zip_bytes({"../evil": b"x", "gitleaks": b"ok"})),
            "zip-absolute": ("zip", self.zip_bytes({"/abs/evil": b"x", "gitleaks": b"ok"})),
            "zip-drive": ("zip", self.zip_bytes({"C:/evil": b"x", "gitleaks": b"ok"})),
            "tar-parent": ("tar.gz", self.tar_bytes({"gitleaks": b"ok", "a/../../evil": b"x"})),
            "tar-link": ("tar.gz", self.tar_bytes({"gitleaks": b"ok"}, link="gitleaks-link")),
        }
        for name, (fmt, data) in cases.items():
            with self.subTest(case=name):
                url, digest = self.publish(name, data)
                asset = {"url": url, "sha256": digest, "format": fmt, "member": "gitleaks"}
                (result,) = self.install(self.lock("gitleaks", asset), "gitleaks")
                self.assertEqual(result[1], "failed", result)
                self.assertFalse((self.base / "evil").exists())
                self.assertFalse((self.dest / "evil").exists())
                self.assertFalse((self.dest / "bin" / engines.executable_name("gitleaks")).exists())

    def test_module_install(self):
        url, digest = self.publish("mod.nupkg", self.zip_bytes({"Mod.psd1": b"@{}", "sub/Mod.dll": b"x"}))
        lock = {"version": 1, "engines": {"psscriptanalyzer": {
            "version": "1.0.0", "install": "module", "module": "Mod", "requires": "pwsh",
            "assets": {"any": {"url": url, "sha256": digest, "format": "zip"}}}}}
        (result,) = self.install(lock, "psscriptanalyzer")
        self.assertEqual(result[1], "installed", result)
        self.assertTrue((self.dest / "modules/Mod/1.0.0/sub/Mod.dll").is_file())

    def test_missing_platform_asset(self):
        lock = {"version": 1, "engines": {"trivy": {"version": "1", "install": "download", "assets": {}}}}
        self.assertEqual(self.install(lock, "trivy")[0][1], "failed")

    def link(self, path, to):
        try:
            path.symlink_to(to, target_is_directory=True)
        except OSError:
            self.skipTest("symbolic links are not available")

    def module_lock(self, members):
        url, digest = self.publish("mod.nupkg", self.zip_bytes(members))
        return {"version": 1, "engines": {"psscriptanalyzer": {
            "version": "1.0.0", "install": "module", "module": "Mod", "requires": "pwsh",
            "assets": {"any": {"url": url, "sha256": digest, "format": "zip"}}}}}

    def test_linked_installation_folders_are_refused(self):
        # Only DEST was resolved; bin, venvs and modules below it were followed, so a reinstall could
        # write into or remove a directory outside DEST.
        url, digest = self.publish("raw", b"binary")
        lock = self.lock("osv-scanner", {"url": url, "sha256": digest, "format": "binary"})
        for folder in ("bin", "venvs", "modules"):
            with self.subTest(folder=folder):
                outside = self.base / f"outside-{folder}"
                (outside / "osv-scanner").mkdir(parents=True)
                (outside / "osv-scanner" / "keep").write_text("synthetic")
                self.dest.mkdir(exist_ok=True)
                self.link(self.dest / folder, outside)
                with self.assertRaisesRegex(engines.EngineError, f"{folder} in the installation folder is a link"):
                    self.install(lock, "osv-scanner")
                self.assertEqual((outside / "osv-scanner" / "keep").read_text(), "synthetic")
                self.assertEqual(sorted(path.name for path in outside.iterdir()), ["osv-scanner"])
                (self.dest / folder).unlink()

    def test_module_reinstall_keeps_a_linked_module_folder_target(self):
        lock = self.module_lock({"Mod.psd1": b"@{}"})
        outside = self.base / "outside"
        (outside / "1.0.0").mkdir(parents=True)
        (outside / "1.0.0" / "keep").write_text("synthetic")
        (self.dest / "modules").mkdir(parents=True)
        self.link(self.dest / "modules" / "Mod", outside)
        (result,) = self.install(lock, "psscriptanalyzer")
        self.assertEqual(result[1], "failed", result)
        self.assertIn("modules/Mod in the installation folder is a link", result[2])
        self.assertEqual((outside / "1.0.0" / "keep").read_text(), "synthetic")
        self.assertEqual([path.name for path in self.dest.iterdir() if path.name.startswith(".crab")], [])

    def test_module_reinstall_replaces_the_previous_version(self):
        self.assertEqual(self.install(self.module_lock({"Mod.psd1": b"old", "old.dll": b"x"}),
                                      "psscriptanalyzer")[0][1], "installed")
        self.assertEqual(self.install(self.module_lock({"Mod.psd1": b"new"}), "psscriptanalyzer")[0][1], "installed")
        folder = self.dest / "modules/Mod/1.0.0"
        self.assertEqual(sorted(path.name for path in folder.iterdir()), ["Mod.psd1"])
        self.assertEqual((folder / "Mod.psd1").read_bytes(), b"new")
        self.assertEqual(sorted(path.name for path in self.dest.iterdir()), ["bin", "modules"])

    def test_module_reinstall_stays_beside_the_replaced_folder(self):
        # A rename into DEST's top level failed with EXDEV when modules/ was a separate mount.
        self.assertEqual(self.install(self.module_lock({"Mod.psd1": b"old"}), "psscriptanalyzer")[0][1], "installed")
        real = shutil.rmtree

        def keep_old(path, *args, **kwargs):
            if not os.path.basename(path).startswith(".crab-old-"):
                real(path, *args, **kwargs)

        with mock.patch.object(engines.shutil, "rmtree", side_effect=keep_old):
            self.assertEqual(self.install(self.module_lock({"Mod.psd1": b"new"}), "psscriptanalyzer")[0][1],
                             "installed")
        (old,) = [path for path in (self.dest / "modules/Mod").iterdir() if path.name.startswith(".crab-old-")]
        self.assertEqual((old / "old" / "Mod.psd1").read_bytes(), b"old")
        self.assertEqual(sorted(path.name for path in self.dest.iterdir()), ["bin", "modules"])

    def test_failed_module_extraction_leaves_no_staging_folder(self):
        self.assertEqual(self.install(self.module_lock({"../evil": b"x"}), "psscriptanalyzer")[0][1], "failed")
        self.assertEqual(list((self.dest / "modules/Mod").iterdir()), [])
        self.assertFalse((self.base / "evil").exists())


class LockFileTests(unittest.TestCase):
    def test_pinned_versions_and_digests(self):
        lock = engines.load_lock()["engines"]
        self.assertEqual(set(lock), set(engines.TOOLS))
        pinned = {"opengrep": "2.0.0", "bandit": "1.9.4", "checkov": "3.2.495+crab.1", "gitleaks": "8.28.0",
                  "syft": "1.32.0", "psscriptanalyzer": "1.24.0"}
        for tool, version in pinned.items():
            self.assertEqual(lock[tool]["version"], version)
        for tool, entry in lock.items():
            with self.subTest(tool=tool):
                if entry["install"] == "pip":
                    self.assertEqual(entry["package"], f"{tool}=={entry['version']}")
                    self.assert_hash_locked(engines.pip_requirements(entry), entry["package"])
                    continue
                expected = {"any"} if entry["install"] == "module" else set(engines.PLATFORMS)
                self.assertEqual(set(entry["assets"]), expected)
                for asset in entry["assets"].values():
                    self.assertRegex(asset["sha256"], r"^[0-9a-f]{64}$")
                    self.assertTrue(asset["url"].startswith("https://github.com/"))
                    self.assertIn(entry["version"], asset["url"])
                    if asset["format"] != "binary":
                        self.assertIn(asset["format"], ("zip", "tar.gz", "tar.xz"))
                        if entry["install"] == "download":
                            self.assertTrue(asset["member"])

    def assert_hash_locked(self, path, package):
        pins = []
        for block in re.split(r"\n(?=\S)", path.read_text(encoding="utf-8")):
            if block.startswith("#") or not block.strip():
                continue
            requirement = block.split("\\", 1)[0].strip()
            self.assertRegex(requirement, r"^[A-Za-z0-9._-]+==[^\s;]+( ; .+)?$")
            self.assertRegex(block, r"--hash=sha256:[0-9a-f]{64}")
            pins.append(requirement.split(" ;", 1)[0])
        self.assertIn(package, pins)

    def test_rule_pack_languages(self):
        suffixes = engines.rule_pack_suffixes()
        self.assertTrue({".py", ".js", ".ts", ".rs"} <= suffixes)


class CacheTests(unittest.TestCase):
    def test_default_cache_dir(self):
        with mock.patch.dict(os.environ, {"CRAB_CACHE_DIR": os.path.abspath("cache-test")}):
            self.assertEqual(engines.default_cache_dir(), Path(os.path.abspath("cache-test")))
        with mock.patch.dict(os.environ):
            os.environ.pop("CRAB_CACHE_DIR", None)
            self.assertEqual(engines.default_cache_dir().name, "crab-risk-scan")


class CacheLinkTests(Folder):
    """A cache spelled inside the checkout but linked outside it passed checks that compared resolved paths."""

    def setUp(self):
        super().setUp()
        self.outside = self.base / "outside-cache"
        self.outside.mkdir()
        self.link = self.target / "cache"
        try:
            self.link.symlink_to(self.outside, target_is_directory=True)
        except OSError:
            self.skipTest("symbolic links are not available")

    def test_checked_cache_dir_walks_the_spelled_path(self):
        with self.assertRaisesRegex(engines.EngineError, "unsafe engine cache"):
            engines.checked_cache_dir(self.link, self.target)
        with self.assertRaises(engines.EngineError):
            engines.checked_cache_dir(self.link / "deeper", self.target)
        self.assertEqual(engines.checked_cache_dir(self.outside, self.target), self.outside)
        # Missing folders are not created; a link outside the scanned directory is the operator's.
        self.assertEqual(engines.checked_cache_dir(self.base / "new" / "cache", self.target), self.base / "new/cache")
        self.assertFalse((self.base / "new").exists())
        alias = self.base / "alias"
        alias.symlink_to(self.outside, target_is_directory=True)
        self.assertEqual(engines.checked_cache_dir(alias, self.target), self.outside)
        with mock.patch.dict(os.environ, {"CRAB_CACHE_DIR": str(self.link)}), self.assertRaises(engines.EngineError):
            engines.checked_cache_dir(None, self.target)

    def test_ci_workspace_links_are_refused(self):
        workspace, scanned = self.target, self.target / "service"
        scanned.mkdir()
        # Outside the scanned subdirectory, but inside the checkout that CI cloned.
        self.assertEqual(engines.checked_cache_dir(self.link, scanned), self.outside)
        with self.assertRaises(engines.EngineError):
            engines.checked_cache_dir(self.link, scanned, untrusted=(workspace,))
        with self.assertRaisesRegex(ValueError, "--cache-dir"):
            pipeline.options_from_args(self.parse(scanned, "--cache-dir", self.link), workspace=workspace)
        options = pipeline.options_from_args(self.parse(scanned, "--cache-dir", self.outside), workspace=workspace)
        self.assertEqual(options.ci_workspace, workspace)

    def parse(self, *argv):
        parser = argparse.ArgumentParser()
        pipeline.add_scan_arguments(parser)
        return parser.parse_args([str(a) for a in argv])

    def test_scan_option_refuses_a_linked_cache(self):
        with self.assertRaisesRegex(ValueError, "--cache-dir: unsafe engine cache"):
            pipeline.options_from_args(self.parse(self.target, "--cache-dir", self.link))

    def test_engines_fail_with_a_linked_default_cache(self):
        (self.target / "run.sh").write_text("#!/bin/sh\necho hi\n")
        work_root = self.base / "work"
        work_root.mkdir()
        options = ScanOptions(self.target, engines="shellcheck")
        with mock.patch.dict(os.environ, {"CRAB_CACHE_DIR": str(self.link)}), \
                mock.patch.object(engines, "discover", return_value=(Path(sys.executable), None)), \
                mock.patch.object(engines, "tool_version", return_value="0.11.0"), \
                mock.patch.object(engines, "run_engine") as run, \
                contextlib.redirect_stderr(io.StringIO()) as stderr:
            (producer, report, meta), = engines.run_engines(options, work_root)
        run.assert_not_called()
        self.assertEqual((producer, report, meta["status"], meta["reason"]),
                         ("shellcheck", None, "failed", "cache_inside_target"))
        self.assertIn("unsafe engine cache", stderr.getvalue())

    def test_database_update_refuses_a_linked_cache(self):
        with self.assertRaisesRegex(engines.EngineError, "unsafe engine cache"):
            engines.update_databases(self.link, self.target, opener=mock.Mock(side_effect=AssertionError),
                                     log=lambda line: None)
        self.assertEqual(list(self.outside.iterdir()), [])


class SbomPathTests(unittest.TestCase):
    def test_absolute_target_paths_become_source_relative(self):
        from crab_risk_scan.sbom import relativize
        for target, separator in ((Path("/home/runner/work/repo"), "/"),
                                  (Path("C:/Users/runner/AppData/Local/Temp/repo"), "\\")):
            native = str(target)
            document = {"metadata": {"component": {"name": "repo"}}, "components": [
                {"type": "file", "name": native + separator + "package-lock.json"},
                {"type": "file", "name": target.as_posix() + "/web/package.json"},
                {"type": "library", "name": "left-pad", "properties": [{"name": "syft:location:0:path",
                                                                       "value": "/package-lock.json"}]},
                {"type": "file", "name": native}]}
            cleaned = relativize(document, target)
            self.assertEqual([c["name"] for c in cleaned["components"]],
                             ["/package-lock.json", "/web/package.json", "left-pad", "/"])
            self.assertNotIn(target.as_posix(), json.dumps(cleaned))
            self.assertNotIn(json.dumps(native)[1:-1], json.dumps(cleaned))


class ImageSbomTests(Folder):
    def test_image_labels_stay_out_of_the_image_sbom(self):
        from crab_risk_scan import sbom
        archive = SimpleNamespace(archive=self.base / "image-1.tar", digest="sha256:" + "a" * 64)
        commands = []

        def fake_syft(command, work, **_):
            commands.append(command)
            properties = [{"name": "syft:image:labels:maintainer", "value": "SYNTHETIC_CANARY"},
                          {"name": "syft:image:id", "value": archive.digest}]
            for item in command:
                fmt, _, path = item.partition("=")
                if fmt == "cyclonedx-json":
                    Path(path).write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [],
                                                      "metadata": {"properties": properties}}), encoding="utf-8")
            return engines.Outcome(0)

        with mock.patch.object(engines, "discover", return_value=(self.base / "syft", None)), \
                mock.patch.object(engines, "run_isolated", side_effect=fake_syft):
            documents = sbom.generate(self.target, archive=archive)
        [command] = commands
        self.assertEqual(command[2], "docker-archive:" + str(archive.archive))
        self.assertNotIn("SYNTHETIC_CANARY", json.dumps(documents))
        self.assertEqual(documents["cyclonedx-json"]["metadata"]["properties"],
                         [{"name": "syft:image:id", "value": archive.digest}])


class PipInstallTests(Folder):
    def test_pip_engines_install_hash_locked_wheels_in_isolated_mode(self):
        # Regression (security review F14, F19): pip engines installed unhashed packages, and
        # `python -m venv`/`-m pip` ran with the caller's working directory on sys.path.
        dest = self.base / "engines"
        dest.mkdir()
        entry = engines.load_lock()["engines"]["bandit"]
        calls = []
        with mock.patch("crab_risk_scan.engines.subprocess.run",
                        side_effect=lambda argv, **kw: calls.append((argv, kw))), \
                mock.patch("crab_risk_scan.engines._write_file"), \
                mock.patch("crab_risk_scan.engines._windows_launcher", return_value=b""):
            engines._install_pip("bandit", entry, dest)
        (venv_argv, venv_kw), (pip_argv, pip_kw) = calls
        self.assertEqual(venv_argv[1:4], ["-I", "-m", "venv"])
        self.assertEqual(pip_argv[1:4], ["-I", "-m", "pip"])
        self.assertEqual((venv_kw["cwd"], pip_kw["cwd"]), (dest, dest))
        for flag in ("--require-hashes", "--no-deps", "--only-binary"):
            self.assertIn(flag, pip_argv)
        self.assertEqual(Path(pip_argv[pip_argv.index("-r") + 1]), engines.pip_requirements(entry))
        self.assertNotIn(entry["package"], pip_argv)


    def test_pip_reinstall_removes_only_the_installation_venv(self):
        dest = self.base / "engines"
        entry = engines.load_lock()["engines"]["bandit"]
        outside = self.base / "outside"
        (outside / "bandit").mkdir(parents=True)
        (outside / "bandit" / "keep").write_text("synthetic")
        dest.mkdir()
        try:
            (dest / "venvs").symlink_to(outside, target_is_directory=True)
        except OSError:
            self.skipTest("symbolic links are not available")
        with mock.patch("crab_risk_scan.engines.subprocess.run") as run, \
                self.assertRaisesRegex(engines.EngineError, "venvs in the installation folder is a link"):
            engines._install_pip("bandit", entry, dest)
        run.assert_not_called()
        self.assertEqual((outside / "bandit" / "keep").read_text(), "synthetic")
        (dest / "venvs").unlink()
        (dest / "venvs" / "bandit" / "stale").mkdir(parents=True)
        with mock.patch("crab_risk_scan.engines.subprocess.run"), \
                mock.patch("crab_risk_scan.engines._write_file"), \
                mock.patch("crab_risk_scan.engines._windows_launcher", return_value=b""):
            engines._install_pip("bandit", entry, dest)
        self.assertEqual(list((dest / "venvs" / "bandit").iterdir()), [])
        self.assertEqual(sorted(path.name for path in dest.iterdir()), ["bin", "venvs"])
        self.assertEqual(sorted(path.name for path in (dest / "venvs").iterdir()), ["bandit"])


class DeadlineTests(Folder):
    def test_engine_timeout_bounds_all_commands_together(self):
        # Regression (security review F21): each command got the full timeout, so ShellCheck's
        # batches could run for (batches x timeout) seconds.
        work = self.workspace()
        nap = engines.Command([sys.executable, "-c", "import time; time.sleep(0.7)"])
        engine = engines.Engine("napper", "napper", "napper", "none", lambda ctx: [nap, nap, nap],
                                lambda code: "complete", lambda files, options: True)
        ctx = context("napper", self.target, work)
        started = time.monotonic()
        self.assertEqual(engines.run_engine(engine, ctx, 1), ("failed", "timeout"))
        self.assertLess(time.monotonic() - started, 2.5)


CANARY = "CRAB-PSSA-CANARY-7f3c"
DOCUMENTS_FOLDER = engines._documents_folder


class PowerShellPolicyBlockTests(Folder):
    """A host execution policy that refuses the packaged exporter fails the input with a fixed reason (#95)."""

    def test_policy_exit_maps_to_execution_policy(self):
        work = self.workspace()
        ctx = context("psscriptanalyzer", self.target, work, module_manifest=self.base / "PSScriptAnalyzer.psd1")
        engine = engines.REGISTRY["psscriptanalyzer"]
        for code, expected in ((engines.PSSA_POLICY_EXIT, ("failed", "execution_policy")),
                               (1, ("failed", "exit_status")), (0, ("failed", "missing_report"))):
            with self.subTest(code=code), mock.patch.object(engines, "run_isolated",
                                                             return_value=engines.Outcome(code)):
                self.assertEqual(engines.run_engine(engine, ctx, 60), expected)

    def scan(self, *, policy_available=True):
        target = self.base / "checkout"
        target.mkdir()
        (target / "client.py").write_text("import ssl\ncontext = ssl._create_unverified_context()\n")
        (target / "deploy.ps1").write_text("param([string] $Password)\n")
        marker = self.base / "child-ran"
        # Stands in for a refused pwsh run that writes diagnostics quoting the target.
        child = (f"import pathlib, sys; pathlib.Path({str(marker)!r}).touch(); "
                 f"print({CANARY!r}, {str(target)!r}); print({CANARY!r}, {str(target)!r}, file=sys.stderr); "
                 f"sys.exit({engines.PSSA_POLICY_EXIT})")
        engine = engines.REGISTRY["psscriptanalyzer"]
        blocked = engines.Engine(engine.name, engine.producer, engine.tool, engine.rule_pack,
                                 lambda ctx: [engines.Command([sys.executable, "-c", child])], engine.classify,
                                 engine.applicable, engine.env, engine.failure_reasons)
        with mock.patch.dict(engines.REGISTRY, {"psscriptanalyzer": blocked}), \
                mock.patch.object(engines, "discover", return_value=(Path(sys.executable), None)), \
                mock.patch.object(engines, "tool_version", return_value="1.24.0"), \
                mock.patch.object(engines, "pssa_manifest", return_value=self.base / "PSScriptAnalyzer.psd1"), \
                mock.patch.object(engines, "provide_powershell_policy", return_value=policy_available):
            result = pipeline.execute(ScanOptions(target, engines="psscriptanalyzer",
                                                  cache_dir=self.base / "cache"))
        return target, marker, result

    def test_blocked_exporter_makes_coverage_incomplete_without_leaking_diagnostics(self):
        target, marker, result = self.scan()
        self.assertTrue(marker.exists())
        report = result.report
        entry, = report["imports"]
        self.assertEqual((entry["producer"], entry["origin"], entry["status"], entry["reason"]),
                         ("psscriptanalyzer", "engine", "failed", "execution_policy"))
        self.assertIn({"input": 1, "producer": "psscriptanalyzer", "reason": "producer_failed"}, report["errors"])
        self.assertEqual(result.exit_code, 2)
        self.assertEqual({(f["producer"], f["path"]) for f in report["findings"]}, {("crab", "client.py")})
        summary = "\n".join(runner.summary_lines(report, exit_code=result.exit_code))
        self.assertIn("psscriptanalyzer failed (execution_policy)", summary)
        for text in (json.dumps(report), summary):
            self.assertNotIn(CANARY, text)
            self.assertNotIn(str(target), text)

    def test_unreadable_user_policy_fails_before_pwsh_runs(self):
        _, marker, result = self.scan(policy_available=False)
        self.assertFalse(marker.exists())
        entry, = result.report["imports"]
        self.assertEqual((entry["status"], entry["reason"]), ("failed", "execution_policy_unreadable"))
        self.assertEqual(result.exit_code, 2)


@unittest.skipIf(os.name == "nt", "covered by PowerShellUserPolicyTests")
class PowerShellUserPolicyElsewhereTests(Folder):
    def test_policy_is_not_mirrored_outside_windows(self):
        work = self.workspace()
        self.assertTrue(engines.provide_powershell_policy(work, self.target))
        self.assertEqual(list(work.home.iterdir()), [])


@unittest.skipUnless(os.name == "nt", "PowerShell enforces execution policies only on Windows")
class PowerShellUserPolicyTests(Folder):
    """The private USERPROFILE hides the CurrentUser scope; CRAB copies it so pwsh still applies it."""

    def setUp(self):
        super().setUp()
        self.home = self.base / "operator"
        self.config = self.home / "Documents" / "PowerShell" / "powershell.config.json"
        self.config.parent.mkdir(parents=True)
        self.work = self.workspace()
        for patcher in (mock.patch.dict(os.environ, {"USERPROFILE": str(self.home)}),
                        mock.patch.object(engines, "_documents_folder",
                                          side_effect=lambda env: Path(env["USERPROFILE"]) / "Documents")):
            patcher.start()
            self.addCleanup(patcher.stop)

    def provide(self):
        return engines.provide_powershell_policy(self.work, self.target)

    def mirrored(self):
        path = self.work.home / "Documents" / "PowerShell" / "powershell.config.json"
        return json.loads(path.read_text(encoding="utf-8")) if path.exists() else None

    def test_policy_entries_are_copied_unchanged(self):
        script = {"ExecutionPolicy": "Restricted", "EnableScripts": True}
        for key in ("Microsoft.PowerShell:ExecutionPolicy", "microsoft.powershell:executionpolicy"):
            with self.subTest(key=key):
                self.config.write_text(json.dumps({
                    key: "AllSigned", "PowerShellPolicies": {"ScriptExecution": script, "ModuleLogging": {}},
                    "PSModulePath": str(self.target), "ExperimentalFeatures": []}), encoding="utf-8")
                self.assertTrue(self.provide())
                self.assertEqual(self.mirrored(), {key: "AllSigned", "PowerShellPolicies": {"ScriptExecution": script}})

    def test_configuration_without_policy_is_not_copied(self):
        self.assertTrue(self.provide())
        self.config.write_text('\ufeff{"PSModulePath": "C:\\\\modules"}', encoding="utf-8")
        self.assertTrue(self.provide())
        self.assertIsNone(self.mirrored())

    def test_unusable_configuration_fails_closed(self):
        oversize = '{"Microsoft.PowerShell:ExecutionPolicy": "Restricted"}' + " " * engines.POWERSHELL_CONFIG_LIMIT
        for name, content in (("malformed", b"{"), ("array", b"[]"), ("encoding", b"\xff\xfe{"),
                              ("oversize", oversize.encode())):
            with self.subTest(name):
                self.config.write_bytes(content)
                self.assertFalse(self.provide())
        self.config.unlink()
        self.config.mkdir()
        self.assertFalse(self.provide())
        self.assertIsNone(self.mirrored())

    def test_configuration_inside_the_target_fails_closed(self):
        with mock.patch.dict(os.environ, {"USERPROFILE": str(self.target)}):
            self.assertFalse(self.provide())
        inside = self.target / "powershell.config.json"
        inside.write_text('{"Microsoft.PowerShell:ExecutionPolicy": "Bypass"}')
        try:
            self.config.symlink_to(inside)
        except OSError as exc:
            self.skipTest(f"symlinks unavailable: {exc}")
        self.assertFalse(self.provide())
        self.assertIsNone(self.mirrored())

    def test_absolute_documents_folder_is_left_to_pwsh(self):
        self.config.write_text('{"Microsoft.PowerShell:ExecutionPolicy": "AllSigned"}')
        documents = self.home / "Documents"
        with mock.patch.object(engines, "_documents_folder", return_value=documents):
            self.assertTrue(self.provide())
        self.assertIsNone(self.mirrored())
        with mock.patch.object(engines, "_documents_folder",
                               side_effect=lambda env: documents if env is os.environ else None):
            self.assertFalse(self.provide())

    def test_policy_write_failure_fails_input_and_keeps_other_findings(self):
        self.config.write_text('{"Microsoft.PowerShell:ExecutionPolicy": "AllSigned"}')
        real_write = Path.write_text

        def failing_write(path, *args, **kwargs):
            if path.name == "powershell.config.json":
                raise OSError(28, "No space left on device")
            return real_write(path, *args, **kwargs)

        with mock.patch.object(Path, "write_text", failing_write):
            self.assertFalse(self.provide())
        with mock.patch.object(Path, "mkdir", side_effect=PermissionError(13, "Access is denied")):
            self.assertFalse(self.provide())

        target = self.base / "checkout"
        target.mkdir()
        (target / "client.py").write_text("import ssl\ncontext = ssl._create_unverified_context()\n")
        (target / "deploy.ps1").write_text("param([string] $Password)\n")
        marker = self.base / "child-ran"
        engine = engines.REGISTRY["psscriptanalyzer"]
        child = f"import pathlib; pathlib.Path({str(marker)!r}).touch()"
        stub = engines.Engine(engine.name, engine.producer, engine.tool, engine.rule_pack,
                              lambda ctx: [engines.Command([sys.executable, "-c", child])], engine.classify,
                              engine.applicable, engine.env, engine.failure_reasons)
        with mock.patch.dict(engines.REGISTRY, {"psscriptanalyzer": stub}), \
                mock.patch.object(engines, "discover", return_value=(Path(sys.executable), None)), \
                mock.patch.object(engines, "tool_version", return_value="1.24.0"), \
                mock.patch.object(engines, "pssa_manifest", return_value=self.base / "PSScriptAnalyzer.psd1"), \
                mock.patch.object(Path, "write_text", failing_write):
            result = pipeline.execute(ScanOptions(target, engines="psscriptanalyzer", cache_dir=self.base / "cache"))
        self.assertFalse(marker.exists())
        entry, = result.report["imports"]
        self.assertEqual((entry["producer"], entry["status"], entry["reason"]),
                         ("psscriptanalyzer", "failed", "execution_policy_unreadable"))
        self.assertEqual({(f["producer"], f["path"]) for f in result.report["findings"]}, {("crab", "client.py")})
        self.assertEqual(result.exit_code, 2)

    def test_documents_folder_expands_the_given_environment(self):
        import winreg
        cases = (("%USERPROFILE%\\Docs", winreg.REG_EXPAND_SZ, self.home / "Docs"),
                 ("%UNDEFINED_CRAB_VAR%\\Docs", winreg.REG_EXPAND_SZ, None),
                 (str(self.base / "Docs"), winreg.REG_SZ, self.base / "Docs"))
        for value, kind, expected in cases:
            with self.subTest(value=value), mock.patch("winreg.OpenKey"), \
                    mock.patch("winreg.QueryValueEx", return_value=(value, kind)):
                self.assertEqual(DOCUMENTS_FOLDER({"userprofile": str(self.home)}), expected)
        with mock.patch("winreg.OpenKey", side_effect=OSError):
            self.assertEqual(DOCUMENTS_FOLDER({"USERPROFILE": str(self.home)}), self.home / "Documents")
