"""Static and shell-level checks for the delivery files: images, workflows and CI templates.

None of these tests needs Docker or network access. The shell tests run the embedded template
scripts with a POSIX bash (Git for Windows' bash on Windows) and stub commands.
"""

import contextlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

from crab_risk_scan import __version__
from deployment import scorecard_commit, scorecard_summary

ROOT = Path(__file__).resolve().parents[1]
DOCKERFILES = sorted((ROOT / "deployments" / "docker").glob("*.Dockerfile"))
TEMPLATES = [
    ROOT / "integrations" / "azure-devops" / "crab-scan.yml",
    ROOT / "integrations" / "github-actions" / "action.yml",
    ROOT / "integrations" / "gitlab-ci" / "crab.gitlab-ci.yml",
    ROOT / "integrations" / "jenkins" / "Jenkinsfile",
    ROOT / ".pre-commit-hooks.yaml",
]
REQUIREMENTS = [ROOT / "deployments" / "docker" / f"requirements-{name}.txt" for name in ("scanner", "server")]
DIGEST = r"@sha256:[0-9a-f]{64}"
PUBLISHED_IMAGE = re.compile(r"ghcr\.io/jarhu/crab-risk-scan(?:-server)?:([A-Za-z0-9_.-]+)")
# Actions the Scorecard API allows in the job that runs ossf/scorecard-action (ossf/scorecard-infra,
# api/app/server/verify_workflow.go).
SCORECARD_JOB_ACTIONS = {"actions/checkout", "actions/create-github-app-token", "ossf/scorecard-action",
                         "actions/upload-artifact", "github/codeql-action/upload-sarif", "step-security/harden-runner"}


def read(path):
    return path.read_text(encoding="utf-8")


def block_after(text, start_pattern, indent):
    """Return the literal block that follows the first line matching start_pattern, dedented."""
    lines = text.splitlines()
    for index, line in enumerate(lines):
        if re.search(start_pattern, line):
            body = []
            for following in lines[index + 1:]:
                if following.strip() and len(following) - len(following.lstrip()) < indent:
                    break
                body.append(following)
            return textwrap.dedent("\n".join(body)) + "\n"
    raise AssertionError(f"no block after {start_pattern!r}")


def job_section(text, job):
    """Return the lines of a top-level workflow job (two-space indent under jobs:)."""
    match = re.search(rf"^  {re.escape(job)}:\n(.*?)(?=^  \S|\Z)", text, re.MULTILINE | re.DOTALL)
    assert match, f"job {job} not found"
    return match.group(1)


def posix_bash():
    if os.name != "nt":
        return shutil.which("bash")
    git = shutil.which("git")
    if not git:
        return None
    for parent in Path(git).resolve().parents:
        candidate = parent / "bin" / "bash.exe"
        if candidate.is_file():
            return str(candidate)
    return None


def write_stub(directory, name, body):
    path = Path(directory) / name
    path.write_text("#!/bin/sh\n" + body, encoding="utf-8", newline="\n")
    path.chmod(0o755)


def shell_path(path):
    """Absolute path as the POSIX shell sees it (/c/... under Git for Windows)."""
    posix = Path(path).resolve().as_posix()
    if os.name == "nt" and re.match(r"^[A-Za-z]:/", posix):
        return "/" + posix[0].lower() + posix[2:]
    return posix


class ImagePinningTests(unittest.TestCase):
    def test_dockerfile_bases_and_frontend_are_pinned_by_digest(self):
        self.assertEqual(len(DOCKERFILES), 2)
        for dockerfile in DOCKERFILES:
            text = read(dockerfile)
            first = text.splitlines()[0]
            self.assertRegex(first, rf"^# syntax=docker/dockerfile:1\.7{DIGEST}$", dockerfile.name)
            image_args = dict(re.findall(r"^ARG (\w+_IMAGE)=(\S+)$", text, re.MULTILINE))
            self.assertTrue(image_args, dockerfile.name)
            for name, value in image_args.items():
                self.assertRegex(value, rf"^[\w./-]+:[\w.-]+{DIGEST}$", f"{dockerfile.name} {name}")
            stages = set(re.findall(r"^FROM \S+ AS (\w+)$", text, re.MULTILINE))
            for reference in re.findall(r"^FROM (\S+)", text, re.MULTILINE):
                variable = re.fullmatch(r"\$\{(\w+)\}", reference)
                if variable:
                    self.assertIn(variable.group(1), image_args, dockerfile.name)
                elif reference not in stages:
                    self.assertRegex(reference, DIGEST, f"{dockerfile.name} FROM {reference}")

    def test_compose_external_images_are_pinned(self):
        text = read(ROOT / "compose.yaml")
        services = re.split(r"^  (?=\w[\w-]*:\n)", text.split("\nservices:\n", 1)[1].split("\nnetworks:", 1)[0],
                            flags=re.MULTILINE)
        external = 0
        for service in services:
            image = re.search(r"^    image: (\S+)$", service, re.MULTILINE)
            if image and "\n    build:" not in service:
                external += 1
                self.assertRegex(image.group(1), rf"{DIGEST}$", service.splitlines()[0])
        self.assertGreaterEqual(external, 1)

    def test_compose_worker_passes_the_override_for_a_plaintext_server(self):
        from crab_risk_scan import worker as worker_module

        text = read(ROOT / "compose.yaml")
        worker = re.search(r"^  worker:\n(.*?)(?=^  \w|^\w)", text, re.MULTILINE | re.DOTALL)
        self.assertIsNotNone(worker)
        command = json.loads(re.search(r"^    command: (\[.*\])$", worker.group(1), re.MULTILINE).group(1))
        self.assertEqual(command[0], "worker")
        server = command[command.index("--server") + 1]
        # The worker's own rule, which treats *.localhost names as remote, decides whether the flag is needed.
        if worker_module.plaintext_server(server):
            self.assertIn("--allow-insecure-server", command)

    def test_release_build_tooling_images_are_pinned(self):
        text = read(ROOT / ".github" / "workflows" / "release.yml")
        self.assertRegex(text, rf"image: tonistiigi/binfmt:[\w.-]+{DIGEST}\n")
        self.assertRegex(text, rf"driver-opts: image=moby/buildkit:[\w.-]+{DIGEST}\n")

    def test_actions_are_pinned_by_commit(self):
        files = sorted((ROOT / ".github" / "workflows").glob("*.yml")) + [TEMPLATES[1]]
        for path in files:
            for reference in re.findall(r"uses: (\S+)", read(path)):
                if re.fullmatch(r"\./\.github/workflows/[\w-]+\.yml", reference):
                    self.assertTrue((ROOT / reference).is_file(), reference)
                    continue
                self.assertRegex(reference, r"@[0-9a-f]{40}$", f"{path.name}: {reference}")


class VersionReferenceTests(unittest.TestCase):
    def test_templates_use_the_release_version_and_never_latest(self):
        for path in TEMPLATES:
            text = read(path)
            self.assertNotRegex(text, r"(?i)[:=]\s*[\"']?latest\b", path.name)
            self.assertNotRegex(text, r"(?i)\btag=latest\b", path.name)
            tags = PUBLISHED_IMAGE.findall(text)
            for tag in tags:
                self.assertEqual(tag, __version__, path.name)
            refs = re.findall(r"(?:rev: |@|/)v(\d+\.\d+\.\d+)\b", text)
            for ref in refs:
                self.assertEqual(ref, __version__, path.name)
            self.assertTrue(tags or refs or __version__ in text, f"{path.name} does not reference the version")

    def test_action_image_tag_defaults_to_the_version(self):
        text = read(TEMPLATES[1])
        default = re.search(r"^  image-tag:\n(?:    .*\n)*?    default: \"?([^\"\n]*)\"?$", text, re.MULTILINE)
        self.assertIsNotNone(default)
        self.assertEqual(default.group(1), __version__)
        self.assertNotIn("action_ref", text)


class ActionShellTests(unittest.TestCase):
    def setUp(self):
        self.bash = posix_bash()
        if not self.bash:
            self.skipTest("POSIX bash not available")

    def run_action(self, extra_env=None, prepare=None):
        script = block_after(read(TEMPLATES[1]), r"^      run: \|$", 8)
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            bin_dir, workspace, runner_temp = tmp_path / "bin", tmp_path / "ws", tmp_path / "rt"
            for folder in (bin_dir, workspace, runner_temp):
                folder.mkdir()
            log = tmp_path / "docker.log"
            write_stub(bin_dir, "docker", 'for a in "$@"; do printf "%s\\n" "$a"; done >> "$DOCKER_LOG"\n'
                                          'printf "%s\\n" "--end--" >> "$DOCKER_LOG"\n')
            inputs = {name: "" for name in re.findall(r"^        (INPUT_\w+|CRAB_TOKEN|CRAB_CREDENTIAL_KEY): ",
                                                      read(TEMPLATES[1]), re.MULTILINE)}
            env = {**os.environ, **inputs}
            env.update(PATH=str(bin_dir) + os.pathsep + os.environ["PATH"], DOCKER_LOG=str(log),
                       GITHUB_WORKSPACE=shell_path(workspace), RUNNER_TEMP=shell_path(runner_temp),
                       GITHUB_OUTPUT=shell_path(runner_temp) + "/output",
                       GITHUB_STEP_SUMMARY=shell_path(runner_temp) + "/summary",
                       INPUT_PATH=".", INPUT_ENGINES="auto", INPUT_ANNOTATIONS="50", INPUT_SBOM="false",
                       INPUT_NO_FAIL="false", INPUT_UPDATE_DB="false", INPUT_IMAGE="ghcr.io/jarhu/crab-risk-scan",
                       INPUT_IMAGE_TAG=__version__)
            env.update(extra_env or {})
            if prepare:
                env.update(prepare(tmp_path) or {})
            result = subprocess.run([self.bash, "-c", script], env=env, capture_output=True, text=True, timeout=60)
            calls = log.read_text().split("--end--\n")[:-1] if log.exists() else []
            return result, [call.splitlines() for call in calls], shell_path(workspace), shell_path(runner_temp)

    def test_workspace_is_read_only_and_only_outputs_are_writable(self):
        result, calls, workspace, runner_temp = self.run_action()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(len(calls), 1)
        args = calls[0]
        mounts = [args[i + 1] for i, value in enumerate(args) if value == "-v"]
        self.assertIn(f"{workspace}:{workspace}:ro", mounts)
        self.assertNotIn(f"{workspace}:{workspace}", mounts)
        self.assertNotIn(f"{runner_temp}:{runner_temp}", mounts)
        writable = {mount for mount in mounts if not mount.endswith(":ro")}
        out = args[args.index("--output-dir") + 1]
        self.assertRegex(out, rf"^{re.escape(runner_temp)}/crab-results\.\w{{8}}$")
        self.assertEqual(writable, {f"{out}:{out}",
                                    f"{runner_temp}/crab-cache:{runner_temp}/crab-cache",
                                    f"{runner_temp}/output:{runner_temp}/output",
                                    f"{runner_temp}/summary:{runner_temp}/summary"})
        self.assertIn("--cap-drop", args)
        self.assertEqual(args[args.index("--cap-drop") + 1], "ALL")
        self.assertIn("no-new-privileges", args)
        self.assertIn(f"ghcr.io/jarhu/crab-risk-scan:{__version__}", args)

    def test_image_tag_accepts_a_digest_and_rejects_other_values(self):
        digest = "sha256:" + "a" * 64
        result, calls, _, _ = self.run_action({"INPUT_IMAGE_TAG": f"{__version__}@{digest}"})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(f"ghcr.io/jarhu/crab-risk-scan:{__version__}@{digest}", calls[0])
        for bad in ("", "1.0 --privileged", "x@sha256:short"):
            result, calls, _, _ = self.run_action({"INPUT_IMAGE_TAG": bad})
            self.assertEqual(result.returncode, 2, bad)
            self.assertEqual(calls, [], bad)

    def test_results_folder_option_cannot_be_overridden_by_extra_args(self):
        result, calls, _, runner_temp = self.run_action({"INPUT_ARGS": "--output-dir /elsewhere"})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(calls[0][-2], "--output-dir")
        self.assertTrue(calls[0][-1].startswith(f"{runner_temp}/crab-results."))

    def test_chosen_results_folder_must_be_new_or_empty_and_not_linked(self):
        def occupied(tmp):
            (tmp / "ws" / "results").mkdir()
            (tmp / "ws" / "results" / "stale.json").write_text("{}")

        def linked(tmp):
            (tmp / "elsewhere").mkdir()
            try:
                os.symlink(tmp / "elsewhere", tmp / "ws" / "results", target_is_directory=True)
            except OSError:
                self.skipTest("cannot create symbolic links here")

        for prepare in (occupied, linked):
            with self.subTest(case=prepare.__name__):
                result, calls, _, _ = self.run_action({"INPUT_OUTPUT_DIR": "results"}, prepare=prepare)
                self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
                self.assertIn("Unsafe output-dir", result.stdout)
                self.assertEqual(calls, [])
        result, calls, workspace, _ = self.run_action({"INPUT_OUTPUT_DIR": "results"})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(calls[0][-2:], ["--output-dir", f"{workspace}/results"])

    def test_link_check_follows_aliases_into_the_workspace(self):
        # A link outside the workspace that leads into it must not hide a link planted below the workspace.
        def aliased(tmp):
            (tmp / "ws" / "sub").mkdir()
            (tmp / "elsewhere").mkdir()
            try:
                os.symlink(tmp / "ws" / "sub", tmp / "alias", target_is_directory=True)
                os.symlink(tmp / "elsewhere", tmp / "ws" / "sub" / "results", target_is_directory=True)
            except OSError:
                self.skipTest("cannot create symbolic links here")
            return {"INPUT_OUTPUT_DIR": shell_path(tmp) + "/alias/results"}

        result, calls, _, _ = self.run_action(prepare=aliased)
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertIn("must not pass through a symbolic link", result.stdout)
        self.assertEqual(calls, [])

        def operator_link(tmp):
            (tmp / "elsewhere").mkdir()
            try:
                os.symlink(tmp / "elsewhere", tmp / "alias", target_is_directory=True)
            except OSError:
                self.skipTest("cannot create symbolic links here")
            return {"INPUT_OUTPUT_DIR": shell_path(tmp) + "/alias/results"}

        result, calls, _, _ = self.run_action(prepare=operator_link)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(len(calls), 1)

    def test_network_policy_is_mounted_into_every_container(self):
        target = ":/etc/crab-risk-scan/network-policy.json:ro"
        with tempfile.TemporaryDirectory() as tmp:
            policy = Path(tmp) / "network-policy.json"
            policy.write_text('{"version": 1, "mode": "offline"}', encoding="utf-8")
            result, calls, _, _ = self.run_action({"INPUT_NETWORK_POLICY": shell_path(policy),
                                                   "INPUT_UPDATE_DB": "true"})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual([("db" in call, "ci" in call) for call in calls], [(True, False), (False, True)])
        for args in calls:
            mounts = [args[i + 1] for i, value in enumerate(args) if value == "-v"]
            [policy_mount] = [mount for mount in mounts if mount.endswith(target)]
            self.assertTrue(policy_mount.removesuffix(target).endswith("/network-policy.json"))
        result, calls, _, _ = self.run_action({"INPUT_NETWORK_POLICY": "/nonexistent/network-policy.json"})
        self.assertEqual((result.returncode, calls), (2, []))

    def test_credential_key_reaches_only_the_scan_by_name_offline_and_connected(self):
        key = "11" * 32
        connected = {"INPUT_SERVER_URL": "https://crab.example.invalid", "INPUT_PROJECT": "demo",
                     "CRAB_TOKEN": "test"}
        for mode, extra in (("offline", {}), ("connected", connected)):
            for value in (key, ""):
                with self.subTest(mode=mode, key=bool(value)):
                    result, calls, _, _ = self.run_action({**extra, "INPUT_UPDATE_DB": "true",
                                                           "CRAB_CREDENTIAL_KEY": value})
                    self.assertEqual(result.returncode, 0, result.stderr)
                    db, scan = calls
                    self.assertEqual("--network" in scan, mode == "offline")
                    pairs = [scan[i + 1] for i, arg in enumerate(scan) if arg == "-e"]
                    self.assertEqual("CRAB_CREDENTIAL_KEY" in pairs, bool(value))
                    self.assertNotIn("CRAB_CREDENTIAL_KEY", db)
                    for text in ("\n".join(db + scan), result.stdout, result.stderr):
                        self.assertNotIn(key, text)


class AzureTemplateTests(unittest.TestCase):
    def test_required_upload_error_fails_with_diagnostics(self):
        bash = posix_bash()
        if not bash:
            self.skipTest("POSIX bash not available")
        template = read(TEMPLATES[0])
        script = block_after(template, r"^      script: \|$", 8)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_stub(root, "docker", 'echo "{}" > "$CRAB_RESULTS/report.json"\nexit 2\n')
            env = dict(os.environ, PATH=str(root) + os.pathsep + os.environ["PATH"], CRAB_TOKEN="test",
                       CRAB_RESULTS=shell_path(root / "results"), AGENT_TEMPDIRECTORY=shell_path(root),
                       BUILD_SOURCESDIRECTORY=shell_path(root), CRAB_CACHE="", CRAB_PATH=".", CRAB_ENGINES="none",
                       CRAB_ANNOTATIONS="0", CRAB_UPDATE_DB="False", CRAB_POLICY="", CRAB_EXCEPTIONS="",
                       CRAB_FAIL_ON="", CRAB_SBOM="False", CRAB_SERVER_URL="https://ci.example.invalid",
                       CRAB_REQUIRE_UPLOAD="True", CRAB_PROJECT="demo", CRAB_IMAGE="scanner")
            run = subprocess.run([bash, "-c", script], cwd=root, env=env, capture_output=True, text=True, timeout=60)
            self.assertEqual(run.returncode, 2, run.stdout + run.stderr)
            self.assertIn("CRAB_SCAN_STATUS]2", run.stdout)
            self.assertTrue((root / "results/report.json").is_file())

    def test_results_folder_must_not_be_a_link_and_sarif_is_never_copied_through_one(self):
        bash = posix_bash()
        if not bash:
            self.skipTest("POSIX bash not available")
        script = block_after(read(TEMPLATES[0]), r"^      script: \|$", 8)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            victim = root / "victim"
            victim.mkdir()
            (victim / "host.sarif").write_text("host data")
            # A scanner that leaves a link must not make the host copy another file into the artifact.
            write_stub(root, "docker", 'echo "{}" > "$CRAB_RESULTS/report.json"\n'
                                       'ln -s "$VICTIM" "$CRAB_RESULTS/report.sarif" 2>/dev/null || true\n')
            env = dict(os.environ, PATH=str(root) + os.pathsep + os.environ["PATH"], CRAB_TOKEN="",
                       AGENT_TEMPDIRECTORY=shell_path(root), BUILD_SOURCESDIRECTORY=shell_path(root), CRAB_CACHE="",
                       CRAB_PATH=".", CRAB_ENGINES="none", CRAB_ANNOTATIONS="0", CRAB_UPDATE_DB="False",
                       CRAB_POLICY="", CRAB_EXCEPTIONS="", CRAB_FAIL_ON="", CRAB_SBOM="False", CRAB_SERVER_URL="",
                       CRAB_REQUIRE_UPLOAD="False", CRAB_PROJECT="", CRAB_IMAGE="scanner",
                       VICTIM=shell_path(victim / "host.sarif"), CRAB_RESULTS=shell_path(root / "results"))
            run = subprocess.run([bash, "-c", script], cwd=root, env=env, capture_output=True, text=True, timeout=60)
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            if (root / "results" / "report.sarif").is_symlink():  # Git for Windows' ln may copy instead
                self.assertEqual(list((root / "results" / "sarif").iterdir()), [])
            self.assertEqual([p.name for p in victim.iterdir()], ["host.sarif"])
            try:
                os.symlink(victim, root / "linked", target_is_directory=True)
            except OSError:
                self.skipTest("cannot create symbolic links here")
            env["CRAB_RESULTS"] = shell_path(root / "linked")
            run = subprocess.run([bash, "-c", script], cwd=root, env=env, capture_output=True, text=True, timeout=60)
            self.assertEqual(run.returncode, 2, run.stdout + run.stderr)
            self.assertEqual([p.name for p in victim.iterdir()], ["host.sarif"])


    def test_credential_key_reaches_only_the_scan_by_name_offline_and_connected(self):
        bash = posix_bash()
        if not bash:
            self.skipTest("POSIX bash not available")
        script = block_after(read(TEMPLATES[0]), r"^      script: \|$", 8)
        self.assertIn("CRAB_CREDENTIAL_KEY: $(${{ parameters.credentialKeyVariable }})", read(TEMPLATES[0]))
        key = "11" * 32
        for mode, server in (("offline", ""), ("connected", "https://crab.example.invalid")):
            for case, value, forwarded in (("set", key, True), ("unset", "", False),
                                           ("macro", "$(CRAB_CREDENTIAL_KEY)", False)):
                with self.subTest(mode=mode, key=case), tempfile.TemporaryDirectory() as tmp:
                    root = Path(tmp)
                    log = root / "docker.log"
                    write_stub(root, "docker", 'for a in "$@"; do printf "%s\\n" "$a"; done >> "$DOCKER_LOG"\n'
                                               'printf "%s\\n" "--end--" >> "$DOCKER_LOG"\n'
                                               'echo "{}" > "$CRAB_RESULTS/report.json"\n')
                    env = dict(os.environ, PATH=str(root) + os.pathsep + os.environ["PATH"], CRAB_TOKEN="",
                               CRAB_RESULTS=shell_path(root / "results"), AGENT_TEMPDIRECTORY=shell_path(root),
                               BUILD_SOURCESDIRECTORY=shell_path(root), CRAB_CACHE="", CRAB_PATH=".",
                               CRAB_ENGINES="none", CRAB_ANNOTATIONS="0", CRAB_UPDATE_DB="True", CRAB_POLICY="",
                               CRAB_EXCEPTIONS="", CRAB_FAIL_ON="", CRAB_SBOM="False", CRAB_SERVER_URL=server,
                               CRAB_REQUIRE_UPLOAD="False", CRAB_PROJECT="demo", CRAB_IMAGE="scanner",
                               DOCKER_LOG=str(log), CRAB_CREDENTIAL_KEY=value)
                    run = subprocess.run([bash, "-c", script], cwd=root, env=env, capture_output=True, text=True,
                                         timeout=60)
                    self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
                    db, scan = [call.splitlines() for call in log.read_text().split("--end--\n")[:-1]]
                    self.assertEqual("--network" in scan, mode == "offline")
                    pairs = [scan[i + 1] for i, arg in enumerate(scan) if arg == "-e"]
                    self.assertEqual("CRAB_CREDENTIAL_KEY" in pairs, forwarded)
                    self.assertEqual("CRAB_TOKEN" in pairs, mode == "connected")
                    self.assertNotIn("CRAB_CREDENTIAL_KEY", db)
                    for text in (log.read_text(), run.stdout, run.stderr):
                        self.assertNotIn(key, text)

    def test_sources_are_mounted_read_only(self):
        text = read(TEMPLATES[0])
        self.assertIn('-v "$BUILD_SOURCESDIRECTORY:$BUILD_SOURCESDIRECTORY:ro"', text)
        self.assertNotIn('-v "$BUILD_SOURCESDIRECTORY:$BUILD_SOURCESDIRECTORY"', text)
        self.assertNotIn('$AGENT_TEMPDIRECTORY:$AGENT_TEMPDIRECTORY', text)
        self.assertEqual(text.count("--cap-drop ALL --security-opt no-new-privileges"), 2)
        self.assertIn('cache="${CRAB_CACHE:-$AGENT_TEMPDIRECTORY/crab-cache}"', text)

    def test_network_policy_must_be_outside_the_sources_and_reaches_every_container(self):
        bash = posix_bash()
        if not bash:
            self.skipTest("POSIX bash not available")
        script = block_after(read(TEMPLATES[0]), r"^      script: \|$", 8)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sources, log = root / "src", root / "docker.log"
            sources.mkdir()
            write_stub(root, "docker", 'for a in "$@"; do printf "%s\\n" "$a"; done >> "$DOCKER_LOG"\n'
                                       'printf "%s\\n" "--end--" >> "$DOCKER_LOG"\n'
                                       'echo "{}" > "$CRAB_RESULTS/report.json"\n')
            outside, inside = root / "network-policy.json", sources / "network-policy.json"
            for path in (outside, inside):
                path.write_text('{"version": 1, "mode": "offline"}', encoding="utf-8")
            env = dict(os.environ, PATH=str(root) + os.pathsep + os.environ["PATH"], CRAB_TOKEN="",
                       CRAB_RESULTS=shell_path(root / "results"), AGENT_TEMPDIRECTORY=shell_path(root),
                       BUILD_SOURCESDIRECTORY=shell_path(sources), CRAB_CACHE="", CRAB_PATH=".",
                       CRAB_ENGINES="none", CRAB_ANNOTATIONS="0", CRAB_UPDATE_DB="True", CRAB_POLICY="",
                       CRAB_EXCEPTIONS="", CRAB_FAIL_ON="", CRAB_SBOM="False", CRAB_SERVER_URL="",
                       CRAB_REQUIRE_UPLOAD="False", CRAB_PROJECT="", CRAB_IMAGE="scanner", DOCKER_LOG=str(log),
                       CRAB_NETWORK_POLICY_FILE=shell_path(outside))
            run = subprocess.run([bash, "-c", script], cwd=sources, env=env, capture_output=True, text=True,
                                 timeout=60)
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            calls = [call.splitlines() for call in log.read_text().split("--end--\n")[:-1]]
            self.assertEqual(len(calls), 2)
            for args in calls:
                self.assertEqual(sum(value.endswith(":/etc/crab-risk-scan/network-policy.json:ro")
                                     for value in args), 1)
            log.unlink()
            # Each run needs a new or empty results folder, as a fresh agent temp folder provides.
            shutil.rmtree(root / "results")
            env["CRAB_NETWORK_POLICY_FILE"] = shell_path(inside)
            run = subprocess.run([bash, "-c", script], cwd=sources, env=env, capture_output=True, text=True,
                                 timeout=60)
            self.assertEqual(run.returncode, 2, run.stdout + run.stderr)
            self.assertIn("outside the sources directory", run.stdout)
            self.assertFalse(log.exists())


class JenkinsTemplateTests(unittest.TestCase):
    def test_credential_key_is_bound_for_the_scan_in_both_modes(self):
        text = read(TEMPLATES[3])
        self.assertRegex(text, r"(?m)^\s+CRAB_CREDENTIAL_KEY_CREDENTIAL = ''$")
        scan, gate = text.split("stage('CRAB gate')")
        self.assertIn("string(credentialsId: env.CRAB_CREDENTIAL_KEY_CREDENTIAL, variable: 'CRAB_CREDENTIAL_KEY')",
                      scan)
        self.assertNotIn("CRAB_CREDENTIAL_KEY", gate)
        # The key binding sits after the connected-mode branch has closed, so offline scans get it too.
        token_branch = scan.index("if (env.CRAB_SERVER_URL) {\n")
        key_branch = scan.index("if (env.CRAB_CREDENTIAL_KEY_CREDENTIAL) {")
        between = scan[token_branch:key_branch]
        self.assertEqual(between.count("{"), between.count("}"))
        self.assertRegex(scan, r"withCredentials\(bindings\) \{\s+status = sh\(script: command, returnStatus: true\)")
        self.assertEqual(scan.count("status = sh("), 1)

    def results_guard(self):
        text = read(TEMPLATES[3])
        self.assertNotIn("deleteDir", text)
        self.assertEqual(text.count("sh '''"), 1)
        guard = block_after(text, r"^ {20}sh '''$", 24)
        # A single-quoted Groovy string passes the shell text unchanged only without backslashes.
        self.assertNotIn("\\", guard)
        self.assertIn('rm -rf -- "$CRAB_RESULTS"', guard)
        # The guard runs before the scanner and without returnStatus, so a refusal fails the stage.
        self.assertLess(text.index("sh '''"), text.index("status = sh("))
        return guard

    def run_guard(self, workspace, results):
        bash = posix_bash()
        if not bash:
            self.skipTest("POSIX bash not available")
        env = dict(os.environ, CRAB_RESULTS=results)
        return subprocess.run([bash, "-c", self.results_guard()], cwd=workspace, env=env, capture_output=True,
                              text=True, timeout=60)

    @staticmethod
    def make_victim(root):
        victim = root / "victim"
        (victim / "results").mkdir(parents=True)
        (victim / "results" / "keep.txt").write_text("outside data")
        (victim / "keep.txt").write_text("outside data")
        return victim

    def assert_untouched(self, victim):
        self.assertEqual(sorted(p.relative_to(victim).as_posix() for p in victim.rglob("*")),
                         ["keep.txt", "results", "results/keep.txt"])

    def test_results_guard_refuses_a_linked_parent_without_following_it(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            workspace = root / "workspace"
            workspace.mkdir()
            victim = self.make_victim(root)
            for results in ("out/results", "out/nested/results"):
                with self.subTest(results=results):
                    try:
                        os.symlink(Path("..") / "victim", workspace / "out", target_is_directory=True)
                    except OSError as error:
                        self.skipTest(f"symlinks unavailable: {error}")
                    run = self.run_guard(workspace, results)
                    self.assertEqual(run.returncode, 2, run.stdout + run.stderr)
                    self.assertIn("symlink", run.stdout)
                    # The link is moved out of the workspace, so archiving the results folder finds nothing.
                    self.assertFalse(os.path.lexists(workspace / "out"))
                    self.assert_untouched(victim)

    def test_results_guard_refuses_paths_that_leave_the_workspace(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            workspace = root / "workspace"
            (workspace / "a").mkdir(parents=True)
            victim = self.make_victim(root)
            for results in (shell_path(victim), shell_path(victim / "results"), "../victim", "a/../../victim",
                            "", ".", "./crab-results", "a//results", "a/", ".git/results", "a/.GIT"):
                with self.subTest(results=results):
                    run = self.run_guard(workspace, results)
                    self.assertEqual(run.returncode, 2, run.stdout + run.stderr)
                    self.assertIn("relative artifact directory", run.stdout)
                    self.assert_untouched(victim)

    def test_results_guard_removes_a_stale_folder(self):
        with tempfile.TemporaryDirectory() as tmp:
            workspace = Path(tmp)
            for results in ("crab-results", "reports/crab"):
                with self.subTest(results=results):
                    stale = workspace / results
                    (stale / "sub").mkdir(parents=True)
                    (stale / "sub" / "report.json").write_text("stale")
                    run = self.run_guard(workspace, results)
                    self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
                    self.assertFalse(stale.exists())
            run = self.run_guard(workspace, "crab-results")
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)

    def test_results_guard_removes_only_a_linked_results_folder(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            workspace = root / "workspace"
            workspace.mkdir()
            victim = self.make_victim(root)
            try:
                os.symlink(Path("..") / "victim", workspace / "crab-results", target_is_directory=True)
            except OSError as error:
                self.skipTest(f"symlinks unavailable: {error}")
            run = self.run_guard(workspace, "crab-results")
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            self.assertFalse((workspace / "crab-results").is_symlink())
            self.assertFalse((workspace / "crab-results").exists())
            self.assert_untouched(victim)


class GitLabCacheTests(unittest.TestCase):
    def setUp(self):
        self.text = read(TEMPLATES[2])

    def test_cache_is_pull_only_outside_protected_branches(self):
        self.assertIn("key: crab-vulnerability-db-protected-$CI_COMMIT_REF_PROTECTED", self.text)
        self.assertIn("policy: $CRAB_CACHE_POLICY", self.text)
        rules = re.findall(r"- if: (.+)\n\s+variables:\n\s+CRAB_CACHE_POLICY: (\S+)", self.text)
        self.assertEqual(dict(rules), {
            '$CI_PIPELINE_SOURCE == "merge_request_event"': "pull",
            '$CI_COMMIT_BRANCH && $CI_COMMIT_REF_PROTECTED == "true"': "pull-push",
            "$CI_COMMIT_BRANCH": "pull",
            "$CI_COMMIT_TAG": "pull",
        })

    def run_scan(self, prepare, *, scenario="clean", gate=False, results="crab-results", inspect=None):
        bash = posix_bash()
        if not bash:
            self.skipTest("POSIX bash not available")
        script = block_after(self.text.split("\ncrab-scan:\n", 1)[1], r"^    - \|$", 6)
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            project, bin_dir = tmp_path / "project", tmp_path / "bin"
            project.mkdir()
            bin_dir.mkdir()
            stub = """\
if [ "$SCENARIO" = partial ]; then
    while [ "$1" != "--output-dir" ] && [ "$#" -gt 1 ]; do shift; done
    test -d "$2" && test ! -e "$2/report.json" || exit 2
    echo partial > "$2/report.json"
    exit 2
fi
if [ "$SCENARIO" = missing ]; then exit 0; fi
exec "$CRAB_TEST_PYTHON" -m crab_risk_scan "$@"
"""
            write_stub(bin_dir, "crab-risk-scan", stub)
            prepare(project)
            if scenario == "image-cache":
                image_cache = tmp_path / "image-cache"
                image_cache.mkdir()
                (image_cache / "trusted-db").write_text("seed")
                script = script.replace("/opt/crab/cache", shell_path(image_cache))
            env = dict(os.environ, PATH=str(bin_dir) + os.pathsep + os.environ["PATH"],
                       CI_PROJECT_DIR=project.as_posix(), CRAB_CACHE_DIR=".crab-cache",
                       CRAB_WORK_CACHE=(tmp_path / "work-cache").as_posix(), CRAB_RESULTS=results,
                       CRAB_SCAN_PATH=".", CRAB_ENGINES="auto", CRAB_UPDATE_DB="false", CRAB_POLICY="",
                       CRAB_EXCEPTIONS="", CRAB_FAIL_ON="", CRAB_SBOM="false", CRAB_SERVER_URL="",
                       CRAB_PROJECT="", CRAB_EXTRA_ARGS="", GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull)
            if scenario == "policy":
                shutil.copyfile(ROOT / "examples/demo/client.py", project / "client.py")
            env.update(SCENARIO=scenario, CRAB_TEST_PYTHON=shell_path(sys.executable),
                       PYTHONPATH=str(ROOT), CRAB_ENGINES="unknown" if scenario == "failure" else "none",
                       CRAB_FAIL_ON="low")
            result = subprocess.run([bash, "-c", script], cwd=project, env=env, capture_output=True, text=True,
                                    timeout=60)
            if scenario == "image-cache":
                self.assertEqual((project / ".crab-cache/trusted-db").read_text(), "seed")
            report = project / results / "report.json"
            if gate:
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertTrue(report.is_file())
                script = block_after(self.text.split("\ncrab-gate:\n", 1)[1], r"^    - \|$", 6)
                result = subprocess.run([bash, "-c", script], cwd=project, env=env, capture_output=True,
                                        text=True, timeout=60)
            if inspect:
                inspect(project)
            return result, (project / ".crab-cache").exists(), report.exists()

    @staticmethod
    def git(project, *args):
        subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", *args], cwd=project,
                       check=True, capture_output=True)

    def init(self, project):
        self.git(project, "init", "-q")
        (project / "app.py").write_text("print(1)\n")
        self.git(project, "add", "app.py")
        self.git(project, "commit", "-q", "-m", "init")

    def test_untracked_cache_is_used(self):
        def prepare(project):
            self.init(project)
            (project / ".crab-cache").mkdir()
            (project / ".crab-cache" / "db").write_text("cached")

        result, cache_back, report = self.run_scan(prepare)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertTrue(cache_back)
        self.assertTrue(report)

    def test_cache_miss_seeds_from_the_image(self):
        result, _, _ = self.run_scan(self.init, scenario="image-cache")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_empty_restored_cache_seeds_from_the_image(self):
        def prepare(project):
            self.init(project)
            (project / ".crab-cache").mkdir()

        result, _, _ = self.run_scan(prepare, scenario="image-cache")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def prepare_stale(self, project):
        self.init(project)
        old = project / "crab-results"
        old.mkdir()
        (old / "report.json").write_text("stale")
        self.git(project, "add", "-f", "crab-results/report.json")

    def test_gate_uses_current_scan_for_clean_and_policy_results(self):
        for scenario, expected in (("clean", 0), ("policy", 1)):
            with self.subTest(scenario=scenario):
                run, _, report = self.run_scan(self.prepare_stale, scenario=scenario, gate=True)
                self.assertEqual(run.returncode, expected, run.stdout + run.stderr)
                self.assertTrue(report)

    def test_failed_scan_never_publishes_old_or_partial_report(self):
        for scenario in ("failure", "partial", "missing"):
            with self.subTest(scenario=scenario):
                run, _, report = self.run_scan(self.prepare_stale, scenario=scenario)
                self.assertEqual(run.returncode, 2, run.stdout + run.stderr)
                self.assertFalse(report)

    def test_tracked_cache_is_refused(self):
        def prepare(project):
            self.init(project)
            (project / ".crab-cache").mkdir()
            (project / ".crab-cache" / "db").write_text("attacker database")
            self.git(project, "add", ".crab-cache/db")
            self.git(project, "commit", "-q", "-m", "cache")

        result, cache_back, report = self.run_scan(prepare)
        self.assertEqual(result.returncode, 2)
        self.assertIn("tracked", result.stdout)
        self.assertTrue(cache_back)
        self.assertFalse(report)

    def test_symlinked_cache_is_refused(self):
        def prepare(project):
            self.init(project)
            target = project.parent / "elsewhere"
            target.mkdir()
            try:
                os.symlink(target, project / ".crab-cache", target_is_directory=True)
            except OSError as error:
                self.skipTest(f"symlinks unavailable: {error}")

        result, _, report = self.run_scan(prepare)
        self.assertEqual(result.returncode, 2)
        self.assertIn("symlink", result.stdout)
        self.assertFalse(report)

    def test_unknown_tracking_state_is_refused(self):
        def prepare(project):
            (project / ".crab-cache").mkdir()

        result, cache_back, report = self.run_scan(prepare)
        self.assertEqual(result.returncode, 2)
        self.assertTrue(cache_back)
        self.assertFalse(report)

    def test_linked_results_parent_is_refused_without_following_it(self):
        def prepare(project):
            self.init(project)
            victim = project.parent / "victim"
            (victim / "results").mkdir(parents=True)
            (victim / "results" / "keep.txt").write_text("outside data")
            try:
                os.symlink(Path("..") / "victim", project / "out", target_is_directory=True)
            except OSError as error:
                self.skipTest(f"symlinks unavailable: {error}")

        def inspect(project):
            victim = project.parent / "victim"
            self.assertEqual(sorted(p.relative_to(victim).as_posix() for p in victim.rglob("*")),
                             ["results", "results/keep.txt"])

        result, _, report = self.run_scan(prepare, results="out/results", inspect=inspect)
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertIn("symlink in the artifact parent path", result.stdout)
        self.assertFalse(report)

    @unittest.skipIf(os.name == "nt", "POSIX permissions only")
    def test_results_folder_is_private(self):
        for results in ("crab-results", "reports/crab"):
            with self.subTest(results=results):
                def inspect(project):
                    self.assertEqual((project / results).stat().st_mode & 0o777, 0o700)

                result, _, report = self.run_scan(self.init, results=results, inspect=inspect)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertTrue(report)


class IgnoreFileTests(unittest.TestCase):
    def test_dockerignore_excludes_secrets_and_local_data(self):
        entries = set(read(ROOT / ".dockerignore").split())
        for entry in (".env", "**/.env", "*.env", "**/*.env", "scan", ".crab-cache", "**/node_modules"):
            self.assertIn(entry, entries)

    def test_gitignore_excludes_secrets_and_local_data(self):
        entries = set(read(ROOT / ".gitignore").split())
        for entry in (".env", "*.env", "/scan/", ".crab-cache/", "node_modules/"):
            self.assertIn(entry, entries)

    def test_scanner_image_copies_only_package_sources(self):
        text = read(ROOT / "deployments" / "docker" / "scanner.Dockerfile")
        self.assertNotRegex(text, r"^COPY \. ", re.MULTILINE)
        copies = re.findall(r"^COPY (?!--from)(.+) \S+$", text, re.MULTILINE)
        self.assertEqual(copies, ["deployments/docker/requirements-scanner.txt", "pyproject.toml LICENSE README.md",
                                  "crab_risk_scan/"])

    def test_scanner_cache_is_not_world_writable(self):
        text = read(ROOT / "deployments" / "docker" / "scanner.Dockerfile")
        self.assertNotIn("a+rw", text)
        self.assertIn("COPY --from=build --chown=10001:10001 /opt/crab/cache /opt/crab/cache", text)
        self.assertIn("chmod 0755 /opt/crab/cache", text)


class ReleaseWorkflowTests(unittest.TestCase):
    def test_release_promotes_the_indexes_used_for_native_smoke(self):
        workflow = read(ROOT / ".github/workflows/release.yml")
        stage = job_section(workflow, "stage")
        self.assertIn("push-by-digest=true", stage)
        self.assertNotIn("tags: ${{ steps.meta.outputs.tags }}", stage)
        self.assertIn("needs: stage", job_section(workflow, "deployment"))
        smoke = read(ROOT / ".github/workflows/offline-deployment.yml")
        for role in ("server", "scanner"):
            self.assertIn(f'--{role}-image "$(cat "$RUNNER_TEMP/refs/{role}.ref")"', smoke)
        promote = job_section(workflow, "images")
        self.assertIn('imagetools create "${args[@]}" "$ref"', promote)
        self.assertNotIn("build-push-action", promote)

    def test_images_and_build_jobs_are_gated(self):
        text = read(ROOT / ".github" / "workflows" / "release.yml")
        build = job_section(text, "build")
        self.assertIn('git merge-base --is-ancestor "$GITHUB_SHA" origin/main', build)
        controls = job_section(text, "controls")
        self.assertIn("github.event_name == 'push' && github.ref_type == 'tag'", controls)
        for job, environment in (("images", "release"), ("pypi", "pypi")):
            section = job_section(text, job)
            self.assertIn(f"\n    environment:\n      name: {environment}\n", section)
            needs = re.search(r"^    needs: \[(.+)\]$", section, re.MULTILINE)
            self.assertTrue({"build", "suite", "deployment", "controls", "public"} <= set(needs[1].split(", ")), job)
        # Publishing waits until both staged indexes resolve without credentials.
        public = job_section(text, "public")
        self.assertIn('imagetools inspect --raw "$ref"', public)
        self.assertNotIn("login-action", public)
        self.assertNotIn("packages:", public)


    def test_wheel_and_sdist_are_attested_before_upload_without_build_steps(self):
        text = read(ROOT / ".github" / "workflows" / "release.yml")
        attest = job_section(text, "attest-dist")
        self.assertIn("needs: [build, controls]", attest)
        self.assertIn("id-token: write", attest)
        self.assertNotIn("contents: write", attest)
        # Only the downloaded build output is signed: no checkout, script or package install holds the OIDC token.
        self.assertNotIn("run:", attest)
        self.assertEqual([re.sub(r"@.*", "", action) for action in re.findall(r"uses: (\S+)", attest)],
                         ["actions/download-artifact", "actions/attest-build-provenance"])
        needs = re.search(r"^    needs: \[(.+)\]$", job_section(text, "pypi"), re.MULTILINE)
        self.assertIn("attest-dist", needs[1].split(", "))

    def test_release_evidence_is_published_only_after_verification(self):
        text = read(ROOT / ".github" / "workflows" / "release.yml")
        evidence = job_section(text, "evidence")
        self.assertIn("if: github.event_name == 'push' && github.ref_type == 'tag'", evidence)
        self.assertIn("\n    environment:\n      name: release\n", evidence)
        needs = re.search(r"^    needs: \[(.+)\]$", evidence, re.MULTILINE)
        self.assertTrue({"build", "stage", "attest-dist", "verify-published"} <= set(needs[1].split(", ")))
        self.assertNotIn("--clobber", evidence)
        self.assertNotIn("gh release upload", evidence)
        for option in ("--cert-identity", "--source-ref", "--source-digest", "--signer-digest", "--deny-self-hosted-runners"):
            self.assertIn(option, evidence)
        # Draft first, complete uploads checked, then publish, then an anonymous read-back.
        order = ["-F draft=true", "--complete", "-F draft=false", "release_evidence.py verify"]
        positions = [evidence.index(marker) for marker in order]
        self.assertEqual(positions, sorted(positions))
        self.assertIn("name: release-evidence-${{ github.run_attempt }}", evidence)

    def test_documented_verification_pins_the_source_identity(self):
        text = read(ROOT / "docs" / "ci.md")
        section = text[text.index("### Verifying a release"):text.index("### Release settings")]
        for option in ("--cert-identity", "--source-ref", "--source-digest", "--signer-digest", "--deny-self-hosted-runners"):
            self.assertIn(option, section)
        self.assertNotIn("--owner", section)
        self.assertNotIn("--ignore-missing", section)
        self.assertNotRegex(section, r"oci://ghcr\.io/\S+:\d")


class RequirementTests(unittest.TestCase):
    def test_every_pinned_requirement_has_hashes(self):
        for path in REQUIREMENTS:
            logical = re.sub(r"\\\n", " ", read(path))
            packages = 0
            for line in logical.splitlines():
                line = line.split("#", 1)[0].strip()
                if not line:
                    continue
                packages += 1
                self.assertRegex(line, r"^[A-Za-z0-9_.-]+==[^\s;]+", f"{path.name}: {line}")
                self.assertRegex(line, r"--hash=sha256:[0-9a-f]{64}", f"{path.name}: {line}")
            self.assertGreater(packages, 1, path.name)

    def test_build_backend_is_pinned_and_locked(self):
        pin = re.search(r'^requires = \["setuptools==([\d.]+)"\]$', read(ROOT / "pyproject.toml"), re.MULTILINE)
        self.assertIsNotNone(pin)
        for path in REQUIREMENTS:
            self.assertRegex(read(path), rf"(?m)^setuptools=={re.escape(pin.group(1))} ", path.name)
        self.assertIn(f"setuptools=={pin.group(1)}", read(ROOT / "deployments" / "docker" / "build-requirements.in"))

    def test_images_install_with_require_hashes(self):
        for dockerfile, requirements in zip(DOCKERFILES, REQUIREMENTS):
            text = read(dockerfile)
            self.assertIn(f"deployments/docker/{requirements.name}", text)
            self.assertIn("pip install --require-hashes --no-deps -r /tmp/requirements.txt", text)
            self.assertRegex(text, r"pip install --no-deps --no-build-isolation \S+")
            self.assertEqual(len(re.findall(r"pip install", text)), 2, dockerfile.name)


class ScorecardWorkflowTests(unittest.TestCase):
    """Published Scorecard results are rejected unless the workflow keeps the API's publication rules."""

    @classmethod
    def setUpClass(cls):
        import yaml

        cls.workflow = yaml.safe_load(read(ROOT / ".github" / "workflows" / "scorecard.yml"))
        cls.jobs = cls.workflow["jobs"]

    def test_pull_requests_never_run_the_workflow(self):
        triggers = self.workflow.get("on", self.workflow.get(True))
        self.assertEqual(set(triggers), {"schedule", "workflow_dispatch"})

    def test_one_scorecard_job_holds_only_the_signing_permission(self):
        uses = {name: [step["uses"].split("@")[0] for step in job["steps"] if "uses" in step]
                for name, job in self.jobs.items()}
        scorecard_jobs = [name for name, actions in uses.items() if "ossf/scorecard-action" in actions]
        self.assertEqual(len(scorecard_jobs), 1, "the API picks an arbitrary job when several run Scorecard")
        name = scorecard_jobs[0]
        job = self.jobs[name]
        self.assertEqual(self.workflow["permissions"], {})
        for key in ("env", "defaults"):
            self.assertNotIn(key, self.workflow)
        # The API receives this job's GITHUB_TOKEN with the results, so it carries no other scope.
        self.assertEqual(job["permissions"], {"id-token": "write"})
        self.assertRegex(job["runs-on"], r"^ubuntu-")
        for key in ("env", "defaults", "container", "services"):
            self.assertNotIn(key, job)
        for step in job["steps"]:
            self.assertNotIn("run", step)
            self.assertIn(step["uses"].split("@")[0], SCORECARD_JOB_ACTIONS)
        scorecard, = (step for step in job["steps"] if step["uses"].startswith("ossf/scorecard-action@"))
        self.assertIn("github.repository == 'jarhu/crab-risk-scan'", scorecard["with"]["publish_results"])
        self.assertIs(scorecard["with"]["fail_on_publish_error"], True)
        for other, other_job in self.jobs.items():
            if other != name:
                self.assertNotIn("id-token", other_job.get("permissions", {}), other)

    def test_alerts_are_uploaded_only_for_the_verified_analyzed_commit(self):
        uploads = {name: job for name, job in self.jobs.items()
                   if any(step.get("uses", "").startswith("github/codeql-action/upload-sarif@") for step in job["steps"])}
        self.assertEqual(set(uploads), {"code-scanning"})
        upload = uploads["code-scanning"]
        for name, job in self.jobs.items():
            scopes = job.get("permissions", {})
            self.assertEqual("security-events" in scopes, name == "code-scanning", name)
        verify = self.jobs["verify"]
        self.assertEqual(verify["permissions"], {"contents": "read"})
        self.assertEqual(verify["outputs"], {"commit": "${{ steps.commit.outputs.commit }}"})
        step, = (step for step in verify["steps"] if step.get("id") == "commit")
        self.assertEqual(step["run"], 'python3 tests/deployment/scorecard_commit.py "$RESULTS"')
        self.assertIn("verify", upload["needs"])
        self.assertIn("needs.verify.result == 'success'", upload["if"])
        self.assertIn("needs.verify.outputs.commit == github.sha", upload["if"])
        sarif, = (step for step in upload["steps"] if step["uses"].startswith("github/codeql-action/upload-sarif@"))
        self.assertEqual(sarif["with"]["sha"], "${{ needs.verify.outputs.commit }}")
        self.assertEqual(sarif["with"]["ref"], "${{ github.ref }}")


class ScorecardSummaryTests(unittest.TestCase):
    COMMIT = "a" * 40
    RESULT = {
        "date": "2026-12-07", "repo": {"name": "github.com/jarhu/crab-risk-scan", "commit": COMMIT},
        "scorecard": {"version": "v5.7.0"}, "score": 6.4,
        "checks": [
            {"name": "Token-Permissions", "score": 10, "reason": "tokens follow least privilege",
             "documentation": {"url": "https://github.com/ossf/scorecard/blob/main/docs/checks.md#token-permissions"}},
            {"name": "Code-Review", "score": 0, "reason": "1/13 approved | *bold* [link](x)\n<b>`code`</b>"},
            {"name": "Signed-Releases", "score": -1, "reason": "no releases found"},
        ],
    }

    def summarize(self, result=None, raw=None, **environ):
        with tempfile.TemporaryDirectory() as directory:
            results = Path(directory) / "results.json"
            if raw is not None or result is not None:
                results.write_text(raw if raw is not None else json.dumps(result), encoding="utf-8")
            summary = Path(directory) / "summary.md"
            summary.touch()
            with contextlib.redirect_stdout(io.StringIO()) as stdout:
                status = scorecard_summary.main([str(results)], {"GITHUB_STEP_SUMMARY": str(summary), **environ})
            return status, summary.read_text(encoding="utf-8"), stdout.getvalue()

    def rows(self, text):
        return {re.sub(r"^\| \[?([\w-]+).*", r"\1", line): line for line in text.splitlines()
                if line.startswith("| ") and not line.startswith("| Check ")}

    def test_aggregate_and_every_check_are_listed_and_low_scores_pass(self):
        status, text, stdout = self.summarize(self.RESULT, GITHUB_SHA=self.COMMIT, RESULTS_PUBLISHED="true",
                                              PUBLICATION_STATUS="201")
        self.assertEqual(status, 0)
        self.assertIn("Aggregate score: **6.4 / 10**", text)
        self.assertIn("Published to api.scorecard.dev: yes (status: 201)", text)
        rows = self.rows(text)
        self.assertEqual(set(rows), {"Token-Permissions", "Code-Review", "Signed-Releases"})
        self.assertIn("| 10 |", rows["Token-Permissions"])
        self.assertIn("| 0 |", rows["Code-Review"])
        self.assertIn("| ? |", rows["Signed-Releases"])
        self.assertNotIn("::warning", stdout)

    def test_reason_text_cannot_break_the_table(self):
        row = self.rows(self.summarize(self.RESULT)[1])["Code-Review"]
        self.assertEqual(len(re.findall(r"(?<!\\)\|", row)), 4)
        self.assertNotRegex(row, r"(?<!\\)[<>`*\[\]]")

    def test_scan_of_another_commit_is_flagged(self):
        status, text, stdout = self.summarize(self.RESULT, GITHUB_SHA="b" * 40)
        self.assertEqual(status, 0)
        self.assertIn("not the workflow commit bbbbbbbbbbbb. The SARIF was not uploaded to code scanning", text)
        self.assertIn("::warning title=Scorecard::", stdout)

    def test_missing_result_fails_unless_publication_was_skipped(self):
        status, text, _ = self.summarize(PUBLICATION_STATUS="skipped")
        self.assertEqual(status, 0)
        self.assertIn("Publication was skipped", text)
        self.assertIn("SARIF was not uploaded to code scanning", text)
        for environ in ({"PUBLICATION_STATUS": "201"}, {}):
            status, text, stdout = self.summarize(**environ)
            self.assertEqual(status, 1)
            self.assertIn("::error title=Scorecard::results.json is missing", stdout)
            self.assertEqual(text, "")

    def test_unreadable_result_fails_clearly(self):
        for raw in ("{", json.dumps({"score": 5}), json.dumps({**self.RESULT, "checks": [{"name": "X"}]})):
            status, text, stdout = self.summarize(raw=raw)
            self.assertEqual(status, 1, raw)
            self.assertIn("::error title=Scorecard::cannot read results.json", stdout)
            self.assertEqual(text, "")


class ScorecardCommitTests(unittest.TestCase):
    """The SARIF upload is allowed only when results.json of the same scan names the workflow commit."""

    COMMIT = "a" * 40

    def verify(self, result=None, raw=None, **environ):
        with tempfile.TemporaryDirectory() as directory:
            results = Path(directory) / "results.json"
            if raw is not None or result is not None:
                results.write_text(raw if raw is not None else json.dumps(result), encoding="utf-8")
            output = Path(directory) / "output"
            output.touch()
            with contextlib.redirect_stdout(io.StringIO()) as stdout:
                status = scorecard_commit.main([str(results)], {"GITHUB_OUTPUT": str(output), **environ})
            return status, output.read_text(encoding="utf-8"), stdout.getvalue()

    def result(self, commit):
        return {"repo": {"name": "github.com/jarhu/crab-risk-scan", "commit": commit}, "score": 5, "checks": []}

    def test_matching_commit_allows_the_upload(self):
        status, output, stdout = self.verify(self.result(self.COMMIT), GITHUB_SHA=self.COMMIT)
        self.assertEqual(status, 0)
        self.assertEqual(output, f"commit={self.COMMIT}\n")
        self.assertNotIn("::error", stdout)

    def test_scan_of_another_commit_refuses_the_upload(self):
        for status_code in ("201", "500", "skipped", ""):
            status, output, stdout = self.verify(self.result("b" * 40), GITHUB_SHA=self.COMMIT,
                                                 PUBLICATION_STATUS=status_code)
            self.assertEqual(status, 1, status_code)
            self.assertEqual(output, "", status_code)
            self.assertIn("::error title=Scorecard upload::Scorecard analyzed bbbbbbbbbbbb, not the workflow commit "
                          "aaaaaaaaaaaa. The SARIF is not uploaded", stdout)

    def test_unknown_commit_never_allows_the_upload(self):
        # Without results.json only the SARIF remains, and it records no repository commit.
        status, output, stdout = self.verify(GITHUB_SHA=self.COMMIT, PUBLICATION_STATUS="skipped")
        self.assertEqual((status, output), (0, ""))
        self.assertIn("::warning title=Scorecard upload::Publication was skipped", stdout)
        for status_code in ("201", "error", ""):
            status, output, stdout = self.verify(GITHUB_SHA=self.COMMIT, PUBLICATION_STATUS=status_code)
            self.assertEqual((status, output), (1, ""), status_code)
            self.assertIn("::error title=Scorecard upload::results.json is missing", stdout)
        for raw in ("{", json.dumps({"repo": {}}), json.dumps(self.result(self.COMMIT[:12])),
                    json.dumps(self.result(self.COMMIT.upper())), json.dumps(self.result(None))):
            status, output, stdout = self.verify(raw=raw, GITHUB_SHA=self.COMMIT)
            self.assertEqual((status, output), (1, ""), raw)
            self.assertIn("::error title=Scorecard upload::cannot read results.json", stdout)
        for workflow_sha in ("", "HEAD", self.COMMIT[:12]):
            status, output, _ = self.verify(self.result(self.COMMIT), GITHUB_SHA=workflow_sha)
            self.assertEqual((status, output), (1, ""), workflow_sha)


if __name__ == "__main__":
    sys.exit(unittest.main())
