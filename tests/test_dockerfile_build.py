"""Opt-in Dockerfile build-input checks (#88): secret-like ARG/ENV and unverified remote inputs."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
import zipfile
from pathlib import Path
from unittest import mock

from crab_risk_scan import dockerfile_build
from crab_risk_scan.dockerfile_build import inspect
from crab_risk_scan.pipeline import LIMIT
from test_reports import ROOT, validate

FIXTURES = ROOT / "tests/fixtures/dockerfile_build"
HEX = "0123456789abcdef" * 4
COMMIT = "89abcdef01234567" * 2 + "89abcdef"
# Synthetic, assembled at runtime so the repository holds no token-shaped literal.
CANARY = "ghp_" + "SYNTHETICCANARY0001" + "k7Qz2RmX9vLb4TfNw"
KEY = "5a" * 32
FLAG = "--dockerfile-build-checks"


def cli(*args, env=None):
    return subprocess.run([sys.executable, "-m", "crab_risk_scan", *map(str, args)], capture_output=True,
                          text=True, cwd=ROOT, env=env)


def hits(text):
    found, reasons = inspect(text)
    return [(h.rule, h.dockerfile_build) for h in found], reasons


def rules(text):
    return [rule for rule, _ in hits(text)[0]]


def env_without_key(**extra):
    environ = {name: value for name, value in os.environ.items() if name != "CRAB_CREDENTIAL_KEY"}
    environ.update(extra)
    return environ


class UnitTests(unittest.TestCase):
    def test_secret_names_and_lookalikes(self):
        positives = {"ARG NPM_TOKEN": ("CRAB-BUILD-001", "none"),
                     "ENV DB_PASSWORD=changeme": ("CRAB-BUILD-002", "literal"),
                     "ARG apiKey": ("CRAB-BUILD-001", "none"),
                     "ENV AWS_SECRET_ACCESS_KEY=$X": ("CRAB-BUILD-001", "reference"),
                     "ENV CLIENT_SECRET=${X}": ("CRAB-BUILD-001", "reference"),
                     "ARG api-token": ("CRAB-BUILD-001", "none"),
                     "ENV npm.token=$T": ("CRAB-BUILD-001", "reference"),
                     "ARG GH_TOKEN=": ("CRAB-BUILD-001", "none"),
                     "ENV DB_PWD 1234": ("CRAB-BUILD-002", "literal"),
                     "ARG SSH_PRIVATE_KEY=${KEY:-fallback}": ("CRAB-BUILD-002", "literal")}
        for line, (rule, value) in positives.items():
            with self.subTest(line=line):
                found, reasons = hits(f"FROM a\n{line}\n")
                self.assertEqual(reasons, [])
                self.assertEqual([(r, e["signal"], e["value"]) for r, e in found],
                                 [(rule, "secret_declaration", value)])
        lookalikes = ["ARG TOKEN_FILE", "ARG PASSWORD_PATH", "ARG PUBLIC_KEY", "ARG GPG_KEY", "ARG AWS_ACCESS_KEY_ID",
                      "ENV TOKENIZERS_PARALLELISM=false", "ENV PATH=/x:$PATH", f"ARG PWSH_SHA256_AMD64={HEX}",
                      "ARG SECRETS_ENABLED=true", "ENV TOKEN_EXPIRY_SECONDS=3600", "ENV SECRET_MANAGER=vault",
                      "ARG API_TOKEN=false", "ENV PWD /app", "ARG SECRET_KEY_BASE_URL=https://x",
                      # Configuration of a credential, with a numeric or word value.
                      "ENV TOKEN_REFRESH_INTERVAL=60", "ENV PASSWORD_HASH_ROUNDS=10", "ENV TOKEN_AUDIENCE=api",
                      "ENV PASSWORD_POLICY=strict", "ENV SECRET_ROTATION_DAYS=30", "ENV PASSWORD_REQUIRED=1",
                      "ARG PBKDF2_PASSWORD_ITERATIONS=600000", "ENV PASSWORD_MIN_LENGTH=12",
                      "ENV TOKEN_ALGORITHM=RS256", "ENV TOKEN_FORMAT=jwt", "ENV API_KEY_SIZE=32",
                      "ENV TOKEN_LIFETIME_HOURS=2", "ENV SECRET_COUNT=3", "ENV TOKEN_SCOPE=read",
                      # Standard variables that hold the path of a credentials file.
                      "ENV GOOGLE_APPLICATION_CREDENTIALS=/app/key.json",
                      "ENV CLOUDSDK_AUTH_CREDENTIAL_FILE_OVERRIDE=/run/key.json"]
        for line in lookalikes:
            with self.subTest(line=line):
                self.assertEqual(hits(f"FROM a\n{line}\n"), ([], []))

    def test_mixed_instruction_emits_only_credential_rule(self):
        found, _ = hits("FROM a\nENV A_TOKEN=$X B_PASSWORD=lit\n")
        self.assertEqual([(r, e.get("name")) for r, e in found], [("CRAB-BUILD-002", "B_PASSWORD")])
        found, _ = hits("FROM a\nARG A_TOKEN B_PASSWORD\n")
        self.assertEqual([(r, e["name"]) for r, e in found], [("CRAB-BUILD-001", "A_TOKEN"),
                                                               ("CRAB-BUILD-001", "B_PASSWORD")])

    def test_buildkit_secret_mount_recognized(self):
        mount = "RUN --mount=type=secret,id=npm_token,env=NPM_TOKEN npm ci\n"
        self.assertEqual(hits("FROM a\n" + mount), ([], []))
        found, _ = hits("FROM a AS one\n" + mount + "ARG NPM_TOKEN\nFROM b\nARG NPM_TOKEN\n")
        self.assertEqual([(e["stage"], e["secret_mount"]) for _, e in found], [(0, True), (1, False)])
        found, _ = hits("FROM a\nRUN --mount=type=secret,target=/run/secrets/api_token make\nARG API_TOKEN\n")
        self.assertTrue(found[0][1]["secret_mount"])
        found, _ = hits("ARG NPM_TOKEN\nFROM a\n" + mount)
        self.assertEqual((found[0][1]["secret_mount"], "stage" in found[0][1]), (False, False))

    def test_pipe_to_shell_variants(self):
        url = "https://example.invalid/install.sh"
        for run in (f"curl -fsSL {url} | sh", f"wget -qO- {url} | sudo -E bash -s -- x", f"curl {url} | python3",
                    f"bash <(curl -s {url})", f'sh -c "$(curl -fsSL {url})"', f'eval "$(wget -qO- {url})"',
                    f'["sh", "-c", "curl {url} | sh"]', f"if true; then curl {url} | sh; fi",
                    f"curl {url} 2>&1 | /bin/bash", f"curl {url} |& sh",
                    # Path-qualified and argument-taking wrappers before the command word.
                    f"curl -fsSL {url} | /usr/bin/env bash", f"curl -fsSL {url} | /usr/bin/sudo bash",
                    f"/usr/bin/env curl -fsSL {url} | sh", f"timeout 60 curl -fsSL {url} | sh",
                    f"timeout -s KILL -k 5 60 curl {url} | sh", f"nice -n 10 curl {url} | sh",
                    f"stdbuf -oL curl {url} | nice -5 bash", f"/usr/bin/time curl {url} | /usr/bin/nohup sh",
                    # A substituted download given to an interpreter as inline code, or piped on by its command.
                    f'python3 -c "$(curl -fsSL {url})"', f'perl -e "$(wget -qO- {url})"',
                    f'bash -x -c "$(curl {url})"', f"echo $(curl -s {url}) | sh",
                    # The pipe after a group closer belongs to the group's download.
                    f"{{ curl -fsSL {url}; }} | sh", f"if true; then curl {url}; fi | sh"):
            with self.subTest(run=run):
                found, _ = hits(f"FROM a\nRUN {run}\n")
                self.assertEqual(found, [("CRAB-BUILD-003", {"signal": "pipe_to_shell", "instruction": "RUN",
                                                             "stage": 0, "source": "https"})])

    def test_shell_precision_negatives(self):
        url = "https://example.invalid/f"
        for run in ("python -m venv /opt/v && pip install x", "npm install nodemon", "node build.js",
                    f"curl -fsSL {url} | sha256sum -c -", 'echo "curl is used later"'):
            with self.subTest(run=run):
                self.assertEqual(hits(f"FROM a\nRUN {run}\n"), ([], []))
        for run in (f"curl {url}.tgz | tar xz", f"curl {url} | shellcheck -",
                    # A download substituted into an argument or a variable is not executed by a shell.
                    f"export V=$(curl -s {url})", f"echo $(curl -s {url}) > /v", f"export V=`wget -qO- {url}`",
                    f"diff <(curl -s {url}) f", f"sh x.sh $(curl -s {url})",
                    f"bash -c 'V=$(curl -s {url}); echo $V'", f"{{ curl -o f {url}; }}; sh f"):
            with self.subTest(run=run):
                self.assertEqual(rules(f"FROM a\nRUN {run}\n"), ["CRAB-BUILD-004"])

    def test_download_verification_recognized(self):
        url = "https://example.invalid/f"
        found, _ = hits(f"FROM a\nRUN curl -o f {url} && tar xf f\n")
        self.assertEqual(found, [("CRAB-BUILD-004", {"signal": "run_download", "instruction": "RUN", "stage": 0,
                                                     "source": "https"})])
        for check in (f'echo "{HEX}  f" | sha256sum -c -', f"sha512sum --check f.sha512",
                      "shasum -a 256 -c f.sha256", "gpg --batch --verify f.asc f", "gpgv f.asc f",
                      "cosign verify-blob --key k.pub --signature f.sig f", "minisign -Vm f -P key",
                      "signify -C -p key.pub -x f.sha256", "openssl dgst -sha256 -verify k.pem -signature f.sig f"):
            with self.subTest(check=check):
                self.assertEqual(rules(f"FROM a\nRUN curl -o f {url} && {check} && tar xf f\n"), [])
        for weak in ("echo x | md5sum -c", "echo x | sha1sum -c", "sha256sum f", "shasum -a 1 -c f.sha1"):
            with self.subTest(weak=weak):
                self.assertEqual(rules(f"FROM a\nRUN curl -o f {url} && {weak}\n"), ["CRAB-BUILD-004"])
        self.assertEqual(hits("FROM a\nRUN curl $URL -o f\n")[0][0][1]["source"], "variable")
        self.assertEqual(hits("FROM a\nRUN wget http://example.invalid/f\n")[0][0][1]["source"], "http")
        self.assertEqual(hits("FROM a\nRUN curl -O ftp://example.invalid/f\n")[0][0][1]["source"], "ftp")
        self.assertEqual(rules(f"FROM a\nRUN for x in 1; do curl -o f {url}; done\n"), ["CRAB-BUILD-004"])
        self.assertEqual(rules("FROM a\nRUN echo u | xargs -n 1 curl -O\n"), ["CRAB-BUILD-004"])
        self.assertEqual(rules("FROM a\nRUN echo u | /usr/bin/xargs -n 1 curl -O\n"), ["CRAB-BUILD-004"])
        self.assertEqual(rules(f"FROM a\nRUN timeout 60 curl -fsSLo f {url} && tar xf f\n"), ["CRAB-BUILD-004"])
        self.assertEqual(rules(f"FROM a\nRUN V=$(curl -s {url})\n"), ["CRAB-BUILD-004"])
        self.assertEqual(rules("FROM a\nRUN curl --version\n"), [])
        self.assertEqual(rules("FROM a\nRUN echo $(curl --version)\n"), [])
        # A check that is not reached on success, or whose failure is discarded, does not verify.
        for neutral in ("gpg --verify f.asc f || true", "sha256sum -c f.sum || :", "true || sha256sum -c f.sum",
                        "{ sha256sum -c f.sum; } || true"):
            with self.subTest(neutral=neutral):
                self.assertEqual(rules(f"FROM a\nRUN curl -o f {url} && {neutral}\n"), ["CRAB-BUILD-004"])
        self.assertEqual(rules(f"FROM a\nRUN curl -o f {url} && sha256sum -c f.sum || exit 1\n"), [])
        # Verification counts only inside the same RUN instruction (documented limit).
        self.assertEqual(rules(f"FROM a\nRUN curl -o f {url}\nRUN echo '{HEX}  f' | sha256sum -c -\n"),
                         ["CRAB-BUILD-004"])
        self.assertEqual(len(rules(f"FROM a\nRUN curl -o f {url} && curl -o g {url}\n")), 1)

    def test_remote_add(self):
        url = "https://example.invalid"
        cases = {f"ADD {url}/x.tgz /x": "https", "ADD http://example.invalid/x.tgz /x": "http",
                 f"ADD --checksum=sha512:{HEX * 2} {url}/x.tgz /x": "https",
                 f"ADD --checksum=sha256:{HEX[:-1]} {url}/x.tgz /x": "https",
                 f"ADD {url}/r.git#main /src": "git", "ADD git@example.invalid:org/r.git /src": "git",
                 "ADD git://example.invalid/r.git /src": "git", "ADD ssh://git@example.invalid/r.git /src": "git",
                 f"ADD --checksum={COMMIT[:7]} {url}/r.git#v1 /src": "git",
                 f'ADD ["{url}/x", "/x"]': "https", f"ADD local.txt {url}/x.tgz /x/": "https"}
        for line, source in cases.items():
            with self.subTest(line=line):
                found, _ = hits(f"FROM a\n{line}\n")
                self.assertEqual(found, [("CRAB-BUILD-004", {"signal": "remote_add", "instruction": "ADD",
                                                             "stage": 0, "source": source})])
        for line in (f"ADD --checksum=sha256:{HEX} {url}/x.tgz /x", f"ADD {url}/r.git#{COMMIT} /src",
                     f"ADD {url}/r.git#{COMMIT}:sub /src", f"ADD git@example.invalid:org/r.git#{COMMIT} /src",
                     f"ADD git://example.invalid/r.git#{COMMIT} /src", f"ADD --checksum={COMMIT} {url}/r.git#v1 /s",
                     "ADD $URL /x", f"COPY {url}/x /x", "ADD local.tgz /x", "ADD --chown=1:1 . /src"):
            with self.subTest(line=line):
                self.assertEqual(hits(f"FROM a\n{line}\n"), ([], []))

    def test_multistage_multiline_and_heredoc_evidence(self):
        text = ("ARG GLOBAL_TOKEN\nFROM a AS one\nARG FIRST_TOKEN\nFROM b AS two\n"
                "RUN apt-get update \\\n    # a comment inside the continuation\n"
                "    && curl -o f https://example.invalid/f \\\n    && true\nFROM c\nARG THIRD_TOKEN\n")
        found, _ = inspect(text)
        self.assertEqual([(h.rule, h.line, h.end_line, h.dockerfile_build.get("stage")) for h in found],
                         [("CRAB-BUILD-001", 1, None, None), ("CRAB-BUILD-001", 3, None, 0),
                          ("CRAB-BUILD-004", 5, 8, 1), ("CRAB-BUILD-001", 10, None, 2)])
        backtick = "# escape=`\n" + text.replace("\\\n", "`\n").replace("ARG GLOBAL_TOKEN\n", "")
        found, _ = inspect(backtick)
        self.assertEqual([(h.line, h.end_line) for h in found if h.rule == "CRAB-BUILD-004"], [(5, 8)])
        # Without the directive the backtick is not an escape: the continuation is not joined.
        self.assertNotIn("CRAB-BUILD-004", rules(backtick.replace("# escape=`\n", "# a comment\n")))
        heredoc = ("FROM a\nRUN <<EOF\nset -e\ncurl -fsSL https://example.invalid/i.sh | sh\nEOF\n"
                   "COPY <<EOF /x\ncurl https://example.invalid/i.sh | sh\nEOF\n"
                   "RUN python3 <<EOF\ncurl https://example.invalid/i.sh | sh\nEOF\n"
                   "RUN <<EOF\n#!/usr/bin/env python3\ncurl https://example.invalid/i.sh | sh\nEOF\n"
                   "RUN <<-EOF bash\n\tcurl https://example.invalid/i.sh | sh\n\tEOF\n")
        found, reasons = inspect(heredoc)
        self.assertEqual(reasons, [])
        self.assertEqual([(h.rule, h.line, h.end_line) for h in found],
                         [("CRAB-BUILD-003", 2, 5), ("CRAB-BUILD-003", 16, 18)])
        self.assertEqual(inspect('FROM a\nRUN echo "<<EOF"\nARG A_TOKEN\n')[0][0].line, 3)
        # BuildKit also accepts a descriptor prefix and a delimiter that is not an identifier.
        for opener, end in (("3<<EOF cat", "EOF"), ("cat <<EOF-1", "EOF-1"), ("cat <<-'E.O.F'", "\tE.O.F")):
            with self.subTest(opener=opener):
                self.assertEqual(hits(f"FROM a\nRUN {opener}\nENV PASSWORD=hunter2\n{end}\n"), ([], []))
        # A here-string is not a heredoc: the next line is an instruction.
        self.assertEqual(rules('FROM a\nRUN cat <<<"x"\nENV PASSWORD=hunter2\n'), ["CRAB-BUILD-002"])
        found, reasons = inspect("FROM a\nRUN <<EOF\ncurl https://example.invalid/i.sh | sh\n")
        self.assertEqual(reasons, ["dockerfile_build_heredoc_unterminated"])
        self.assertEqual([(h.rule, h.line, h.end_line) for h in found], [("CRAB-BUILD-003", 2, 4)])
        # A CRLF file reports the same lines.
        crlf, _ = inspect(text.replace("\n", "\r\n"))
        self.assertEqual([(h.line, h.end_line) for h in crlf], [(h.line, h.end_line) for h in inspect(text)[0]])

    def test_linear_time_on_hostile_input(self):
        size = LIMIT - 64
        for name, text in {"curl": "FROM a\nRUN " + "curl " * (size // 5) + "\n",
                           "pipes": "FROM a\nRUN " + "curl https://x | " * (size // 18) + "\n",
                           "substitutions": "FROM a\nRUN echo " + "$(curl x " * (size // 9) + "\n",
                           "value": "FROM a\nENV A_TOKEN=" + "x" * size + "\n",
                           "reference": "FROM a\nENV A_TOKEN=" + "$a" * (size // 2) + "!\n",
                           "quote": 'FROM a\nENV A_TOKEN="' + "\\x" * (size // 2) + "\n",
                           "names": "FROM a\nARG " + "X_TOKEN " * (size // 8) + "\n",
                           "heredocs": "FROM a\nRUN " + "<<A " * (size // 4) + "\n",
                           "continuations": "FROM a\n" + "RUN x \\\n" * (size // 8),
                           "flags": "FROM a\nRUN " + "--mount=type=secret,id=x " * (size // 25) + "\n",
                           "add": "FROM a\nADD " + "https://x " * (size // 10) + "\n"}.items():
            with self.subTest(name=name):
                started = time.monotonic()
                inspect(text)
                self.assertLess(time.monotonic() - started, 5)

    def test_deeply_nested_brackets_are_shell_form(self):
        # The JSON scanner exhausts the recursion limit; Docker reads unparsable JSON as shell form, and the
        # instruction must not discard the file's other findings.
        for keyword in ("RUN", "ADD", "COPY"):
            with self.subTest(keyword=keyword):
                text = f"FROM a\nARG NPM_TOKEN\n{keyword} " + "[" * 20000 + " /x\n"
                self.assertEqual(rules(text), ["CRAB-BUILD-001"])
                self.assertEqual(hits(text)[1], [])

    def test_unevaluated_rules(self):
        everything = {"crab/CRAB-BUILD-001", "crab/CRAB-BUILD-002", "crab/CRAB-BUILD-003", "crab/CRAB-BUILD-004"}
        scope = {"status": "complete", "targets": 1, "findings": 0, "reasons": []}
        self.assertEqual(dockerfile_build.unevaluated_rules({"container_coverage": {"dockerfile-build": scope}}),
                         set())
        absent = {"status": "skipped", "targets": 0, "findings": 0, "reasons": ["not_applicable"]}
        self.assertEqual(dockerfile_build.unevaluated_rules({"container_coverage": {"dockerfile-build": absent}}),
                         set())
        for head in ({}, {"container_coverage": {}}, {"container_coverage": {"dockerfile-build": dict(
                scope, status="partial", reasons=["size_limit"])}}, {"container_coverage": []}, None):
            with self.subTest(head=head):
                self.assertEqual(dockerfile_build.unevaluated_rules(head), everything)
        try:
            from crab_risk_scan.server.history import coverage_subset
        except ImportError:
            return
        report = {"container_coverage": {"dockerfile-build": scope}, "policy": {}}
        self.assertEqual(dockerfile_build.unevaluated_rules(coverage_subset(report)), set())


class CliTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.folder = Path(scratch.name)
        self.root = self.folder / "app"
        self.root.mkdir()
        self.outputs = 0

    def scan(self, expected, *args, command="scan", env=None, root=None):
        root = root or self.root
        if command == "ci":
            self.outputs += 1
            out = self.folder / f"ci-{self.outputs}"
            run = cli("ci", root, "--engines", "none", "--output-dir", out, *args, env=env)
            stdout = (out / "report.json").read_text(encoding="utf-8") if (out / "report.json").exists() else ""
        else:
            run = cli("scan", root, "--engines", "none", *args, env=env)
            stdout = run.stdout
        self.assertEqual(run.returncode, expected, run.stderr + stdout[:2000])
        self.assertNotIn(CANARY, run.stdout + run.stderr)
        return validate(json.loads(stdout))

    def save(self, name, doc):
        path = self.folder / name
        path.write_text(json.dumps(doc), encoding="utf-8")
        return path

    def use(self, fixture):
        shutil.copyfile(FIXTURES / fixture / "Dockerfile", self.root / "Dockerfile")

    def test_cli_statuses_and_schema(self):
        expected = [("CRAB-BUILD-001", 4, None, 0), ("CRAB-BUILD-002", 5, 6, 0), ("CRAB-BUILD-003", 10, 11, 1),
                    ("CRAB-BUILD-004", 7, None, 0)]
        for command in ("scan", "ci"):
            with self.subTest(command=command):
                self.use("corrected")
                clean = self.scan(0, FLAG, command=command)
                self.assertEqual(clean["container_coverage"]["dockerfile-build"],
                                 {"status": "complete", "targets": 1, "findings": 0, "reasons": []})
                self.assertEqual(clean["findings"], [])
                self.use("failing")
                failing = self.scan(1, FLAG, command=command, env=env_without_key())
                if command == "scan":
                    self.assertEqual(failing, self.scan(1, FLAG, env=env_without_key()))
                self.assertEqual(sorted((f["rule"], f["line"], f.get("end_line"), f["dockerfile_build"]["stage"])
                                        for f in failing["findings"]), expected)
                for finding in failing["findings"]:
                    self.assertEqual((finding["producer"], finding["module"], finding["category"], finding["kind"]),
                                     ("crab", "Burrow", "iac", "review"))
                self.assertEqual(failing["container_coverage"]["dockerfile-build"]["findings"], 4)
                (self.root / "bad.Dockerfile").write_text('FROM alpine\nENV A_TOKEN="x\nUSER 10001\n')
                broken = self.scan(2, FLAG, command=command, env=env_without_key())
                self.assertEqual(len(broken["findings"]), 4)
                self.assertEqual(broken["errors"], [{"path": "bad.Dockerfile",
                                                     "reason": "dockerfile_build_unparsed.line-2"}])
                self.assertEqual(broken["container_coverage"]["dockerfile-build"],
                                 {"status": "partial", "targets": 2, "findings": 4,
                                  "reasons": ["dockerfile_build_unparsed.line-2"]})
                (self.root / "bad.Dockerfile").unlink()

    def test_dockerfile_scope_unchanged_with_flag(self):
        self.use("failing")
        (self.root / "root.Dockerfile").write_text("FROM a\nARG A_TOKEN\nUSER root\n")
        plain = self.scan(1)
        flagged = self.scan(1, FLAG, env=env_without_key())
        self.assertEqual(plain["container_coverage"]["dockerfile"], flagged["container_coverage"]["dockerfile"])
        self.assertEqual(plain["container_coverage"]["dockerfile"]["findings"], 1)
        self.assertNotIn("dockerfile-build", plain["container_coverage"])
        self.assertEqual([f["rule"] for f in plain["findings"]], ["CRAB-CTR-001"])
        ctr = [f for f in flagged["findings"] if f["rule"] == "CRAB-CTR-001"]
        self.assertEqual(ctr, plain["findings"])

    def test_oversized_and_symlinked_dockerfile(self):
        (self.root / "Dockerfile").write_text("FROM a\nARG A_TOKEN\n" + "#" * LIMIT + "\nUSER 10001\n")
        report = self.scan(2, FLAG)
        self.assertEqual(report["errors"], [{"path": "Dockerfile", "reason": "size_limit"}])
        self.assertEqual(report["findings"], [])
        for scope in ("dockerfile", "dockerfile-build"):
            self.assertEqual(report["container_coverage"][scope]["reasons"], ["size_limit"])
            self.assertEqual(report["container_coverage"][scope]["status"], "partial")
        (self.root / "Dockerfile").unlink()
        outside = self.folder / "outside.Dockerfile"
        shutil.copyfile(FIXTURES / "failing" / "Dockerfile", outside)
        try:
            (self.root / "Dockerfile").symlink_to(outside)
        except (OSError, NotImplementedError):
            self.skipTest("symbolic links are not available")
        report = self.scan(0, FLAG)
        self.assertEqual(report["findings"], [])
        self.assertEqual(report["container_coverage"]["dockerfile-build"],
                         {"status": "skipped", "targets": 0, "findings": 0, "reasons": ["not_applicable"]})

    def test_opt_in_default_unchanged(self):
        self.use("failing")
        report = self.scan(0)
        self.assertNotIn("dockerfile-build", report["container_coverage"])
        self.assertEqual(report["findings"], [])
        demo = ROOT / "examples/demo"
        plain = cli("scan", demo, "--engines", "none")
        flagged = cli("scan", demo, "--engines", "none", FLAG)
        self.assertEqual((plain.returncode, flagged.returncode), (1, 1))
        plain, flagged = json.loads(plain.stdout), validate(json.loads(flagged.stdout))
        self.assertNotIn("dockerfile-build", plain["container_coverage"])
        self.assertEqual(flagged["container_coverage"].pop("dockerfile-build"),
                         {"status": "complete", "targets": 1, "findings": 0, "reasons": []})
        self.assertEqual(plain, flagged)

    def test_literal_is_credential_and_never_exposed(self):
        source = f"FROM alpine\n# {CANARY}\nENV API_TOKEN={CANARY}\nUSER 10001\n"
        (self.root / "Dockerfile").write_text(source)
        report = self.scan(1, FLAG, env=env_without_key())
        finding, = report["findings"]
        self.assertEqual((finding["rule"], finding["dockerfile_build"]["detector"], finding["cwe"]),
                         ("CRAB-BUILD-002", "github-token", ["CWE-798"]))
        self.assertNotIn("credential_identity", finding)
        self.assertEqual(report["credential_identity"], {"key": "missing", "unidentified": 1})
        saved = self.save("report.json", report)
        for fmt in ("json", "sarif", "markdown", "html", "csv", "codequality", "vex"):
            with self.subTest(format=fmt):
                run = cli("report", saved, "--format", fmt)
                self.assertEqual(run.returncode, 0, run.stderr)
                self.assertNotIn(CANARY, run.stdout + run.stderr)
        try:
            import docx  # noqa: F401
        except ImportError:
            pass
        else:
            out = self.folder / "report.docx"
            self.assertEqual(cli("report", saved, "--output", out).returncode, 0)
            with zipfile.ZipFile(out) as archive:
                for name in archive.namelist():
                    self.assertNotIn(CANARY.encode(), archive.read(name))
        keyed = env_without_key(CRAB_CREDENTIAL_KEY=KEY)
        first, = self.scan(1, FLAG, env=keyed)["findings"]
        self.assertEqual(first["credential_identity"], "hmac-sha256-v1")
        (self.root / "Dockerfile").write_text("LABEL a=b\n" + source)
        shifted, = self.scan(1, FLAG, env=keyed)["findings"]
        self.assertEqual((shifted["line"], shifted["fingerprint"]), (4, first["fingerprint"]))
        exceptions = self.save("exceptions.json", {"version": 2, "exceptions": [
            {"fingerprint": first["fingerprint"], "status": "accepted", "reason": "Synthetic fixture",
             "reviewer": "security-team"}]})
        self.assertTrue(self.scan(0, FLAG, "--exceptions", exceptions, env=keyed)["findings"][0]["suppressed"])
        unkeyed = self.scan(1, FLAG, env=env_without_key())["findings"][0]
        exceptions = self.save("exceptions.json", {"version": 2, "exceptions": [
            {"fingerprint": unkeyed["fingerprint"], "status": "accepted", "reason": "Synthetic fixture",
             "reviewer": "security-team"}]})
        report = self.scan(1, FLAG, "--exceptions", exceptions, env=env_without_key())
        self.assertFalse(report["findings"][0]["suppressed"])

    def test_nonconforming_name_validates(self):
        long_name = "A_" + "x" * 200 + "_TOKEN"
        (self.root / "Dockerfile").write_text(f"FROM alpine\nARG {long_name}\nARG api-token\nUSER 10001\n")
        report = self.scan(1, FLAG)
        evidence = {f["line"]: f["dockerfile_build"] for f in report["findings"]}
        self.assertNotIn("name", evidence[2])
        self.assertEqual(evidence[3]["name"], "api-token")
        self.assertNotIn(long_name, json.dumps(report))

    def test_reconcile_checkov_and_gitleaks(self):
        self.use("failing")
        leaks = self.save("gitleaks.json", [
            {"RuleID": "generic-api-key", "File": "Dockerfile", "StartLine": 6, "EndLine": 6,
             "Secret": "SYNTHETIC_CANARY", "Match": "SYNTHETIC_CANARY"},
            {"RuleID": "generic-api-key", "File": "Dockerfile", "StartLine": 2, "EndLine": 2,
             "Secret": "SYNTHETIC_CANARY", "Match": "SYNTHETIC_CANARY"}])
        row = {"file_path": "/Dockerfile", "repo_file_path": "/Dockerfile"}
        checkov = self.save("checkov.json", {"check_type": "dockerfile", "results": {"failed_checks": [
            dict(row, check_id="CKV_DOCKER_4", resource="/Dockerfile.ADD", file_line_range=[7, 7]),
            dict(row, check_id="CKV_DOCKER_4", resource="/Dockerfile.RUN", file_line_range=[10, 11])]}})
        report = self.scan(1, FLAG, "--gitleaks", leaks, "--checkov", checkov, env=env_without_key())
        self.assertNotIn("SYNTHETIC_CANARY", json.dumps(report))
        by = {(f["producer"], f["rule"], f["line"]): f for f in report["findings"]}
        self.assertEqual(len(by), 8)
        declared = by[("crab", "CRAB-BUILD-002", 5)]["dockerfile_build"]
        self.assertEqual(declared["related"], [by[("gitleaks", "generic-api-key", 6)]["fingerprint"]])
        added = by[("crab", "CRAB-BUILD-004", 7)]["dockerfile_build"]
        self.assertEqual(added["related"], [by[("checkov", "CKV_DOCKER_4", 7)]["fingerprint"]])
        for key in (("crab", "CRAB-BUILD-001", 4), ("crab", "CRAB-BUILD-003", 10)):
            self.assertNotIn("related", by[key]["dockerfile_build"])
        self.assertEqual(len({f["fingerprint"] for f in report["findings"]}), 8)
        self.assertTrue(all(len(group["observations"]) == 1 for group in report["groups"]))

    def test_exception_survives_line_shift(self):
        self.use("failing")
        report = self.scan(1, FLAG, env=env_without_key())
        download = next(f for f in report["findings"] if f["rule"] == "CRAB-BUILD-004")
        exceptions = self.save("exceptions.json", {"version": 2, "exceptions": [
            {"fingerprint": download["fingerprint"], "status": "accepted", "reason": "Synthetic fixture",
             "reviewer": "security-team"}]})
        text = (self.root / "Dockerfile").read_text()
        (self.root / "Dockerfile").write_text("# inserted line\n" + text)
        shifted = self.scan(1, FLAG, "--exceptions", exceptions, env=env_without_key())
        moved = next(f for f in shifted["findings"] if f["rule"] == "CRAB-BUILD-004")
        self.assertEqual((moved["line"], moved["fingerprint"], moved["suppressed"]),
                         (8, download["fingerprint"], True))

    def test_comparison_requires_head_coverage(self):
        repository = ("--repository", "https://git.example/team/app")
        self.use("failing")
        base = self.save("base.json", self.scan(1, FLAG, *repository, env=env_without_key()))
        self.use("corrected")
        head = self.scan(0, *repository, "--new-since", base, env=env_without_key())
        self.assertEqual(head["comparison"]["fixed"], [])
        self.assertEqual(len(head["comparison"]["unverified"]), 4)
        head = self.scan(0, FLAG, *repository, "--new-since", base, env=env_without_key())
        self.assertEqual(sorted(f["rule"] for f in head["comparison"]["fixed"]),
                         ["CRAB-BUILD-001", "CRAB-BUILD-003", "CRAB-BUILD-004"])
        # Without a credential key the literal credential has no stable identity to verify.
        self.assertEqual([f["rule"] for f in head["comparison"]["unverified"]], ["CRAB-BUILD-002"])

    def test_analysis_source_check_recomputes_the_identity(self):
        from crab_risk_scan.analysis import subject
        self.use("failing")
        long_name = "A_" + "x" * 200 + "_TOKEN"
        with (self.root / "Dockerfile").open("a") as handle:
            handle.write(f"ARG {long_name}\n")
        report = self.scan(1, FLAG, env=env_without_key())
        lines = subject.CheckoutLines(self.root)
        states = {(f["rule"], f["line"]): subject.source_check(f, lines, report["findings"])
                  for f in report["findings"]}
        self.assertEqual(states, {("CRAB-BUILD-001", 4): "fingerprint_verified",
                                  ("CRAB-BUILD-002", 5): "not_verifiable",
                                  ("CRAB-BUILD-004", 7): "fingerprint_verified",
                                  ("CRAB-BUILD-003", 10): "fingerprint_verified",
                                  ("CRAB-BUILD-001", 14): "not_verifiable"})
        (self.root / "Dockerfile").write_text((self.root / "Dockerfile").read_text().replace("NPM_TOKEN", "NPM_PASSWORD"))
        declared = next(f for f in report["findings"] if f["line"] == 4)
        self.assertEqual(subject.source_check(declared, subject.CheckoutLines(self.root), report["findings"]),
                         "changed")

    def test_repository_dockerfiles_are_clean(self):
        target = self.folder / "docker"
        shutil.copytree(ROOT / "deployments/docker", target)
        report = self.scan(0, FLAG, root=target)
        self.assertEqual(report["container_coverage"]["dockerfile-build"],
                         {"status": "complete", "targets": 2, "findings": 0, "reasons": []})


if __name__ == "__main__":
    unittest.main()
