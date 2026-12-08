import copy
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import jsonschema

from crab_risk_scan import ownership, runner
from crab_risk_scan.ownership import OwnershipError, Settings, compile_pattern, parse_codeowners, parse_service_map
from crab_risk_scan.policy import reevaluate
from crab_risk_scan.reports import markdown


def _is_link(path):
    """Symbolic link or junction (Path.is_junction needs Python 3.12)."""
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return False
    return stat.S_ISLNK(info.st_mode) or bool(getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT)


ROOT = Path(__file__).resolve().parents[1]
SCHEMAS = ROOT / "crab_risk_scan/schemas"
FIXTURE = json.loads((ROOT / "tests/fixtures/report-v3.json").read_text(encoding="utf-8"))
REPORT_SCHEMA = jsonschema.Draft202012Validator(json.loads((SCHEMAS / "report-v3.schema.json").read_text(encoding="utf-8")))
MAP_SCHEMA = jsonschema.Draft202012Validator(json.loads((SCHEMAS / "service-map-v1.schema.json").read_text(encoding="utf-8")))
SERVICE_MAP = {"version": 1, "services": [
    {"name": "web", "paths": ["web/"], "owners": ["@web-team"]},
    {"name": "src", "paths": ["src/"], "owners": ["@src-team"]},
    {"name": "client", "paths": ["src/client.py"], "owners": ["@client-team", "dev@example.com"]},
    {"name": "infra-a", "paths": ["infra/"], "owners": ["@org/infra-a"]},
    {"name": "infra-b", "paths": ["infra/"], "owners": ["@org/infra-b"]},
    {"name": "deploy", "paths": ["scripts/"]},
]}
CODEOWNERS = """\
# Synthetic ownership rules.
*.go        @go-team
/infra/     @org/infra   # trailing comment
/infra/main.tf
[Section]   @ignored
!negated    @ignored
web/*.ts    not-an-owner
"""


def matches(pattern, path):
    return compile_pattern(pattern).matches(path.split("/"))


def run_cli(*args, environ=None):
    return subprocess.run([sys.executable, "-m", "crab_risk_scan", *map(str, args)], capture_output=True, text=True,
                          cwd=ROOT, env=environ)


class CodeownersSyntax(unittest.TestCase):
    def test_pattern_semantics(self):
        cases = [
            ("*.js", "a/b/c.js", True), ("*.js", "c.jsx", False),
            ("*.py", "*client.py", True), ("*.py", "src/*.py", True), ("a*b", "a*xb", True),
            ("/docs/", "docs/a/b.md", True), ("/docs/", "src/docs/a.md", False), ("/docs/", "docs", False),
            ("docs/", "src/docs/a.md", True),
            ("docs/*", "docs/a.md", True), ("docs/*", "docs/build/a.md", False), ("docs/*", "src/docs/a.md", False),
            ("/apps/github", "apps/github/x.go", True), ("/apps/github", "apps/github", True),
            ("apps/github", "x/apps/github/y", False),
            ("logs/**", "logs/a/b", True), ("logs/**", "logs", False),
            ("**/logs", "a/b/logs", True), ("**/logs", "a/logs/x", True),
            ("a/**/b", "a/b", True), ("a/**/b", "a/x/y/b", True), ("a/**/b", "a/x/c", False),
            ("?.md", "x/a.md", True), ("?.md", "ab.md", False), ("*", "any/path", True), ("**", "any/path", True),
        ]
        for pattern, path, expected in cases:
            with self.subTest(pattern=pattern, path=path):
                self.assertIs(matches(pattern, path), expected)

    def test_glob_has_no_catastrophic_backtracking(self):
        rule = compile_pattern("/" + "*a" * 400 + "b")
        self.assertFalse(rule.matches(["a" * 3000]))

    def test_parsing_comments_ignored_lines_and_limits(self):
        rules, ignored = parse_codeowners(CODEOWNERS + "\\#hash @hash-team\n" + "x" * 1025 + " @long\n")
        self.assertEqual([r.owners for r in rules], [("@go-team",), ("@org/infra",), (), ("@hash-team",)])
        self.assertEqual(rules[-1].segments, ("**", "#hash"))
        self.assertEqual(ignored, 4)   # section header, negation, invalid owner, over-long pattern
        with self.assertRaises(OwnershipError) as caught:
            parse_codeowners("*.py @a\n" * (ownership.MAX_RULES + 1))
        self.assertEqual(caught.exception.reason, "invalid_codeowners")


class ServiceMapFile(unittest.TestCase):
    def test_valid_map_parses_and_validates(self):
        MAP_SCHEMA.validate(SERVICE_MAP)
        services = parse_service_map(SERVICE_MAP)
        self.assertEqual([s["name"] for s in services], ["web", "src", "client", "infra-a", "infra-b", "deploy"])
        self.assertEqual(services[5]["owners"], [])

    def test_invalid_maps(self):
        service = {"name": "web", "paths": ["web/"], "owners": ["@web"]}
        cases = [dict(SERVICE_MAP, version=2), dict(SERVICE_MAP, extra=1), {"version": 1},
                 {"version": 1, "services": [service, service]},
                 *({"version": 1, "services": [dict(service, paths=[path])]}
                   for path in ("../x", "/abs/", "a/*.py", "a\\b", "c:/x", "a//b", "./a", "")),
                 {"version": 1, "services": [dict(service, paths=[])]},
                 {"version": 1, "services": [dict(service, name="Web")]},
                 {"version": 1, "services": [dict(service, owners=["web team"])]},
                 {"version": 1, "services": [dict(service, owners=["@a"] * 51)]},
                 {"version": 1, "services": [dict(service, name=f"s{i}") for i in range(1001)]}]
        for doc in cases:
            with self.subTest(doc=str(doc)[:120]):
                with self.assertRaises(OwnershipError) as caught:
                    parse_service_map(doc)
                self.assertEqual(caught.exception.reason, "invalid_service_map")
                if doc.get("services") != [service, service]:   # JSON Schema cannot express unique names
                    self.assertFalse(MAP_SCHEMA.is_valid(doc))


class Assignment(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        (self.root / ".github").mkdir()
        (self.root / ".github/CODEOWNERS").write_text(CODEOWNERS, encoding="utf-8")
        self.map = self.root / "services.json"
        self.map.write_text(json.dumps(SERVICE_MAP), encoding="utf-8")
        self.settings = Settings(root=self.root, service_map=self.map, codeowners="auto")

    def by_path(self, report):
        return {(f["path"], f.get("image_digest") is not None): f["ownership"] for f in report["findings"]}

    def test_services_owners_and_precedence(self):
        report = reevaluate(FIXTURE, ownership=self.settings)
        REPORT_SCHEMA.validate(report)
        found = self.by_path(report)
        self.assertEqual(found[("web/app.ts", False)], {"service": "matched", "services": ["web"],
                         "owners": ["@web-team"], "owner_source": "service_map"})
        # The exact file entry is longer than src/, so the nested service wins.
        self.assertEqual(found[("src/client.py", False)], {"service": "matched", "services": ["client"],
                         "owners": ["@client-team", "dev@example.com"], "owner_source": "service_map"})
        # The last matching CODEOWNERS rule has no owners: the file is unowned despite the services.
        self.assertEqual(found[("infra/main.tf", False)], {"service": "shared", "services": ["infra-a", "infra-b"],
                         "owners": [], "owner_source": "codeowners"})
        self.assertEqual(found[("cmd/run.go", False)], {"service": "unmatched", "services": [],
                         "owners": ["@go-team"], "owner_source": "codeowners"})
        self.assertEqual(found[("config/app.env", False)], {"service": "unmatched", "services": [], "owners": [],
                                                             "owner_source": None})
        self.assertEqual(found[("scripts/deploy.sh", False)]["owner_source"], "service_map")
        self.assertEqual(found[(None, True)], ownership.no_path())   # image vulnerability
        block = report["ownership"]
        self.assertEqual(block["service_map"]["services"], 6)
        self.assertEqual({k: block["codeowners"][k] for k in ("status", "path", "rules", "ignored_lines")},
                         {"status": "complete", "path": ".github/CODEOWNERS", "rules": 3, "ignored_lines": 3})
        # Dockerfile and scripts/deploy.sh are suppressed and not counted.
        self.assertEqual(block["counts"], {"matched": 3, "shared": 1, "unmatched": 4, "no_path": 1, "unowned": 5})
        self.assertEqual([(row["name"], row["findings"]) for row in block["services"]],
                         [("client", 2), ("infra-a", 1), ("infra-b", 1), ("web", 1), ("deploy", 0), ("src", 0)])
        self.assertEqual(block["owners"], [{"owner": "@client-team", "findings": 2},
                                           {"owner": "dev@example.com", "findings": 2},
                                           {"owner": "@go-team", "findings": 1}, {"owner": "@web-team", "findings": 1}])

    def test_image_finding_with_a_path_has_no_path(self):
        report = copy.deepcopy(FIXTURE)
        image = next(f for f in report["findings"] if f.get("image_digest"))
        image["path"] = "web/app.ts"
        evaluated = reevaluate(report, ownership=self.settings)
        hit = next(f for f in evaluated["findings"] if f.get("image_digest"))
        self.assertEqual(hit["ownership"], ownership.no_path())

    def test_ownership_never_changes_identity_or_policy(self):
        plain = reevaluate(FIXTURE)
        owned = reevaluate(FIXTURE, ownership=self.settings)
        self.assertNotIn("ownership", plain)
        self.assertFalse(any("ownership" in f for f in plain["findings"]))
        self.assertEqual(plain["policy"], owned["policy"])
        strip = [{k: v for k, v in f.items() if k != "ownership"} for f in owned["findings"]]
        self.assertEqual(strip, plain["findings"])
        # Re-evaluating without inputs keeps the per-finding values and recounts after suppression changes.
        again = reevaluate(owned)
        self.assertEqual(again, owned)
        exceptions = self.root / "exceptions.json"
        target = next(f for f in owned["findings"] if f["path"] == "cmd/run.go")
        reviewed = [dict(f["exception"], fingerprint=f["fingerprint"]) for f in owned["findings"] if "exception" in f]
        reviewed.append({"fingerprint": target["fingerprint"], "status": "accepted", "reason": "Reviewed",
                         "reviewer": "sec"})
        exceptions.write_text(json.dumps({"version": 2, "exceptions": reviewed}))
        reviewed = reevaluate(owned, exceptions=exceptions)
        self.assertEqual(reviewed["ownership"]["counts"]["unmatched"], owned["ownership"]["counts"]["unmatched"] - 1)
        self.assertNotIn("@go-team", {row["owner"] for row in reviewed["ownership"]["owners"]})
        self.assertEqual([f["ownership"] for f in reviewed["findings"]], [f["ownership"] for f in owned["findings"]])

    def test_subdirectory_prefix(self):
        settings = Settings(root=self.root, prefix="infra/", service_map=self.map)
        report = reevaluate(FIXTURE, ownership=settings)
        hit = next(f for f in report["findings"] if f["path"] == "web/app.ts")
        self.assertEqual((hit["path"], hit["ownership"]["services"]), ("web/app.ts", ["infra-a", "infra-b"]))
        self.assertEqual(report["ownership"]["root_prefix"], "infra/")

    def test_codeowners_inputs(self):
        (self.root / ".github/CODEOWNERS").unlink()
        report = reevaluate(FIXTURE, ownership=Settings(root=self.root, codeowners="auto"))
        self.assertEqual(report["ownership"]["codeowners"], {"status": "not_found", "path": None, "sha256": None,
                                                             "rules": 0, "ignored_lines": 0})
        self.assertEqual(report["errors"], FIXTURE["errors"])
        (self.root / "docs").mkdir()
        (self.root / "docs/CODEOWNERS").write_text("* @everyone\n", encoding="utf-8")
        report = reevaluate(FIXTURE, ownership=Settings(root=self.root, codeowners="auto"))
        self.assertEqual(report["ownership"]["codeowners"]["path"], "docs/CODEOWNERS")
        self.assertEqual(report["ownership"]["counts"]["unowned"], 1)   # the image finding has no path
        large = self.root / "large"
        large.write_bytes(b"#" * (ownership.CODEOWNERS_LIMIT + 1))
        report = reevaluate(FIXTURE, ownership=Settings(root=self.root, codeowners=large))
        self.assertIn({"reason": "invalid_codeowners"}, report["errors"])
        self.assertNotIn("ownership", report)

    def test_linked_codeowners_is_refused(self):
        outside = tempfile.TemporaryDirectory()
        self.addCleanup(outside.cleanup)
        (Path(outside.name) / "CODEOWNERS").write_text("* @outsider\n", encoding="utf-8")
        shutil.rmtree(self.root / ".github")
        try:   # a linked directory on the way to the file
            os.symlink(outside.name, self.root / ".github", target_is_directory=True)
        except (OSError, NotImplementedError):
            if os.name != "nt":
                self.skipTest("symbolic links are not available")
            import _winapi
            _winapi.CreateJunction(outside.name, str(self.root / ".github"))
        with self.assertRaises(OwnershipError) as caught:
            ownership.load_codeowners("auto", self.root)
        self.assertEqual(caught.exception.reason, "invalid_codeowners")
        if os.name == "nt":
            os.rmdir(self.root / ".github")   # removes the junction or link, never the target
        else:
            (self.root / ".github").unlink()
        try:   # a linked file
            os.symlink(Path(outside.name) / "CODEOWNERS", self.root / "CODEOWNERS")
        except (OSError, NotImplementedError):
            self.skipTest("file symbolic links are not available")
        with self.assertRaises(OwnershipError):
            ownership.load_codeowners("auto", self.root)

    def test_parent_swapped_during_read_is_refused(self):
        outside = tempfile.TemporaryDirectory()
        self.addCleanup(outside.cleanup)
        (Path(outside.name) / "CODEOWNERS").write_text("* @outsider\n", encoding="utf-8")
        github = self.root / ".github"
        swapped = []

        def swap():
            # Replace the inspected parent by a link to an outside directory, as a concurrent process could.
            os.rename(github, self.root / ".github-real")
            try:
                os.symlink(outside.name, github, target_is_directory=True)
            except (OSError, NotImplementedError):
                if os.name != "nt":
                    raise
                import _winapi
                _winapi.CreateJunction(outside.name, str(github))
            swapped.append(True)

        def hooked(original):
            def call(path, *args, **kwargs):
                if not swapped and os.fspath(path).replace("\\", "/").endswith("CODEOWNERS"):
                    swap()
                return original(path, *args, **kwargs)
            return call

        try:
            with mock.patch("os.stat", hooked(os.stat)), mock.patch("os.lstat", hooked(os.lstat)):
                try:
                    raw = ownership._safe_read(self.root, ".github/CODEOWNERS")
                except OwnershipError as caught:
                    raw = caught.reason
        finally:
            if _is_link(github):
                os.unlink(github) if os.name != "nt" else os.rmdir(github)
        self.assertTrue(swapped)
        self.assertNotIn(b"@outsider", raw if isinstance(raw, bytes) else raw.encode())
        self.assertIn(raw, ((self.root / ".github-real/CODEOWNERS").read_bytes(), "invalid_codeowners"))

    @unittest.skipUnless(os.name == "nt", "the handle check guards the Windows walk")
    def test_repeated_swaps_around_checks_are_refused(self):
        # The parent is real at every name check and a junction only while the file is opened, so sequential
        # rechecks see nothing; the handle's final path still leads outside the root.
        import _winapi
        outside = tempfile.TemporaryDirectory()
        self.addCleanup(outside.cleanup)
        (Path(outside.name) / "CODEOWNERS").write_text("* @outsider\n", encoding="utf-8")
        github, real = self.root / ".github", self.root / ".github-real"
        original_open, original_lstat, original_stat = os.open, os.lstat, os.stat
        opened = []

        def linked():
            return bool(original_lstat(github).st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT)

        def to_real():
            if linked():
                os.rmdir(github)
                os.rename(real, github)

        def to_junction():
            if not linked():
                os.rename(github, real)
                _winapi.CreateJunction(outside.name, str(github))

        def checked(original):
            def call(path, *args, **kwargs):
                to_real()
                return original(path, *args, **kwargs)
            return call

        def swapped_open(path, *args, **kwargs):
            if os.fspath(path).replace("\\", "/").endswith(".github/CODEOWNERS"):
                to_junction()
                opened.append(True)
                try:
                    return original_open(path, *args, **kwargs)
                finally:
                    to_real()
            return original_open(path, *args, **kwargs)

        try:
            with mock.patch("os.open", swapped_open), mock.patch("os.lstat", checked(original_lstat)), \
                    mock.patch("os.stat", checked(original_stat)):
                with self.assertRaises(OwnershipError) as caught:
                    ownership._safe_read(self.root, ".github/CODEOWNERS")
        finally:
            to_real()
        self.assertTrue(opened)
        self.assertEqual(caught.exception.reason, "invalid_codeowners")

    def test_markdown_and_runner_summary(self):
        report = reevaluate(FIXTURE, ownership=self.settings)
        text = markdown.render(report)
        section = text.split("## Ownership", 1)[1].split("## Comparison", 1)[0]
        self.assertIn("| infra-a | \\@org/infra-a | 1 |", section)
        self.assertIn("| deploy | none | 0 |", section)
        self.assertIn("| \\@go-team | 1 |", section)
        self.assertIn("| Without an owner | 5 |", section)
        self.assertNotIn("## Ownership", markdown.render(FIXTURE))
        lines = runner.summary_lines(report, exit_code=1)
        self.assertIn("Ownership: client 2 (@client-team, dev@example.com); infra-a 1 (@org/infra-a); infra-b 1 "
                      "(@org/infra-b); web 1 (@web-team); shared 1, unmatched 4, no path 1", lines)
        self.assertIn("Owners: @client-team 2, dev@example.com 2, @go-team 1, @web-team 1; unowned 5", lines)
        self.assertIn("- Owners: \\@client-team 2", runner.compact_markdown(report, 1))
        self.assertFalse(any(line.startswith(("Ownership:", "Owners:")) for line in runner.summary_lines(FIXTURE, exit_code=1)))

    def test_runner_summary_is_bounded_and_plain(self):
        block = {"counts": dict.fromkeys(ownership.COUNT_KEYS, 0), "owners": [
            {"owner": f"@o{i}\x1b##[x", "findings": 1} for i in range(12)],
            "services": [{"name": f"s{i:02}", "owners": [f"@o{j}" for j in range(7)], "findings": 1} for i in range(12)]}
        ownership_line, owners_line = runner.ownership_lines({"ownership": block})
        self.assertEqual(ownership_line.count("(@o0, @o1, @o2, @o3, @o4, +2)"), 10)
        self.assertIn("; 2 more services;", ownership_line)
        self.assertIn("2 more owners", owners_line)
        self.assertNotIn("\x1b", owners_line)
        self.assertNotIn("##[", owners_line)


class CommandLine(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name) / "repo"
        self.service = self.root / "services/demo"
        shutil.copytree(ROOT / "examples/demo", self.service)
        (self.root / ".github").mkdir()
        self.codeowners = self.root / ".github/CODEOWNERS"
        self.codeowners.write_text("/services/demo/ @org/demo\n*.py @py-team\n", encoding="utf-8")
        self.map = self.root / "services.json"
        self.map.write_text(json.dumps({"version": 1, "services": [
            {"name": "demo", "paths": ["services/demo/"], "owners": ["@demo"]}]}), encoding="utf-8")

    def scan(self, status, *args):
        completed = run_cli("scan", self.service, "--engines", "none", *args)
        self.assertEqual(completed.returncode, status, completed.stderr)
        return completed

    def test_subdirectory_scan_and_stable_identity(self):
        report = json.loads(self.scan(1, "--service-map", self.map, "--codeowners", "auto",
                                      "--ownership-root", self.root).stdout)
        REPORT_SCHEMA.validate(report)
        owners = {f["path"]: (f["ownership"]["services"], f["ownership"]["owners"]) for f in report["findings"]}
        self.assertEqual(owners, {"Dockerfile": (["demo"], ["@org/demo"]), "client.py": (["demo"], ["@py-team"])})
        self.assertEqual(report["ownership"]["root_prefix"], "services/demo/")
        plain = json.loads(self.scan(1).stdout)
        self.assertNotIn("ownership", plain)
        self.assertEqual([f["fingerprint"] for f in plain["findings"]], [f["fingerprint"] for f in report["findings"]])
        # Editing CODEOWNERS changes owners only: fingerprints and exception suppression stay.
        exceptions = self.root.parent / "exceptions.json"
        exceptions.write_text(json.dumps({"version": 2, "exceptions": [
            {"fingerprint": f["fingerprint"], "status": "accepted", "reason": "Reviewed", "reviewer": "sec"}
            for f in report["findings"]]}), encoding="utf-8")
        first = json.loads(self.scan(0, "--codeowners", "auto", "--ownership-root", self.root,
                                     "--exceptions", exceptions).stdout)
        self.codeowners.write_text("* @someone-else\n", encoding="utf-8")
        second = json.loads(self.scan(0, "--codeowners", "auto", "--ownership-root", self.root,
                                      "--exceptions", exceptions).stdout)
        self.assertEqual([(f["fingerprint"], f["suppressed"]) for f in first["findings"]],
                         [(f["fingerprint"], f["suppressed"]) for f in second["findings"]])
        self.assertTrue(all(f["suppressed"] for f in second["findings"]))
        self.assertEqual({tuple(f["ownership"]["owners"]) for f in second["findings"]}, {("@someone-else",)})

    def test_invalid_inputs_exit_2(self):
        self.map.write_text('{"version": 1, "services": [{"name": "Bad", "paths": ["x/"]}]}', encoding="utf-8")
        completed = self.scan(2, "--service-map", self.map, "--format", "json")
        self.assertIn({"reason": "invalid_service_map"}, json.loads(completed.stdout)["errors"])
        completed = self.scan(2, "--codeowners", "auto", "--ownership-root", self.service / "nested")
        self.assertIn("--ownership-root must contain the scanned directory", completed.stderr)
        completed = self.scan(2, "--ownership-root", self.root)
        self.assertIn("--ownership-root requires --service-map or --codeowners", completed.stderr)

    def test_ci_defaults_the_root_to_the_workspace(self):
        out = self.root.parent / "results"
        environ = {key: value for key, value in os.environ.items()
                   if not key.startswith(("GITHUB_", "GITLAB_", "CI_", "BUILD_", "SYSTEM_", "RUNNER_"))
                   and key not in ("GITLAB_CI", "TF_BUILD", "JENKINS_URL", "CRAB_TOKEN")}
        environ.update(GITHUB_ACTIONS="true", GITHUB_WORKSPACE=str(self.root), GITHUB_SHA="4f1c2e9abc",
                       GITHUB_REF="refs/heads/main", GITHUB_REF_NAME="main", GITHUB_REF_TYPE="branch",
                       GITHUB_SERVER_URL="https://github.com", GITHUB_REPOSITORY="example/demo")
        completed = run_cli("ci", self.service, "--engines", "none", "--codeowners", "auto", "--service-map",
                            self.map, "--output-dir", out, environ=environ)
        self.assertEqual(completed.returncode, 1, completed.stderr)
        report = json.loads((out / "report.json").read_text(encoding="utf-8"))
        self.assertEqual(report["ownership"]["root_prefix"], "services/demo/")
        self.assertIn("Ownership: demo 2 (@demo); shared 0, unmatched 0, no path 0", completed.stdout)
        self.assertIn("Owners: @org/demo 1, @py-team 1; unowned 0", completed.stdout)
        self.assertIn("## Ownership", (out / "report.md").read_text(encoding="utf-8"))
        run = json.loads((out / "crab-run.json").read_text(encoding="utf-8"))
        self.assertRegex(run["upload_id"], r"^[0-9a-f-]{36}$")


if __name__ == "__main__":
    unittest.main()
