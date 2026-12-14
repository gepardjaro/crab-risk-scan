"""Keep docs/data-handling.md true to the code it summarizes.

Static: the test reads files and help texts only. It starts no scan and no server, and upload behaviour stays
covered by test_network_policy.py and test_runner.py. Run it with `python -m unittest discover -s tests`, which
puts this folder on sys.path for the shared Markdown helpers.
"""
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

from test_readme import EXTERNAL, LINK, section, slugs, without_code

from crab_risk_scan import __version__, netpolicy

try:
    import jsonschema
except ImportError:  # pragma: no cover - the dev extra installs it
    jsonschema = None
try:
    import yaml
except ImportError:  # pragma: no cover - the dev extra installs it
    yaml = None


ROOT = Path(__file__).resolve().parents[1]
DOC = ROOT / "docs" / "data-handling.md"
ACTION = ROOT / "integrations" / "github-actions" / "action.yml"
SCHEMA = ROOT / "crab_risk_scan" / "schemas" / "network-policy-v1.schema.json"
# Pages that must lead readers to the data handling reference.
LINKED_FROM = ["README.md", "docs/ci.md", "docs/guides/system-owners.md", "docs/network.md"]

# Flags the page names, per subcommand. Each must appear on the page and in the subcommand's --help.
DOC_FLAGS = {
    ("scan",): ["--network-policy", "--output-dir", "--online", "--engines", "--keep-raw", "--output",
                "--cache-dir"],
    ("ci",): ["--server", "--project", "--token", "--network-policy", "--require-upload", "--output-dir",
              "--online", "--cache-dir"],
    ("worker",): ["--server", "--token", "--allow-git", "--git-host", "--name"],
    ("db", "update"): ["--network-policy", "--cache-dir"],
    ("engines", "install"): ["--dest", "--network-policy"],
}


def blocks(text, language):
    return re.findall(rf"^```{language}\n(.*?)^```", text, re.M | re.S)


class DataHandlingDocTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text = DOC.read_text(encoding="utf-8")

    def test_relative_links_and_anchors_resolve(self):
        own = slugs(self.text)
        checked = 0
        for target in LINK.findall(without_code(self.text)):
            if target.startswith(EXTERNAL):
                continue
            checked += 1
            path, _, anchor = target.partition("#")
            if not path:
                self.assertIn(anchor, own, f"#{anchor}")
                continue
            resolved = (DOC.parent / path).resolve()
            self.assertTrue(resolved.is_relative_to(ROOT), target)
            self.assertTrue(resolved.exists(), target)
            if anchor:
                self.assertEqual(resolved.suffix, ".md", target)
                self.assertIn(anchor, slugs(resolved.read_text(encoding="utf-8")), target)
        self.assertGreater(checked, 10)

    def test_isolated_scan_preserves_policy_ownership(self):
        example = self.text.split("### Isolated scan", 1)[1].split("### Approved server upload", 1)[0]
        command, = blocks(example, "sh")
        self.assertIn("docker run --rm --network none", command)
        self.assertIn(":/offline.json:ro", command)
        self.assertIn("--network-policy /offline.json", command)
        self.assertNotIn("unshare", command)
        self.assertIn("`unshare -rn` is unsupported", example)

    def test_json_blocks_are_valid_network_policies(self):
        examples = blocks(self.text, "json")
        self.assertGreaterEqual(len(examples), 2)
        schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
        for example in examples:
            document = json.loads(example)
            if jsonschema is not None:
                jsonschema.Draft202012Validator(schema).validate(document)
            with tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / "policy.json"
                path.write_text(example, encoding="utf-8")
                self.assertTrue(netpolicy.load([path], environ={}, system_path=None).active)

    def test_linked_from_required_documents(self):
        own = slugs(self.text)
        for name in LINKED_FROM:
            source = ROOT / name
            with self.subTest(document=name):
                found = 0
                for target in LINK.findall(without_code(source.read_text(encoding="utf-8"))):
                    if target.startswith(EXTERNAL):
                        continue
                    path, _, anchor = target.partition("#")
                    if not path or (source.parent / path).resolve() != DOC:
                        continue
                    found += 1
                    if anchor:
                        self.assertIn(anchor, own, target)
                self.assertGreater(found, 0)

    def test_documented_flags_exist(self):
        for command, flags in DOC_FLAGS.items():
            run = subprocess.run([sys.executable, "-m", "crab_risk_scan", *command, "--help"],
                                 capture_output=True, text=True, cwd=ROOT)
            self.assertEqual(run.returncode, 0, command)
            for flag in flags:
                with self.subTest(command=command, flag=flag):
                    self.assertRegex(self.text, rf"{re.escape(flag)}(?![\w-])")
                    self.assertRegex(run.stdout, rf"{re.escape(flag)}(?![\w-])")

    def test_version_references_name_the_current_version(self):
        # The page says the network policy is in no release yet. The next release must revisit that text.
        versions = re.findall(r"\bv(\d+\.\d+\.\d+)\b", self.text)
        self.assertTrue(versions)
        for version in versions:
            self.assertEqual(version, __version__)
        self.assertIn(f"reports the version {__version__}", self.text)

    def test_network_policy_section_does_not_call_it_planned(self):
        body = section(self.text, "Network policy: implemented controls and limits")
        self.assertNotRegex(body.lower(), r"\bplanned\b")
        self.assertIn("in no release yet", body)


@unittest.skipIf(yaml is None, "PyYAML is not installed")
class DataHandlingActionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text = DOC.read_text(encoding="utf-8")
        cls.action = yaml.safe_load(ACTION.read_text(encoding="utf-8"))
        cls.steps = cls.action["runs"]["steps"]

    def step(self, uses):
        matches = [step for step in self.steps if uses in step.get("uses", "")]
        self.assertEqual(len(matches), 1, uses)
        return matches[0]

    def test_example_inputs_are_declared(self):
        used = 0
        for block in blocks(self.text, "yaml"):
            workflow = yaml.safe_load(block)
            for job in workflow["jobs"].values():
                for step in job["steps"]:
                    if "integrations/github-actions" in step.get("uses", ""):
                        for key in step.get("with", {}):
                            used += 1
                            self.assertIn(key, self.action["inputs"], key)
        self.assertGreater(used, 0)

    def test_defaults_table_matches_the_action(self):
        body = self.text[self.text.index("### GitHub Actions without SARIF or artifacts"):]
        rows = dict(re.findall(r"^\| `([a-z-]+)` \| `([^`]*)` \|", body, re.M))
        self.assertEqual(set(rows), {"upload-sarif", "artifact-name", "annotations", "server-url", "update-db"})
        for name, value in rows.items():
            with self.subTest(input=name):
                expected = "" if value == '""' else value
                self.assertEqual(str(self.action["inputs"][name]["default"]), expected)

    def test_publication_steps_and_isolation_match_the_page(self):
        self.assertIn("inputs.upload-sarif == 'true'", self.step("upload-sarif")["if"])
        self.assertIn("inputs.artifact-name != ''", self.step("upload-artifact")["if"])
        script = self.steps[0]["run"]
        isolation = script.index("--network none")
        # The database update container runs before isolation is added and gets neither secret.
        update = script.index("db update")
        self.assertLess(update, isolation)
        self.assertLess(update, script.index("-e CRAB_CREDENTIAL_KEY"))
        self.assertLess(update, script.index("-e CRAB_TOKEN"))
        self.assertIn("`--network none` without `server-url`", self.text)


if __name__ == "__main__":
    unittest.main()
