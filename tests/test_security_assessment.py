"""Keep docs/security-assessment.md (#100) consistent with the repository it cites.

Static: the test reads files and help texts only. It checks that links resolve, that cited evidence is pinned
to the assessed commit and names tests that exist, and that every control and checklist step cites evidence.
It does not validate the security claims themselves; the cited tests and the checklist do that.
"""
import ast
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

from test_readme import EXTERNAL, LINK, section, slugs, without_code

from crab_risk_scan import netpolicy

try:
    import jsonschema
except ImportError:  # pragma: no cover - the dev extra installs it
    jsonschema = None


ROOT = Path(__file__).resolve().parents[1]
DOC = ROOT / "docs" / "security-assessment.md"
SCHEMA = ROOT / "crab_risk_scan" / "schemas" / "network-policy-v1.schema.json"
# The security documentation must lead reviewers to the assessment.
LINKED_FROM = ["SECURITY.md", "README.md", "docs/architecture.md"]
REPOSITORY = "https://github.com/jarhu/crab-risk-scan/"
PERMALINK = re.compile(re.escape(REPOSITORY) + r"(?:blob|tree)/([^/\s]+)/(\S*)")
DEFINITION = re.compile(r"^\[([^\]]+)\]:[ \t]+(\S+)[ \t]*$", re.M)
# A reference link such as [test_engines.py][t-eng], or a test name in backticks.
EVIDENCE_TOKEN = re.compile(r"\]\[([^\]]+)\]|`(test_\w+)`")

# Flags the page names, per subcommand. Each must appear on the page and in the subcommand's --help.
DOC_FLAGS = {
    ("scan",): ["--engines", "--output-dir", "--network-policy", "--online", "--engine-manifest", "--keep-raw",
                "--mojo-grammar", "--engine-path"],
    ("ci",): ["--server", "--online", "--output-dir", "--cache-dir"],
    ("engines",): ["--engine-manifest", "--json"],
    ("engines", "install"): ["--dest", "--engine", "--manifest"],
    ("worker",): ["--allow-git", "--scan-root"],
    ("admin", "create-token"): ["--output-file"],
}


def defined_tests(path):
    tree = ast.parse(path.read_text(encoding="utf-8"))
    return {node.name for node in ast.walk(tree)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name.startswith("test_")}


def blocks(prose):
    """(first line number, text) of each table row and of each paragraph or list item, soft wraps joined."""
    result, paragraph = [], []
    for number, line in enumerate(prose.splitlines() + [""], 1):
        if paragraph and (not line.strip() or line.startswith(("|", "- "))):
            result.append((paragraph[0][0], " ".join(text for _, text in paragraph)))
            paragraph = []
        if line.startswith("|"):
            result.append((number, line))
        elif line.strip():
            paragraph.append((number, line))
    return result


def table_rows(body):
    """The cells of each body row of the Markdown tables in `body`, without header and separator rows."""
    rows, previous = [], ""
    for line in body.splitlines():
        if line.startswith("|") and not re.fullmatch(r"\|(?:\s*:?-+:?\s*\|)+", line):
            if previous.startswith("|"):
                rows.append([cell.strip() for cell in re.split(r"(?<!\\)\|", line.strip())[1:-1]])
        previous = line
    return rows


class SecurityAssessmentDocTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text = DOC.read_text(encoding="utf-8")
        cls.prose = without_code(cls.text)
        cls.definitions = dict(DEFINITION.findall(cls.prose))
        note = re.search(r"^> \*\*Assessed revision\.\*\*.*$", cls.text, re.M)
        cls.revisions = re.findall(r"`([0-9a-f]{40})`", note[0]) if note else []

    def test_relative_links_and_anchors_resolve(self):
        own = slugs(self.text)
        targets = LINK.findall(self.prose) + list(self.definitions.values())
        checked = 0
        for target in targets:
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
        self.assertGreater(checked, 30)

    def test_reference_links_are_defined_and_used(self):
        used = set(re.findall(r"\]\[([^\]]+)\]", self.prose))
        self.assertEqual(used - set(self.definitions), set())
        self.assertEqual(set(self.definitions) - used, set())

    def test_repository_permalinks_use_a_named_revision(self):
        # Evidence stays reproducible: blob and tree links pin a commit that the assessed-revision note names,
        # and test links pin the assessed commit, which the note names first.
        self.assertTrue(self.revisions)
        permalinks = PERMALINK.findall(" ".join(LINK.findall(self.prose) + list(self.definitions.values())))
        self.assertGreater(len(permalinks), 10)
        for revision, path in permalinks:
            with self.subTest(path=path):
                self.assertIn(revision, self.revisions)
                if path.startswith("tests/"):
                    self.assertEqual(revision, self.revisions[0])

    def test_cited_tests_exist_in_the_file_they_follow(self):
        cited = 0
        for number, block in blocks(self.prose):
            current = None
            for label, name in EVIDENCE_TOKEN.findall(block):
                if label:
                    match = PERMALINK.fullmatch(self.definitions.get(label, ""))
                    current = ROOT / match[2] if match and match[2].startswith("tests/") else None
                    continue
                with self.subTest(line=number, test=name):
                    self.assertIsNotNone(current, f"line {number}: cite the test file before `{name}`")
                    self.assertTrue(current.is_file(), current)
                    # A rename or removal changes the evidence: reassess the page, as it says.
                    self.assertIn(name, defined_tests(current), f"line {number}: {current.name}")
                    cited += 1
        self.assertGreater(cited, 40)

    def test_every_control_has_evidence_or_names_its_proposal(self):
        statuses = {row[0] for row in table_rows(self.text[:self.text.index("\n## ")])}
        self.assertEqual(statuses, {"Released in v0.3.2", "Merged, unreleased", "Proposed"})
        rows = table_rows(section(self.text, "Control status"))
        self.assertGreater(len(rows), 15)
        for control, status, _, evidence in rows:
            with self.subTest(control=control):
                self.assertTrue(any(status.startswith(name) for name in statuses), status)
                if status.startswith("Proposed"):
                    self.assertRegex(control, r"\]\[i\d+\]")
                    self.assertRegex(status, r"\[PR #\d+\]\[p\d+\]")
                else:
                    self.assertRegex(evidence, r"`test_\w+`|\]\[(?:pypi|run)-")

    def test_every_checklist_step_has_expected_results_and_evidence(self):
        body = section(self.text, "Review checklist")
        steps = re.split(r"^### ", body, flags=re.M)[1:]
        self.assertEqual([step.split(".", 1)[0] for step in steps], [str(n) for n in range(1, len(steps) + 1)])
        self.assertGreaterEqual(len(steps), 10)
        for step in steps:
            with self.subTest(step=step.splitlines()[0]):
                self.assertIn("\nExpected: ", step)
                evidence = [text for _, text in blocks(step) if text.startswith("Evidence: ")]
                self.assertEqual(len(evidence), 1)
                self.assertRegex(evidence[0], r"`test_\w+`|\]\[run-")

    def test_json_blocks_are_valid_network_policies(self):
        examples = re.findall(r"^```json\n(.*?)^```", self.text, re.M | re.S)
        self.assertTrue(examples)
        schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
        for example in examples:
            if jsonschema is not None:
                jsonschema.Draft202012Validator(schema).validate(json.loads(example))
            with tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / "policy.json"
                path.write_text(example, encoding="utf-8")
                self.assertTrue(netpolicy.load([path], environ={}, system_path=None).active)

    def test_documented_flags_exist(self):
        for command, flags in DOC_FLAGS.items():
            run = subprocess.run([sys.executable, "-m", "crab_risk_scan", *command, "--help"],
                                 capture_output=True, text=True, cwd=ROOT)
            self.assertEqual(run.returncode, 0, command)
            for flag in flags:
                with self.subTest(command=command, flag=flag):
                    self.assertRegex(self.text, rf"{re.escape(flag)}(?![\w-])")
                    self.assertRegex(run.stdout, rf"{re.escape(flag)}(?![\w-])")

    def test_linked_from_security_documentation(self):
        for name in LINKED_FROM:
            source = ROOT / name
            with self.subTest(document=name):
                targets = [target.partition("#")[0] for target in LINK.findall(without_code(
                    source.read_text(encoding="utf-8"))) if not target.startswith(EXTERNAL)]
                self.assertIn(DOC, [(source.parent / path).resolve() for path in targets if path])


if __name__ == "__main__":
    unittest.main()
