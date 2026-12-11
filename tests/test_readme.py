"""Keep the README's links, package overview and scan walkthrough true to the shipped CLI.

Offline: only the shipped synthetic fixtures under examples/ are scanned, with --engines none.
"""
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import tomllib
import unittest


ROOT = Path(__file__).resolve().parents[1]
README = ROOT / "README.md"
FENCE = re.compile(r"^[ \t]*```[^\n]*\n.*?^[ \t]*```[ \t]*$", re.M | re.S)
LINK = re.compile(r"\]\(([^)\s]+)\)")
HEADING = re.compile(r"^#{1,6}[ \t]+(.+?)(?:[ \t]+#+)?[ \t]*$", re.M)
EXTERNAL = ("http://", "https://", "mailto:")


def without_code(text):
    return FENCE.sub("", text)


def slugs(markdown):
    """The anchors GitHub generates for the headings of a Markdown document."""
    seen, result = {}, set()
    for title in HEADING.findall(without_code(markdown)):
        slug = re.sub(r"[^\w\- ]", "", title.lower()).replace(" ", "-")
        count = seen.get(slug, 0)
        seen[slug] = count + 1
        result.add(slug if count == 0 else f"{slug}-{count}")
    return result


def section(text, heading):
    """The body of a `## ` section, up to the next heading of the same level."""
    start = text.index(f"\n## {heading}\n")
    end = text.find("\n## ", start + 1)
    return text[start:end if end != -1 else len(text)]


def json_blocks(text):
    return [json.loads(body) for body in re.findall(r"^[ \t]*```json\n(.*?)^[ \t]*```", text, re.M | re.S)]


def crab(*args):
    # Run the module from the repository root, as tests/test_scan.py does, so this checkout is tested.
    return subprocess.run([sys.executable, "-m", "crab_risk_scan", *map(str, args)],
                          capture_output=True, text=True, cwd=ROOT)


class ReadmeLinkTests(unittest.TestCase):
    def test_relative_links_and_anchors_resolve(self):
        text = README.read_text(encoding="utf-8")
        own = slugs(text)
        checked = 0
        for target in LINK.findall(without_code(text)):
            if target.startswith(EXTERNAL):
                continue
            checked += 1
            path, _, anchor = target.partition("#")
            if not path:
                self.assertIn(anchor, own, f"README anchor #{anchor}")
                continue
            resolved = (ROOT / path).resolve()
            self.assertTrue(resolved.is_relative_to(ROOT), target)
            self.assertTrue(resolved.exists(), f"README link {target}")
            if anchor:
                self.assertEqual(resolved.suffix, ".md", target)
                self.assertIn(anchor, slugs(resolved.read_text(encoding="utf-8")), f"README link {target}")
        self.assertGreater(checked, 0)

    def test_slug_rule(self):
        self.assertEqual(slugs("# CRAB — Code Risk Analysis Bot\n## Dependency reachability (Python)\n"
                               "### Dependency path report compatibility (#42)\n## A\n## A\n```sh\n# not a heading\n```\n"),
                         {"crab--code-risk-analysis-bot", "dependency-reachability-python",
                          "dependency-path-report-compatibility-42", "a", "a-1"})

    def test_package_overview_links_are_absolute(self):
        with (ROOT / "pyproject.toml").open("rb") as handle:
            text = tomllib.load(handle)["project"]["readme"]["text"]
        links = LINK.findall(without_code(text))
        self.assertTrue(links)
        for target in links:
            self.assertTrue(target.startswith("https://"), target)


class ReadmeWalkthroughTests(unittest.TestCase):
    """The "From scan to report" section describes what the demo scan really produces."""

    @classmethod
    def setUpClass(cls):
        cls.walkthrough = section(README.read_text(encoding="utf-8"), "From scan to report")

    def scan(self, expected, *extra):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "crab-results"
            run = crab("scan", "examples/demo", "--engines", "none", *extra, "--output-dir", out)
            self.assertEqual(run.returncode, expected, run.stderr)
            names = sorted(p.name for p in out.iterdir())
            return json.loads((out / "report.json").read_text(encoding="utf-8")), names

    def test_demo_scan_matches_walkthrough(self):
        report, names = self.scan(1)
        self.assertEqual(report["files_scanned"], 2)
        rows = re.findall(r"^\s*\| `([^`]+)` \| `([^`:]+):(\d+)` \|", self.walkthrough, re.M)
        self.assertEqual(len(rows), 2)
        self.assertEqual([(f["rule"], f["path"], f["line"]) for f in report["findings"]],
                         [(rule, path, int(line)) for rule, path, line in rows])
        finding, policy = json_blocks(self.walkthrough)[:2]
        finding.pop("producer_version")
        self.assertEqual(finding, {k: report["findings"][1][k] for k in finding if k in report["findings"][1]})
        self.assertEqual(policy, {k: report["policy"][k] for k in policy if k in report["policy"]})
        for name in ("report.json", "report.sarif", "report.md", "report.html", "report.csv"):
            self.assertIn(name, names)
        # Dependency paths and reachability evidence are opt-in: a default scan carries neither.
        for item in report["findings"]:
            self.assertNotIn("dependency_paths", item)
            self.assertNotIn("reachability", item)
        self.assertNotIn("dependency_graphs", report)
        self.assertNotIn("reachability", report)

    def test_fail_on_high_passes(self):
        report, _ = self.scan(0, "--fail-on", "high")
        self.assertEqual(len(report["findings"]), 2)
        self.assertTrue(report["policy"]["passed"])

    def test_trivy_import_ranks_advisory_first(self):
        report, _ = self.scan(1, "--trivy", "examples/trivy-fs.json")
        first = report["findings"][0]
        self.assertEqual((first["rule"], first["severity"], first["kind"]), ("CRAB-DEMO-001", "high", "vulnerability"))
        self.assertEqual(first["package"]["purl"], "pkg:npm/crab-demo-leaf@1.0.0")
        self.assertEqual(report["policy"]["actionable"], 3)

    def test_documented_flags_exist(self):
        for command in ("scan", "ci"):
            run = crab(command, "--help")
            self.assertEqual(run.returncode, 0, run.stderr)
            for flag in ("--dependency-graph", "--derive-dependency-paths", "--advisory-symbols", "--image-platform",
                         "--image-sbom-format"):
                self.assertIn(flag, run.stdout, f"{command} {flag}")
        run = crab("remediation", "--help")
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertIn("--images", run.stdout)


if __name__ == "__main__":
    unittest.main()
