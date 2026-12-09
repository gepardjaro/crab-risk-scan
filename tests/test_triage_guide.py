"""Keep the security-team triage guide (#50) true: run its synthetic flow and check its claims."""
import importlib.util
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from crab_risk_scan.policy import parse_exceptions

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "examples" / "triage"
DEMO = ROOT / "examples" / "demo"
GUIDE = ROOT / "docs" / "guides" / "security-teams.md"
SCHEMAS = ROOT / "crab_risk_scan" / "schemas"
REPOSITORY = "https://git.example.com/demo/app"
FIXED_CLIENT = "import ssl\n\n# Illustrative source for static analysis.\ncontext = ssl.create_default_context()\n"
PLACEHOLDER_CREDENTIAL = "API_KEY=placeholder-not-a-real-key\n"
HAS_DOCX = importlib.util.find_spec("docx") is not None
HAS_JSONSCHEMA = importlib.util.find_spec("jsonschema") is not None


def cli(*args, key=None):
    """Run the CLI as the guide does: no inherited credential key unless one is given explicitly."""
    env = {name: value for name, value in os.environ.items() if name != "CRAB_CREDENTIAL_KEY"}
    if key is not None:
        env["CRAB_CREDENTIAL_KEY"] = key
    return subprocess.run([sys.executable, "-m", "crab_risk_scan", *map(str, args)], cwd=ROOT, env=env,
                          capture_output=True, text=True, timeout=120)


def imports(revision):
    side = "base" if revision == "r1" else "head"
    return ["--bandit", EXAMPLES / f"bandit-{side}.json", "--opengrep", EXAMPLES / "opengrep.json",
            "--trivy", EXAMPLES / f"trivy-{side}.json"]


def enrichment():
    return ["--kev", EXAMPLES / "kev.json", "--epss", EXAMPLES / "epss.csv"]


def prepare_app(work):
    """Copy the demo project and restore the inert browser example to app.js, only in the scratch directory."""
    app = work / "app"
    shutil.copytree(DEMO, app)
    shutil.copyfile(EXAMPLES / "app.js.txt", app / "app.js")
    return app


def scan_r1(work):
    app = prepare_app(work)
    return cli("scan", app, "--engines", "none", "--repository", REPOSITORY, "--revision", "r1", "--branch", "main",
               *imports("r1"), *enrichment(), "--output-dir", work / "r1")


def scan_r2(work, *, repository=True, output_dir="r2"):
    """Rescan after the fix; scan_r1 must have run in the same directory."""
    app = work / "app"
    (app / "client.py").write_text(FIXED_CLIENT, encoding="utf-8")
    # The guide's counterexample differs from the r2 scan only in the missing --repository.
    extra = ["--repository", REPOSITORY] if repository else []
    return cli("scan", app, "--engines", "none", *extra, "--revision", "r2", "--branch", "main",
               *imports("r2"), *enrichment(), "--exceptions", EXAMPLES / "exceptions.json",
               "--new-since", work / "r1" / "report.json", "--output-dir", work / output_dir)


def scan_credential(work, name, key=None):
    """Scan a directory that holds only a placeholder credential, so the gate depends on that finding alone."""
    app = work / "cred" / "app"
    app.mkdir(parents=True, exist_ok=True)
    (app / "settings.env").write_text(PLACEHOLDER_CREDENTIAL, encoding="utf-8")
    output = work / "cred" / f"{name}.json"
    result = cli("scan", app, "--engines", "none", "--repository", "https://git.example.com/demo/cred",
                 "--revision", "c1", "--gitleaks", EXAMPLES / "gitleaks.json", "--output", output, key=key)
    return result, output


def accept_first_finding(report_path, exceptions_path):
    """Build an exceptions file from the report at run time, as the guide does for keyed fingerprints."""
    finding = json.loads(Path(report_path).read_text(encoding="utf-8"))["findings"][0]
    document = {"version": 2, "exceptions": [{"fingerprint": finding["fingerprint"], "status": "accepted",
                                              "reason": "Synthetic example: placeholder value.",
                                              "reviewer": "security-team", "expires": "2099-12-31"}]}
    Path(exceptions_path).write_text(json.dumps(document, indent=2), encoding="utf-8")
    return finding["fingerprint"]


def load(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def section(markdown, heading):
    match = re.search(rf"^## {re.escape(heading)}\n(.*?)(?=^## |\Z)", markdown, re.M | re.S)
    if match is None:
        raise AssertionError(f"section {heading!r} not found")
    return match.group(1)


def table_rows(text):
    """Rows of every Markdown table in text, as tuples of stripped cells, without separator rows."""
    rows = []
    for line in text.splitlines():
        line = line.strip()
        if not (line.startswith("|") and line.endswith("|")) or re.fullmatch(r"\|[\s|:-]+\|", line):
            continue
        rows.append(tuple(cell.strip() for cell in re.split(r"(?<!\\)\|", line[1:-1])))
    return rows


def text_blocks(markdown, languages=("text",)):
    pattern = r"^```(?:%s)[ \t]*\n(.*?)^```" % "|".join(map(re.escape, languages))
    return re.findall(pattern, markdown, re.M | re.S)


def without_code_blocks(markdown):
    return re.sub(r"^```.*?^```", "", markdown, flags=re.M | re.S)


def without_code(markdown):
    return re.sub(r"`[^`\n]*`", "", without_code_blocks(markdown))


def github_anchors(markdown):
    """Heading anchors as GitHub generates them, plus explicit HTML anchors."""
    anchors, seen = set(), {}
    for heading in re.findall(r"^#{1,6}[ \t]+(.+?)[ \t#]*$", without_code_blocks(markdown), re.M):
        text = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", heading)
        text = re.sub(r"<[^>]+>", "", text).strip().lower()
        slug = re.sub(r"[^\w\- ]", "", text).replace(" ", "-")
        count = seen.get(slug, 0)
        seen[slug] = count + 1
        anchors.add(slug if count == 0 else f"{slug}-{count}")
    anchors.update(re.findall(r"<a\s+(?:id|name)=\"([^\"]+)\"", markdown))
    return anchors


def jq_c(value):
    """A value as `jq -c` prints it."""
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False)


def awk_slice(text, start, stop):
    """The lines `awk '/^START/{p=1} /^STOP/{p=0} p'` prints."""
    lines, printing = [], False
    for line in text.splitlines():
        if line.startswith(start):
            printing = True
        if line.startswith(stop):
            printing = False
        if printing:
            lines.append(line)
    return lines


def exit_line(run):
    return f"exit {run.returncode}"


def block_text(lines):
    """A guide output block as compared: trailing blank lines dropped, since the guide trims them."""
    return "\n".join(lines).rstrip("\n")


class TriageGuideTests(unittest.TestCase):
    """Runs the guide's flow once (r1, the gate, r2, r2 without --repository, exports), then checks its claims."""

    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.work = work = Path(temp.name)
        cls.r1_run = scan_r1(work)
        if not (work / "r1" / "report.json").exists():
            raise AssertionError(f"r1 scan wrote no report (exit {cls.r1_run.returncode}): {cls.r1_run.stderr}")
        cls.gate_run = cli("gate", work / "r1" / "report.json", "--exceptions", EXAMPLES / "exceptions.json")
        cls.remediation_run = cli("remediation", work / "r1" / "report.json", "--format", "markdown",
                                  "--output", work / "r1-remediation.md")
        cls.r2_run = scan_r2(work)
        cls.norepo_run = scan_r2(work, repository=False, output_dir="r2-norepo")
        cls.r1 = load(work / "r1" / "report.json")
        cls.r2 = load(work / "r2" / "report.json")
        cls.norepo = load(work / "r2-norepo" / "report.json")
        cls.r1_md = (work / "r1" / "report.md").read_text(encoding="utf-8")
        cls.r2_md = (work / "r2" / "report.md").read_text(encoding="utf-8")
        cls.norepo_md = (work / "r2-norepo" / "report.md").read_text(encoding="utf-8")
        technical = [work / "technical.html"] + ([work / "technical.docx"] if HAS_DOCX else [])
        summary = [work / "summary.md"] + ([work / "summary.docx"] if HAS_DOCX else [])
        cls.technical_run = cli("report", work / "r2" / "report.json",
                                *[arg for path in technical for arg in ("--output", path)])
        cls.summary_run = cli("report", work / "r2" / "report.json", "--template", "executive",
                              *[arg for path in summary for arg in ("--output", path)])
        cls.summary_md = (work / "summary.md").read_text(encoding="utf-8")
        cls.remediation_md = (work / "r1-remediation.md").read_text(encoding="utf-8")
        # Step 8: the credential example, first without a key, then with a key generated for this run.
        cls.keyless_run, path = scan_credential(work, "keyless")
        cls.keyless = load(path)
        cls.keyless_fingerprint = accept_first_finding(path, work / "cred" / "keyless-exceptions.json")
        cls.keyless_gate = cli("gate", path, "--exceptions", work / "cred" / "keyless-exceptions.json")
        cls.key = secrets.token_hex(32)
        cls.keyed_run, path = scan_credential(work, "keyed", key=cls.key)
        cls.keyed = load(path)
        accept_first_finding(path, work / "cred" / "exceptions.json")
        cls.keyed_gate = cli("gate", path, "--exceptions", work / "cred" / "exceptions.json", key=cls.key)

    def finding(self, report, producer, rule):
        matches = [f for f in report["findings"] if (f["producer"], f["rule"]) == (producer, rule)]
        self.assertEqual(len(matches), 1, f"{producer}/{rule}")
        return matches[0]

    def fingerprint(self, producer, rule):
        return self.finding(self.r1, producer, rule)["fingerprint"]

    def test_flow_exit_statuses(self):
        for name, run, status in (("r1 scan", self.r1_run, 1), ("gate", self.gate_run, 1),
                                  ("remediation", self.remediation_run, 0), ("r2 scan", self.r2_run, 1),
                                  ("r2 without repository", self.norepo_run, 1),
                                  ("technical report", self.technical_run, 0),
                                  ("executive summary", self.summary_run, 0),
                                  ("keyless credential scan", self.keyless_run, 1),
                                  ("keyless credential gate", self.keyless_gate, 1),
                                  ("keyed credential scan", self.keyed_run, 1),
                                  ("keyed credential gate", self.keyed_gate, 0)):
            with self.subTest(name):
                self.assertEqual(run.returncode, status, run.stderr)

    def test_example_exceptions_validate(self):
        document = load(EXAMPLES / "exceptions.json")
        entries = parse_exceptions(document)
        self.assertEqual(entries[self.fingerprint("crab", "CRAB-CTR-001")]["expires"], "2000-01-01")
        demo = entries[self.fingerprint("trivy", "CRAB-DEMO-001")]
        self.assertEqual((demo["status"], demo["justification"]), ("not_affected", "code_not_reachable"))
        current = {f["fingerprint"] for f in self.r1["findings"]}
        self.assertEqual(len(set(entries) - current), 1, "exactly one synthetic entry matches no finding")
        if HAS_JSONSCHEMA:
            import jsonschema
            schema = load(SCHEMAS / "exceptions-v2.schema.json")
            jsonschema.Draft202012Validator(schema, format_checker=jsonschema.Draft202012Validator.FORMAT_CHECKER
                                            ).validate(document)

    def test_findings_distinguish_review_trace_and_advisory(self):
        review = self.finding(self.r1, "crab", "CRAB-PY-001")
        self.assertEqual((review["kind"], review["severity"], review["path"], review["line"]),
                         ("review", "medium", "client.py", 4))
        self.assertNotIn("confidence", review)
        bandit = self.finding(self.r1, "bandit", "B323")
        self.assertEqual((bandit["kind"], bandit["confidence"], bandit["cwe"]), ("vulnerability", "HIGH", ["CWE-295"]))
        self.assertEqual([f["producer"] for f in self.r1["findings"] if "confidence" in f], ["bandit"])
        traced = self.finding(self.r1, "opengrep", "crab-browser-html-flow")
        self.assertEqual((traced["kind"], traced["severity"], traced["original_severity"], traced["cwe"]),
                         ("vulnerability", "high", "ERROR", ["CWE-79"]))
        self.assertEqual(traced["data_flow"], [{"path": "app.js", "line": 1}, {"path": "app.js", "line": 2}])
        advisory = self.finding(self.r1, "trivy", "CVE-2099-0001")
        self.assertEqual((advisory["package"]["purl"], advisory["fixed_version"], advisory["kev"], advisory["line"]),
                         ("pkg:npm/crab-demo-root@2.0.0", "2.0.1", True, None))
        self.assertEqual(advisory["epss"]["score"], 0.42)
        leaf = self.finding(self.r1, "trivy", "CRAB-DEMO-001")
        self.assertEqual((leaf["severity"], leaf["package"]["name"]), ("high", "crab-demo-leaf"))
        self.assertEqual({(entry["producer"], entry["origin"], entry["status"]) for entry in self.r1["imports"]},
                         {("bandit", "report", "imported"), ("opengrep", "report", "imported"),
                          ("trivy", "report", "imported")})
        # CRAB's own rules read the demo files only; app.js is covered by the Opengrep import alone.
        self.assertEqual(self.r1["files_scanned"], 2)

    def test_correlation_group_does_not_reduce_gate_count(self):
        findings, groups, policy = self.r1["findings"], self.r1["groups"], self.r1["policy"]
        self.assertEqual((len(findings), len(groups)), (6, 5))
        self.assertEqual(policy["actionable"], len(findings))
        self.assertGreater(policy["actionable"], len(groups))
        self.assertEqual(policy["violations"], [{"gate": "severity", "count": 6}, {"gate": "kev", "count": 1}])
        pairs = [sorted(group["observations"]) for group in groups if len(group["observations"]) > 1]
        self.assertEqual(pairs, [sorted([self.fingerprint("crab", "CRAB-PY-001"), self.fingerprint("bandit", "B323")])])

    def test_kev_ranks_before_higher_severity(self):
        rows = table_rows(section(self.r1_md, "Prioritized findings"))[1:]
        self.assertEqual(rows[0][:5], ("1", "Medium", "CVE-2099-0001 in crab-demo-root 2.0.0", "package-lock.json",
                                       "KEV, EPSS 0.42"))
        self.assertEqual(rows[0][5], "Upgrade to 2.0.1")
        self.assertEqual([row[1] for row in rows[1:3]], ["High", "High"])
        self.assertEqual(len(rows), len(self.r1["findings"]))

    def test_exceptions_expire_and_go_stale(self):
        gate = json.loads(self.gate_run.stdout)
        self.assertEqual((gate["passed"], gate["actionable"], gate["suppressed"]), (False, 5, 1))
        self.assertEqual(gate["violations"], [{"gate": "severity", "count": 5}, {"gate": "kev", "count": 1}])
        self.assertEqual(gate["expired_exceptions"],
                         [{"fingerprint": self.fingerprint("crab", "CRAB-CTR-001"), "expires": "2000-01-01"}])
        current = {f["fingerprint"] for f in self.r1["findings"]}
        self.assertEqual(len(gate["stale_exceptions"]), 1)
        self.assertNotIn(gate["stale_exceptions"][0], current)
        # The not_affected entry goes stale in r2 because its finding is no longer reported, which is not a fix.
        demo = self.fingerprint("trivy", "CRAB-DEMO-001")
        self.assertIn(demo, self.r2["policy"]["stale_exceptions"])
        self.assertIn(demo, [f["fingerprint"] for f in self.r2["comparison"]["unverified"]])

    def test_keyless_credential_exception_never_applies(self):
        self.assertIn("warning: Credential identity: 1 credential finding without an identity "
                      "(CRAB_CREDENTIAL_KEY is not set)", self.keyless_run.stderr)
        report_text = (self.work / "cred" / "keyless.json").read_text(encoding="utf-8")
        self.assertNotIn("placeholder-not-a-real-key", self.keyless_run.stderr + report_text)
        self.assertEqual(self.keyless["credential_identity"], {"key": "missing", "unidentified": 1})
        self.assertEqual([(f["producer"], f["category"]) for f in self.keyless["findings"]],
                         [("gitleaks", "secrets")])
        policy = json.loads(self.keyless_gate.stdout)
        self.assertEqual((policy["actionable"], policy["suppressed"]), (1, 0))
        # The finding with that fingerprint is present, yet the exception is listed as stale.
        self.assertEqual(policy["stale_exceptions"], [self.keyless_fingerprint])
        self.assertEqual([f["fingerprint"] for f in self.keyless["findings"]], [self.keyless_fingerprint])

    def test_keyed_credential_exception_applies(self):
        self.assertNotIn("credential_identity", self.keyed)
        self.assertEqual(self.keyed["findings"][0]["credential_identity"], "hmac-sha256-v1")
        self.assertNotEqual(self.keyed["findings"][0]["fingerprint"], self.keyless_fingerprint)
        policy = json.loads(self.keyed_gate.stdout)
        self.assertEqual((policy["passed"], policy["actionable"], policy["suppressed"]), (True, 0, 1))
        self.assertEqual((policy["expired_exceptions"], policy["stale_exceptions"]), ([], []))

    def test_comparison_separates_verified_fix_from_missing_coverage(self):
        comparison = self.r2["comparison"]
        self.assertEqual((comparison["base_revision"], comparison["new"], comparison["unchanged"]), ("r1", 0, 3))
        self.assertEqual([(f["producer"], f["rule"]) for f in comparison["fixed"]], [("crab", "CRAB-PY-001")])
        self.assertEqual({(f["producer"], f["rule"]) for f in comparison["unverified"]},
                         {("trivy", "CRAB-DEMO-001"), ("bandit", "B323")})
        self.assertEqual(self.r2["policy"]["actionable"], 3)
        comparison_md = section(self.r2_md, "Comparison")
        self.assertIn("Base revision: r1. New: 0. Unchanged: 3. Fixed: 1. Unverified: 2.", comparison_md)
        self.assertIn("Fixed since the base report:", comparison_md)
        self.assertIn("Missing comparable coverage:", comparison_md)

    def test_missing_repository_verifies_nothing(self):
        comparison = self.norepo["comparison"]
        self.assertEqual((comparison["new"], comparison["unchanged"], comparison["fixed"]), (3, 0, []))
        self.assertEqual(len(comparison["unverified"]), len(self.r1["findings"]))
        self.assertIsNone(self.norepo.get("repository"))

    def test_executive_summary_omits_locations_and_comparison_lists(self):
        summary = self.summary_md
        # --template executive applies to every --output of the call, Markdown included.
        self.assertTrue(summary.startswith("# Security summary: app\n"), summary[:80])
        self.assertTrue(self.r2_md.startswith("# CRAB security report: app\n"))
        for row in (("New since base", "0"), ("Scanner coverage", "3 of 3 inputs complete")):
            self.assertIn(row, table_rows(summary))
        for absent in ("client.py", "package-lock.json", "Dockerfile:", "app.js", "Fixed since the base report",
                       "Missing comparable coverage", "Fingerprint"):
            self.assertNotIn(absent, summary)
        fingerprints = {f["fingerprint"][:12] for f in self.r1["findings"]}
        self.assertFalse([value for value in fingerprints if value in summary])
        # Both templates recommend removing stale exceptions, including the entry whose finding is unverified.
        # The guide warns against following this blindly; update it when the recommendation changes.
        for markdown in (summary, self.r2_md):
            self.assertIn("**Stale exceptions** (2): Remove stale exceptions. They match no current finding.",
                          section(markdown, "Recommendations"))

    def test_technical_report_names_missing_comparable_coverage(self):
        self.assertIn("Coverage is complete.", section(self.r2_md, "Coverage"))
        rows = set(table_rows(section(self.r2_md, "Comparison")))
        for severity, category, producer, rule, location in (
                ("Medium", "Static analysis", "crab", "CRAB-PY-001", "client.py:4"),
                ("High", "Dependencies", "trivy", "CRAB-DEMO-001", "package-lock.json"),
                ("Medium", "Static analysis", "bandit", "B323", "client.py:4")):
            with self.subTest(rule=rule):
                self.assertIn((severity, category, f"{producer}/{rule}", location,
                               self.fingerprint(producer, rule)[:12]), rows)
        html = (self.work / "technical.html").read_text(encoding="utf-8")
        # The HTML report lists the fixed findings and gives only a count of the unverified ones.
        self.assertIn('"rule":"crab/CRAB-PY-001"', html)
        self.assertIn('"unverified":2', html)
        for unverified in ("trivy/CRAB-DEMO-001", "bandit/B323", "Missing comparable coverage"):
            self.assertNotIn(unverified, html)
        self.assertIn("<title>CRAB security report: app</title>", html)

    @unittest.skipUnless(HAS_DOCX, "python-docx not installed")
    def test_docx_exports_render(self):
        import docx

        def text(path):
            document = docx.Document(str(path))
            paragraphs = [p.text for p in document.paragraphs]
            cells = [cell.text for table in document.tables for row in table.rows for cell in row.cells]
            headings = [p.text for p in document.paragraphs if p.style.name.startswith("Heading")]
            return paragraphs, cells, headings

        paragraphs, cells, headings = text(self.work / "technical.docx")
        self.assertIn("Comparison", headings)
        self.assertIn("Base revision: r1. New: 0. Unchanged: 3. Fixed: 1. Unverified: 2.", paragraphs)
        self.assertIn("Fixed", paragraphs)
        self.assertIn("Missing comparable coverage", paragraphs)
        self.assertIn("crab/CRAB-PY-001", cells)
        self.assertIn("trivy/CRAB-DEMO-001", cells)
        paragraphs, cells, headings = text(self.work / "summary.docx")
        self.assertEqual(headings[:4], ["Posture", "Key metrics", "Top risks", "Recommendations"])
        joined = "\n".join(paragraphs + cells)
        for absent in ("client.py", "package-lock.json", "Missing comparable coverage"):
            self.assertNotIn(absent, joined)

    def test_guide_references_existing_examples(self):
        guide = GUIDE.read_text(encoding="utf-8")
        paths = set(re.findall(r"\$\{?REPO\}?/((?:examples|docs|tests)/[\w./-]*\w)", guide))
        self.assertTrue(any(path.startswith("examples/triage/") for path in paths), "no $REPO/examples/triage path")
        for path in sorted(paths):
            with self.subTest(path=path):
                self.assertTrue((ROOT / path).exists(), path)
        for name in (path.name for path in EXAMPLES.iterdir()):
            with self.subTest(example=name):
                self.assertTrue(f"examples/triage/{name}" in guide, "every committed example is used by the guide")
        links = re.findall(r"\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)", without_code(guide))
        relative = [link for link in links if not re.match(r"[a-z][a-z0-9+.-]*:", link, re.I)]
        self.assertTrue(relative, "the guide links no repository document")
        for link in relative:
            with self.subTest(link=link):
                target, _, anchor = link.partition("#")
                path = (GUIDE.parent / target).resolve() if target else GUIDE
                self.assertTrue(path.exists(), link)
                if anchor and path.suffix == ".md":
                    self.assertIn(anchor, github_anchors(path.read_text(encoding="utf-8")), link)

    def test_guide_text_blocks_match_generated_output(self):
        """Every ```text and ```json block of the guide, in order, equals what its commands print."""
        blocks = [block_text(block.splitlines())
                  for block in text_blocks(GUIDE.read_text(encoding="utf-8"), ("text", "json"))]
        expected = [block_text(lines) for lines in self.expected_blocks()]
        self.assertEqual(len(blocks), len(expected), "the guide's output blocks no longer follow its commands")
        for index, (block, lines) in enumerate(zip(blocks, expected)):
            with self.subTest(block=index, first_line=lines.split("\n", 1)[0]):
                self.assertEqual(block, lines)

    def expected_blocks(self):
        """The output of the guide's commands, computed from this run as jq, awk, grep and head print it."""
        r1, r2 = self.r1, self.r2
        fields = ("producer", "rule", "kind", "severity", "original_severity", "confidence", "path", "line",
                  "data_flow")

        def finding_line(finding):
            value = {key: finding.get(key) for key in fields}
            value.update(purl=(finding.get("package") or {}).get("purl"), fixed_version=finding.get("fixed_version"),
                         kev=finding.get("kev"), epss=(finding.get("epss") or {}).get("score"))
            return jq_c({key: item for key, item in value.items() if item is not None})

        def comparison_line(report):
            comparison = report["comparison"]
            return jq_c({"new": comparison["new"], "unchanged": comparison["unchanged"],
                         **{key: [f"{f['producer']}/{f['rule']}" for f in comparison[key]]
                            for key in ("fixed", "unverified")}})

        policy = r1["policy"]
        demo = self.fingerprint("trivy", "CRAB-DEMO-001")
        entry = next(e for e in load(EXAMPLES / "exceptions.json")["exceptions"] if e["fingerprint"] == demo)
        keyless_gate = json.loads(self.keyless_gate.stdout)
        keyed_finding = self.keyed["findings"][0]
        return [
            # 2. Scan the base revision
            [exit_line(self.r1_run)],
            # 3. Read three kinds of finding
            [finding_line(finding) for finding in r1["findings"]],
            # 4. Check what the scan covered
            [jq_c({key: entry.get(key) for key in ("input", "producer", "origin", "status", "producer_version")})
             for entry in r1["imports"]] + [jq_c({"files_scanned": r1["files_scanned"]})],
            # 5. Prioritize
            awk_slice(self.r1_md, "## Prioritized findings", "## Recommendations")
            + [jq_c({key: policy[key] for key in ("actionable", "include_review", "violations")})],
            [exit_line(self.remediation_run)]
            + [line for line in self.remediation_md.splitlines()
               if re.match(r"(## |### |- |Dependency paths)", line)],
            # 6. Deduplicate without losing observations
            [jq_c({"findings": len(r1["findings"]), "groups": len(r1["groups"]), "actionable": policy["actionable"]})]
            + [jq_c(group["observations"]) for group in r1["groups"] if len(group["observations"]) > 1],
            # 7. Review exceptions and their expiry: the quoted entry, then the gate
            json.dumps(entry, indent=2).splitlines(),
            self.gate_run.stdout.splitlines() + [exit_line(self.gate_run)],
            # 8. Review credential exceptions
            self.keyless_run.stderr.splitlines() + [exit_line(self.keyless_run), jq_c(self.keyless["credential_identity"]),
                                                    jq_c({key: keyless_gate[key] for key in
                                                          ("actionable", "suppressed", "stale_exceptions")}),
                                                    exit_line(self.keyless_gate)],
            [exit_line(self.keyed_run),
             jq_c({"fingerprint": "<fingerprint>", "credential_identity": keyed_finding["credential_identity"]})]
            + self.keyed_gate.stdout.splitlines() + [exit_line(self.keyed_gate)],
            # 9. Apply the fix and compare scans
            [exit_line(self.r2_run)] + awk_slice(self.r2_md, "## Comparison", "## Prioritized findings"),
            awk_slice(self.r2_md, "## Expired and stale exceptions", "## Errors"),
            [exit_line(self.norepo_run), comparison_line(r2), comparison_line(self.norepo)],
            # 10. Export a technical report and a management summary
            [exit_line(self.technical_run), exit_line(self.summary_run), self.summary_md.splitlines()[0]]
            + awk_slice(self.summary_md, "## Key metrics", "## Top risks"),
        ]

if __name__ == "__main__":
    unittest.main()
