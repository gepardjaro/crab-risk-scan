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
SEVERITIES = ("Critical", "High", "Medium", "Low", "Info", "Unknown")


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
    # The guide's counterexample drops --repository and, with it, the enrichment and exceptions inputs.
    extra = ["--repository", REPOSITORY] if repository else []
    context = [*enrichment(), "--exceptions", EXAMPLES / "exceptions.json"] if repository else []
    return cli("scan", app, "--engines", "none", *extra, "--revision", "r2", "--branch", "main",
               *imports("r2"), *context, "--new-since", work / "r1" / "report.json",
               "--output-dir", work / output_dir)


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


def unescape(value):
    return re.sub(r"\\([\\`*_{}\[\]()#+\-.!|<>@~])", r"\1", value)


FINGERPRINT_CELL = re.compile(r"(?:[0-9a-f]{12,64}|[0-9a-f]{4,}(?:\.\.\.|…)[0-9a-f]{2,}|<[^>]*>|\.\.\.|…)")
TIMESTAMP = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}")


def comparable(row):
    """A table row without fingerprint, placeholder or timestamp cells, which vary per run or per key."""
    cells = (unescape(cell) for cell in row)
    return tuple(cell for cell in cells if not FINGERPRINT_CELL.fullmatch(cell) and not TIMESTAMP.search(cell))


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


GATE_SCALAR = re.compile(r'^\s*"(\w+)":\s*("(?:[^"\\]|\\.)*"|-?\d+(?:\.\d+)?|true|false|null),?\s*$')


def gate_scalars(text):
    """`"key": value` lines of a policy JSON block, skipping values that vary per key or are abbreviated."""
    lines = set()
    for line in text.splitlines():
        match = GATE_SCALAR.match(line)
        if match is None:
            continue
        key, value = match.groups()
        if value.startswith('"') and (re.search(r"<|\.\.\.|…", value)
                                      or (key == "fingerprint" and not re.fullmatch(r'"[0-9a-f]{64}"', value))):
            continue
        lines.add((key, value))
    return lines


def single_line_json(line):
    """A JSON object or array printed on one line, as `jq -c` writes it; None for anything else."""
    if not (line.startswith(("{", "[")) and line.endswith(("}", "]"))):
        return None
    try:
        return json.loads(line)
    except ValueError:
        return None


def projection_of(value, document):
    """Whether value equals document, or keeps a subset of its keys; "<...>" placeholders match anything."""
    if isinstance(value, str) and re.fullmatch(r"<[^>]*>", value):
        return True
    if isinstance(value, dict):
        return isinstance(document, dict) and all(key in document and projection_of(item, document[key])
                                                  for key, item in value.items())
    if isinstance(value, list):
        return (isinstance(document, list) and len(value) == len(document)
                and all(projection_of(a, b) for a, b in zip(value, document)))
    return value == document and type(value) is type(document)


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
        cls.remediation_run = cli("remediation", work / "r1" / "report.json", "--format", "markdown")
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
                                  ("executive summary", self.summary_run, 0)):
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
        with tempfile.TemporaryDirectory() as temp:
            work = Path(temp)
            keyless, path = scan_credential(work, "keyless")
            self.assertEqual(keyless.returncode, 1, keyless.stderr)
            self.assertIn("warning: Credential identity: 1 credential finding without an identity "
                          "(CRAB_CREDENTIAL_KEY is not set)", keyless.stderr)
            self.assertNotIn("placeholder-not-a-real-key", keyless.stderr + path.read_text(encoding="utf-8"))
            report = load(path)
            self.assertEqual(report["credential_identity"], {"key": "missing", "unidentified": 1})
            self.assertEqual([(f["producer"], f["category"]) for f in report["findings"]], [("gitleaks", "secrets")])
            fingerprint = accept_first_finding(path, work / "cred" / "keyless-exceptions.json")
            gate = cli("gate", path, "--exceptions", work / "cred" / "keyless-exceptions.json")
            self.assertEqual(gate.returncode, 1, gate.stderr)
            policy = json.loads(gate.stdout)
            self.assertEqual((policy["actionable"], policy["suppressed"]), (1, 0))
            # The finding with that fingerprint is present, yet the exception is listed as stale.
            self.assertEqual(policy["stale_exceptions"], [fingerprint])

            key = secrets.token_hex(32)
            keyed, path = scan_credential(work, "keyed", key=key)
            self.assertEqual(keyed.returncode, 1, keyed.stderr)
            self.assertNotIn("credential_identity", load(path))
            accept_first_finding(path, work / "cred" / "exceptions.json")
            gate = cli("gate", path, "--exceptions", work / "cred" / "exceptions.json", key=key)
            self.assertEqual(gate.returncode, 0, gate.stderr)
            policy = json.loads(gate.stdout)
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

    def test_technical_report_names_missing_comparable_coverage(self):
        self.assertIn("Coverage is complete.", section(self.r2_md, "Coverage"))
        rows = {comparable(row) for row in table_rows(section(self.r2_md, "Comparison"))}
        self.assertIn(("Medium", "Static analysis", "crab/CRAB-PY-001", "client.py:4"), rows)
        self.assertIn(("High", "Dependencies", "trivy/CRAB-DEMO-001", "package-lock.json"), rows)
        self.assertIn(("Medium", "Static analysis", "bandit/B323", "client.py:4"), rows)
        html = (self.work / "technical.html").read_text(encoding="utf-8")
        # The HTML report lists the fixed findings and gives only a count of the unverified ones.
        self.assertIn('"rule":"crab/CRAB-PY-001"', html)
        self.assertIn('"unverified":2', html)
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

    @unittest.skipUnless(GUIDE.exists(), "docs/guides/security-teams.md is not written yet")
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

    @unittest.skipUnless(GUIDE.exists(), "docs/guides/security-teams.md is not written yet")
    def test_guide_text_blocks_match_generated_output(self):
        blocks = text_blocks(GUIDE.read_text(encoding="utf-8"), ("text", "json"))
        self.assertTrue(blocks, "the guide has no ```text blocks")
        outputs = [self.r1_md, self.r2_md, self.norepo_md, self.summary_md, self.remediation_run.stdout]
        known_rows = {comparable(row) for output in outputs for row in table_rows(output)}
        metrics = {row[0] for row in table_rows(section(self.summary_md, "Key metrics"))[1:]}
        comparison_lines = {line for output in outputs for line in output.splitlines()
                            if line.startswith("Base revision: ")}
        with tempfile.TemporaryDirectory() as temp:
            keyless, path = scan_credential(Path(temp), "keyless")
            warnings = {line for line in keyless.stderr.splitlines() if ": warning: " in line}
            keyless_report = load(path)
            accept_first_finding(path, Path(temp) / "exceptions.json")
            keyless_gate = cli("gate", path, "--exceptions", Path(temp) / "exceptions.json").stdout
            key = secrets.token_hex(32)
            _, path = scan_credential(Path(temp), "keyed", key=key)
            keyed_report = load(path)
            accept_first_finding(path, Path(temp) / "keyed-exceptions.json")
            keyed_gate = cli("gate", path, "--exceptions", Path(temp) / "keyed-exceptions.json", key=key).stdout
        gates = {"r1 gate": self.gate_run.stdout, "keyless credential gate": keyless_gate,
                 "keyed credential gate": keyed_gate,
                 "r1 policy": json.dumps(self.r1["policy"], indent=2),
                 "r2 policy": json.dumps(self.r2["policy"], indent=2)}
        gate_lines = {name: gate_scalars(text) for name, text in gates.items()}
        documents = self.json_candidates(keyless_report, keyed_report,
                                         [json.loads(text) for text in (self.gate_run.stdout, keyless_gate, keyed_gate)])

        found = {"comparison": 0, "row": 0, "gate": 0, "r1 gate actionable": 0}
        for block in blocks:
            for line in block.splitlines():
                stripped = line.strip()
                if re.match(r"Base revision: \S+\. New: \d+\. Unchanged: \d+\. Fixed: \d+\. Unverified: \d+\.$",
                            stripped):
                    found["comparison"] += 1
                    with self.subTest(comparison=stripped):
                        self.assertIn(stripped, comparison_lines)
                if re.match(r"crab-risk-scan \w+: warning: ", stripped):
                    with self.subTest(warning=stripped):
                        self.assertIn(stripped, warnings)
                value = single_line_json(stripped)
                if value is not None:
                    if isinstance(value, dict) and "actionable" in value:
                        found["gate"] += 1
                    with self.subTest(json=stripped):
                        self.assertTrue(any(projection_of(value, document) for document in documents),
                                        "single-line JSON matches no projection of the generated reports or gates")
            for row in table_rows(block):
                cells = comparable(row)
                severity_row = bool(cells) and (cells[0] in SEVERITIES
                                                or (len(cells) > 1 and cells[0].isdigit() and cells[1] in SEVERITIES))
                if severity_row or (cells and cells[0] in metrics):
                    found["row"] += 1
                    with self.subTest(row=row):
                        self.assertTrue(cells in known_rows, "table row not in the generated report.md, "
                                                             "summary.md or remediation output")
            scalars = gate_scalars(block)
            if '"actionable"' in block and scalars:
                found["gate"] += 1
                matches = [name for name, lines in gate_lines.items() if scalars <= lines]
                with self.subTest(gate=sorted(scalars)):
                    self.assertTrue(matches, f"policy block matches no generated gate output: "
                                             f"{sorted(scalars - gate_lines['r1 gate'])}")
                if ("actionable", "5") in scalars:
                    found["r1 gate actionable"] += 1
                    with self.subTest(gate="r1"):
                        self.assertTrue("r1 gate" in matches, "a block with actionable 5 must match the r1 gate")
        for kind, count in found.items():
            with self.subTest(kind=kind):
                self.assertGreater(count, 0, f"no {kind} line found in the guide's text blocks")

    def json_candidates(self, keyless, keyed, gates):
        """Documents a single-line JSON result in the guide (a jq projection) may be taken from."""
        documents = [self.r1, {"files_scanned": self.r1["files_scanned"]}, keyless["credential_identity"],
                     {"findings": len(self.r1["findings"]), "groups": len(self.r1["groups"]),
                      "actionable": self.r1["policy"]["actionable"]},
                     self.r1["policy"], self.r2["policy"], *gates, *self.r1["imports"]]
        for finding in self.r1["findings"] + keyless["findings"] + keyed["findings"]:
            flat = dict(finding)
            if finding.get("package"):
                flat["purl"] = finding["package"].get("purl")
            if finding.get("epss"):
                flat["epss"] = finding["epss"]["score"]
            documents.append(flat)
        for report in (self.r2, self.norepo):
            comparison = report["comparison"]
            documents.append({"new": comparison["new"], "unchanged": comparison["unchanged"],
                              **{key: [f"{f['producer']}/{f['rule']}" for f in comparison[key]]
                                 for key in ("fixed", "unverified")}})
        documents.extend(group["observations"] for group in self.r1["groups"])
        return documents

if __name__ == "__main__":
    unittest.main()
