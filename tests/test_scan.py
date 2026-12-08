import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = ROOT / "crab_risk_scan/schemas/report-v3.schema.json"


def validate(report):
    try:
        import jsonschema
    except ImportError:
        return False
    jsonschema.validate(report, json.loads(SCHEMA.read_text(encoding="utf-8")))
    return True


class ScanTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def run_scan(self, status, *extra):
        result = subprocess.run([sys.executable, "-m", "crab_risk_scan", "scan", str(self.root),
                                 "--engines", "none", *extra], capture_output=True, text=True, cwd=ROOT)
        self.assertEqual(result.returncode, status, result.stderr + result.stdout[:2000])
        return json.loads(result.stdout)

    def test_demo(self):
        self.root = ROOT / "examples/demo"
        report = self.run_scan(1)
        self.assertEqual(report["schema_version"], 3)
        self.assertEqual(report["target"], "demo")
        self.assertEqual(report["files_scanned"], 2)
        self.assertEqual([(f["path"], f["line"], f["rule"], f["severity"], f["kind"]) for f in report["findings"]],
                         [("Dockerfile", 2, "CRAB-CTR-001", "medium", "review"),
                          ("client.py", 4, "CRAB-PY-001", "medium", "review")])
        self.assertEqual(report["imports"], [])
        self.assertFalse(report["policy"]["passed"])
        self.assertEqual(report, self.run_scan(1))
        if not validate(report):
            self.skipTest("jsonschema is not installed")

    def test_jinja_template_discovery_and_context(self):
        for suffix in (".jinja", ".jinja2", ".j2"):
            (self.root / ("page" + suffix)).write_text(
                "{# {{ hidden|safe }} #}\n"
                "<div\n  title='{{ title }}'>{{ value|safe|e }}</div>\n"
                "{% autoescape false %}{{ value|e }}{% endautoescape %}\n"
                '{% raw %}{{ inert|safe }}{% endraw %}{{ "literal"|safe }}')
        report = self.run_scan(1)
        self.assertEqual(report["files_scanned"], 3)
        self.assertEqual({(f["path"], f["rule"], f["line"]) for f in report["findings"]},
                         {(name, "CRAB-JINJA-RAW", 3) for name in ("page.jinja", "page.jinja2", "page.j2")})

    def test_jinja_conditional_output_and_filter_order(self):
        (self.root / "branches.j2").write_text(
            '<p>{{ value|safe if show else "" }}</p>\n'
            '{{ a|e if first else (b|safe if second else c|e) }}\n'
            '{{ (a|safe if show else b)|e }}\n'
            '{{ value|safe|e }}\n'
            '{{ a|safe if show else b|safe }}\n'
            '{{ value|e|safe }} {{ value|forceescape|safe }} {{ value|escape|safe }}\n'
            '{{ (a|safe if show else b)|forceescape }}\n'
            '{{ value if show|safe else other }}\n'
            '{% autoescape false %}{{ a|e|safe if show else b|forceescape|safe }}{% endautoescape %}\n'
            '<a href="/find?q={{ a|urlencode if show else b|urlencode }}">Search</a>')
        report = self.run_scan(1)
        self.assertEqual([(f["rule"], f["line"]) for f in report["findings"]],
                         [("CRAB-JINJA-RAW", line) for line in range(1, 6)])

    def test_invalid_template_is_incomplete_and_redacted(self):
        (self.root / "page.j2").write_text("{% private_canary")
        report = self.run_scan(2)
        self.assertEqual(report["errors"], [{"path": "page.j2", "reason": "ValueError"}])
        self.assertNotIn("private_canary", json.dumps(report))

    def test_clean(self):
        (self.root / "safe.py").write_text('# ssl._create_unverified_context()\nssl.create_default_context()')
        (self.root / "Dockerfile").write_text("FROM builder\nUSER root\nFROM final\nUSER app")
        report = self.run_scan(0)
        self.assertEqual(report["files_scanned"], 2)
        self.assertEqual(report["findings"], [])
        self.assertTrue(report["policy"]["passed"])

    def test_fail_on_threshold(self):
        (self.root / "Dockerfile").write_text("FROM base\nUSER root")
        self.assertEqual(len(self.run_scan(0, "--fail-on", "high")["findings"]), 1)
        self.assertEqual(len(self.run_scan(1, "--fail-on", "medium")["findings"]), 1)

    def test_incomplete_takes_priority(self):
        (self.root / "bad.py").write_bytes(b"\xff")
        (self.root / "Dockerfile").write_text("FROM base\nUSER root:root")
        report = self.run_scan(2)
        self.assertEqual(len(report["findings"]), 1)
        self.assertEqual(report["errors"], [{"path": "bad.py", "reason": "UnicodeDecodeError"}])

    def run_without_parsers(self, status, *extra, modules=("sqlfluff", "tree_sitter", "jinja2")):
        # Simulate a default install: optional parser modules cannot be found or imported.
        code = (f"import sys; sys.modules.update(dict.fromkeys({list(modules)!r})); "
                "from crab_risk_scan.__main__ import main; raise SystemExit(main(sys.argv[1:]))")
        result = subprocess.run([sys.executable, "-c", code, "scan", str(self.root), *extra],
                                capture_output=True, text=True, cwd=ROOT)
        self.assertEqual(result.returncode, status, result.stderr + result.stdout[:2000])
        report = json.loads(result.stdout)
        validate(report)
        return report

    def test_missing_optional_parsers_skip_coverage(self):
        # Issue #109: a default install records skipped coverage instead of one error per file.
        for name in ("a.sql", "b.sql", "c.mojo", "d.j2"):
            (self.root / name).write_text("GRANT SELECT ON TABLE t TO PUBLIC;\n")
        (self.root / "Dockerfile").write_text("FROM base\nUSER root\n")
        report = self.run_without_parsers(1, "--engines", "none")
        self.assertEqual(report["errors"], [])
        self.assertEqual(report["files_scanned"], 1)
        self.assertEqual({k: (v["status"], v["reasons"]) for k, v in report["parser_coverage"].items()},
                         {k: ("skipped", ["parser_not_installed"]) for k in ("sql", "mojo", "jinja")})
        self.assertEqual(report, self.run_without_parsers(1, "--engines", "none"))
        strict = self.run_without_parsers(2, "--engines", "all", "--engine-path", f"bandit={sys.executable}")
        crab = [e for e in strict["errors"] if e.get("producer") == "crab"]
        self.assertEqual(crab, [{"producer": "crab", "reason": f"{k}_parser_not_installed"}
                                for k in ("jinja", "mojo", "sql")])

    def test_skipped_parser_is_a_coverage_gap_in_reports(self):
        from crab_risk_scan.reports import render, sarif, summary

        (self.root / "q.sql").write_text("GRANT SELECT ON TABLE t TO PUBLIC;\n")
        report = self.run_without_parsers(0, "--engines", "none")
        self.assertFalse(summary.posture(report)["coverage_complete"])
        model = summary.build(report)
        self.assertEqual(model["input_count"], 0)
        markdown = render(report, "markdown").decode()
        self.assertNotIn("Coverage is complete.", markdown)
        self.assertIn("0 of 0 inputs complete", render(report, "markdown", template="executive").decode())
        notes = [n["message"]["text"] for n in sarif.notifications(report)]
        self.assertEqual(notes, ["crab/sql skipped: parser_not_installed"])
        (self.root / "q.sql").unlink()
        clean = self.run_without_parsers(0, "--engines", "none")
        self.assertTrue(summary.posture(clean)["coverage_complete"])
        self.assertEqual(sarif.notifications(clean), [])

    def test_unreadable_file_of_a_skipped_family_is_an_error(self):
        from unittest import mock

        from crab_risk_scan import pipeline

        (self.root / "q.sql").write_text("SELECT 1;\n")
        real = Path.lstat

        def lstat(path, *args, **kwargs):
            if path.name == "q.sql":
                raise PermissionError(13, "denied")
            return real(path, *args, **kwargs)

        with mock.patch.object(pipeline, "missing_parser", return_value="parser_not_installed"), \
                mock.patch.object(Path, "lstat", lstat):
            local = pipeline.scan(self.root)
        self.assertEqual(local["errors"], [{"path": "q.sql", "reason": "PermissionError"}])
        self.assertEqual(local["parser_coverage"]["sql"]["status"], "partial")

    def test_skipped_parser_blocks_fixed_comparison(self):
        repo = ("--repository", "https://example.invalid/repo")
        (self.root / "Dockerfile").write_text("FROM base\nUSER root\n")
        base = self.run_scan(1, *repo)
        outside = tempfile.TemporaryDirectory()
        self.addCleanup(outside.cleanup)
        base_path = Path(outside.name) / "base.json"
        base_path.write_text(json.dumps(base))
        (self.root / "Dockerfile").write_text("FROM base\nUSER app\n")
        self.assertTrue(self.run_scan(0, *repo, "--new-since", str(base_path))["comparison"]["fixed"])
        (self.root / "a.sql").write_text("SELECT 1;\n")
        head = self.run_without_parsers(0, "--engines", "none", *repo, "--new-since", str(base_path))
        self.assertFalse(head["comparison"]["fixed"])

    def test_missing_compose_parser_skips_coverage(self):
        # A default install has no `compose` extra: Compose files are skipped, not one error each.
        for name in ("compose.yaml", "docker-compose.override.yml"):
            (self.root / name).write_text("services:\n  app:\n    privileged: true\n")
        (self.root / "Dockerfile").write_text("FROM base\nUSER root\n")
        no_yaml = {"modules": ("yaml",)}
        report = self.run_without_parsers(1, "--engines", "none", **no_yaml)
        self.assertEqual(report["errors"], [])
        self.assertEqual(report["files_scanned"], 1)
        self.assertEqual([f["rule"] for f in report["findings"]], ["CRAB-CTR-001"])
        compose = report["container_coverage"]["compose"]
        self.assertEqual((compose["status"], compose["targets"], compose["findings"], compose["reasons"]),
                         ("skipped", 0, 0, ["parser_not_installed"]))
        self.assertEqual(report["container_coverage"]["dockerfile"]["status"], "complete")
        self.assertEqual(report, self.run_without_parsers(1, "--engines", "none", **no_yaml))
        strict = self.run_without_parsers(2, "--engines", "all", "--engine-path", f"bandit={sys.executable}",
                                          **no_yaml)
        self.assertEqual([e for e in strict["errors"] if e.get("producer") == "crab"],
                         [{"producer": "crab", "reason": "compose_parser_not_installed"}])
        self.assertFalse([e for e in strict["errors"] if e.get("path", "").endswith((".yaml", ".yml"))])

    def test_skipped_compose_is_a_coverage_gap_in_reports(self):
        from crab_risk_scan.reports import render, sarif, summary

        (self.root / "compose.yaml").write_text("services:\n  app:\n    privileged: true\n")
        report = self.run_without_parsers(0, "--engines", "none", modules=("yaml",))
        self.assertFalse(summary.posture(report)["coverage_complete"])
        self.assertNotIn("Coverage is complete.", render(report, "markdown").decode())
        notes = [n["message"]["text"] for n in sarif.notifications(report)]
        self.assertEqual(notes, ["crab/compose skipped: parser_not_installed"])
        model = summary.build(report)
        self.assertEqual([(a["topic"], a["count"]) for a in model["recommendations"]], [("coverage", 1)])
        for template in ("technical", "executive"):
            markdown = render(report, "markdown", template=template).decode()
            self.assertNotIn("No action required.", markdown)
            self.assertIn("**Scanner coverage** (1)", markdown)
        (self.root / "compose.yaml").unlink()
        clean = self.run_without_parsers(0, "--engines", "none", modules=("yaml",))
        self.assertTrue(summary.posture(clean)["coverage_complete"])
        self.assertEqual(sarif.notifications(clean), [])

    def test_unreadable_compose_file_without_parser_is_an_error(self):
        from unittest import mock

        from crab_risk_scan import pipeline

        (self.root / "compose.yaml").write_text("services: {}\n")
        real = Path.lstat

        def lstat(path, *args, **kwargs):
            if path.name == "compose.yaml":
                raise PermissionError(13, "denied")
            return real(path, *args, **kwargs)

        with mock.patch.object(pipeline, "COMPOSE_PARSER", ("crab_absent_yaml_module",)), \
                mock.patch.object(Path, "lstat", lstat):
            local = pipeline.scan(self.root)
        self.assertEqual(local["errors"], [{"path": "compose.yaml", "reason": "PermissionError"}])
        self.assertEqual(local["container_coverage"]["compose"]["status"], "partial")

    def test_requested_compose_checks_without_parser_fail_closed(self):
        # Opt-in hardening or a custom admin-port list is a request to evaluate Compose, not discovery.
        (self.root / "compose.yaml").write_text("services:\n  app:\n    image: base\n")
        code = ("import sys; sys.modules['yaml'] = None; "
                "from crab_risk_scan.__main__ import main; raise SystemExit(main(sys.argv[1:]))")
        for flags, status in ((("--discover-images",), 2), (("--compose-hardening", "all"), 2), (("--compose-hardening", "read-only"), 2),
                              (("--compose-admin-ports", "22,3389"), 2), (("--compose-admin-ports", "none"), 0),
                              ((), 0)):
            for command in ("scan", "ci"):
                with self.subTest(command=command, flags=flags):
                    out = Path(tempfile.mkdtemp(dir=self.root.parent))
                    self.addCleanup(shutil.rmtree, out)
                    result = subprocess.run([sys.executable, "-c", code, command, str(self.root), "--engines", "none",
                                             "--offline", "--output-dir", str(out), *flags],
                                            capture_output=True, text=True, cwd=ROOT)
                    self.assertEqual(result.returncode, status, result.stderr + result.stdout[-2000:])
                    report = json.loads((out / "report.json").read_text())
                    validate(report)
                    self.assertEqual(report["container_coverage"]["compose"]["reasons"], ["parser_not_installed"])
                    self.assertEqual(report["errors"], [{"producer": "crab", "reason": "compose_parser_not_installed"}]
                                     if status == 2 else [])

    def test_skipped_compose_blocks_fixed_comparison(self):
        repo = ("--repository", "https://example.invalid/repo")
        (self.root / "compose.yaml").write_text("services:\n  app:\n    privileged: true\n")
        base = self.run_scan(1, *repo)
        self.assertEqual([f["rule"] for f in base["findings"]], ["CRAB-COMPOSE-001"])
        outside = tempfile.TemporaryDirectory()
        self.addCleanup(outside.cleanup)
        base_path = Path(outside.name) / "base.json"
        base_path.write_text(json.dumps(base))
        head = self.run_without_parsers(0, "--engines", "none", *repo, "--new-since", str(base_path),
                                        modules=("yaml",))
        self.assertEqual(head["comparison"]["fixed"], [])
        self.assertEqual([e["rule"] for e in head["comparison"]["unverified"]], ["CRAB-COMPOSE-001"])

    def test_mojo_without_grammar_is_skipped(self):
        (self.root / "a.mojo").write_text("fn main(): pass\n")
        report = self.run_scan(0)
        self.assertIn(report["parser_coverage"]["mojo"]["reasons"],
                      (["grammar_not_configured"], ["parser_not_installed"]))
        self.assertEqual(report["errors"], [])

    def test_missing(self):
        self.root /= "absent"
        self.assertEqual(self.run_scan(2)["errors"][0]["reason"], "expected_directory")

    def test_exclusions(self):
        (self.root / ".git").mkdir()
        (self.root / ".git/hidden.py").write_text("invalid syntax")
        self.assertEqual(self.run_scan(0)["files_scanned"], 0)

    def test_symlink(self):
        (self.root / "ignored.txt").write_text("invalid syntax")
        try:
            (self.root / "copy.py").symlink_to(self.root / "ignored.txt")
        except OSError as exc:
            if getattr(exc, "winerror", None) == 1314:
                self.skipTest("Windows symlink creation privilege unavailable")
            raise
        self.assertEqual(self.run_scan(0)["files_scanned"], 0)

    def test_limits(self):
        (self.root / "large.py").write_bytes(b" " * (1024 * 1024 + 1))
        (self.root / "broken.py").write_text("if (")
        report = self.run_scan(2)
        self.assertEqual([e["reason"] for e in report["errors"]], ["SyntaxError", "size_limit"])

    def test_target_name_only(self):
        report = self.run_scan(0)
        self.assertEqual(report["target"], self.root.name)
        self.assertNotIn(str(self.root.parent), json.dumps(report))
