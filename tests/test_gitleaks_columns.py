import unittest
import tempfile
from pathlib import Path

from crab_risk_scan.pipeline import scan
from crab_risk_scan.reporting import collect
from crab_risk_scan.reports import sarif
from test_reports import save, validate


class GitleaksColumns(unittest.TestCase):
    def test_pinned_columns_in_reports_and_sarif(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app.env").write_text("x=demo\n\nx=demo\n", encoding="utf-8")
            rows = [{"RuleID": "generic-api-key", "File": "app.env", "StartLine": line, "EndLine": line,
                     "StartColumn": col, "EndColumn": col + 3} for line, col in ((1, 3), (3, 4))]
            raw = save(root, "gitleaks.json", rows)
            meta = {"origin": "engine", "version": "8.28.0", "status": "complete", "rule_pack": "gitleaks-default"}
            manifest = save(root, "run.json", {"version": 1, "revision": "abc", "reports": [
                {"producer": "gitleaks", "version": "8.28.0", "rule_pack": "gitleaks-default",
                 "status": "complete", "file": raw.name}]})
            for options, later in (({"inputs": [("gitleaks", raw, meta)]}, 3), ({"run_manifest": manifest}, 3),
                                   ({"inputs": [("gitleaks", raw, dict(meta, version="8.29.0"))]}, 4),
                                   ({"inputs": [("gitleaks", raw, {"origin": "report"})]}, 4)):
                report = validate(collect(scan(root), root=root, **options))
                expected = [(1, 3, 7), (3, later, later + 4)]
                self.assertEqual([(h["line"], h["column"], h["end_column"]) for h in report["findings"]], expected)
                regions = [item["locations"][0]["physicalLocation"]["region"]
                           for item in sarif.render(report)["runs"][0]["results"]]
                self.assertEqual([(r["startLine"], r["startColumn"], r["endColumn"]) for r in regions], expected)
