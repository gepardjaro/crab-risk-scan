import json
import time

import tempfile
import unittest
from pathlib import Path

from crab_risk_scan import runtime_bench


def evidence(now=1800000000, result="WARN"):
    return {"dockerbenchsecurity": "1.6.0", "start": now - 60, "end": now,
            "checks": 2, "score": 0, "tests": [
                {"id": "2", "desc": "CANARY", "results": [
                    {"id": "2.2", "result": "PASS", "details": "CANARY"}]},
                {"id": "5", "results": [{"id": "5.4", "result": result,
                    "items": ["CANARY"], "remediation": "CANARY"}]}]}


class RuntimeBenchTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp_path = Path(tmp.name)

    def test_redacted_duplicate_and_identity(self):
        tmp_path = self.tmp_path
        path = tmp_path / "bench.json"
        path.write_text(json.dumps(evidence()), encoding="utf-8")
        def collect(identity):
            local = {"findings": [], "errors": [], "container_coverage": {}}
            runtime_bench.collect(([path, path], identity, ("2.2", "5.4"), 30), local, now=1800000000)
            return local
        a, b = collect("host:node-a"), collect("host:node-b")
        assert a["errors"] == []
        assert len(a["runtime_assessments"]) == len(a["findings"]) == 1
        assert a["findings"][0]["fingerprint"] != b["findings"][0]["fingerprint"]
        assert a["findings"][0]["runtime_assessment"]["scope"] == "runtime"
        assert "CANARY" not in json.dumps(a)
        assert runtime_bench.comparable(a, a)
        assert not runtime_bench.comparable(a, b)


    def test_partial_results_and_invalid_structure(self):
        parse = runtime_bench.parse
        doc = evidence()
        assert parse(doc, "host:a", ("5.4",), now=1800000000)["status"] == "complete"
        assert "runtime_bench_missing_checks" in parse(doc, "host:a", ("5.5",), now=1800000000)["reasons"]
        assert "runtime_bench_stale" in parse(doc, "host:a", ("5.4",), now=1800000000 + 31*86400)["reasons"]
        assert "runtime_bench_manual_checks" in parse(evidence(result="INFO"), "host:a", ("5.4",),
                                                      now=1800000000)["reasons"]
        doc["tests"][1]["results"][0]["id"] = "../CANARY"
        with self.assertRaisesRegex(runtime_bench.BenchError, "^runtime_bench_malformed$"):
            parse(doc, "host:a", now=1800000000)
        with self.assertRaisesRegex(runtime_bench.BenchError, "^runtime_bench_unsupported$"):
            parse({"dockerbenchsecurity": "CANARY"}, "host:a")


    def test_saved_report_scan_and_owner(self):
        tmp_path = self.tmp_path
        from crab_risk_scan.pipeline import ScanOptions, execute
        from test_reports import validate
        root = tmp_path / "checkout"
        root.mkdir()
        path = tmp_path / "bench.json"
        path.write_text(json.dumps(evidence(int(time.time()))), encoding="utf-8")
        from crab_risk_scan.ownership import Settings
        mapping = tmp_path / "services.json"
        mapping.write_text(json.dumps({"version": 1, "services": [
            {"name": "node-a", "paths": ["infra/"], "owners": ["@ops/team"]}]}), encoding="utf-8")
        result = execute(ScanOptions(root, engines="none", repository="https://git.example/team/repo",
                                    ownership=Settings(root, service_map=mapping),
                                    runtime_bench=([path], "host:node-a", ("2.2", "5.4"), 30)))
        validate(result.report)
        hit = result.report["findings"][0]
        assert hit["producer"] == runtime_bench.PRODUCER
        assert hit["category"] == "container" and hit["path"] is None
        assert hit["ownership"]["owners"] == ["@ops/team"]
        assert "CANARY" not in json.dumps(result.report)
        assert result.report["container_coverage"]["runtime-bench"]["status"] == "complete"
