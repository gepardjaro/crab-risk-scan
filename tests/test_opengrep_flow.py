"""Import the unedited Opengrep 2.0.0 JSON from an inert, fixture-only Python rule.

To regenerate, from tests/fixtures/opengrep-flow/target with the pinned binary on PATH:
    opengrep scan --config ../pilot.yml --enable-interfile --dataflow-traces --no-git-ignore \
        --disable-nosem --x-ignore-semgrepignore-files --no-rewrite-rule-ids --json --output ../native.json .
Only Opengrep reads these two Python files; do not import or run them.
"""
import json
from pathlib import Path
import tempfile
import unittest

from crab_risk_scan.reporting import collect


FIXTURE = Path(__file__).parent / "fixtures" / "opengrep-flow"
TARGET = FIXTURE / "target"
NATIVE = FIXTURE / "native.json"


def import_native(path):
    return collect({"findings": [], "errors": [], "files_scanned": 0}, root=TARGET,
                   inputs=[("opengrep", path, {})])


def import_modified(doc):
    with tempfile.TemporaryDirectory() as temp:
        report = Path(temp) / "input.json"
        report.write_text(json.dumps(doc), encoding="utf-8")
        return import_native(report)


class OpengrepFlowTests(unittest.TestCase):
    def test_real_interfile_trace(self):
        report = import_native(NATIVE)
        self.assertEqual(report["errors"], [])
        hit, = report["findings"]
        self.assertEqual(hit["data_flow"], [
            {"path": "handler.py", "line": 5},   # source and return in the called function
            {"path": "handler.py", "line": 5},
            {"path": "handler.py", "line": 9},   # call site and assignment
            {"path": "handler.py", "line": 9},
            {"path": "handler.py", "line": 10},  # call to the database helper
            {"path": "database.py", "line": 5},
            {"path": "database.py", "line": 6},  # relay call, parameter, return, assignment
            {"path": "database.py", "line": 1},
            {"path": "database.py", "line": 2},
            {"path": "database.py", "line": 6},
            {"path": "database.py", "line": 7},
        ])
        serialized = json.dumps(report)
        for snippet in ('request.args.get', 'StubCursor().execute', 'relay(value)', 'Synthetic request reaches'):
            self.assertNotIn(snippet, serialized)

        doc = json.loads(NATIVE.read_bytes())
        del doc["results"][0]["extra"]["dataflow_trace"]
        traceless = import_modified(doc)
        self.assertEqual(traceless["errors"], [])
        old, = traceless["findings"]
        self.assertNotIn("data_flow", old)
        self.assertEqual(old["fingerprint"], hit["fingerprint"])

    def test_malformed_trace_is_partial_without_losing_finding(self):
        doc = json.loads(NATIVE.read_bytes())
        extra = doc["results"][0]["extra"]
        trace = extra["dataflow_trace"]
        intermediate = trace[-1]["children"][1]
        location = intermediate["location"]
        for obj, key, values in (
                (extra, "dataflow_trace", [None, {}, [], trace[1:], trace[:-1]]),
                (intermediate, "kind", ["unknown", "sink", "source"]),
                (trace[0], "children", [None, []]),
                (location, "path", ["../PRIVATE", str(TARGET.parent.resolve() / "PRIVATE"),
                                    r"\\PRIVATE\share", "PRIVATE\npath", "PRIVATE\ud800", "x" * 4097]),
                (location["start"], "line", [0, -1, True, "1"])):
            original = obj[key]
            for value in values:
                with self.subTest(key=key, value=str(value)[:80]):
                    obj[key] = value
                    report = import_modified(doc)
                    hit, = report["findings"]
                    self.assertEqual(hit["rule"], "fixture-request-to-stub")
                    self.assertNotIn("data_flow", hit)
                    self.assertEqual(report["imports"][0]["status"], "partial")
                    self.assertEqual(report["errors"][0]["reason"], "producer_partial")
                    self.assertNotIn("PRIVATE", json.dumps(report))
            obj[key] = original

    def test_in_root_absolute_trace_path_is_relativized(self):
        doc = json.loads(NATIVE.read_bytes())
        call = doc["results"][0]["extra"]["dataflow_trace"][0]
        call["children"][0]["location"]["path"] = str((TARGET / "handler.py").resolve())
        report = import_modified(doc)
        self.assertEqual(report["errors"], [])
        self.assertEqual(report["findings"][0]["data_flow"][0], {"path": "handler.py", "line": 5})
