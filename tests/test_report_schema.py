"""Issue #110: the standard-library validator that `gate`, `report` and `--new-since` apply to saved reports."""
import copy
import json
import unittest

import jsonschema

from crab_risk_scan import report_schema
from test_reports import ROOT

SCHEMA = json.loads(report_schema.SCHEMA.read_bytes())
REFERENCE = jsonschema.Draft202012Validator(SCHEMA)
FIXTURE = json.loads((ROOT / "tests/fixtures/report-v3.json").read_bytes())
CANARY = "SYNTHETIC_CANARY"
FINGERPRINT = "a" * 64
DIGEST = "sha256:" + "b" * 64
TYPES = {"null", "boolean", "integer", "number", "string", "array", "object"}
IN_PLACE = ("$ref", "allOf", "anyOf", "oneOf", "not", "if", "then", "else")


def subschemas(schema):
    """Every schema object reachable through the keywords the validator descends into."""
    if isinstance(schema, bool):
        return
    yield schema
    for name in ("items", "not", "if", "then", "else", "additionalProperties"):
        if name in schema:
            yield from subschemas(schema[name])
    for name in ("allOf", "anyOf", "oneOf"):
        for sub in schema.get(name, ()):
            yield from subschemas(sub)
    for name in ("properties", "$defs"):
        for sub in schema.get(name, {}).values():
            yield from subschemas(sub)


def in_place(schema, compiler):
    """Subschemas applied to the same instance, so a cycle among them would never terminate."""
    if "$ref" in schema:
        yield compiler.resolve(schema["$ref"])
    for name in ("not", "if", "then", "else"):
        if name in schema:
            yield schema[name]
    for name in ("allOf", "anyOf", "oneOf"):
        yield from schema.get(name, ())


def change(**values):
    return lambda target: target.update(values)


def drop(name):
    return lambda target: target.pop(name)


def finding(index, mutate):
    return lambda report: mutate(report["findings"][index])


TARGET = {"reference": "app", "platform": None, "status": "matched",
          "sources": [{"path": "Dockerfile", "line": 1, "stage": 0}]}
LAYER = {"status": "matched", "package_kind": "os-pkgs", "platform": "linux/amd64", "index": 0,
         "stored_digest": DIGEST, "diff_id": DIGEST, "evidence": ["digest"]}
FLOW = [{"path": "src/app.py", "line": 3}, {"path": "src/db.py", "line": 9}]
ARCHIVE = {"input": 1, "image_digest": DIGEST, "identity": "manifest", "platform": "linux/amd64",
           "configuration": "complete", "packages": "complete", "secrets": "complete", "sbom": "skipped",
           "trust": {"verdict": "satisfied", "policy_sha256": FINGERPRINT, "evidence": [],
                     "signature": {"required": True, "outcome": "verified"}}}
PATHS = [[{"ref": "app", "name": "app", "version": None}, {"ref": "w", "name": "widget", "version": "1.0.0"}]]
# Each mutation of the fixture exercises a keyword or a JSON value comparison, with valid and invalid outcomes.
MUTATIONS = {
    "unchanged": lambda report: None,
    "empty finding": change(findings=[{}]),
    "finding without rule": finding(0, drop("rule")),
    "no errors": drop("errors"),
    "no policy": drop("policy"),
    "severity outside the enum": finding(0, change(severity="bogus")),
    "severity list": finding(0, change(severity=[])),
    "package string": finding(1, change(package="x")),
    "findings object": change(findings={}),
    "schema_version 3.0": change(schema_version=3.0),
    "schema_version true": change(schema_version=True),
    "other tool name": lambda report: report["tool"].update(name="other"),
    "empty tool version": lambda report: report["tool"].update(version=""),
    "kev 1": finding(1, change(kev=1)),
    "kev false": finding(1, change(kev=False)),
    "line 1.0": finding(0, change(line=1.0)),
    "line 1.5": finding(0, change(line=1.5)),
    "line true": finding(0, change(line=True)),
    "line null": finding(0, change(line=None)),
    "line 0": finding(0, change(line=0)),
    "line array": finding(0, change(line=[[[]]])),
    "files_scanned 2.0": change(files_scanned=2.0),
    "targets null": lambda report: report["imports"][0].update(targets=None),
    "targets -1": lambda report: report["imports"][0].update(targets=-1),
    "targets true": lambda report: report["imports"][0].update(targets=True),
    "empty message": finding(0, change(message="")),
    "longest message": finding(0, change(message="m" * 1000)),
    "long message": finding(0, change(message="m" * 1001)),
    "unicode identifier": finding(0, change(rule="régle-1")),
    "cvss 10": lambda report: report["findings"][1]["cvss"].update(score=10),
    "cvss above 10": lambda report: report["findings"][1]["cvss"].update(score=10.5),
    "cvss boolean": lambda report: report["findings"][1]["cvss"].update(score=True),
    "epss above 1": lambda report: report["findings"][1]["epss"].update(score=1.5),
    "unexpected finding key": finding(0, change(unexpected=1)),
    "unexpected report key": change(unexpected=1),
    "ftp repository": change(repository="ftp://example.org/x"),
    "repository null": change(repository=None),
    "repository with newline": change(repository="https://example.org/x\n"),
    "numeric branch": change(branch=5),
    "policy without passed": lambda report: report["policy"].pop("passed"),
    "minimum_severity none": lambda report: report["policy"].update(minimum_severity="none"),
    "minimum_severity bogus": lambda report: report["policy"].update(minimum_severity="bogus"),
    "unknown gate": lambda report: report["policy"]["violations"][0].update(gate="bogus"),
    "short observation": lambda report: report["groups"][0]["observations"].append("abc"),
    "no observations": lambda report: report["groups"][0].update(observations=[]),
    "duplicate cwe": finding(0, change(cwe=["CWE-79", "CWE-79"])),
    "cwe with newline": finding(0, change(cwe=["CWE-79\n"])),
    "cwe string": finding(0, change(cwe="CWE-79")),
    "unverified entry": lambda report: report["comparison"].update(unverified=[{"fingerprint": FINGERPRINT}]),
    "unverified copy": lambda report: report["comparison"].update(unverified=report["comparison"]["fixed"]),
    "failed import without reason": lambda report: report["imports"][0].update(status="failed"),
    "failed import with reason": lambda report: report["imports"][0].update(status="failed", reason="timeout"),
    "complete framework without findings": lambda report: report["imports"][0].update(
        frameworks=[{"framework": "kubernetes", "status": "complete"}]),
    "skipped framework with findings": lambda report: report["imports"][0].update(
        frameworks=[{"framework": "kubernetes", "status": "skipped", "reason": "absent", "findings": 1}]),
    "image target": change(image_targets=[TARGET]),
    "image target with stage and service": change(image_targets=[dict(TARGET, sources=[
        {"path": "compose.yaml", "line": 1, "stage": 0, "service": "web"}])]),
    "image target without stage or service": change(image_targets=[dict(TARGET, sources=[
        {"path": "compose.yaml", "line": 1}])]),
    "image layer": finding(4, change(image_layer=LAYER)),
    "matched layer without evidence": finding(4, change(image_layer={
        key: value for key, value in LAYER.items() if key != "evidence"})),
    "unknown layer without reason": finding(4, change(image_layer={"status": "unknown", "package_kind": "unknown"})),
    "duplicate layer evidence": finding(4, change(image_layer=dict(LAYER, evidence=["digest", "digest"]))),
    "data flow": finding(8, change(data_flow=FLOW)),
    "single-step data flow": finding(8, change(data_flow=FLOW[:1])),
    "data flow parent segment": finding(8, change(data_flow=[{"path": "../app.py", "line": 1}, FLOW[1]])),
    "data flow lone surrogate": finding(8, change(data_flow=[{"path": "a\ud800.py", "line": 1}, FLOW[1]])),
    "trusted archive": change(image_archives=[ARCHIVE]),
    "verified signature with reason": change(image_archives=[dict(ARCHIVE, trust=dict(
        ARCHIVE["trust"], signature={"required": True, "outcome": "verified", "reason": "missing"}))]),
    "trust without checks": change(image_archives=[dict(ARCHIVE, trust={
        key: value for key, value in ARCHIVE["trust"].items() if key != "signature"})]),
    "archive error with evidence": change(image_archives=[dict(ARCHIVE, error="unreadable")]),
    "archive error": change(image_archives=[{"input": 1, "error": "unreadable"}]),
    "available dependency paths": finding(1, change(dependency_paths={"status": "available", "paths": PATHS})),
    "available without paths": finding(1, change(dependency_paths={"status": "available", "paths": []})),
    "no_root with paths": finding(1, change(dependency_paths={"status": "no_root", "paths": PATHS})),
    "string error": change(errors=["x"]),
    "error input 0": change(errors=[{"reason": "x", "input": 0}]),
    "empty exception": finding(6, change(exception={})),
    "owner_source null": finding(0, change(ownership={"service": "no_path", "services": [], "owners": [],
                                                      "owner_source": None})),
    "owner_source 0": finding(0, change(ownership={"service": "no_path", "services": [], "owners": [],
                                                   "owner_source": 0})),
    "several violations": lambda report: (report.pop("errors"), report["findings"][0].update(severity="bogus")),
}


def oracle(report):
    """Every (JSON path, keyword) that jsonschema reports for `report`."""
    return {("/" + "/".join(map(str, error.absolute_path)), error.validator) for error in REFERENCE.iter_errors(report)}


def rendered_without_resource(report):
    report["findings"][11]["rendered_compose"] = {"deployment": "prod", "line": 3}
    del report["findings"][11]["resource"]


class SchemaTests(unittest.TestCase):
    def test_bundled_schema_uses_only_implemented_keywords(self):
        compiler = report_schema.Compiler(SCHEMA)
        for schema in subschemas(SCHEMA):
            self.assertLessEqual(schema.keys(), report_schema.KEYWORDS | report_schema.ANNOTATIONS)
            types = schema.get("type", [])
            self.assertLessEqual(set([types] if isinstance(types, str) else types), TYPES)
            if "$ref" in schema:
                self.assertTrue(schema["$ref"].startswith("#/$defs/"), schema["$ref"])
            # Resolves every reference and refuses a non-boolean additionalProperties.
            compiler.compile(schema)
        # No cycle among subschemas applied in place, which would recurse without consuming the instance.
        done, active = set(), set()

        def visit(schema):
            self.assertNotIn(id(schema), active)
            if id(schema) in done:
                return
            active.add(id(schema))
            for sub in in_place(schema, compiler):
                if not isinstance(sub, bool):
                    visit(sub)
            active.discard(id(schema))
            done.add(id(schema))

        for schema in subschemas(SCHEMA):
            visit(schema)

    def test_agrees_with_jsonschema_on_the_report_schema(self):
        for name, mutate in MUTATIONS.items():
            report = copy.deepcopy(FIXTURE)
            mutate(report)
            with self.subTest(name):
                expected = oracle(report)
                found = report_schema.mismatch(report)
                if expected:
                    self.assertIn(found, expected)
                else:
                    self.assertIsNone(found)

    def test_agrees_with_jsonschema_on_json_values_and_ref_siblings(self):
        schemas = {
            "const": {"const": 1}, "enum": {"enum": [1, True, None, "1", [1], {"a": 1}]},
            "nested const": {"const": {"a": [1, {"b": False}]}},
            "unique": {"type": "array", "uniqueItems": True},
            "ref with siblings": {"$defs": {"small": {"type": "integer", "maximum": 5}},
                                  "$ref": "#/$defs/small", "minimum": 2},
            "escaped pointer": {"$defs": {"a/b": {"type": "string"}, "c~d": {"minLength": 2}},
                                "allOf": [{"$ref": "#/$defs/a~1b"}, {"$ref": "#/$defs/c~0d"}]},
            "boolean schemas": {"properties": {"yes": True, "no": False}},
            "oneOf twice": {"oneOf": [{"type": "integer"}, {"type": "number"}]},
            "if without else": {"if": {"type": "integer"}, "then": {"minimum": 3}},
            "else without then": {"if": {"type": "integer"}, "else": {"type": "string"}},
            # Keywords in one subschema: each check must keep its own operand.
            "anyOf with oneOf": {"anyOf": [{"type": "string"}], "oneOf": [{"type": "integer"}]},
            "lengths with bounds": {"minLength": 2, "maxLength": 3, "minimum": 5, "maximum": 9},
            "const with enum": {"const": 1, "enum": [1, 2]},
        }
        values = [1, 1.0, 1.5, True, False, 0, None, "1", "a", [1], [1.0], [True], [1, True], [1, 1.0],
                  [[1], [1.0]], [{"a": 1}, {"a": 1.0}], [{"a": 1}, {"a": True}], {"a": 1}, {"a": 1.0},
                  {"a": [1, {"b": False}]}, {"a": [1.0, {"b": 0}]}, 3, 6, 2.0, {"yes": 1}, {"no": 1},
                  2, 4, 10, "ab", "abcd"]
        for name, schema in schemas.items():
            check = report_schema.Compiler(schema).compile(schema)
            for value in values:
                with self.subTest(schema=name, value=value):
                    try:
                        check(value)
                        valid = True
                    except report_schema.Mismatch:
                        valid = False
                    self.assertEqual(valid, jsonschema.Draft202012Validator(schema).is_valid(value))

    def test_scalar_enum_and_const_do_not_walk_containers(self):
        # Hashing this value for a JSON comparison would exceed the recursion limit.
        deep = []
        for _ in range(100_000):
            deep = [deep]
        for name, value in (("list", deep), ("object", {"a": deep})):
            report = copy.deepcopy(FIXTURE)
            report["schema_version"] = report["findings"][0]["severity"] = value
            with self.subTest(name):
                self.assertEqual(report_schema.mismatch(report), ("/schema_version", "const"))
                report["schema_version"] = 3
                self.assertEqual(report_schema.mismatch(report), ("/findings/0/severity", "enum"))

    def test_uniqueness_is_linear(self):
        # A pairwise comparison of 200,000 strings would not finish.
        report = copy.deepcopy(FIXTURE)
        rules = [f"producer/rule-{index}" for index in range(200_000)]
        report["policy"]["disabled_rules"] = rules
        self.assertIsNone(report_schema.mismatch(report))
        rules.append(rules[0])
        self.assertEqual(report_schema.mismatch(report), ("/policy/disabled_rules", "uniqueItems"))


class EvidenceTests(unittest.TestCase):
    def check(self, mutate):
        report = copy.deepcopy(FIXTURE)
        mutate(report)
        self.assertFalse(oracle(report), "the case must match the schema")
        with self.assertRaises(ValueError) as caught:
            report_schema.validate(report)
        return str(caught.exception)

    def test_refuses_evidence_consumers_read_without_a_fallback(self):
        secret = {"source": "filesystem", "detector": "private-key", "layer": 0, "member": 1, "safe_path": "key.pem"}
        cases = {
            "report evidence is incomplete at /findings/5 (image_digest)": finding(5, change(image_secret=secret)),
            "report evidence is incomplete at /findings/4/image_secret (member)": finding(4, change(
                image_secret={"source": "configuration", "detector": "private-key", "layer": 0})),
            "report evidence is incomplete at /findings/11 (resource)": rendered_without_resource,
            "report date is invalid at /findings/6/exception/expires": lambda report: report["findings"][6][
                "exception"].update(expires="2099-02-29"),
        }
        for message, mutate in cases.items():
            with self.subTest(message):
                self.assertEqual(self.check(mutate), message)
        report = copy.deepcopy(FIXTURE)
        report["findings"][4]["image_secret"] = secret
        report["findings"][6]["exception"]["expires"] = "2096-02-29"
        report_schema.validate(report)

    def test_month_13_is_not_a_date(self):
        self.assertIn("/exception/expires", self.check(lambda report: report["findings"][6]["exception"].update(
            expires="2026-13-01")))


class DiagnosticTests(unittest.TestCase):
    def test_messages_never_copy_values_or_unexpected_keys(self):
        for mutate in (finding(0, change(severity=CANARY)), finding(0, change(**{CANARY + "\n": 1})),
                       change(**{CANARY: CANARY}), finding(8, change(data_flow=[{"path": CANARY, "line": 1}])),
                       lambda report: report["findings"][1]["cvss"].update(**{CANARY: 1}),
                       change(errors=[{"reason": "x", CANARY: {CANARY: [CANARY]}}]),
                       change(groups=[CANARY]), lambda report: report.pop("tool")):
            report = copy.deepcopy(FIXTURE)
            mutate(report)
            with self.subTest(mutate=mutate), self.assertRaises(ValueError) as caught:
                report_schema.validate(report)
            message = str(caught.exception)
            self.assertNotIn(CANARY, message)
            self.assertNotIn("\n", message)
            self.assertTrue(message.startswith("report does not match schema 3 at /"), message)


if __name__ == "__main__":
    unittest.main()
