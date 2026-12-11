import contextlib
import copy
import hashlib
import io
import json
import re
import tempfile
import unittest
from datetime import date
from pathlib import Path
from unittest import mock

import jsonschema

from crab_risk_scan import __main__ as cli_main, profiles, runner, runtime_bench
from crab_risk_scan.compose import ComposeSettings
from crab_risk_scan.pipeline import ScanOptions, execute, scan
from crab_risk_scan.policy import PolicyError, exit_status, parse_policy, reevaluate
from crab_risk_scan.reporting import collect
from crab_risk_scan.reports import html, markdown
from test_reports import ROOT, cli, validate

TODAY = date(2026, 11, 20)
NOW = 1800000000
POLICY_SCHEMA = jsonschema.Draft202012Validator(
    json.loads((ROOT / "crab_risk_scan/schemas/policy-v1.schema.json").read_text(encoding="utf-8")))
FIXTURE = ROOT / "tests/fixtures/report-v3.json"
QUIET = {"fail_on": "none", "gates": {"secrets": False, "malicious": False, "kev": False, "licenses": False}}


def control(cid, assessment, rules, evidence, topic="Synthetic topic"):
    return {"id": cid, "topic": topic, "assessment": assessment, "rules": rules, "evidence": evidence,
            "remediation": "Synthetic remediation written for tests."}


def profile(pid="synthetic-1.0", revision=1, controls=None):
    return {"id": pid, "revision": revision, "title": "Synthetic profile",
            "source": {"name": "Synthetic benchmark", "version": "1.0", "url": "https://example.invalid/benchmark"},
            "notice": "Synthetic test mapping. Profile results are not a compliance determination.",
            "controls": controls if controls is not None else CONTROLS}


CONTROLS = [
    control("1.1", "automated", ["crab/CRAB-CTR-001", "checkov/CKV_DOCKER_3", "crab/CRAB-IMG-001",
                                 "docker-bench-security/DBS-4.1"],
            [[{"scope": "dockerfile"}], [{"scope": "image-config"}, {"image": "all"}], [{"runtime": "4.1"}]]),
    control("1.2", "automated", ["crab/CRAB-COMPOSE-001", "docker-bench-security/DBS-5.4"],
            [[{"scope": "compose"}], [{"runtime": "5.4"}]]),
    control("1.3", "automated", ["crab/CRAB-COMPOSE-012"],
            [[{"scope": "compose", "settings": {"hardening": ["no-new-privileges"]}}]]),
    # A Compose finding with only runtime evidence: findings and an evidence gap on one control.
    control("1.4", "automated", ["crab/CRAB-COMPOSE-001", "docker-bench-security/DBS-5.10"], [[{"runtime": "5.10"}]]),
    control("1.5", "automated", ["checkov/CKV_DOCKER_2", "docker-bench-security/DBS-4.6"],
            [[{"checkov": "dockerfile"}], [{"runtime": "4.6"}]]),
    control("1.6", "partial", ["crab/CRAB-BUILD-001"], []),
    control("1.7", "manual", [], []),
    control("1.8", "unsupported", [], []),
    control("2.2", "automated", ["docker-bench-security/DBS-2.2"], [[{"runtime": "2.2"}]]),
]


def bundled(*docs):
    return {doc["id"]: profiles.Bundled(doc, hashlib.sha256(json.dumps(doc).encode()).hexdigest()) for doc in docs}


def bench(results, *, end=NOW):
    sections = {}
    for cid, result in results.items():
        sections.setdefault(cid.split(".")[0], []).append({"id": cid, "result": result, "details": "CANARY"})
    return {"dockerbenchsecurity": "1.6.0", "start": end - 60, "end": end, "checks": len(results), "score": 0,
            "tests": [{"id": sid, "results": rows} for sid, rows in sorted(sections.items())]}


def by_id(report, pid="synthetic-1.0"):
    entry, = [p for p in report["profiles"] if p["id"] == pid]
    return {c["id"]: c for c in entry["controls"]}


class ProfileTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.folder = Path(scratch.name)
        self.root = self.folder / "repo"
        self.root.mkdir()
        patcher = mock.patch.object(profiles, "registry", lambda: self.shipped)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.shipped = bundled(profile())

    def save(self, name, doc):
        path = self.folder / name
        path.write_text(json.dumps(doc), encoding="utf-8")
        return path

    def files(self, dockerfile=True, compose=True):
        if dockerfile:
            (self.root / "Dockerfile").write_text("FROM scratch\nUSER root\n")
        if compose:
            (self.root / "compose.yaml").write_text("services:\n  app:\n    image: app\n    privileged: true\n")

    def report(self, *, benches=(), expect=(), now=NOW, hardening=frozenset(), inputs=(), **options):
        local = scan(self.root, compose=ComposeSettings(hardening))
        if benches:
            paths = [self.save(f"bench-{n}.json", doc) for n, doc in enumerate(benches)]
            runtime_bench.collect((paths, "host:node-a", tuple(expect), 30), local, now=now)
        options.setdefault("profiles", ["synthetic-1.0"])
        report = collect(local, root=self.root, inputs=inputs, today=TODAY, **options)
        self.assertNotIn("CANARY", json.dumps(report))
        return validate(report)

    def test_findings_gaps_and_statuses(self):
        self.files()
        report = self.report()
        controls = by_id(report)
        user, privileged = controls["1.1"], controls["1.2"]
        self.assertEqual((user["status"], user["evidence"], user["evidence_gaps"]),
                         ("findings", [{"scope": "dockerfile", "targets": 1}], []))
        self.assertEqual(privileged["status"], "findings")
        # The same Compose finding with no established evidence set: a finding and a gap at once.
        self.assertEqual((controls["1.4"]["status"], controls["1.4"]["findings"], controls["1.4"]["evidence_gaps"]),
                         ("findings", privileged["findings"], ["runtime_missing:5.10"]))
        # Opt-in hardening that did not run never clears its control.
        self.assertEqual((controls["1.3"]["status"], controls["1.3"]["evidence_gaps"]),
                         ("insufficient_evidence", ["setting_not_enabled:no-new-privileges"]))
        # Checkov framework rows never clear, and runtime controls need a saved assessment.
        self.assertEqual((controls["1.5"]["status"], controls["1.5"]["evidence_gaps"]),
                         ("insufficient_evidence", ["checkov_inconclusive:dockerfile", "runtime_missing:4.6"]))
        self.assertEqual([controls[c]["status"] for c in ("1.6", "1.7", "1.8")],
                         ["manual_review", "manual_review", "unsupported"])
        entry = report["profiles"][0]
        self.assertEqual(entry["summary"], {
            "controls": 9, "findings": 3, "no_findings_in_scope": 0, "insufficient_evidence": 3,
            "manual_review": 2, "unsupported": 1, "matched_findings": 2,
            "statement": "Profile results are not a compliance determination."})
        self.assertEqual((entry["revision"], entry["sha256"]), (1, self.shipped["synthetic-1.0"].sha256))
        self.assertTrue(report["policy"]["passed"] is False and exit_status(report) == 1)

    def test_clean_scan_is_never_an_overall_pass(self):
        (self.root / "Dockerfile").write_text("FROM scratch\nUSER app\n")
        (self.root / "compose.yaml").write_text("services:\n  app:\n    image: app\n    security_opt:\n"
                                                 "      - no-new-privileges:true\n")
        report = self.report(hardening=frozenset({"no-new-privileges"}))
        controls = by_id(report)
        self.assertEqual({c: controls[c]["status"] for c in ("1.1", "1.2", "1.3")},
                         dict.fromkeys(("1.1", "1.2", "1.3"), "no_findings_in_scope"))
        self.assertEqual(controls["1.3"]["evidence"], [{"scope": "compose", "targets": 1}])
        entry = report["profiles"][0]
        self.assertNotIn("passed", entry)
        self.assertNotIn("passed", entry["summary"])
        self.assertGreater(entry["summary"]["insufficient_evidence"], 0)
        # Without the Compose file the scope is skipped: no clean result is inferred.
        (self.root / "compose.yaml").unlink()
        self.assertEqual(by_id(self.report())["1.2"]["evidence_gaps"],
                         ["runtime_missing:5.4", "scope_skipped:compose"])

    def test_overlapping_controls_and_profiles_are_deduplicated(self):
        other = profile("other-2.0", controls=[control("A", "automated", ["crab/CRAB-COMPOSE-001"],
                                                       [[{"scope": "compose"}]])])
        self.shipped = bundled(profile(), other)
        self.files(dockerfile=False)
        report = self.report(profiles=["other-2.0", "synthetic-1.0", "synthetic-1.0"])
        self.assertEqual([p["id"] for p in report["profiles"]], ["other-2.0", "synthetic-1.0"])
        fingerprint, = [f["fingerprint"] for f in report["findings"] if f["rule"] == "CRAB-COMPOSE-001"]
        ours, theirs = by_id(report), by_id(report, "other-2.0")
        self.assertEqual([ours["1.2"]["findings"], ours["1.4"]["findings"], theirs["A"]["findings"]],
                         [[fingerprint]] * 3)
        self.assertEqual(report["profiles"][1]["summary"]["matched_findings"], 1)
        self.assertEqual(report["policy"]["violations"], [{"gate": "severity", "count": 1}])

    def test_runtime_evidence(self):
        self.files(dockerfile=False, compose=False)
        cases = [
            # A complete assessment: PASS clears, WARN is a Docker Bench finding.
            ({"benches": [bench({"2.2": "PASS", "5.4": "WARN"})], "expect": ("2.2", "5.4")},
             {"2.2": ("no_findings_in_scope", []), "1.2": ("findings", ["runtime_warn:5.4", "scope_skipped:compose"])}),
            # Partial: an expected check is missing, so a PASS in the same assessment does not clear.
            ({"benches": [bench({"2.2": "PASS", "5.4": "WARN"})], "expect": ("2.2", "5.4", "5.10")},
             {"2.2": ("insufficient_evidence", ["runtime_incomplete:2.2"]), "1.2": ("findings", ["runtime_warn:5.4", "scope_skipped:compose"]),
              "1.4": ("insufficient_evidence", ["runtime_missing:5.10"])}),
            # A stale PASS.
            ({"benches": [bench({"2.2": "PASS"}, end=NOW - 31 * 86400)], "expect": ("2.2",)},
             {"2.2": ("insufficient_evidence", ["runtime_incomplete:2.2"])}),
            # Two assessments are never reconciled, even when both pass.
            ({"benches": [bench({"2.2": "PASS"}), bench({"2.2": "PASS"}, end=NOW - 60)], "expect": ("2.2",)},
             {"2.2": ("insufficient_evidence", ["runtime_multiple:2.2"])}),
            # Observed but not expected.
            ({"benches": [bench({"2.2": "PASS", "5.10": "PASS"})], "expect": ("5.10",)},
             {"2.2": ("insufficient_evidence", ["runtime_not_expected:2.2"]), "1.4": ("no_findings_in_scope", [])}),
            # Docker Bench INFO/NOTE asks for manual review.
            ({"benches": [bench({"2.2": "INFO"})], "expect": ("2.2",)},
             {"2.2": ("manual_review", ["runtime_manual:2.2"])}),
            # No assessment at all.
            ({}, {"2.2": ("insufficient_evidence", ["runtime_missing:2.2"])}),
        ]
        for options, expected in cases:
            with self.subTest(expected=expected):
                controls = by_id(self.report(**options))
                self.assertEqual({c: (controls[c]["status"], controls[c]["evidence_gaps"]) for c in expected},
                                 expected)
        controls = by_id(self.report(**cases[0][0]))
        self.assertEqual(controls["2.2"]["evidence"], [{"runtime": "2.2", "target": "host:node-a"}])

    def test_complete_checkov_framework_never_clears(self):
        self.files(compose=False)
        block = {"check_type": "dockerfile", "results": {"failed_checks": []}, "summary": {"passed": 9, "failed": 0}}
        inputs = [("checkov", self.save("checkov.json", block),
                   {"origin": "engine", "status": "complete", "version": "3.2.495", "rule_pack": "checkov-default"})]
        report = self.report(inputs=inputs)
        self.assertEqual(report["imports"][0]["frameworks"][0]["status"], "complete")
        self.assertEqual(by_id(report)["1.5"]["status"], "insufficient_evidence")
        self.assertIn("checkov_inconclusive:dockerfile", by_id(report)["1.5"]["evidence_gaps"])

    def test_image_platforms_must_all_be_read(self):
        self.files(dockerfile=False, compose=False)
        report = self.report()
        digest = "sha256:" + "a" * 64
        report["container_coverage"]["image-config"] = {"status": "complete", "targets": 2, "findings": 0,
                                                        "reasons": []}
        report["image_archives"] = [{"input": 1, "image_digest": digest, "configuration": "complete"}]
        report["image_platforms"] = [{"input": 1, "platform": "linux/amd64", "status": "scanned"},
                                     {"input": 1, "platform": "linux/arm64", "status": "missing"}]
        self.assertEqual(by_id(reevaluate(report, today=TODAY))["1.1"]["evidence_gaps"],
                         ["image_incomplete", "runtime_missing:4.1", "scope_skipped:dockerfile"])
        report["image_platforms"][1]["status"] = "scanned"
        cleared = by_id(reevaluate(report, today=TODAY))["1.1"]
        self.assertEqual((cleared["status"], cleared["evidence"]), (
            "no_findings_in_scope", [{"scope": "image-config", "targets": 2}, {"image": "all", "targets": 1}]))
        report["image_archives"].append({"input": 2, "error": "image_archive_invalid"})
        self.assertEqual(by_id(reevaluate(report, today=TODAY))["1.1"]["status"], "insufficient_evidence")

    def test_suppressed_and_disabled_rules(self):
        self.files(compose=False)
        report = self.report()
        fingerprint = by_id(report)["1.1"]["findings"][0]
        exceptions = self.save("exceptions.json", {"version": 2, "exceptions": [
            {"fingerprint": fingerprint, "status": "accepted", "reason": "Reviewed", "reviewer": "lead"}]})
        policy = self.save("policy.json", {"version": 1, "profiles": {"synthetic-1.0": {
            "revision": 1, "findings": {"max": 0}, "controls": ["1.1"]}}})
        quiet = reevaluate(report, exceptions=exceptions, policy=policy, today=TODAY)
        user = by_id(quiet)["1.1"]
        self.assertEqual((user["status"], user["findings"], user["suppressed"]), ("no_findings_in_scope", [], 1))
        self.assertTrue(quiet["policy"]["passed"])
        disabled = self.save("disabled.json", {"version": 1, "rules": {"disabled": ["crab/CRAB-CTR-001"]},
                                               "profiles": {"synthetic-1.0": {"revision": 1, "insufficient_evidence":
                                                                              {"max": 0}, "controls": ["1.1"]}}})
        gated = validate(reevaluate(report, policy=disabled, today=TODAY))
        user = by_id(gated)["1.1"]
        self.assertEqual((user["status"], user["evidence"], user["evidence_gaps"]),
                         ("insufficient_evidence", [], ["rule_disabled"]))
        self.assertEqual(gated["policy"]["violations"],
                         [{"gate": "profile:synthetic-1.0:insufficient_evidence", "count": 1, "limit": 0}])
        # A later gate without the policy cannot recover what the disabled rule removed.
        self.assertEqual(by_id(reevaluate(gated, today=TODAY))["1.1"]["evidence_gaps"], ["rule_disabled"])

    def test_thresholds_are_independent_of_the_main_policy(self):
        self.files()
        report = self.report(profiles=[])
        self.assertNotIn("profiles", report)
        # The main policy passes and the profile fails.
        failing = self.save("profile-fails.json", dict(QUIET, version=1, profiles={"synthetic-1.0": {
            "revision": 1, "findings": {"severity": "high", "max": 0}}}))
        result = reevaluate(report, policy=failing, today=TODAY)
        self.assertEqual(result["policy"]["violations"],
                         [{"gate": "profile:synthetic-1.0:findings", "count": 2, "limit": 0}])
        self.assertEqual((result["policy"]["actionable"], exit_status(result)), (0, 1))
        # Effective severity after rules.severity: no CTR/COMPOSE finding is critical until overridden.
        critical = self.save("critical.json", dict(QUIET, version=1, rules={"severity": {
            "crab/CRAB-COMPOSE-001": "critical"}}, profiles={"synthetic-1.0": {
                "revision": 1, "findings": {"severity": "critical", "max": 1}}}))
        self.assertEqual(reevaluate(report, policy=critical, today=TODAY)["policy"]["violations"],
                         [{"gate": "profile:synthetic-1.0:findings", "count": 2, "limit": 1}])
        # The main policy fails and the profile passes.
        passing = self.save("profile-passes.json", {"version": 1, "fail_on": "low", "profiles": {"synthetic-1.0": {
            "revision": 1, "findings": {"max": 3}, "insufficient_evidence": {"max": 3}}}})
        result = validate(reevaluate(report, policy=passing, today=TODAY))
        self.assertEqual([v["gate"] for v in result["policy"]["violations"]], ["severity"])
        self.assertEqual(result["profiles"][0]["summary"]["insufficient_evidence"], 3)
        # Review findings left out of the main policy still count for the profile.
        review = self.save("review.json", dict(QUIET, version=1, include_review=False, profiles={"synthetic-1.0": {
            "revision": 1, "findings": {"max": 0}}}))
        result = reevaluate(report, policy=review, today=TODAY)
        self.assertEqual(result["policy"]["violations"],
                         [{"gate": "profile:synthetic-1.0:findings", "count": 3, "limit": 0}])

    def test_policy_threshold_validation(self):
        good = {"version": 1, "profiles": {"synthetic-1.0": {"revision": 1, "findings": {"severity": "medium",
                                                                                         "max": 0},
                                                             "insufficient_evidence": {"max": 2},
                                                             "controls": ["1.1", "2.2"]}}}
        POLICY_SCHEMA.validate(good)
        self.assertEqual(parse_policy(good).profiles["synthetic-1.0"]["controls"], {"1.1", "2.2"})
        entry = good["profiles"]["synthetic-1.0"]
        cases = [({"other-1.0": entry}, True), ({"synthetic-1.0": dict(entry, revision=2)}, True),
                 ({"synthetic-1.0": dict(entry, controls=["9.9"])}, True),
                 ({"synthetic-1.0": {k: v for k, v in entry.items() if k != "revision"}}, False),
                 ({"synthetic-1.0": dict(entry, controls=[])}, False),
                 ({"synthetic-1.0": dict(entry, findings={"max": -1})}, False),
                 ({"synthetic-1.0": dict(entry, findings={"severity": "huge", "max": 0})}, False),
                 ({"synthetic-1.0": dict(entry, extra=True)}, False), ([], False)]
        for value, schema_valid in cases:
            with self.subTest(value=value):
                doc = dict(good, profiles=value)
                with self.assertRaises(PolicyError) as caught:
                    parse_policy(doc)
                self.assertEqual(caught.exception.reason, "invalid_policy")
                self.assertEqual(POLICY_SCHEMA.is_valid(doc), schema_valid)

    def gate(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            status = cli_main.main(["gate", *map(str, args)])
        return status, out.getvalue(), err.getvalue()

    def test_mapping_revision_change_fails_pinned_thresholds(self):
        self.files(compose=False)
        saved = self.save("report.json", self.report(profiles=[]))
        policy = self.save("policy.json", dict(QUIET, version=1, profiles={"synthetic-1.0": {
            "revision": 1, "findings": {"max": 0}, "controls": ["1.1"]}}))
        status, out, err = self.gate(saved, "--policy", policy)
        self.assertEqual(status, 1)
        self.assertEqual(json.loads(out)["violations"], [{"gate": "profile:synthetic-1.0:findings", "count": 1,
                                                          "limit": 0}])
        self.assertIn("gate: Profile synthetic-1.0 (revision 1): findings 1, ", err)
        # A CRAB upgrade ships revision 2, which changes control 1.1: the pinned threshold fails explicitly,
        # and the error (exit 2) wins over any violation (exit 1).
        changed = copy.deepcopy(CONTROLS)
        changed[0]["rules"] = ["crab/CRAB-IMG-001"]
        self.shipped = bundled(profile(revision=2, controls=changed))
        status, out, err = self.gate(saved, "--policy", policy, "--fail-on", "info")
        self.assertEqual(status, 2)
        self.assertIn("invalid_policy", err)
        self.assertNotIn('"profile:', out)
        repinned = self.save("repinned.json", dict(QUIET, version=1, profiles={"synthetic-1.0": {
            "revision": 2, "findings": {"max": 0}, "controls": ["1.1"]}}))
        status, out, err = self.gate(saved, "--policy", repinned)
        self.assertEqual((status, json.loads(out)["violations"]), (0, []))
        self.assertIn("(revision 2)", err)

    def test_unknown_profile_is_refused(self):
        for command in (["scan", self.root, "--engines", "none"], ["gate", FIXTURE]):
            with self.subTest(command=command[0]):
                err = io.StringIO()
                with contextlib.redirect_stderr(err), self.assertRaises(SystemExit) as caught:
                    cli_main.main([*map(str, command), "--profile", "CANARY-profile"])
                self.assertEqual(caught.exception.code, 2)
                self.assertIn("unknown profile; expected one of: synthetic-1.0", err.getvalue())
                self.assertNotIn("CANARY", err.getvalue())
        with self.assertRaisesRegex(ValueError, "^unknown profile$"):
            execute(ScanOptions(directory=self.root, engines="none", profiles=["CANARY"]))
        report = self.report(profiles=[])
        result = reevaluate(report, profiles=["CANARY"], today=TODAY)
        self.assertEqual((result["errors"], exit_status(result)), ([{"reason": "invalid_profile"}], 2))

    def test_renderers_and_console_are_deterministic(self):
        self.files()
        report = self.report()
        first = markdown.render(report)
        self.assertEqual(first, markdown.render(copy.deepcopy(report)))
        self.assertIn("## Policy profiles\n\n### Synthetic profile\n", first)
        self.assertIn("> [!NOTE]\n> Profile results are not a compliance determination.\n", first)
        self.assertIn("[Synthetic benchmark 1.0](https://example.invalid/benchmark)", first)
        self.assertIn("| 1.4 | Synthetic topic | automated | 1 | 0 |  | runtime\\_missing:5.10 | "
                      "Synthetic remediation written for tests. |", first)
        self.assertIn("#### Insufficient evidence", first)
        page = html.render(report, generated_at="2026-11-20T00:00:00+00:00")
        self.assertEqual(page, html.render(copy.deepcopy(report), generated_at="2026-11-20T00:00:00+00:00"))
        data = json.loads(re.search(r'id="crab-data">(.*?)</script>', page).group(1))
        self.assertEqual([g["label"] for g in data["profiles"][0]["groups"]],
                         ["Findings", "Insufficient evidence", "Manual review", "Unsupported"])
        self.assertIn("function profiles()", page)
        lines = runner.summary_lines(report, exit_code=1)
        self.assertIn("Profile synthetic-1.0 (revision 1): findings 3, no_findings_in_scope 0, "
                      "insufficient_evidence 3, manual_review 2, unsupported 1. "
                      "Profile results are not a compliance determination.", lines)
        executive = markdown.render(report, template="executive")
        self.assertNotIn("Policy profiles", executive)

    def test_default_report_is_unchanged_without_profiles(self):
        self.files()
        plain = self.report(profiles=[])
        self.assertNotIn("profiles", plain)
        self.assertNotIn("Policy profiles", markdown.render(plain))
        self.assertEqual(json.loads(re.search(r'id="crab-data">(.*?)</script>', html.render(plain)).group(1))[
            "profiles"], [])
        self.assertFalse(any("Profile" in line for line in runner.summary_lines(plain, exit_code=1)))
        selected = self.report()
        self.assertEqual(list(selected).index("profiles"), list(selected).index("policy") + 1)
        del selected["profiles"]
        self.assertEqual(json.dumps(selected), json.dumps(plain))
        # A saved report keeps its profiles across gates without the flag.
        again = reevaluate(self.report(), today=TODAY)
        self.assertEqual(again, self.report())


class BundledProfileTests(unittest.TestCase):
    def test_historic_report_through_gate(self):
        with tempfile.TemporaryDirectory() as tmp:
            policy = Path(tmp) / "policy.json"
            policy.write_text(json.dumps(dict(QUIET, version=1)), encoding="utf-8")
            run = cli("gate", FIXTURE, "--policy", policy, "--profile", "cis-docker-1.6.0",
                      "--profile", "owasp-docker-2026-12-05")
            self.assertEqual(run.returncode, 0, run.stderr)
            self.assertTrue(json.loads(run.stdout)["passed"])
            self.assertIn("crab-risk-scan gate: Profile cis-docker-1.6.0 (revision 1): findings 0, "
                          "no_findings_in_scope 0, ", run.stderr)
            self.assertIn("crab-risk-scan gate: Profile owasp-docker-2026-12-05 (revision 1): ", run.stderr)
            policy.write_text(json.dumps(dict(QUIET, version=1, profiles={"cis-docker-1.6.0": {
                "revision": 1, "findings": {"max": 0}, "insufficient_evidence": {"max": 0},
                "controls": ["4.1"]}})), encoding="utf-8")
            run = cli("gate", FIXTURE, "--policy", policy)
            self.assertEqual(run.returncode, 1, run.stderr)
            self.assertEqual(json.loads(run.stdout)["violations"],
                             [{"gate": "profile:cis-docker-1.6.0:insufficient_evidence", "count": 1, "limit": 0}])
        report = validate(reevaluate(json.loads(FIXTURE.read_bytes()), profiles=["cis-docker-1.6.0"]))
        controls = {c["id"]: c for c in report["profiles"][0]["controls"]}
        # Its only container finding is suppressed and it has no container coverage: nothing is cleared.
        self.assertEqual((controls["4.1"]["status"], controls["4.1"]["findings"], controls["4.1"]["suppressed"]),
                         ("insufficient_evidence", [], 1))
        self.assertEqual(report["profiles"][0]["summary"]["no_findings_in_scope"], 0)

    def test_scan_with_bundled_profiles_validates(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "Dockerfile").write_text("FROM scratch\nUSER root\n")
            (root / "compose.yaml").write_text("services:\n  app:\n    image: app\n    privileged: true\n")
            run = cli("scan", root, "--engines", "none", "--profile", "owasp-docker-2026-12-05",
                      "--profile", "cis-docker-1.6.0")
        self.assertEqual(run.returncode, 1, run.stderr)
        report = validate(json.loads(run.stdout))
        self.assertEqual([p["id"] for p in report["profiles"]], ["cis-docker-1.6.0", "owasp-docker-2026-12-05"])
        privileged, = [f["fingerprint"] for f in report["findings"] if f["rule"] == "CRAB-COMPOSE-001"]
        cis, owasp = ({c["id"]: c for c in p["controls"]} for p in report["profiles"])
        self.assertEqual((cis["5.4"]["findings"], owasp["RULE-3"]["findings"]), ([privileged], [privileged]))
        self.assertEqual(cis["5.25"]["status"], "insufficient_evidence")
        for entry in report["profiles"]:
            data = profiles.registry()[entry["id"]]
            self.assertEqual(entry["sha256"], hashlib.sha256(
                (ROOT / "crab_risk_scan/profile_data" / (entry["id"] + ".json")).read_bytes()).hexdigest())
            self.assertEqual(entry["revision"], data.data["revision"])

    def test_documented_control_tables_match_the_data(self):
        text = (ROOT / "docs/profiles.md").read_text(encoding="utf-8")
        for pid in sorted(profiles.registry()):
            with self.subTest(profile=pid):
                block = re.search(rf"<!-- generated: {re.escape(pid)} -->\n(.*?)\n<!-- end generated -->", text,
                                  re.S)
                self.assertIsNotNone(block, "regenerate with profiles.control_table")
                self.assertEqual(block.group(1).splitlines(), profiles.control_table(pid))


if __name__ == "__main__":
    unittest.main()
