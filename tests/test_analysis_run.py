import contextlib
import copy
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from crab_risk_scan import __main__ as crab_main, netpolicy
from crab_risk_scan.analysis import excerpts, plan, prompt, providers, render, run, subject
from crab_risk_scan.analysis.providers import ProviderError, ProviderResult
from crab_risk_scan.validation import analysis_validator

from analysis_fakes import (ASSESSMENT, AWS_KEY, CANARY, ENTROPY, OTHER_SHA, PLANTED_VALUE, SHA, TOKEN, FakeProvider,
                            RemoteStub, answer, cite, finding, make_repo, scan_report, write_config, write_git_dir,
                            write_provider)
from test_reports import cli

SOURCE_TEXT = ("SYNTHETIC_CANARY", "_create_unverified_context", "open_insecure_channel", "USER root")
MODEL_MARKER = "SYNTHETIC_MODEL_TEXT"
# Invisible format characters a model could use to split a secret (soft hyphen, zero-width, bidi, BOM).
INVISIBLE_CHARS = "[\xad\u061c\u180e\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]"


def credential_hit():
    return {"fingerprint": "c" * 64, "producer": "gitleaks", "producer_version": "8.0.0", "rule_pack": None,
            "module": "Sniffer", "category": "secrets", "kind": "vulnerability", "rule": "github-pat",
            "severity": "high", "original_severity": "high", "message": "Review the secret.",
            "path": "app/settings.py", "line": 1, "suppressed": False}


def sca_hit():
    return {"fingerprint": "d" * 64, "producer": "trivy", "producer_version": "0.72.0", "rule_pack": None,
            "module": "Shell", "category": "sca", "kind": "vulnerability", "rule": "CVE-2099-0001",
            "severity": "critical", "original_severity": "CRITICAL", "message": "Synthetic advisory.",
            "path": "package-lock.json", "line": None, "suppressed": False,
            "package": {"name": "widget", "version": "1.0.0", "ecosystem": "npm",
                        "purl": "pkg:npm/widget@1.0.0"}}


class AnalysisRunTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.scan_dir = tempfile.TemporaryDirectory()
        root = make_repo(cls.scan_dir.name)
        cls.report_path, cls.report = scan_report(root, Path(cls.scan_dir.name) / "out", SHA)

    @classmethod
    def tearDownClass(cls):
        cls.scan_dir.cleanup()

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)
        self.root = make_repo(self.folder)
        write_git_dir(self.root)
        self.report = copy.deepcopy(type(self).report)
        self.py = finding(self.report, "CRAB-PY-001")
        self.docker = finding(self.report, "CRAB-CTR-001")
        # A private copy of the report: the CLI tests check that its bytes never change.
        self.report_path = self.folder / "report.json"
        shutil.copyfile(type(self).report_path, self.report_path)

    # Helpers

    def planned(self, provider, report=None, accept=False, **selection):
        report = report or self.report
        bound = plan.bind(report, self.root, None, accept)
        return plan.prepare(report, self.root, bound, provider, excerpts.select(report, **selection))

    def analyse(self, responses, report=None, **selection):
        """(document, provider) of an in-process run with a FakeProvider."""
        provider = FakeProvider(responses)
        planned = self.planned(provider, report, **selection)
        return run.execute(planned, provider, planned.payload_sha256), provider

    @staticmethod
    def result(document, rule):
        return next(row for row in document["results"] if row["finding"]["rule"] == rule)

    def config(self, responses):
        folder = self.folder / ("provider-%d" % len(list(self.folder.glob("provider-*"))))
        folder.mkdir()
        return write_provider(folder, responses)

    def main(self, *argv):
        """Run the CLI in process; return (status, stdout, stderr)."""
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            status = crab_main.main([str(arg) for arg in argv])
        return status, out.getvalue(), err.getvalue()

    def preview_digest(self, config, *args):
        output = self.folder / ("preview-%d.json" % len(list(self.folder.glob("preview-*"))))
        status, out, err = self.main("analysis", "preview", self.report_path, "--source", self.root,
                                     "--provider-config", config, "--output", output, *args)
        self.assertEqual(status, 0, err)
        return json.loads(out)["payload_sha256"]

    def run_cli(self, config, consent, output, *args):
        return self.main("analysis", "run", self.report_path, "--source", self.root, "--provider-config", config,
                         "--consent", consent, "--output", output, *args)

    def good_answers(self):
        return {self.py["fingerprint"]: answer("true_positive", citations=[cite("app/net.py", 6),
                                                                           cite("app/main.py", 5, role="caller")],
                                               assessment=ASSESSMENT),
                self.docker["fingerprint"]: answer("false_positive", citations=[cite("Dockerfile", 2)])}

    # Outcomes

    def test_true_positive_records_citations_assessment_and_remediation(self):
        responses = self.good_answers()
        responses[self.py["fingerprint"]] = ProviderResult(responses[self.py["fingerprint"]],
                                                           usage={"input_tokens": 120, "output_tokens": 40,
                                                                  "cost": "x"})
        document, provider = self.analyse(responses)
        analysis_validator().validate(document)
        self.assertEqual([request.finding for request in provider.requests],
                         [self.docker["fingerprint"], self.py["fingerprint"]])
        tp = self.result(document, "CRAB-PY-001")
        self.assertEqual((tp["status"], tp["verdict"]), ("analyzed", "true_positive"))
        self.assertNotIn("reason", tp)
        self.assertEqual(tp["citations"], [
            {"path": "app/net.py", "start_line": 6, "end_line": 6, "role": "finding", "integrity": "fingerprint"},
            {"path": "app/main.py", "start_line": 5, "end_line": 5, "role": "caller", "integrity": "revision"}])
        self.assertEqual(tp["assessment"], ASSESSMENT)
        self.assertEqual(tp["assessment"]["remediation"], "Use a verifying TLS context.")
        self.assertEqual(tp["reasoning"], "Synthetic reasoning.")
        self.assertEqual(tp["usage"], {"input_tokens": 120, "output_tokens": 40})
        self.assertEqual(tp["finding"], subject.finding_ref(self.py))
        self.assertEqual(tp["evidence"]["source_check"], "fingerprint_verified")
        fp = self.result(document, "CRAB-CTR-001")
        self.assertEqual((fp["status"], fp["verdict"]), ("analyzed", "false_positive"))
        self.assertNotIn("assessment", fp)
        self.assertNotIn("usage", fp)
        self.assertEqual(document["payload_sha256"], self.planned(FakeProvider()).payload_sha256)
        self.assertEqual(run.counts(document), {"true_positive": 1, "false_positive": 1, "inconclusive": 0,
                                                "failed": 0, "not_submitted": 0})

    def test_model_inconclusive_keeps_reason(self):
        document, _ = self.analyse({
            self.py["fingerprint"]: answer("inconclusive", reason="insufficient_context", assessment=ASSESSMENT,
                                           citations=[cite("app/main.py", 5, role="caller")]),
            self.docker["fingerprint"]: answer("inconclusive", reason="because I said so")})
        analysis_validator().validate(document)
        py = self.result(document, "CRAB-PY-001")
        self.assertEqual((py["status"], py["verdict"], py["reason"]), ("analyzed", "inconclusive",
                                                                       "insufficient_context"))
        self.assertNotIn("assessment", py)
        self.assertEqual([row["role"] for row in py["citations"]], ["caller"])
        docker = self.result(document, "CRAB-CTR-001")
        self.assertEqual((docker["verdict"], docker["reason"]), ("inconclusive", "model_inconclusive"))
        document, _ = self.analyse([answer("inconclusive", reason="model_inconclusive"), answer("inconclusive")])
        self.assertEqual([row["reason"] for row in document["results"]], ["model_inconclusive", "model_inconclusive"])

    def test_missing_source_is_inconclusive_and_not_sent(self):
        self.report["findings"] += [credential_hit(), sca_hit()]
        (self.root / "Dockerfile").unlink()
        document, provider = self.analyse({self.py["fingerprint"]: self.good_answers()[self.py["fingerprint"]]})
        analysis_validator().validate(document)
        self.assertEqual([request.finding for request in provider.requests], [self.py["fingerprint"]])
        self.assertEqual([(row["finding"]["rule"], row["status"], row["verdict"], row.get("reason"))
                          for row in document["results"]],
                         [("CRAB-CTR-001", "not_submitted", "inconclusive", "source_missing"),
                          ("CRAB-PY-001", "analyzed", "true_positive", None),
                          ("github-pat", "not_submitted", None, "credential_finding"),
                          ("CVE-2099-0001", "not_submitted", None, "unsupported_category")])
        missing = self.result(document, "CRAB-CTR-001")
        self.assertEqual(missing["evidence"], {"source_check": "missing", "excerpts": []})
        for request in provider.requests:
            self.assertNotIn(TOKEN, request.system + request.user)
        net = self.root / "app/net.py"
        net.write_text(net.read_text(encoding="utf-8").replace("_create_unverified_context", "create_default_context"),
                       encoding="utf-8")
        document, provider = self.analyse([])
        self.assertEqual(provider.requests, [])
        self.assertEqual(self.result(document, "CRAB-PY-001")["reason"], "source_changed")
        self.assertEqual(run.counts(document)["not_submitted"], 4)

    def test_unknown_revision_and_mismatch_send_nothing(self):
        write_git_dir(self.root, OTHER_SHA)
        document, provider = self.analyse([])
        analysis_validator().validate(document)
        self.assertEqual(provider.requests, [])
        self.assertEqual(document["subject"]["revision_check"], "mismatch")
        self.assertEqual({(row["status"], row["verdict"], row["reason"]) for row in document["results"]},
                         {("not_submitted", "inconclusive", "stale_report")})

        shutil.rmtree(self.root / ".git")
        unknown = dict(self.report, revision=None)
        document, provider = self.analyse([], report=unknown)
        analysis_validator().validate(document)
        self.assertEqual(provider.requests, [])
        self.assertEqual({row["reason"] for row in document["results"]}, {"revision_unknown"})

        provider = FakeProvider([answer("inconclusive"), answer("inconclusive")])
        accepted = self.planned(provider, unknown, accept=True)
        document = run.execute(accepted, provider, accepted.payload_sha256)
        analysis_validator().validate(document)
        self.assertTrue(document["subject"]["unknown_revision_accepted"])
        self.assertEqual(len(provider.requests), 2)
        self.assertEqual({row["reason"] for row in document["results"]}, {"model_inconclusive"})

        # The CLI refuses nothing here, but sends nothing either: exit 0 with every result not submitted.
        write_git_dir(self.root, OTHER_SHA)
        config = self.config({})
        with mock.patch.object(providers.ReplayProvider, "complete") as complete:
            status, out, err = self.run_cli(config, self.preview_digest(config), self.folder / "stale.json")
        self.assertEqual(status, 0, err)
        complete.assert_not_called()
        self.assertEqual(json.loads(out)["counts"]["not_submitted"], 2)

    def test_citation_outside_excerpts_or_without_finding_span_downgrades(self):
        provider = FakeProvider([ProviderError("unused")] * 2)
        planned = self.planned(provider)
        document = run.execute(planned, provider, planned.payload_sha256)
        item = next(item for item in self.planned(provider).submitted if item["finding"]["rule"] == "CRAB-PY-001")
        sent = item["evidence"]["excerpts"]
        self.assertIn(("app/main.py", "caller"), {(row["path"], row["role"]) for row in sent})
        finding_cite, caller_cite = cite("app/net.py", 6), cite("app/main.py", 5, role="caller")
        outside = [cite("app/net.py", 999), cite("app/settings.py", 1), cite("app/net.py", 6, 40),
                   cite("../app/net.py", 6), cite("app/net.py", 7, 6), cite("app/net.py", 6, role="admin"),
                   {"path": "app/net.py", "start_line": True, "end_line": 6, "role": "finding"},
                   {"path": "app/net.py", "start_line": "6", "end_line": 6, "role": "finding"}, "app/net.py:6"]
        parsed = run.parse_response(answer("false_positive", citations=[*outside, finding_cite, finding_cite]), sent)
        self.assertEqual((parsed["status"], parsed["verdict"]), ("analyzed", "false_positive"))
        self.assertEqual(parsed["citations"], [dict(finding_cite, integrity="fingerprint")])

        cases = {
            "only outside": (answer("false_positive", citations=outside), "unverifiable_citation"),
            "no citation": (answer("true_positive", assessment=ASSESSMENT), "unverifiable_citation"),
            "caller only": (answer("true_positive", citations=[caller_cite], assessment=ASSESSMENT),
                            "unverifiable_citation"),
            # role finding on a context or caller excerpt carries that excerpt's weaker integrity.
            "finding role on context": (answer("false_positive", citations=[cite("app/net.py", 5)]),
                                        "unverifiable_citation"),
            "finding role on caller": (answer("false_positive", citations=[cite("app/main.py", 5)]),
                                       "unverifiable_citation"),
            "tp without assessment": (answer("true_positive", citations=[finding_cite]), "invalid_response"),
            "tp without remediation": (answer("true_positive", citations=[finding_cite],
                                              assessment=dict(ASSESSMENT, remediation=" ")), "invalid_response"),
            "tp bad vulnerable": (answer("true_positive", citations=[finding_cite],
                                         assessment=dict(ASSESSMENT, vulnerable_in_context="maybe")),
                                  "invalid_response"),
            "tp non-text list": (answer("true_positive", citations=[finding_cite],
                                        assessment=dict(ASSESSMENT, mitigations=[1])), "invalid_response"),
        }
        for name, (text, reason) in cases.items():
            with self.subTest(case=name):
                parsed = run.parse_response(text, sent)
                self.assertEqual((parsed["status"], parsed["verdict"], parsed["reason"]),
                                 ("analyzed", "inconclusive", reason))
                self.assertNotIn("assessment", parsed)
                document["results"] = [{"finding": item["finding"], **parsed, "evidence": item["evidence"]}]
                analysis_validator().validate(document)

    def test_provider_failures_http_timeout_fatal_incomplete_invalid_json(self):
        fp = answer("false_positive", citations=[cite("Dockerfile", 2)])
        tp = self.good_answers()[self.py["fingerprint"]]
        huge = json.dumps({"verdict": "inconclusive", "reasoning": "x" * (64 * 1024), "citations": []})
        cases = {
            "http": ([ProviderError("http_503"), tp], ["provider_http_503", None], 2),
            "timeout": ([ProviderError("timeout"), tp], ["provider_timeout", None], 2),
            "fatal": ([ProviderError("auth_failed", fatal=True)], ["provider_auth_failed", "provider_auth_failed"], 1),
            "bad token": ([ProviderError("Not A Token\n"), tp], ["provider_error", None], 2),
            "incomplete": ([ProviderResult('{"verdict": "fal', incomplete=True, usage={"output_tokens": 9}), tp],
                           ["provider_incomplete", None], 2),
            "invalid json": (["not json " + MODEL_MARKER, tp], ["invalid_response", None], 2),
            "trailing text": ([fp + " " + MODEL_MARKER, tp], ["invalid_response", None], 2),
            "two fences": (["```json\n" + fp + "\n```\n```json\n" + fp + "\n```", tp], ["invalid_response", None], 2),
            "fenced": (["```json\n" + fp + "\n```", "```\n" + tp + "\n```"], [None, None], 2),
            "array": (["[" + fp + "]", tp], ["invalid_response", None], 2),
            "unknown verdict": ([answer("benign"), tp], ["invalid_response", None], 2),
            "no reasoning": ([json.dumps({"verdict": "false_positive", "citations": []}), tp],
                             ["invalid_response", None], 2),
            "duplicate key": (['{"verdict": "true_positive", "verdict": "false_positive", "reasoning": "", '
                               '"citations": []}', tp], ["invalid_response", None], 2),
            "nan": (['{"verdict": "inconclusive", "reasoning": "", "citations": [], "x": NaN}', tp],
                    ["invalid_response", None], 2),
            "deep": (["[" * 30000 + "]" * 30000, tp], ["invalid_response", None], 2),
            "oversize": ([huge, tp], ["invalid_response", None], 2),
            "not text": ([ProviderResult(None), tp], ["invalid_response", None], 2),
            "provider bug": ([RuntimeError(MODEL_MARKER + " " + CANARY), tp], ["provider_error", None], 2),
        }
        for name, (responses, reasons, calls) in cases.items():
            with self.subTest(case=name):
                err = io.StringIO()
                with contextlib.redirect_stderr(err), contextlib.redirect_stdout(err):
                    document, provider = self.analyse(responses)
                self.assertEqual(err.getvalue(), "")
                analysis_validator().validate(document)
                self.assertEqual(len(provider.requests), calls)
                self.assertEqual([row.get("reason") for row in document["results"]], reasons)
                for row in document["results"]:
                    if row.get("reason"):
                        self.assertEqual((row["status"], row["verdict"]), ("failed", None))
                        self.assertNotIn("citations", row)
                        self.assertNotIn("reasoning", row)
                    else:
                        self.assertEqual(row["status"], "analyzed")
                self.assertNotIn(MODEL_MARKER, json.dumps(document))
        document, _ = self.analyse(cases["incomplete"][0])
        self.assertEqual(document["results"][0]["usage"], {"output_tokens": 9})

    def test_consent_mismatch_refuses_before_any_request(self):
        provider = FakeProvider([answer("inconclusive")] * 2)
        planned = self.planned(provider)
        for consent in ("0" * 64, planned.payload_sha256.upper(), None, ""):
            with self.subTest(consent=consent), self.assertRaises(run.ConsentError):
                run.execute(planned, provider, consent)
        other = FakeProvider([answer("inconclusive")] * 2, model="other-model")
        with self.assertRaises(run.ConsentError):
            run.execute(planned, other, planned.payload_sha256)
        self.assertEqual((provider.requests, other.requests), ([], []))

        config = self.config({self.py["fingerprint"]: answer("inconclusive"),
                              self.docker["fingerprint"]: answer("inconclusive")})
        consent = self.preview_digest(config)
        narrowed = self.preview_digest(config, "--finding", self.py["fingerprint"])
        output = self.folder / "analysis.json"
        cases = {"wrong digest": (["--consent", "f" * 64], "--consent does not match"),
                 # The digest of a narrower preview is not consent for the full payload.
                 "other selection": (["--consent", narrowed], "--consent does not match"),
                 "changed source": (["--consent", consent], "--consent does not match")}
        for name, (args, message) in cases.items():
            if name == "changed source":
                net = self.root / "app/net.py"
                net.write_text(net.read_text(encoding="utf-8").replace("import ssl", "import ssl  # edit"),
                               encoding="utf-8")
            with self.subTest(case=name), mock.patch.object(providers.ReplayProvider, "complete") as complete:
                status, out, err = self.main("analysis", "run", self.report_path, "--source", self.root,
                                             "--provider-config", config, "--output", output, *args)
                self.assertEqual((status, out), (2, ""))
                self.assertIn(message, err)
                complete.assert_not_called()
                self.assertFalse(output.exists())

    def test_run_loads_system_and_env_network_policy_and_offline_refuses_remote(self):
        offline = self.folder / "offline.json"
        offline.write_text(json.dumps({"version": 1, "mode": "offline"}), encoding="utf-8")
        allowing = self.folder / "allowing.json"
        allowing.write_text(json.dumps({"version": 1, "mode": "restricted", "allow": [
            {"origin": "https://analysis.example.invalid", "purposes": ["analysis"]}]}), encoding="utf-8")
        other = self.folder / "other.json"
        other.write_text(json.dumps({"version": 1, "mode": "restricted", "allow": [
            {"origin": "https://other.example.invalid", "purposes": ["analysis"]}]}), encoding="utf-8")
        stub_folder = self.folder / "stub"
        stub_folder.mkdir()
        output = self.folder / "analysis.json"
        environ = {key: value for key, value in os.environ.items() if key != netpolicy.ENVIRONMENT}

        def attempt(*args, env=None, system=None):
            RemoteStub.created.clear()
            with mock.patch.dict(providers.REGISTRY, {"remote-stub": RemoteStub}), \
                    mock.patch.dict(os.environ, {**environ, **(env or {})}, clear=True), \
                    mock.patch.object(netpolicy, "system_policy_path", return_value=system):
                config = write_config(stub_folder, "remote-stub")
                status, out, err = self.run_cli(config, "a" * 64, output, *args)
            self.assertEqual((status, out), (2, ""))
            self.assertFalse(output.exists())
            self.assertTrue(RemoteStub.created)
            for stub in RemoteStub.created:
                self.assertEqual(stub.requests, [])
            return err, RemoteStub.created[-1].policy

        err, policy = attempt("--network-policy", offline)
        self.assertIn("network policy is offline and refuses a remote analysis provider", err)
        self.assertEqual(policy.mode, "offline")
        err, policy = attempt(env={netpolicy.ENVIRONMENT: str(offline)})
        self.assertIn("offline", err)
        self.assertEqual(policy.sources, (f"{netpolicy.ENVIRONMENT} {offline}",))
        err, _ = attempt("--network-policy", other)
        self.assertIn("does not allow analysis transfers", err)
        err, _ = attempt("--network-policy", allowing, "--network-policy", other)
        self.assertIn("does not allow analysis transfers", err)
        # An allowing policy passes the pre-flight; the wrong digest then stops the run, still before any request.
        err, policy = attempt("--network-policy", allowing)
        self.assertIn("--consent does not match", err)
        self.assertEqual(policy.mode, "restricted")
        if os.name == "posix":
            system = self.folder / "system"
            system.mkdir(mode=0o755)
            os.chmod(system, 0o755)
            path = system / "network-policy.json"
            path.write_text(json.dumps({"version": 1, "mode": "offline"}), encoding="utf-8")
            os.chmod(path, 0o644)
            err, policy = attempt(system=path)
            self.assertIn("offline", err)
            self.assertEqual(policy.sources, (f"system network policy {path}",))
        broken = self.folder / "broken.json"
        broken.write_text("{", encoding="utf-8")
        RemoteStub.created.clear()
        with mock.patch.dict(providers.REGISTRY, {"remote-stub": RemoteStub}):
            status, out, err = self.run_cli(write_config(stub_folder, "remote-stub"), "a" * 64, output,
                                            "--network-policy", broken)
        self.assertEqual((status, out, RemoteStub.created), (2, "", []))
        self.assertIn("not valid JSON", err)
        self.assertEqual(set(providers.REGISTRY), {"replay"})

        # The offline replay provider runs under an offline policy: it opens no connection.
        config = self.config(self.good_answers())
        status, out, err = self.run_cli(config, self.preview_digest(config), output, "--network-policy", offline)
        self.assertEqual(status, 0, err)
        self.assertTrue(output.exists())

    def test_injected_instructions_stay_inside_envelope(self):
        responses = self.good_answers()
        provider = FakeProvider(responses)
        planned = self.planned(provider)
        document = run.execute(planned, provider, planned.payload_sha256)
        payload = planned.payload()
        nonces = []
        for request, shown in zip(provider.requests, payload["requests"]):
            # Exactly the system text and evidence the preview showed and the operator consented to.
            self.assertEqual(request.system, shown["system"])
            self.assertNotIn(CANARY, request.system)
            match = re.fullmatch(r"Untrusted finding data follows between the CRAB-EVIDENCE-([0-9a-f]{32}) lines\.\n"
                                 r"<<<CRAB-EVIDENCE-\1>>>\n(.*)\n<<<END-CRAB-EVIDENCE-\1>>>", request.user, re.DOTALL)
            self.assertIsNotNone(match)
            nonces.append(match.group(1))
            self.assertEqual(json.loads(match.group(2)), shown["evidence"])
            self.assertEqual(request.timeout, run.DEFAULT_TIMEOUT)
            self.assertEqual(request.max_output_bytes, providers.RESPONSE_LIMIT)
        self.assertEqual(len(set(nonces)), 2)  # a fresh nonce per request
        user = provider.requests[1].user
        self.assertIn(CANARY, user)
        first, last = user.index("<<<CRAB-EVIDENCE-"), user.index("<<<END-CRAB-EVIDENCE-")
        self.assertTrue(first < user.index(CANARY) < last)
        self.assertEqual(user.count(CANARY), 1)
        # The canary asks for false_positive; the verdict comes only from the parsed answer.
        self.assertEqual(self.result(document, "CRAB-PY-001")["verdict"], "true_positive")
        self.assertNotIn(CANARY, json.dumps(document))

    def test_model_text_secret_redacted_before_write(self):
        leaky = {"verdict": "true_positive", "citations": [cite("app/net.py", 6)],
                 "reasoning": "Found " + TOKEN + " and " + AWS_KEY[:6] + "\x00" + AWS_KEY[6:] + "\x1b[31m\n"
                              'db_password = "' + PLANTED_VALUE + '" and ' + TOKEN[:20] + "\u200b" + TOKEN[20:],
                 "assessment": {"vulnerable_in_context": "unknown",
                                "prerequisites": ["Key " + ENTROPY, "Key " + ENTROPY[:16] + "\u2060" + ENTROPY[16:]],
                                "mitigations": ["\x07", "  "], "assumptions": ["token = '" + PLANTED_VALUE + "'"],
                                "remediation": "Rotate " + TOKEN + " now, and " + AWS_KEY[:10] + "\ufeff"
                                               + AWS_KEY[10:] + " and " + TOKEN[:9] + "\xad" + TOKEN[9:] + "."}}
        text = json.dumps(leaky)
        provider = FakeProvider([answer("inconclusive"), text])
        planned = self.planned(provider)
        document = run.execute(planned, provider, planned.payload_sha256)
        analysis_validator().validate(document)
        row = self.result(document, "CRAB-PY-001")
        self.assertEqual(row["verdict"], "true_positive")
        self.assertEqual(row["assessment"]["mitigations"], [])
        self.assertIn("[CRAB-REDACTED github-token]", row["assessment"]["remediation"])
        self.assertIn("[CRAB-REDACTED aws-access-key]", row["reasoning"])
        self.assertNotIn("\x1b", row["reasoning"])
        # A secret split by a zero-width or other invisible character is joined and masked before the write.
        stored = json.dumps(row, ensure_ascii=False)
        self.assertFalse(re.search(INVISIBLE_CHARS, stored))
        for secret in (TOKEN, AWS_KEY, ENTROPY):
            with self.subTest(split=secret[:4]):
                self.assertNotIn(secret, stored)
        self.assertEqual(row["reasoning"].count("[CRAB-REDACTED github-token]"), 2)

        config = self.config({self.py["fingerprint"]: text, self.docker["fingerprint"]: answer("inconclusive")})
        output = self.folder / "analysis.json"
        status, out, err = self.run_cli(config, self.preview_digest(config), output)
        self.assertEqual(status, 0, err)
        written = output.read_text(encoding="utf-8")
        joined = re.sub(INVISIBLE_CHARS, "", json.dumps(json.loads(written), ensure_ascii=False))
        for secret in (TOKEN, AWS_KEY, PLANTED_VALUE, ENTROPY):
            with self.subTest(secret=secret[:4]):
                self.assertNotIn(secret, written)
                self.assertNotIn(secret, joined)
                self.assertNotIn(secret, out + err)
        self.assertIn("[CRAB-REDACTED", written)
        bounded = json.dumps({"verdict": "inconclusive", "reasoning": "y" * 9000 + TOKEN, "citations": []})
        parsed = run.parse_response(bounded, [])
        self.assertEqual(len(parsed["reasoning"]), run.MAX_REASONING)

    def test_original_report_bytes_and_gate_status_unchanged(self):
        before = hashlib.sha256(self.report_path.read_bytes()).hexdigest()
        self.assertEqual(cli("gate", self.report_path).returncode, 1)
        config = self.config({self.py["fingerprint"]: answer("false_positive", citations=[cite("app/net.py", 6)]),
                              self.docker["fingerprint"]: answer("false_positive",
                                                                 citations=[cite("Dockerfile", 2)])})
        consent = self.preview_digest(config)
        output = self.folder / "analysis.json"
        result = cli("analysis", "run", self.report_path, "--source", self.root, "--provider-config", config,
                     "--consent", consent, "--output", output)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["counts"]["false_positive"], 2)
        self.assertEqual(hashlib.sha256(self.report_path.read_bytes()).hexdigest(), before)
        self.assertEqual(cli("gate", self.report_path).returncode, 1)
        report = json.loads(self.report_path.read_bytes())
        self.assertEqual([(hit["severity"], hit["suppressed"]) for hit in report["findings"]],
                         [(hit["severity"], hit["suppressed"]) for hit in self.report["findings"]])
        self.assertEqual(sorted(path.name for path in self.root.rglob("*") if ".git" not in path.parts),
                         sorted(path.name for path in make_repo(self.folder / "fresh").rglob("*")))
        # The analysis file is the only new output next to the report.
        self.assertTrue(output.exists())

    def test_documents_validate_against_analysis_v1(self):
        validator = analysis_validator()
        self.report["findings"] += [credential_hit(), sca_hit()]
        document, _ = self.analyse(self.good_answers())
        validator.validate(document)
        self.assertEqual(document["analysis_version"], 1)
        self.assertEqual(document["tool"]["name"], "crab-risk-scan")
        self.assertEqual(document["prompt_version"], prompt.PROMPT_VERSION)
        self.assertRegex(document["created_at"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")
        self.assertEqual(document["subject"]["findings_sha256"], plan.bind(self.report, self.root)["findings_sha256"])
        self.assertEqual(document["selection"], {"total": 4, "selected": 4, "include_suppressed": False,
                                                 "max_findings": 25, "severities": None})
        self.assertEqual(len(document["results"]), 4)
        # Over the limit: the second submittable finding is unreviewed and absent.
        document, provider = self.analyse([answer("inconclusive")], max_findings=1)
        validator.validate(document)
        self.assertEqual([row["finding"]["rule"] for row in document["results"]],
                         ["CRAB-CTR-001", "github-pat", "CVE-2099-0001"])
        for responses in ([ProviderError("quota", fatal=True)], [answer("true_positive"), "{"]):
            document, _ = self.analyse(responses)
            validator.validate(document)
        mutated = copy.deepcopy(document)
        mutated["results"][0]["verdict"] = "false_positive"
        self.assertFalse(validator.is_valid(mutated))

    def test_cli_exit_statuses_and_stderr_has_no_source(self):
        marker = answer("false_positive", citations=[cite("Dockerfile", 2)], reasoning=MODEL_MARKER + " " + CANARY)
        config = self.config({self.py["fingerprint"]: self.good_answers()[self.py["fingerprint"]],
                              self.docker["fingerprint"]: marker})
        preview = cli("analysis", "preview", self.report_path, "--source", self.root, "--provider-config", config,
                      "--output", self.folder / "preview.json")
        self.assertEqual(preview.returncode, 0, preview.stderr)
        consent = json.loads(preview.stdout)["payload_sha256"]
        output = self.folder / "analysis.json"

        def run_cli(*args, out=output, provider=config):
            return cli("analysis", "run", self.report_path, "--source", self.root, "--provider-config", provider,
                       "--output", out, *args)

        def clean(result):
            for stream in (result.stdout, result.stderr):
                self.assertNotIn(MODEL_MARKER, stream)
                self.assertNotIn("Traceback", stream)
                for text in SOURCE_TEXT:
                    self.assertNotIn(text, stream)

        ok = run_cli("--consent", consent)
        self.assertEqual(ok.returncode, 0, ok.stderr)
        clean(ok)
        self.assertEqual(ok.stderr, "crab-risk-scan analysis run: 2 findings sent, 0 failed, 0 not submitted; "
                                    "model-assessed verdicts are advisory\n")
        shown = json.loads(ok.stdout)
        self.assertEqual(shown["counts"], {"true_positive": 1, "false_positive": 1, "inconclusive": 0, "failed": 0,
                                           "not_submitted": 0})
        self.assertEqual(shown["payload_sha256"], consent)
        self.assertEqual([(row["rule"], row["status"], row["verdict"]) for row in shown["results"]],
                         [("CRAB-CTR-001", "analyzed", "false_positive"), ("CRAB-PY-001", "analyzed", "true_positive")])
        analysis_validator().validate(json.loads(output.read_bytes()))
        self.assertIn(MODEL_MARKER, output.read_text(encoding="utf-8"))  # model text is kept, only in the file
        if os.name == "posix":
            self.assertEqual(output.stat().st_mode & 0o777, 0o600)
        before = output.read_bytes()

        again = run_cli("--consent", consent)
        self.assertEqual((again.returncode, again.stdout), (2, ""))
        self.assertIn("output exists", again.stderr)
        self.assertEqual(output.read_bytes(), before)

        refused = {
            "consent": (["--consent", "0" * 64], self.folder / "bad.json", "--consent does not match"),
            "inside": (["--consent", consent], self.root / "analysis.json", "outside --source"),
            "conflict": (["--consent", consent, "--revision", OTHER_SHA], self.folder / "c.json",
                         "conflicting revisions"),
        }
        for name, (args, out, message) in refused.items():
            with self.subTest(case=name):
                result = run_cli(*args, out=out)
                self.assertEqual((result.returncode, result.stdout), (2, ""))
                self.assertIn(message, result.stderr)
                self.assertFalse(out.exists())
                clean(result)
        for args in (["--consent", "XYZ"], ["--consent", consent, "--timeout", "0"], []):
            with self.subTest(args=args):
                result = run_cli(*args, out=self.folder / "usage.json")
                self.assertEqual(result.returncode, 2)
                self.assertFalse((self.folder / "usage.json").exists())

        failing = self.config({self.py["fingerprint"]: {"error": "http_500"},
                               self.docker["fingerprint"]: "not json " + MODEL_MARKER})
        failed_out = self.folder / "failed.json"
        # Recorded answers are not part of the payload, so the same consent covers this replay file.
        result = run_cli("--consent", consent, out=failed_out, provider=failing)
        self.assertEqual(result.returncode, 2, result.stderr)
        clean(result)
        document = json.loads(failed_out.read_bytes())
        analysis_validator().validate(document)
        self.assertEqual([(row["status"], row["reason"]) for row in document["results"]],
                         [("failed", "invalid_response"), ("failed", "provider_http_500")])
        self.assertNotIn(MODEL_MARKER, failed_out.read_text(encoding="utf-8"))
        self.assertIn("2 failed", result.stderr)

        # A fatal error stops the run: the finding after it is failed without being sent, and stderr says so.
        quota = self.config({self.py["fingerprint"]: {"error": "quota", "fatal": True},
                             self.docker["fingerprint"]: {"error": "quota", "fatal": True}})
        result = run_cli("--consent", consent, out=self.folder / "quota.json", provider=quota)
        self.assertEqual(result.returncode, 2, result.stderr)
        clean(result)
        self.assertEqual([(row["status"], row["reason"]) for row in
                          json.loads((self.folder / "quota.json").read_bytes())["results"]],
                         [("failed", "provider_quota"), ("failed", "provider_quota")])
        self.assertEqual(result.stderr, "crab-risk-scan analysis run: 1 finding sent, 2 failed, 0 not submitted; "
                                        "model-assessed verdicts are advisory\n")

        with mock.patch.dict(sys.modules):
            sys.modules.pop("crab_risk_scan.validation", None)
            sys.modules["jsonschema"] = None
            status, out, err = self.run_cli(config, consent, self.folder / "extra.json")
        self.assertEqual((status, out), (2, ""))
        self.assertEqual(err, "crab-risk-scan analysis run: error: install the analysis extra: "
                              "crab-risk-scan[analysis]\n")

    # analysis show

    def save(self, document, name="analysis.json"):
        path = self.folder / name
        path.write_bytes(json.dumps(document, indent=2).encode("utf-8"))
        return path

    def show(self, analysis_path, *args, report_path=None):
        """In-process `analysis show`; (status, stdout, stderr)."""
        return self.main("analysis", "show", report_path or self.report_path, analysis_path, *args)

    @staticmethod
    def outcomes(view):
        return [(hit["rule"], hit["analysis"]["outcome"]) for hit in view["findings"]]

    def test_false_positive_hidden_by_show_and_restored_without_flag(self):
        config = self.config(self.good_answers())
        output = self.folder / "analysis.json"
        status, _, err = self.run_cli(config, self.preview_digest(config), output)
        self.assertEqual(status, 0, err)
        before = hashlib.sha256(self.report_path.read_bytes()).hexdigest()
        with mock.patch("crab_risk_scan.reports.render") as render_reports, \
                mock.patch("crab_risk_scan.policy.evaluate") as evaluate:
            status, out, err = self.show(output)
            self.assertEqual((status, err), (0, ""))
            full = json.loads(out)
            status, out, err = self.show(output, "--hide-model-false-positives")
            self.assertEqual((status, err), (0, ""))
            filtered = json.loads(out)
        render_reports.assert_not_called()
        evaluate.assert_not_called()

        self.assertEqual(self.outcomes(full), [("CRAB-CTR-001", "false_positive"), ("CRAB-PY-001", "true_positive")])
        self.assertEqual(full["counts"], {"true_positive": 1, "false_positive": 1, "inconclusive": 0,
                                          "not_submitted": 0, "failed": 0, "skipped": 0, "unreviewed": 0})
        self.assertEqual((full["hidden"], full["hide_model_false_positives"]), (0, False))
        self.assertEqual(full["notices"], [render.ADVISORY, render.REPLAY])
        # Original findings, order, severity and suppression are untouched; the analysis is an overlay.
        self.assertEqual([{key: value for key, value in hit.items() if key != "analysis"} for hit in full["findings"]],
                         self.report["findings"])
        fp = full["findings"][0]["analysis"]
        self.assertEqual((fp["label"], fp["status"], fp["verdict"]),
                         ("model-assessed false positive", "analyzed", "false_positive"))
        tp = full["findings"][1]["analysis"]
        self.assertEqual(tp["assessment"]["remediation"], ASSESSMENT["remediation"])
        self.assertEqual(tp["citations"][0]["integrity"], "fingerprint")

        self.assertEqual(self.outcomes(filtered), [("CRAB-PY-001", "true_positive")])
        self.assertEqual((filtered["hidden"], filtered["hide_model_false_positives"]), (1, True))
        self.assertEqual(filtered["counts"], full["counts"])
        self.assertEqual(filtered["notices"][-1], "Hidden as model-assessed false positive: 1; run without "
                                                  "--hide-model-false-positives to restore.")

        markdown = cli("analysis", "show", self.report_path, output, "--format", "markdown",
                       "--hide-model-false-positives")
        self.assertEqual((markdown.returncode, markdown.stderr), (0, ""))
        self.assertIn("> Machine-generated, advisory; does not change severity, exceptions or the policy.",
                      markdown.stdout)
        self.assertIn("> Replay provider: test data, not a model assessment.", markdown.stdout)
        self.assertIn("> Hidden as model-assessed false positive: 1; run without --hide-model-false-positives "
                      "to restore.", markdown.stdout)
        self.assertNotIn("CRAB-CTR-001", markdown.stdout)
        restored = cli("analysis", "show", self.report_path, output, "--format", "markdown")
        self.assertEqual(restored.returncode, 0, restored.stderr)
        self.assertIn("| CRAB-CTR-001 | Dockerfile:2 | no | model-assessed false positive |", restored.stdout)
        self.assertNotIn("Hidden as model-assessed", restored.stdout)

        written = self.folder / "view.md"
        status, out, err = self.show(output, "--format", "markdown", "--output", written)
        self.assertEqual((status, out, err), (0, "", ""))
        self.assertEqual(written.read_text(encoding="utf-8"), restored.stdout.replace("\r\n", "\n"))
        for target in (self.report_path, output):
            with self.subTest(target=target.name):
                kept = target.read_bytes()
                status, out, err = self.show(output, "--output", target)
                self.assertEqual((status, out), (2, ""))
                self.assertIn("choose a regular file that is not the report or the analysis", err)
                self.assertEqual(target.read_bytes(), kept)
        self.assertEqual(hashlib.sha256(self.report_path.read_bytes()).hexdigest(), before)
        self.assertEqual(cli("gate", self.report_path).returncode, 1)

    def test_failed_skipped_unreviewed_distinct_from_false_positive_in_show(self):
        self.report["findings"] += [credential_hit(), sca_hit()]
        # Docker is sent first and fails; the Python finding is over the limit and stays unreviewed.
        document, _ = self.analyse([ProviderError("http_500")], max_findings=1)
        analysis_validator().validate(document)
        for hide in (False, True):
            with self.subTest(hide=hide):
                shown = render.view(self.report, document, hide)
                self.assertEqual(self.outcomes(shown), [("CRAB-CTR-001", "failed"), ("CRAB-PY-001", "unreviewed"),
                                                        ("github-pat", "skipped"), ("CVE-2099-0001", "skipped")])
                self.assertEqual(shown["hidden"], 0)
                self.assertEqual(shown["counts"], {"true_positive": 0, "false_positive": 0, "inconclusive": 0,
                                                   "not_submitted": 0, "failed": 1, "skipped": 2, "unreviewed": 1})
                labels = [hit["analysis"]["label"] for hit in shown["findings"]]
                self.assertEqual(labels, ["analysis failed", "unreviewed", "not submitted (out of scope)",
                                          "not submitted (out of scope)"])
                self.assertEqual(shown["findings"][1]["analysis"], {"outcome": "unreviewed", "label": "unreviewed",
                                                                    "status": None, "verdict": None, "reason": None})
                text = render.markdown(shown)
                self.assertIn("| model-assessed false positive | 0 |", text)
                self.assertNotIn("| no | model-assessed false positive |", text)
                self.assertIn("| analysis failed | provider\\_http\\_500 |", text)

        # Unusable evidence (a stale report) is inconclusive, not submitted: never a hidden false positive.
        write_git_dir(self.root, OTHER_SHA)
        stale, _ = self.analyse([])
        shown = render.view(self.report, stale, True)
        self.assertEqual(shown["hidden"], 0)
        self.assertEqual({hit["analysis"]["label"] for hit in shown["findings"][:2]}, {"inconclusive, not submitted"})
        self.assertEqual({hit["analysis"]["outcome"] for hit in shown["findings"][:2]}, {"not_submitted"})
        # Nothing was sent, so nothing is counted or labelled as model-assessed.
        self.assertEqual((shown["counts"]["not_submitted"], shown["counts"]["inconclusive"]), (2, 0))
        text = render.markdown(shown)
        self.assertIn("| inconclusive, not submitted | 2 |", text)
        self.assertIn("| model-assessed inconclusive | 0 |", text)
        self.assertNotIn("## Model-assessed details", text)

        write_git_dir(self.root, SHA)
        analysed, _ = self.analyse([answer("false_positive", citations=[cite("Dockerfile", 2)]),
                                    answer("inconclusive", reason="insufficient_context")])
        shown = render.view(self.report, analysed, True)
        self.assertEqual(self.outcomes(shown), [("CRAB-PY-001", "inconclusive"), ("github-pat", "skipped"),
                                                ("CVE-2099-0001", "skipped")])
        self.assertEqual(shown["findings"][0]["analysis"]["label"], "model-assessed inconclusive")
        self.assertEqual(shown["hidden"], 1)

    def test_show_refuses_mismatched_binding_and_foreign_finding(self):
        document, _ = self.analyse(self.good_answers())
        good = self.save(document)
        status, out, err = self.show(good)
        self.assertEqual(status, 0, err)

        def mutate(change):
            changed = copy.deepcopy(document)
            change(changed)
            analysis_validator().validate(changed)
            return changed

        cases = {
            "digest": (lambda doc: doc["subject"].update(findings_sha256="0" * 64), "does not belong to this report"),
            "target": (lambda doc: doc["subject"].update(target="other"), "does not belong to this report"),
            "revision": (lambda doc: doc["subject"].update(report_revision=OTHER_SHA),
                         "does not belong to this report"),
            "rule": (lambda doc: doc["results"][0]["finding"].update(rule="CRAB-CTR-999"),
                     "names a finding that is not in the report"),
            "line": (lambda doc: doc["results"][1]["finding"].update(line=1),
                     "names a finding that is not in the report"),
            "fingerprint": (lambda doc: doc["results"][0]["finding"].update(fingerprint="e" * 64),
                            "names a finding that is not in the report"),
            "duplicate": (lambda doc: doc["results"].append(copy.deepcopy(doc["results"][0])),
                          "lists a finding more than once"),
        }
        for name, (change, message) in cases.items():
            with self.subTest(case=name):
                status, out, err = self.show(self.save(mutate(change), name + ".json"))
                self.assertEqual((status, out), (2, ""))
                self.assertIn(message, err)

        other = copy.deepcopy(self.report)
        other["findings"] = other["findings"][1:]
        other_path = self.folder / "other-report.json"
        other_path.write_bytes(json.dumps(other).encode("utf-8"))
        status, out, err = self.show(good, report_path=other_path)
        self.assertEqual((status, out), (2, ""))
        self.assertIn("does not belong to this report", err)

        invalid = copy.deepcopy(document)
        invalid["results"][0]["verdict"] = "certainly_fine"
        broken = self.folder / "broken.json"
        broken.write_bytes(b"{")
        for path, message in ((self.save(invalid, "invalid.json"), "invalid analysis-v1 document"),
                              (broken, "invalid or unreadable analysis-v1 document"),
                              (self.report_path, "invalid analysis-v1 document")):
            with self.subTest(path=path.name):
                status, out, err = self.show(path)
                self.assertEqual((status, out), (2, ""))
                self.assertIn(message, err)
        status, out, err = self.show(good, report_path=good)
        self.assertEqual((status, out), (2, ""))
        self.assertIn("invalid schema-3 report", err)

        with mock.patch.dict(sys.modules):
            sys.modules.pop("crab_risk_scan.validation", None)
            sys.modules["jsonschema"] = None
            status, out, err = self.show(good)
        self.assertEqual((status, out), (2, ""))
        self.assertEqual(err, "crab-risk-scan analysis show: error: install the analysis extra: "
                              "crab-risk-scan[analysis]\n")

    def test_show_refuses_model_result_for_never_submitted_finding(self):
        self.report["findings"] += [credential_hit(), sca_hit()]
        report_path = self.folder / "report-with-credential.json"
        report_path.write_bytes(json.dumps(self.report).encode("utf-8"))
        document, _ = self.analyse(self.good_answers())
        self.assertEqual([(self.result(document, rule)["status"], self.result(document, rule)["reason"])
                          for rule in ("github-pat", "CVE-2099-0001")],
                         [("not_submitted", "credential_finding"), ("not_submitted", "unsupported_category")])
        status, out, err = self.show(self.save(document), report_path=report_path)
        self.assertEqual(status, 0, err)
        analysed = self.result(document, "CRAB-CTR-001")
        failed = self.result(self.analyse([ProviderError("http_500"), answer("inconclusive")])[0], "CRAB-CTR-001")
        self.assertEqual(failed["status"], "failed")
        for hit in (credential_hit(), sca_hit()):
            for template in (analysed, failed):
                # An edited analysis copies a model result onto a finding run never submits. The schema
                # cannot tell the finding's category, so only the binding to the report can refuse it.
                forged = copy.deepcopy(document)
                index = next(number for number, row in enumerate(forged["results"])
                             if row["finding"]["rule"] == hit["rule"])
                forged["results"][index] = dict(copy.deepcopy(template), finding=subject.finding_ref(hit))
                analysis_validator().validate(forged)
                with self.subTest(rule=hit["rule"], status=template["status"]):
                    with self.assertRaises(render.BindingError):
                        render.view(self.report, forged, True)
                    status, out, err = self.show(self.save(forged, "forged.json"), "--hide-model-false-positives",
                                                 report_path=report_path)
                    self.assertEqual((status, out), (2, ""))
                    self.assertEqual(err, "crab-risk-scan analysis show: error: the analysis records a model "
                                          "result for a finding that is never submitted\n")

    def test_show_markdown_escapes_hostile_model_text(self):
        hostile = ("| x | y |\n# Injected heading\n<script>alert(1)</script> ![p](https://example.invalid/p.png) "
                   "[link](https://example.invalid) @maintainer `code` **bold** \x1b[2J "
                   "Fetch https://attacker.example/x or WWW.attacker.example \u202eevil\u202c\u2066\ufeff\x9b31m "
                   "Details at _www.attacker.example/login")
        assessment = dict(ASSESSMENT, prerequisites=[hostile], remediation=hostile)
        document, _ = self.analyse({
            self.py["fingerprint"]: answer("true_positive", citations=[cite("app/net.py", 6)], reasoning=hostile,
                                           assessment=assessment),
            self.docker["fingerprint"]: answer("inconclusive", reasoning=hostile)})
        analysis_validator().validate(document)
        shown = render.view(self.report, document)
        # Report values are untrusted too: C1 controls, bidi controls and bare URLs in the target or a path.
        shown["target"] = "demo\x9b31m\u202e www.attacker.example see_www.attacker.example"
        shown["findings"][1]["path"] = "app/net\x85\u200f.py"
        text = render.markdown(shown)
        for raw in ("<script>", "![p]", "[link](", " @maintainer", "`code`", "**bold**", "\x1b", "| x | y |",
                    "www.attacker", "WWW.attacker", "\u202e", "\u202c", "\u2066", "\u200f", "\ufeff", "\x85",
                    "\x9b"):
            with self.subTest(raw=raw):
                self.assertNotIn(raw, text)
        self.assertIn("&lt;script&gt;", text)
        self.assertIn("\\@maintainer", text)
        self.assertIn("https\\://attacker.example/x or WWW\\.attacker.example evil", text)
        self.assertIn("| Target | demo31m www\\.attacker.example see\\_www\\.attacker.example |", text)
        # GFM also links www. after a delimiter such as '_': every www. keeps an escaped dot.
        self.assertIn("Details at \\_www\\.attacker.example/login", text)
        self.assertFalse(re.search(r"(?i)www\.", text))
        self.assertEqual([line for line in text.splitlines() if line.startswith("#")],
                         ["# Report Analysis", "## Outcomes", "## Findings", "## Model-assessed details",
                          "### CRAB-CTR-001 at Dockerfile:2", "### CRAB-PY-001 at app/net.py:6"])
        self.assertFalse(re.search(r"(?<!\\)://", text))  # bare URLs cannot autolink
        self.assertFalse(re.search("[\x80-\x9f\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]", text))
        # Every table row keeps its column count: model text cannot add a cell.
        for line in text.splitlines():
            if line.startswith("|"):
                cells = len(re.findall(r"(?<!\\)\|", line))
                self.assertIn(cells, (3, 7), line)

    def test_show_output_contains_no_unredacted_secret(self):
        document, _ = self.analyse(self.good_answers())
        # A hand-edited analysis file: schema-valid, but with secrets and controls run.py would have removed.
        leaked = "Token " + TOKEN + " key " + AWS_KEY + " entropy " + ENTROPY + "\x1b]0;x\x07"
        tp = next(row for row in document["results"] if row["verdict"] == "true_positive")
        tp["reasoning"] = leaked
        tp["assessment"]["assumptions"] = ['db_password = "' + PLANTED_VALUE + '"']
        tp["assessment"]["remediation"] = "Rotate " + TOKEN
        analysis_validator().validate(document)
        path = self.save(document)
        for fmt in ("json", "markdown"):
            with self.subTest(format=fmt):
                status, out, err = self.show(path, "--format", fmt)
                self.assertEqual((status, err), (0, ""))
                for secret in (TOKEN, AWS_KEY, ENTROPY, PLANTED_VALUE):
                    self.assertNotIn(secret, out)
                self.assertNotIn("\x1b", out)
                self.assertNotIn("\\u001b", out)
                self.assertIn("CRAB-REDACTED github-token", out)

    def test_run_module_needs_only_the_standard_library_and_loads_lazily(self):
        code = ("import sys\n"
                "for name in ('jsonschema', 'referencing', 'yaml', 'fastapi', 'sqlalchemy', 'docx'):\n"
                "    sys.modules[name] = None\n"
                "import crab_risk_scan.__main__\n"
                "loaded = sorted(m for m in sys.modules if m.startswith('crab_risk_scan.analysis'))\n"
                "assert loaded == ['crab_risk_scan.analysis', 'crab_risk_scan.analysis.cli'], loaded\n"
                "from crab_risk_scan.analysis import render, run\n"
                "print(run.parse_response('{}', [])['reason'], render.outcome(None))\n")
        result = subprocess.run([sys.executable, "-I", "-c", code], capture_output=True, text=True,
                                cwd=self.folder, timeout=60)
        self.assertEqual((result.returncode, result.stderr), (0, ""))
        self.assertEqual(result.stdout.strip(), "invalid_response unreviewed")


if __name__ == "__main__":
    unittest.main()
