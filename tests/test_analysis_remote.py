"""Remote Report Analysis providers (#61-#63): shared transport, retries, the answer schema, and `analysis preview`
and `analysis run` end to end against loopback stand-ins for the OpenAI, Anthropic and Gemini APIs."""
import contextlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import socket
import tempfile
import threading
import unittest
from unittest import mock

from analysis_fakes import (ASSESSMENT, SHA, answer, cite, finding, make_repo, scan_report, write_config,
                            write_git_dir)
from analysis_stub import ProviderStub, Reply
from crab_risk_scan import __main__ as crab_main, netpolicy
from crab_risk_scan.analysis import prompt, providers
from crab_risk_scan.analysis.providers import ProviderError, ProviderRequest, ProviderResult
from crab_risk_scan.analysis.remote import anthropic, base, gemini, openai

KEY = "SYNTHETIC-CANARY-API-KEY-0123456789abcdef"
REQUEST = ProviderRequest(system="SYSTEM", user="EVIDENCE", timeout=5.0, max_output_bytes=65536, finding="a" * 64)


def schema_nodes(schema):
    """Every dict in a JSON schema."""
    pending, found = [schema], []
    while pending:
        node = pending.pop()
        if isinstance(node, dict):
            found.append(node)
            pending.extend(node.values())
        elif isinstance(node, list):
            pending.extend(node)
    return found


class AnswerSchemaTest(unittest.TestCase):
    def test_both_variants_close_every_object_and_drop_limits(self):
        for strict in (False, True):
            with self.subTest(strict=strict):
                schema = base.answer_schema(nullable_optional=strict)
                for node in schema_nodes(schema):
                    self.assertFalse({"maxLength", "maxItems"} & node.keys())
                    if "properties" in node:
                        self.assertIs(node["additionalProperties"], False)
                    if "enum" in node:
                        self.assertEqual(node["type"], "string")
                self.assertEqual(set(schema["properties"]), set(prompt.RESPONSE_CONTRACT["properties"]))
        self.assertIn("maxLength", json.dumps(prompt.RESPONSE_CONTRACT))  # the contract itself is not changed

    def test_strict_variant_requires_every_property_and_makes_optional_ones_nullable(self):
        schema = base.answer_schema(nullable_optional=True)
        for node in schema_nodes(schema):
            if "properties" in node:
                self.assertEqual(node["required"], list(node["properties"]))
        for name in ("reason", "assessment"):
            self.assertIn({"type": "null"}, schema["properties"][name]["anyOf"])
        portable = base.answer_schema()
        self.assertEqual(portable["required"], prompt.RESPONSE_CONTRACT["required"])


class Probe(base.RemoteProvider):
    """A remote provider whose answer is scripted by the test."""
    name = "probe"
    vendor = "Probe"
    api_key_env = "PROBE_KEY"
    url = None

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.preflights = 0

    def endpoint(self):
        return type(self).url + "/v1/probe"

    def body(self, request):
        return {"user": request.user}

    def credentials(self):
        return {"Authorization": "Bearer " + self.api_key}

    def preflight(self, transport):
        self.preflights += 1

    def answer(self, status, document, headers):
        if status != 200:
            raise base.status_error(status, headers)
        return ProviderResult(document["text"])


class TransportTest(unittest.TestCase):
    def probe(self, url):
        Probe.url = url
        return Probe.from_config({}, model="m", policy=netpolicy.NO_POLICY, environ={"PROBE_KEY": KEY},
                                 config_dir=None)

    def test_requests_stay_on_the_providers_origins_and_are_bounded(self):
        with ProviderStub(Reply(raw=b"x" * 100)) as stub:
            transport = base.Transport(None, origins=[stub.url], timeout=5)
            for url in ("http://127.0.0.2:1/", "https://example.com/", "http://example.com/"):
                with self.subTest(url=url), self.assertRaises(ProviderError) as caught:
                    transport.request("GET", url)
                self.assertEqual((caught.exception.token, caught.exception.fatal), ("network_policy", True))
            with transport.request("GET", stub.url + "/y", limit=10) as response, \
                    self.assertRaises(ProviderError) as caught:
                response.read()
            self.assertEqual(caught.exception.token, "invalid_response")
            self.assertEqual(len(stub.requests), 1)

    def test_timeouts_and_refused_connections_are_reported_and_never_retried(self):
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        self.addCleanup(listener.close)
        silent = "http://127.0.0.1:%d" % listener.getsockname()[1]
        closed = socket.socket()
        closed.bind(("127.0.0.1", 0))
        refused = "http://127.0.0.1:%d" % closed.getsockname()[1]
        closed.close()
        # Windows answers a closed loopback port only after about two seconds of retries, hence the longer timeout.
        for url, token, seconds in ((silent, "timeout", 0.5), (refused, "connection", 10.0)):
            with self.subTest(token=token), mock.patch.object(base, "_sleep") as sleep:
                provider = self.probe(url)
                with self.assertRaises(ProviderError) as caught:
                    provider.complete(ProviderRequest("S", "U", timeout=seconds, max_output_bytes=65536))
                self.assertEqual((caught.exception.token, caught.exception.fatal), (token, False))
                sleep.assert_not_called()

    def test_preflight_runs_once_and_retries_resend_the_same_bytes(self):
        with ProviderStub(Reply(503, {}), {"text": "one"}, {"text": "two"}) as stub, \
                mock.patch.object(base, "_sleep") as sleep:
            provider = self.probe(stub.url)
            self.assertEqual(provider.complete(REQUEST).text, "one")
            self.assertEqual(provider.complete(REQUEST).text, "two")
        self.assertEqual(provider.preflights, 1)
        self.assertEqual(sleep.call_args_list, [mock.call(2.0)])
        self.assertEqual(len({request["body"] for request in stub.requests}), 1)
        self.assertEqual(stub.requests[0]["headers"]["authorization"], "Bearer " + KEY)

    def test_failures_keep_no_server_text_and_error_statuses_survive_unreadable_bodies(self):
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        self.addCleanup(listener.close)

        def malformed():
            connection, _ = listener.accept()
            with connection:
                connection.settimeout(5)
                received = b""
                while b"\r\n\r\n" not in received:
                    received += connection.recv(65536)
                head, _, body = received.partition(b"\r\n\r\n")
                length = int(re.search(rb"(?i)content-length: *([0-9]+)", head)[1])
                while len(body) < length:  # read the whole request, so closing sends no reset
                    body += connection.recv(65536)
                connection.sendall(b"HTTP/1.1 ABC SYNTHETIC-CANARY-STATUS\r\n\r\n")
                connection.shutdown(socket.SHUT_WR)
                while connection.recv(65536):
                    pass

        thread = threading.Thread(target=malformed, daemon=True)
        thread.start()
        with self.assertRaises(ProviderError) as caught:
            self.probe("http://127.0.0.1:%d" % listener.getsockname()[1]).complete(REQUEST)
        thread.join(5)
        self.assertEqual((caught.exception.token, caught.exception.fatal), ("invalid_response", False))
        self.assertIsNone(caught.exception.__context__)
        self.assertIsNone(caught.exception.__cause__)
        with ProviderStub(Reply(401, raw=b"x" * 5000)) as stub, mock.patch.object(base, "RESPONSE_LIMIT", 1024):
            with self.assertRaises(ProviderError) as caught:
                self.probe(stub.url).complete(REQUEST)
        self.assertEqual((caught.exception.token, caught.exception.fatal, len(stub.requests)),
                         ("authentication", True, 1))

    def test_keys_are_printable_ascii_and_settings_name_the_variable(self):
        for value in ("key with space", "kéy-0123456789", "line\nbreak"):
            with self.subTest(value=value), self.assertRaises(providers.ProviderConfigError) as caught:
                Probe.from_config({}, model="m", policy=netpolicy.NO_POLICY, environ={"PROBE_KEY": value},
                                  config_dir=None)
            self.assertNotIn(value, str(caught.exception))
        probe = Probe.from_config({"api_key_env": "TEAM_KEY", "max_output_tokens": 512}, model="m", policy=None,
                                  environ={}, config_dir=None)
        self.assertEqual(probe.settings(), {"api_key_env": "TEAM_KEY", "max_output_tokens": 512})
        self.assertIsNone(probe.api_key)

    def test_remote_providers_load_only_by_name(self):
        self.assertEqual(set(providers.REGISTRY), {"replay"})
        self.assertIsNone(providers.provider_class("unknown"))
        for name in ("openai", "anthropic", "gemini"):
            cls = providers.provider_class(name)
            self.assertTrue(issubclass(cls, base.RemoteProvider))
            self.assertEqual((cls.name, cls.kind, cls.billing), (name, "remote", "metered"))


def setUpModule():
    global SCAN
    SCAN = tempfile.TemporaryDirectory()
    root = make_repo(SCAN.name)
    report_path, report = scan_report(root, Path(SCAN.name) / "out", SHA)
    SCAN.report_path, SCAN.report = report_path, report


def tearDownModule():
    SCAN.cleanup()


class EndToEnd:
    """`analysis preview` and `analysis run` against a loopback stand-in for one vendor API."""
    name = module = key_env = None
    note = advice = None

    def reply(self, text):
        raise NotImplementedError

    def quota(self):
        raise NotImplementedError

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)
        self.root = make_repo(self.folder)
        write_git_dir(self.root)
        self.report_path = self.folder / "report.json"
        shutil.copyfile(SCAN.report_path, self.report_path)
        self.py = finding(SCAN.report, "CRAB-PY-001")
        self.docker = finding(SCAN.report, "CRAB-CTR-001")
        self.config = write_config(self.folder, self.name, model="synthetic-model")
        environ = {key: value for key, value in os.environ.items() if key != netpolicy.ENVIRONMENT}
        for patcher in (mock.patch.dict(os.environ, {**environ, self.key_env: KEY}, clear=True),
                        mock.patch.object(netpolicy, "system_policy_path", return_value=None),
                        mock.patch.object(base, "_sleep")):
            patcher.start()
            self.addCleanup(patcher.stop)

    def main(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            status = crab_main.main([str(arg) for arg in argv])
        return status, out.getvalue(), err.getvalue()

    def answers(self, request):
        """A true positive for the Python finding and a false positive for the Dockerfile finding."""
        if b"Dockerfile" in request["body"]:
            return self.reply(self.shaped(answer("false_positive", citations=[cite("Dockerfile", 2)])))
        return self.reply(self.shaped(answer("true_positive", citations=[cite("app/net.py", 6)],
                                             assessment=ASSESSMENT)))

    def shaped(self, text):
        """The answer as the vendor's structured output produces it."""
        return text

    def analyse(self, stub, *args):
        number = len(list(self.folder.glob("preview-*.json")))
        with mock.patch.object(self.module, "BASE_URL", stub.url):
            status, out, err = self.main("analysis", "preview", self.report_path, "--source", self.root,
                                         "--provider-config", self.config,
                                         "--output", self.folder / f"preview-{number}.json")
            self.assertEqual(status, 0, err)
            self.assertIn(f"provider: {self.note}", err)
            digest = json.loads(out)["payload_sha256"]
            self.assertEqual(stub.requests, [])
            output = self.folder / f"analysis-{number}.json"
            status, out, err = self.main("analysis", "run", self.report_path, "--source", self.root,
                                         "--provider-config", self.config, "--consent", digest,
                                         "--output", output, *args)
        document = json.loads(output.read_text(encoding="utf-8")) if output.exists() else None
        return status, document, err

    def test_consented_run_records_model_verdicts(self):
        with ProviderStub(self.answers) as stub:
            status, document, err = self.analyse(stub)
        self.assertEqual(status, 0, err)
        verdicts = {row["finding"]["rule"]: (row["status"], row["verdict"]) for row in document["results"]}
        self.assertEqual(verdicts["CRAB-PY-001"], ("analyzed", "true_positive"))
        self.assertEqual(verdicts["CRAB-CTR-001"], ("analyzed", "false_positive"))
        self.assertEqual(document["provider"]["name"], self.name)
        self.assertEqual(document["provider"]["billing"], "metered")
        self.assertEqual(len(stub.requests), 2)
        self.assertIn(f"provider: {self.note}", err)
        for request in stub.requests:
            body = request["body"].decode("utf-8")
            self.assertIn("CRAB-EVIDENCE-", body)
            for secret in (KEY, self.py["fingerprint"], self.docker["fingerprint"]):
                self.assertNotIn(secret, body + request["path"])
        self.assertNotIn(KEY, json.dumps(document) + err)

    def test_exhausted_quota_stops_the_run_with_advice(self):
        with ProviderStub(self.quota()) as stub:
            status, document, err = self.analyse(stub)
        self.assertEqual(status, 2)
        self.assertEqual(len(stub.requests), 1)
        submitted = [row for row in document["results"] if row["status"] != "not_submitted"]
        self.assertEqual({(row["status"], row["reason"]) for row in submitted},
                         {("failed", "provider_quota_exhausted")})
        self.assertEqual(err.count(f"provider: {self.advice}"), 1)
        self.assertNotIn(KEY, json.dumps(document) + err)

    def test_consent_covers_the_key_variable_and_the_output_cap(self):
        with ProviderStub(self.answers) as stub, mock.patch.object(self.module, "BASE_URL", stub.url):
            status, out, err = self.main("analysis", "preview", self.report_path, "--source", self.root,
                                         "--provider-config", self.config, "--output", self.folder / "preview.json")
            self.assertEqual(status, 0, err)
            summary = json.loads(out)
            self.assertEqual(summary["provider_settings"], {"api_key_env": self.key_env,
                                                            "max_output_tokens": base.DEFAULT_MAX_OUTPUT_TOKENS})
            write_config(self.folder, self.name, model="synthetic-model", options={"max_output_tokens": 4096})
            status, out, err = self.main("analysis", "run", self.report_path, "--source", self.root,
                                         "--provider-config", self.config, "--consent", summary["payload_sha256"],
                                         "--output", self.folder / "analysis.json")
        self.assertEqual((status, out, stub.requests), (2, "", []))
        self.assertIn("--consent does not match", err)


class OpenAIEndToEndTest(EndToEnd, unittest.TestCase):
    name, module, key_env = "openai", openai, "OPENAI_API_KEY"
    note, advice = "Metered OpenAI API usage", "OpenAI refused for billing"

    def reply(self, text):
        return {"id": "resp_1", "status": "completed", "model": "synthetic-model", "usage": {"input_tokens": 9,
                "output_tokens": 3}, "output": [{"type": "message", "role": "assistant",
                                                 "content": [{"type": "output_text", "text": text}]}]}

    def shaped(self, text):
        """Strict mode returns every key: null where the contract makes it optional."""
        document = json.loads(text)
        document.setdefault("reason", None)
        document.setdefault("assessment", None)
        return json.dumps(document)

    def quota(self):
        return Reply(429, {"error": {"code": "insufficient_quota", "type": "insufficient_quota", "message": "x"}})

    def test_network_policy_governs_the_connection(self):
        offline = self.folder / "offline.json"
        offline.write_text(json.dumps({"version": 1, "mode": "offline"}), encoding="utf-8")
        with ProviderStub(self.answers) as stub:
            status, document, err = self.analyse(stub, "--network-policy", offline)
            self.assertEqual((status, document, stub.requests), (2, None, []))
            self.assertIn("offline", err)
            allowing = self.folder / "allowing.json"
            allowing.write_text(json.dumps({"version": 1, "mode": "restricted", "allow": [
                {"origin": stub.url, "purposes": ["analysis"]}]}), encoding="utf-8")
            status, document, err = self.analyse(stub, "--network-policy", allowing)
        self.assertEqual((status, len(stub.requests)), (0, 2), err)


class AnthropicEndToEndTest(EndToEnd, unittest.TestCase):
    """The mocked integration test of #62."""
    name, module, key_env = "anthropic", anthropic, "ANTHROPIC_API_KEY"
    note, advice = "Metered Claude API usage", "Anthropic refused for billing"

    def reply(self, text):
        return {"id": "msg_1", "type": "message", "role": "assistant", "model": "synthetic-model",
                "content": [{"type": "thinking", "thinking": "SYNTHETIC", "signature": "s"},
                            {"type": "text", "text": text}],
                "stop_reason": "end_turn", "usage": {"input_tokens": 9, "output_tokens": 3}}

    def quota(self):
        return Reply(400, {"type": "error", "error": {"type": "invalid_request_error", "message":
                                                      "Your credit balance is too low to access the Anthropic API."}})


class GeminiEndToEndTest(EndToEnd, unittest.TestCase):
    """Synthetic findings through `analysis run` (#63)."""
    name, module, key_env = "gemini", gemini, "GEMINI_API_KEY"
    note, advice = "Gemini Developer API usage", "Gemini refused for billing"

    def reply(self, text):
        return {"candidates": [{"content": {"role": "model", "parts": [{"text": text}]}, "finishReason": "STOP"}],
                "usageMetadata": {"promptTokenCount": 9, "candidatesTokenCount": 3}, "responseId": "r1"}

    def quota(self):
        return Reply(429, {"error": {"code": 429, "status": "RESOURCE_EXHAUSTED", "message": "x", "details": [
            {"@type": "type.googleapis.com/google.rpc.QuotaFailure",
             "violations": [{"quotaId": "GenerateRequestsPerDayPerProjectPerModel-FreeTier"}]}]}})

    def test_safety_blocks_and_missing_candidates_fail_only_their_finding(self):
        def answers(request):
            if b"Dockerfile" in request["body"]:
                return {"promptFeedback": {"blockReason": "SAFETY"}}
            return {"candidates": [], "usageMetadata": {"promptTokenCount": 9}}

        with ProviderStub(answers) as stub:
            status, document, err = self.analyse(stub)
        self.assertEqual((status, len(stub.requests)), (2, 2))
        reasons = {row["finding"]["rule"]: row["reason"] for row in document["results"]}
        self.assertEqual((reasons["CRAB-CTR-001"], reasons["CRAB-PY-001"]), ("provider_blocked", "provider_incomplete"))


if __name__ == "__main__":
    unittest.main()
