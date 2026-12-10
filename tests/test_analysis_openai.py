"""OpenAI Responses API for Report Analysis (#61): request shape, answers, retries and error classification."""
import json
import unittest
from unittest import mock

from analysis_stub import ProviderStub, Reply
from crab_risk_scan import netpolicy
from crab_risk_scan.analysis.providers import ProviderConfigError, ProviderError, ProviderRequest, ProviderResult
from crab_risk_scan.analysis.remote import base, openai

KEY = "sk-proj-SYNTHETICCANARYopenai0000000000"
CANARY = "SYNTHETIC_CANARY response text"
FINGERPRINT = "f" * 64
ANSWER = json.dumps({"verdict": "inconclusive", "reasoning": "Synthetic.", "citations": []})
REQUEST = ProviderRequest(system="SYNTHETIC SYSTEM TEXT", user="SYNTHETIC EVIDENCE", timeout=30.0,
                          max_output_bytes=65536, finding=FINGERPRINT)


def message(text, phase=None):
    item = {"type": "message", "role": "assistant", "status": "completed",
            "content": [{"type": "output_text", "text": text, "annotations": []}]}
    return dict(item, phase=phase) if phase else item


def response(*output, **fields):
    document = {"id": "resp_0123", "object": "response", "model": "gpt-synthetic", "status": "completed",
                "output": list(output) or [{"type": "reasoning", "summary": []}, message(ANSWER)],
                "usage": {"input_tokens": 120, "output_tokens": 40, "total_tokens": 160}}
    document.update(fields)
    return document


def error_body(code, kind=None):
    return {"error": {"code": code, "type": kind or code, "message": CANARY, "param": None}}


class OpenAIProviderTest(unittest.TestCase):
    def call(self, *replies, options=None):
        """(result or ProviderError, stub, recorded sleeps) of one complete() against a loopback stand-in."""
        with ProviderStub(*replies) as stub, mock.patch.object(openai, "BASE_URL", stub.url), \
                mock.patch.object(base, "_sleep") as sleep:
            provider = openai.OpenAIProvider.from_config(options or {}, model="gpt-synthetic",
                                                         policy=netpolicy.NO_POLICY,
                                                         environ={"OPENAI_API_KEY": KEY}, config_dir=None)
            try:
                result = provider.complete(REQUEST)
            except ProviderError as exc:
                self.assertNotIn(KEY, repr(vars(exc)) + str(exc))
                self.assertNotIn(CANARY, repr(vars(exc)) + str(exc))
                result = exc
        return result, stub, [call.args[0] for call in sleep.call_args_list]

    def test_request_is_strict_structured_output_without_storage(self):
        result, stub, _ = self.call(response())
        sent = stub.requests[0]
        self.assertEqual((sent["method"], sent["path"]), ("POST", "/v1/responses"))
        self.assertEqual(sent["headers"]["authorization"], f"Bearer {KEY}")
        self.assertEqual(json.loads(sent["body"]), {
            "model": "gpt-synthetic", "instructions": REQUEST.system, "input": REQUEST.user,
            "text": {"format": {"type": "json_schema", "name": "crab_analysis",
                                "schema": base.answer_schema(nullable_optional=True), "strict": True}},
            "max_output_tokens": base.DEFAULT_MAX_OUTPUT_TOKENS, "store": False})
        for text in (KEY, FINGERPRINT):
            self.assertNotIn(text, sent["body"].decode("utf-8") + sent["path"])
        self.assertEqual(result, ProviderResult(ANSWER, usage={"input_tokens": 120, "output_tokens": 40}))

    def test_only_the_final_assistant_message_is_the_answer(self):
        result, _, _ = self.call(response({"type": "reasoning", "summary": []}, message("draft", "commentary"),
                                          message(ANSWER, "final_answer")))
        self.assertEqual(result.text, ANSWER)

    def test_errors_are_classified_without_copying_response_text(self):
        refusal = {"type": "message", "role": "assistant", "content": [{"type": "refusal", "refusal": CANARY}]}
        cases = [
            (Reply(401, error_body("invalid_api_key")), "authentication", True, 1),
            (Reply(403, error_body("unsupported_country_region_territory")), "permission", True, 1),
            (Reply(429, error_body("insufficient_quota")), "quota_exhausted", True, 1),
            (Reply(429, error_body("credit_balance_exhausted")), "quota_exhausted", True, 1),
            (Reply(429, error_body("project_spend_limit_exceeded")), "quota_exhausted", True, 1),
            (response(status="incomplete", incomplete_details={"reason": "content_filter"}), "blocked", False, 1),
            (response(refusal), "blocked", False, 1),
            (response(status="failed", error={"code": "cyber_policy", "message": CANARY}), "blocked", False, 1),
            (response(status="in_progress"), "invalid_response", False, 1),
            (response(status="failed", error={"code": "rate_limit_exceeded", "message": CANARY}), "rate_limited",
             True, 1),
            (response(status="failed", error={"code": "server_error", "message": CANARY}), "server_error", False, 1),
            (response(message(ANSWER, "commentary")), "invalid_response", False, 1),
            (response(dict(message(ANSWER), status="in_progress")), "invalid_response", False, 1),
            (Reply(400, error_body("context_length_exceeded")), "request_too_large", False, 1),
            (Reply(400, error_body("invalid_value")), "invalid_request", False, 1),
            (Reply(404, error_body("model_not_found")), "model_not_found", True, 1),
            (Reply(raw=CANARY.encode()), "invalid_response", False, 1),
            (Reply(302, {}, {"Location": "/v1/elsewhere"}), "invalid_response", False, 1),
            (Reply(503, error_body("server_is_overloaded")), "unavailable", True, 3),
            (Reply(500, error_body("server_error")), "server_error", False, 1),
            (Reply(504, {}), "server_error", False, 1),
            (Reply(429, error_body("rate_limit_exceeded"), {"Retry-After": "7"}), "rate_limited", True, 3),
        ]
        for reply, token, fatal, requests in cases:
            with self.subTest(token=token, reply=getattr(reply, "status", 200)):
                error, stub, _ = self.call(reply)
                self.assertIsInstance(error, ProviderError)
                self.assertEqual((error.token, error.fatal, len(stub.requests)), (token, fatal, requests))

    def test_truncated_answers_are_incomplete_and_keep_usage(self):
        result, _, _ = self.call(response(status="incomplete", incomplete_details={"reason": "max_output_tokens"},
                                          output=[]))
        self.assertEqual(result, ProviderResult("", incomplete=True, usage={"input_tokens": 120, "output_tokens": 40}))

    def test_rate_limits_are_retried_within_the_cap(self):
        result, stub, sleeps = self.call(Reply(429, error_body("rate_limit_exceeded"), {"Retry-After": "1"}),
                                         response())
        self.assertEqual((result.text, len(stub.requests), sleeps), (ANSWER, 2, [1.0]))
        self.assertEqual(stub.requests[0]["body"], stub.requests[1]["body"])
        error, stub, sleeps = self.call(Reply(429, error_body("rate_limit_exceeded"), {"Retry-After": "7"}))
        self.assertEqual((len(stub.requests), sleeps), (3, [7.0, 7.0]))
        error, stub, sleeps = self.call(Reply(429, error_body("rate_limit_exceeded"), {"Retry-After": "120"}))
        self.assertEqual((error.token, error.fatal, len(stub.requests), sleeps), ("rate_limited", True, 1, []))
        error, stub, sleeps = self.call(Reply(503, error_body("server_is_overloaded")))
        self.assertEqual((error.token, sleeps), ("unavailable", [2.0, 8.0]))

    def test_configuration_reads_the_key_only_for_a_run(self):
        provider = openai.OpenAIProvider.from_config({}, model="gpt-synthetic", policy=None, environ={},
                                                     config_dir=None)
        self.assertEqual(provider.describe(), {"name": "openai", "kind": "remote", "origin": "https://api.openai.com",
                                               "model": "gpt-synthetic", "billing": "metered"})
        self.assertIn("Metered OpenAI API usage", provider.notes()[0])
        with self.assertRaisesRegex(ProviderConfigError, "set OPENAI_API_KEY") as caught:
            openai.OpenAIProvider.from_config({}, model="m", policy=netpolicy.NO_POLICY, environ={}, config_dir=None)
        self.assertIn("nothing was sent", str(caught.exception))
        other = openai.OpenAIProvider.from_config({"api_key_env": "TEAM_OPENAI_KEY", "max_output_tokens": 2048},
                                                  model="m", policy=netpolicy.NO_POLICY,
                                                  environ={"TEAM_OPENAI_KEY": KEY}, config_dir=None)
        self.assertEqual((other.api_key, other.max_output_tokens), (KEY, 2048))
        for options, message in (({"base_url": "https://x.example"}, "unknown openai option"),
                                 ({"api_key_env": "BAD NAME"}, "environment variable name"),
                                 ({"max_output_tokens": 15}, "from 16 to"),
                                 ({"max_output_tokens": True}, "max_output_tokens")):
            with self.subTest(options=options), self.assertRaisesRegex(ProviderConfigError, message):
                openai.OpenAIProvider.from_config(options, model="m", policy=None, environ={}, config_dir=None)
        with self.assertRaises(ProviderConfigError) as caught:
            openai.OpenAIProvider.from_config({}, model="m", policy=netpolicy.NO_POLICY,
                                              environ={"OPENAI_API_KEY": "has space " + KEY}, config_dir=None)
        self.assertNotIn(KEY, str(caught.exception))

    def test_option_controls_the_output_cap(self):
        _, stub, _ = self.call(response(), options={"max_output_tokens": 4096})
        self.assertEqual(stub.body()["max_output_tokens"], 4096)


if __name__ == "__main__":
    unittest.main()
