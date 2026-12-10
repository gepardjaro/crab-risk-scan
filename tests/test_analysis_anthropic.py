"""Anthropic Messages API for Report Analysis (#62): content blocks, truncation, rate limits and errors."""
import json
import unittest
from unittest import mock

from analysis_stub import ProviderStub, Reply
from crab_risk_scan import netpolicy
from crab_risk_scan.analysis.providers import ProviderError, ProviderRequest, ProviderResult
from crab_risk_scan.analysis.remote import anthropic, base

KEY = "sk-ant-api03-SYNTHETICCANARYanthropic00"
CANARY = "SYNTHETIC_CANARY response text"
FINGERPRINT = "e" * 64
ANSWER = json.dumps({"verdict": "inconclusive", "reasoning": "Synthetic.", "citations": []})
REQUEST = ProviderRequest(system="SYNTHETIC SYSTEM TEXT", user="SYNTHETIC EVIDENCE", timeout=30.0,
                          max_output_bytes=65536, finding=FINGERPRINT)


def message(*content, stop="end_turn", **fields):
    document = {"id": "msg_0123", "type": "message", "role": "assistant", "model": "claude-synthetic",
                "content": list(content) or [{"type": "text", "text": ANSWER}], "stop_reason": stop,
                "stop_sequence": None, "stop_details": None, "usage": {"input_tokens": 300, "output_tokens": 90}}
    document.update(fields)
    return document


def error(status, kind, message=CANARY, code=None, headers=None):
    body = {"type": "error", "error": {"type": kind, "message": message}, "request_id": "req_0123"}
    if code:
        body["error"]["details"] = {"error_code": code}
    return Reply(status, body, headers)


class AnthropicProviderTest(unittest.TestCase):
    def call(self, *replies):
        with ProviderStub(*replies) as stub, mock.patch.object(anthropic, "BASE_URL", stub.url), \
                mock.patch.object(base, "_sleep") as sleep:
            provider = anthropic.AnthropicProvider.from_config({}, model="claude-synthetic",
                                                               policy=netpolicy.NO_POLICY,
                                                               environ={"ANTHROPIC_API_KEY": KEY}, config_dir=None)
            try:
                result = provider.complete(REQUEST)
            except ProviderError as exc:
                self.assertNotIn(KEY, repr(vars(exc)) + str(exc))
                self.assertNotIn(CANARY, repr(vars(exc)) + str(exc))
                result = exc
        return result, stub, [call.args[0] for call in sleep.call_args_list]

    def test_request_uses_structured_output_without_sampling_parameters(self):
        result, stub, _ = self.call(message())
        sent = stub.requests[0]
        self.assertEqual((sent["method"], sent["path"]), ("POST", "/v1/messages"))
        self.assertEqual((sent["headers"]["x-api-key"], sent["headers"]["anthropic-version"]), (KEY, "2026-10-21"))
        self.assertNotIn("anthropic-beta", sent["headers"])
        self.assertEqual(json.loads(sent["body"]), {
            "model": "claude-synthetic", "max_tokens": base.DEFAULT_MAX_OUTPUT_TOKENS, "system": REQUEST.system,
            "messages": [{"role": "user", "content": REQUEST.user}],
            "output_config": {"format": {"type": "json_schema", "schema": base.answer_schema()}}})
        for text in (KEY, FINGERPRINT):
            self.assertNotIn(text, sent["body"].decode("utf-8"))
        self.assertEqual(result, ProviderResult(ANSWER, usage={"input_tokens": 300, "output_tokens": 90}))

    def test_text_blocks_are_joined_and_thinking_is_skipped(self):
        result, _, _ = self.call(message({"type": "thinking", "thinking": CANARY, "signature": "sig"},
                                         {"type": "redacted_thinking", "data": "opaque"},
                                         {"type": "text", "text": ANSWER[:20]}, {"type": "text", "text": ANSWER[20:]}))
        self.assertEqual(result.text, ANSWER)

    def test_truncated_answers_are_incomplete(self):
        for stop in ("max_tokens", "model_context_window_exceeded", "pause_turn"):
            with self.subTest(stop=stop):
                result, _, _ = self.call(message(stop=stop))
                self.assertEqual(result, ProviderResult("", incomplete=True,
                                                        usage={"input_tokens": 300, "output_tokens": 90}))

    def test_refusals_tools_limits_and_errors_are_classified(self):
        cases = [
            (message(stop="refusal", content=[], stop_details={"type": "refusal", "category": "cyber",
                                                                "explanation": CANARY}), "blocked", False, 1),
            (message({"type": "text", "text": ANSWER}, {"type": "tool_use", "id": "t", "name": "x", "input": {}}),
             "invalid_response", False, 1),
            (message(stop="tool_use"), "invalid_response", False, 1),
            (error(429, "rate_limit_error", code="enforced_spend_limit_reached"), "quota_exhausted", True, 1),
            (error(402, "billing_error"), "quota_exhausted", True, 1),
            (error(400, "invalid_request_error", "Your credit balance is too low to access the Anthropic API."),
             "quota_exhausted", True, 1),
            (error(400, "invalid_request_error", "You have reached your specified workspace API usage limits."),
             "quota_exhausted", True, 1),
            (error(400, "invalid_request_error", "prompt is too long: 300000 tokens > 200000 maximum"),
             "request_too_large", False, 1),
            (error(400, "invalid_request_error"), "invalid_request", False, 1),
            (error(401, "authentication_error"), "authentication", True, 1),
            (error(403, "permission_error"), "permission", True, 1),
            (error(404, "not_found_error"), "model_not_found", True, 1),
            (error(500, "api_error"), "server_error", False, 1),
            (error(504, "timeout_error"), "server_error", False, 1),
            (error(529, "overloaded_error"), "unavailable", True, 3),
            (error(529, "overloaded_error", headers={"x-should-retry": "false"}), "unavailable", True, 1),
            (error(429, "rate_limit_error", headers={"retry-after": "12"}), "rate_limited", True, 3),
            (Reply(302, {}, {"Location": "/v1/elsewhere"}), "invalid_response", False, 1),
        ]
        for reply, token, fatal, requests in cases:
            with self.subTest(token=token, reply=getattr(reply, "status", 200)):
                failure, stub, _ = self.call(reply)
                self.assertIsInstance(failure, ProviderError)
                self.assertEqual((failure.token, failure.fatal, len(stub.requests)), (token, fatal, requests))

    def test_rate_limit_is_retried_after_retry_after(self):
        result, stub, sleeps = self.call(error(429, "rate_limit_error", headers={"retry-after": "12"}), message())
        self.assertEqual((result.text, len(stub.requests), sleeps), (ANSWER, 2, [12.0]))
        _, _, sleeps = self.call(error(529, "overloaded_error"))
        self.assertEqual(sleeps, [2.0, 8.0])


if __name__ == "__main__":
    unittest.main()
