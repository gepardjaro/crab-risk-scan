"""Google Gemini Developer API for Report Analysis (#63), with synthetic answers: safety blocks, missing
candidates and exhausted quota are incomplete (failed) analyses."""
import json
import unittest
from unittest import mock

from analysis_stub import ProviderStub, Reply
from crab_risk_scan import netpolicy
from crab_risk_scan.analysis.providers import ProviderConfigError, ProviderError, ProviderRequest, ProviderResult
from crab_risk_scan.analysis.remote import base, gemini

KEY = "AIza" + "SyntheticGeminiCanaryKey0000000000a"
CANARY = "SYNTHETIC_CANARY response text"
FINGERPRINT = "d" * 64
ANSWER = json.dumps({"verdict": "inconclusive", "reasoning": "Synthetic.", "citations": []})
REQUEST = ProviderRequest(system="SYNTHETIC SYSTEM TEXT", user="SYNTHETIC EVIDENCE", timeout=30.0,
                          max_output_bytes=65536, finding=FINGERPRINT)
QUOTA_FAILURE = "type.googleapis.com/google.rpc.QuotaFailure"
RETRY_INFO = "type.googleapis.com/google.rpc.RetryInfo"
ERROR_INFO = "type.googleapis.com/google.rpc.ErrorInfo"
USAGE = {"input_tokens": 100, "output_tokens": 50}


def generated(*parts, finish="STOP", **fields):
    document = {"candidates": [{"content": {"role": "model", "parts": list(parts) or [{"text": ANSWER}]},
                                "finishReason": finish, "index": 0}],
                "usageMetadata": {"promptTokenCount": 100, "candidatesTokenCount": 30, "thoughtsTokenCount": 20,
                                  "totalTokenCount": 150},
                "modelVersion": "gemini-synthetic", "responseId": "resp-0123"}
    document.update(fields)
    return document


def failure(status, state, *details):
    return Reply(status, {"error": {"code": status, "message": CANARY, "status": state, "details": list(details)}})


class GeminiProviderTest(unittest.TestCase):
    def call(self, *replies, model="gemini-synthetic"):
        with ProviderStub(*replies) as stub, mock.patch.object(gemini, "BASE_URL", stub.url), \
                mock.patch.object(base, "_sleep") as sleep:
            provider = gemini.GeminiProvider.from_config({}, model=model, policy=netpolicy.NO_POLICY,
                                                         environ={"GEMINI_API_KEY": KEY}, config_dir=None)
            try:
                result = provider.complete(REQUEST)
            except ProviderError as exc:
                self.assertNotIn(KEY, repr(vars(exc)) + str(exc))
                self.assertNotIn(CANARY, repr(vars(exc)) + str(exc))
                result = exc
        return result, stub, [call.args[0] for call in sleep.call_args_list]

    def test_request_sends_the_key_in_a_header_and_opts_out_of_logging(self):
        result, stub, _ = self.call(generated(), model="models/gemini-synthetic")
        sent = stub.requests[0]
        self.assertEqual((sent["method"], sent["path"]), ("POST", "/v1beta/models/gemini-synthetic:generateContent"))
        self.assertEqual(sent["headers"]["x-goog-api-key"], KEY)
        self.assertEqual(json.loads(sent["body"]), {
            "systemInstruction": {"parts": [{"text": REQUEST.system}]},
            "contents": [{"role": "user", "parts": [{"text": REQUEST.user}]}],
            "generationConfig": {"responseFormat": {"text": {"mimeType": "APPLICATION_JSON",
                                                             "schema": base.answer_schema()}},
                                 "maxOutputTokens": base.DEFAULT_MAX_OUTPUT_TOKENS},
            "store": False})
        for text in (KEY, FINGERPRINT):
            self.assertNotIn(text, sent["body"].decode("utf-8") + sent["path"])
        self.assertEqual(result, ProviderResult(ANSWER, usage=USAGE))

    def test_thought_parts_are_skipped(self):
        result, _, _ = self.call(generated({"text": CANARY, "thought": True}, {"text": ANSWER}))
        self.assertEqual(result.text, ANSWER)

    def test_model_identifiers_are_checked_before_they_reach_the_url(self):
        for model in ("../models/x", "gemini test", "a:b", "models/"):
            with self.subTest(model=model), self.assertRaisesRegex(ProviderConfigError, "invalid gemini model"):
                gemini.GeminiProvider.from_config({}, model=model, policy=None, environ={}, config_dir=None)

    def test_missing_candidates_and_truncation_are_incomplete(self):
        for reply in (generated(candidates=[]), {"usageMetadata": {"promptTokenCount": 100}},
                      generated(finish="MAX_TOKENS"), generated(finish="")):
            with self.subTest(reply=reply):
                result, _, _ = self.call(reply)
                self.assertIsInstance(result, ProviderResult)
                self.assertTrue(result.incomplete)

    def test_safety_blocks_quota_and_errors_are_classified(self):
        per_day = {"@type": QUOTA_FAILURE, "violations": [
            {"quotaMetric": "generativelanguage.googleapis.com/generate_content_free_tier_requests",
             "quotaId": "GenerateRequestsPerDayPerProjectPerModel-FreeTier"}]}
        per_minute = {"@type": QUOTA_FAILURE, "violations": [{"quotaId": "GenerateRequestsPerMinutePerProjectPerModel"}]}
        cases = [
            ({"promptFeedback": {"blockReason": "SAFETY", "safetyRatings": []}}, "blocked", False, 1),
            (generated(candidates=[{"finishReason": "SAFETY", "safetyRatings": []}]), "blocked", False, 1),
            (generated(finish="RECITATION"), "blocked", False, 1),
            (generated(finish="PROHIBITED_CONTENT"), "blocked", False, 1),
            (generated(finish="ESCALATION"), "blocked", False, 1),
            (generated(finish="PUP_LIMITED_DISABLED"), "permission", True, 1),
            (generated(finish="MALFORMED_RESPONSE"), "invalid_response", False, 1),
            (failure(429, "RESOURCE_EXHAUSTED", per_day), "quota_exhausted", True, 1),
            (failure(429, "RESOURCE_EXHAUSTED", {"@type": QUOTA_FAILURE, "violations": [
                {"quotaId": "GenerateContentInputTokensPerMonthPerProject"}]}), "quota_exhausted", True, 1),
            (Reply(429, {"error": {"code": 429, "status": "RESOURCE_EXHAUSTED",
                                   "message": "Your project has exceeded its monthly spending cap."}}),
             "quota_exhausted", True, 1),
            (failure(429, "RESOURCE_EXHAUSTED", {"@type": RETRY_INFO, "retryDelay": "30s"}, per_minute),
             "rate_limited", True, 3),
            (failure(402, "RESOURCE_EXHAUSTED"), "quota_exhausted", True, 1),
            (failure(400, "INVALID_ARGUMENT", {"@type": ERROR_INFO, "reason": "API_KEY_INVALID"}),
             "authentication", True, 1),
            (failure(400, "INVALID_ARGUMENT"), "invalid_request", False, 1),
            (failure(400, "FAILED_PRECONDITION"), "permission", True, 1),
            (failure(403, "PERMISSION_DENIED"), "permission", True, 1),
            (failure(404, "NOT_FOUND"), "model_not_found", True, 1),
            (failure(503, "UNAVAILABLE"), "unavailable", True, 3),
            (failure(500, "INTERNAL"), "server_error", False, 1),
            (failure(504, "DEADLINE_EXCEEDED"), "server_error", False, 1),
            (Reply(302, {}, {"Location": "/elsewhere"}), "invalid_response", False, 1),
        ]
        for reply, token, fatal, requests in cases:
            with self.subTest(token=token, reply=getattr(reply, "status", 200)):
                error, stub, _ = self.call(reply)
                self.assertIsInstance(error, ProviderError)
                self.assertEqual((error.token, error.fatal, len(stub.requests)), (token, fatal, requests))

    def test_per_minute_limits_wait_for_retry_info(self):
        limited = failure(429, "RESOURCE_EXHAUSTED", {"@type": RETRY_INFO, "retryDelay": "1.5s"})
        result, stub, sleeps = self.call(limited, generated())
        self.assertEqual((result.text, len(stub.requests), sleeps), (ANSWER, 2, [1.5]))
        _, stub, sleeps = self.call(failure(429, "RESOURCE_EXHAUSTED", {"@type": RETRY_INFO, "retryDelay": "90s"}))
        self.assertEqual((len(stub.requests), sleeps), (1, []))


if __name__ == "__main__":
    unittest.main()
