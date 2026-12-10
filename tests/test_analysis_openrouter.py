"""Report Analysis through OpenRouter (#65): routing preferences, key check, credit billing and failure classes."""
import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

from crab_risk_scan import netpolicy
from crab_risk_scan.analysis.providers import ProviderConfigError, ProviderError, ProviderRequest
from crab_risk_scan.analysis.remote import base, openrouter

KEY = "sk-or-v1-canary-55aa01"
REQUEST = ProviderRequest(system="You review one finding.", user='{"finding": {"rule": "demo"}}', timeout=5.0,
                          max_output_bytes=65536, finding="b" * 64)
ANSWER = {"id": "gen-1794947361-abc", "model": "anthropic/claude-sonnet-4.5", "provider": "Anthropic",
          "choices": [{"index": 0, "finish_reason": "stop",
                       "message": {"role": "assistant", "content": '{"verdict": "true_positive"}'}}],
          "usage": {"prompt_tokens": 120, "completion_tokens": 40, "cost": 0.00096}}
KEY_INFO = {"data": {"label": "crab", "limit": 10, "limit_remaining": 7.5, "usage": 2.5, "is_free_tier": False,
                     "budgets": [], "effective_budget": None}}


class Stub:
    """A loopback HTTP server that records requests and answers from a script keyed by (method, path)."""

    def __init__(self):
        self.requests = []
        self.replies = {}
        stub = self

        class Handler(BaseHTTPRequestHandler):
            def serve(self):
                length = int(self.headers.get("Content-Length") or 0)
                stub.requests.append((self.command, self.path, self.headers, self.rfile.read(length)))
                status, headers, body = stub.replies.get((self.command, self.path), (404, {}, b"{}"))
                payload = body if isinstance(body, bytes) else json.dumps(body).encode()
                self.send_response(status)
                for name, value in {"Content-Type": "application/json", **headers}.items():
                    self.send_header(name, value)
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            do_GET = do_POST = serve

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, args=(0.05,), daemon=True)
        self.thread.start()
        self.url = f"http://127.0.0.1:{self.server.server_port}"

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(5)


def provider_for(model="anthropic/claude-sonnet-4.5", *, policy=netpolicy.NO_POLICY, environ=None, **options):
    return openrouter.OpenRouterProvider.from_config(
        options, model=model, policy=policy, environ={"OPENROUTER_API_KEY": KEY} if environ is None else environ,
        config_dir=None)


def failure_body(code, message, **metadata):
    return {"error": {"code": code, "message": message, **({"metadata": metadata} if metadata else {})}}


class OpenRouterTest(unittest.TestCase):
    def setUp(self):
        self.api = Stub()
        self.addCleanup(self.api.close)
        self.api.replies[("GET", "/api/v1/key")] = (200, {}, KEY_INFO)
        for patcher in (mock.patch.object(openrouter, "BASE_URL", self.api.url),
                        mock.patch.object(base, "_sleep", lambda seconds: self.sleeps.append(seconds))):
            patcher.start()
            self.addCleanup(patcher.stop)
        self.sleeps = []
        self.provider = provider_for(only=["anthropic"], allow_fallbacks=False)

    def posts(self):
        return [request for request in self.api.requests if request[0] == "POST"]

    def failure(self, status, body, headers=None):
        self.api.replies[("POST", "/api/v1/chat/completions")] = (status, headers or {}, body)
        with self.assertRaises(ProviderError) as caught:
            self.provider.complete(REQUEST)
        self.assertNotIn(KEY, str(caught.exception) + repr(vars(caught.exception)))
        return caught.exception

    def test_request_carries_exactly_the_configured_routing(self):
        self.api.replies[("POST", "/api/v1/chat/completions")] = (200, {}, ANSWER)
        result = self.provider.complete(REQUEST)

        self.assertEqual((result.text, result.usage), ('{"verdict": "true_positive"}',
                                                       {"input_tokens": 120, "output_tokens": 40}))
        (_, key_path, key_headers, _), (method, path, headers, body) = self.api.requests
        self.assertEqual((key_path, key_headers["Authorization"]), ("/api/v1/key", f"Bearer {KEY}"))
        self.assertEqual((method, path, headers["Authorization"]), ("POST", "/api/v1/chat/completions",
                                                                    f"Bearer {KEY}"))
        sent = json.loads(body)
        self.assertEqual(list(sent["provider"].items()), [("only", ["anthropic"]), ("allow_fallbacks", False),
                                                          ("data_collection", "deny"),
                                                          ("require_parameters", True)])
        self.assertEqual((sent["model"], sent["max_tokens"]), ("anthropic/claude-sonnet-4.5",
                                                               base.DEFAULT_MAX_OUTPUT_TOKENS))
        for absent in ("models", "route"):
            self.assertNotIn(absent, sent)
        self.assertEqual(sent["response_format"]["type"], "json_schema")
        for secret in (KEY, REQUEST.finding):
            self.assertNotIn(secret.encode(), body)

    def test_every_routing_preference_is_passed_through(self):
        provider = provider_for("meta-llama/llama-3.3-70b-instruct:free", only=["deepinfra", "together"],
                                order=["together"], ignore=["google-vertex/us-east5"], allow_fallbacks=True,
                                data_collection="allow", zdr=True, max_price={"prompt": 1, "completion": 2.5,
                                                                              "request": 0},
                                require_parameters=False, max_output_tokens=4000)
        sent = provider.body(REQUEST)
        self.assertEqual(sent["provider"], {
            "only": ["deepinfra", "together"], "order": ["together"], "ignore": ["google-vertex/us-east5"],
            "allow_fallbacks": True, "data_collection": "allow", "zdr": True,
            "max_price": {"prompt": 1, "completion": 2.5, "request": 0}, "require_parameters": False})
        self.assertEqual(sent["max_tokens"], 4000)
        self.assertEqual(base.encode(provider.body(REQUEST)), base.encode(provider.body(REQUEST)))

    def test_preview_shows_destination_routing_and_credit_billing(self):
        with mock.patch.object(openrouter, "BASE_URL", "https://openrouter.ai"):
            provider = provider_for(policy=None, environ={}, only=["anthropic"],
                                    max_price={"prompt": 3, "completion": 15})
            self.assertEqual(provider.describe(), {"name": "openrouter", "kind": "remote",
                                                   "origin": "https://openrouter.ai",
                                                   "model": "anthropic/claude-sonnet-4.5", "billing": "metered"})
        notes = provider.notes()
        for expected in ("routing only: [anthropic]", "routing data_collection: deny",
                         "routing require_parameters: true", "prepaid OpenRouter credits",
                         "max_price {prompt: 3, completion: 15}", "Safety Retention",
                         "private endpoints your organization can use stay eligible"):
            self.assertTrue(any(expected in note for note in notes), expected)
        self.assertTrue(all(len(note) <= 400 for note in notes))  # the command line prints at most 400 characters

    def test_key_check_stops_the_run_before_evidence_is_sent(self):
        spent = [
            (401, failure_body(401, "No auth credentials found"), "authentication"),
            (200, {"data": {**KEY_INFO["data"], "limit_remaining": 0}}, "quota_exhausted"),
            (200, {"data": {**KEY_INFO["data"], "limit_remaining": None,
                            "effective_budget": {"scope": "workspace", "limit_usd": 50, "spend_usd": 52,
                                                 "remaining_usd": -2}}}, "quota_exhausted"),
        ]
        for status, body, token in spent:
            with self.subTest(token=token, status=status):
                self.api.replies[("GET", "/api/v1/key")] = (status, {}, body)
                with self.assertRaises(ProviderError) as caught:
                    provider_for().complete(REQUEST)
                self.assertEqual((caught.exception.token, caught.exception.fatal), (token, True))
        self.assertEqual(self.posts(), [])
        self.api.replies[("GET", "/api/v1/key")] = (200, {}, {"data": {**KEY_INFO["data"], "limit_remaining": None}})
        self.api.replies[("POST", "/api/v1/chat/completions")] = (200, {}, ANSWER)
        provider_for().complete(REQUEST)  # no key cap: the account balance is not visible, nothing claimed
        self.assertEqual(len(self.posts()), 1)

    def test_credit_and_budget_failures(self):
        cases = [  # (status, body, headers, token, fatal, POSTs sent)
            (402, failure_body(402, "Insufficient credits. Add more using https://openrouter.ai/credits"), {},
             "quota_exhausted", True, 1),
            (402, failure_body(402, "Key limit exceeded", limit_source="openrouter_key_limit"), {},
             "quota_exhausted", True, 1),
            (402, failure_body(402, "would exceed", reason="in_flight_budget_exhausted",
                               limit_source="openrouter_in_flight_budget"), {"Retry-After": "12"}, "rate_limited",
             True, 3),
            (402, failure_body(402, "too expensive", reason="weight_exceeds_budget", limit_source="openrouter_credits"),
             {}, "request_too_large", False, 1),
            (403, failure_body(403, "Budget limit exceeded (weekly limit).", limit_source="openrouter_guardrail_budget",
                               scope="workspace_default_member", limit_usd=50, spend_usd=52), {}, "quota_exhausted",
             True, 1),
        ]
        for status, body, headers, token, fatal, posts in cases:
            with self.subTest(token=token, status=status):
                before, self.sleeps[:] = len(self.posts()), []
                failure = self.failure(status, body, headers)
                self.assertEqual((failure.token, failure.fatal), (token, fatal))
                self.assertEqual(len(self.posts()) - before, posts)
                if headers:
                    self.assertEqual(self.sleeps, [12.0, 12.0])

    def test_model_and_routing_unavailability(self):
        cases = [  # (status, body, token, fatal, POSTs sent): only refusals before any generation are sent again
            (404, failure_body(404, "Model anthropic/claude-sonnet-9 is not a valid model ID"), "model_not_found",
             True, 1),
            (404, failure_body(404, "No endpoints found matching your data policy (Free model training)."),
             "no_endpoint_for_routing", True, 1),
            (503, failure_body(503, "No available model provider that meets your routing requirements"),
             "no_endpoint_for_routing", True, 1),
            (503, failure_body(503, "Provider overloaded", error_type="provider_overloaded"), "unavailable", True, 3),
            (503, b"<html>upstream connect error</html>", "unavailable", True, 3),
            (502, failure_body(502, "Provider returned error", error_type="provider_unavailable"), "server_error",
             False, 1),
            (504, failure_body(504, "Timed out", error_type="timeout"), "timeout", False, 1),
            (429, failure_body(429, "Rate limit exceeded", error_type="rate_limit_exceeded"), "rate_limited", True, 3),
            (403, failure_body(403, "Your input was flagged", reasons=["violence"], flagged_input="...",
                               provider_name="OpenAI", model_slug="openai/gpt-4o"), "blocked", False, 1),
            (403, failure_body(403, "Forbidden by guardrail", error_type="permission_denied"), "permission", True, 1),
            (400, failure_body(400, "too long", error_type="context_length_exceeded"), "request_too_large", False, 1),
        ]
        for status, body, token, fatal, posts in cases:
            with self.subTest(status=status, token=token):
                before = len(self.posts())
                failure = self.failure(status, body)
                self.assertEqual((failure.token, failure.fatal), (token, fatal))
                self.assertEqual(len(self.posts()) - before, posts)

    def test_errors_inside_a_200_answer_discard_partial_output(self):
        top_level = {"id": "gen-2", "object": "chat.completion",
                     "error": {"code": 502, "message": "Provider disconnected",
                               "metadata": {"error_type": "provider_unavailable"}}}
        self.assertEqual(self.failure(200, top_level).token, "server_error")
        on_choice = {"id": "gen-3", "choices": [{"index": 0, "finish_reason": "error",
                                                 "message": {"role": "assistant", "content": '{"verdict": "tr'},
                                                 "error": {"code": 402, "message": "Insufficient credits"}}]}
        self.assertEqual(self.failure(200, on_choice).token, "quota_exhausted")
        refused = {**ANSWER, "choices": [{"index": 0, "finish_reason": "stop",
                                          "message": {"role": "assistant", "content": None, "refusal": "No."}}]}
        self.assertEqual(self.failure(200, refused).token, "blocked")
        before = len(self.posts())
        overloaded = {"id": "gen-4", "choices": [{"index": 0, "finish_reason": "error",
                                                  "message": {"role": "assistant", "content": '{"verdict": "fa'},
                                                  "error": {"code": 503, "message": "Provider overloaded",
                                                            "metadata": {"error_type": "provider_overloaded"}}}]}
        limited = {"id": "gen-5", "error": {"code": 429, "message": "Rate limit exceeded",
                                            "metadata": {"error_type": "rate_limit_exceeded"}}}
        for body in (overloaded, limited):  # OpenRouter accepted the request: the model may already have run
            failure = self.failure(200, body)
            self.assertEqual((failure.token, failure.fatal), ("server_error", False))
        self.assertEqual((len(self.posts()) - before, self.sleeps), (2, []))

    def test_redirects_are_not_followed(self):
        failure = self.failure(302, b"", {"Location": "https://example.com/api/v1/chat/completions"})
        self.assertEqual(failure.token, "invalid_response")
        self.assertEqual(len(self.posts()), 1)

    def test_invalid_options_are_refused(self):
        cases = [
            ({"model": "claude-sonnet-4.5"}, "openrouter model must be"),
            ({"model": "anthropic/claude:x:y"}, "openrouter model must be"),
            ({"only": ["Anthropic"]}, "only must list distinct lower-case provider slugs"),
            ({"only": ["anthropic", "anthropic"]}, "only must list"),
            ({"only": "anthropic"}, "only must list"),
            ({"ignore": [f"p{index}" for index in range(33)]}, "ignore must list"),
            ({"allow_fallbacks": "false"}, "allow_fallbacks must be true or false"),
            ({"data_collection": "maybe"}, "data_collection must be allow or deny"),
            ({"zdr": 1}, "zdr must be true or false"),
            ({"max_price": {"prompt": -1}}, "max_price maps"),
            ({"max_price": {"image": 1}}, "max_price maps"),
            ({"max_price": {"prompt": float("inf")}}, "max_price maps"),
            ({"max_price": {"prompt": True}}, "max_price maps"),
            ({"max_price": {}}, "max_price maps"),
            ({"models": ["a/b"]}, "unknown openrouter option"),
        ]
        for options, message in cases:
            with self.subTest(options=options), self.assertRaisesRegex(ProviderConfigError, message):
                provider_for(policy=None, **options)

    def test_api_key_comes_from_the_environment_only_for_a_run(self):
        self.assertIsNone(provider_for(policy=None, environ={}).api_key)
        with self.assertRaisesRegex(ProviderConfigError, "set OPENROUTER_API_KEY"):
            provider_for(environ={"OPENAI_API_KEY": KEY})
        provider = provider_for(environ={"CRAB_OR_KEY": KEY}, api_key_env="CRAB_OR_KEY")
        self.assertEqual(provider.api_key, KEY)
        self.assertNotIn(KEY, json.dumps(provider.describe()) + " ".join(provider.notes()))


if __name__ == "__main__":
    unittest.main()
