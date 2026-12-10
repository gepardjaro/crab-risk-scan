"""Report Analysis through a LiteLLM gateway (#64): key check, alias routing and failure classification."""
import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

from crab_risk_scan import netpolicy
from crab_risk_scan.analysis.providers import ProviderConfigError, ProviderError, ProviderRequest
from crab_risk_scan.analysis.remote import base, chat_completions, litellm

KEY = "sk-litellm-canary-7d1f2e"
REQUEST = ProviderRequest(system="You review one finding.", user='{"finding": {"rule": "demo"}}', timeout=5.0,
                          max_output_bytes=65536, finding="a" * 64)
ANSWER = {"id": "chatcmpl-1", "model": "crab-analysis",
          "choices": [{"index": 0, "finish_reason": "stop",
                       "message": {"role": "assistant", "content": '{"verdict": "false_positive"}'}}],
          "usage": {"prompt_tokens": 11, "completion_tokens": 7, "total_tokens": 18}}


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
                status, headers, body = stub.replies.get((self.command, self.path), (404, {}, b'{"detail":"Not Found"}'))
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

    def posts(self):
        return [request for request in self.requests if request[0] == "POST"]

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(5)


def provider_for(url, model="crab-analysis", *, policy=netpolicy.NO_POLICY, environ=None, **options):
    return litellm.LiteLLMProvider.from_config({"base_url": url, **options}, model=model, policy=policy,
                                               environ={"LITELLM_API_KEY": KEY} if environ is None else environ,
                                               config_dir=None)


def error(message, type_=None, code="400"):
    return {"error": {"message": message, "type": type_, "param": None, "code": code}}


class LiteLLMTest(unittest.TestCase):
    def setUp(self):
        self.gateway = Stub()
        self.addCleanup(self.gateway.close)
        self.gateway.replies[("GET", "/litellm/models")] = (200, {}, {"data": [], "object": "list"})
        self.provider = provider_for(self.gateway.url + "/litellm/")
        self.sleeps = []
        patcher = mock.patch.object(base, "_sleep", self.sleeps.append)
        patcher.start()
        self.addCleanup(patcher.stop)

    def failure(self, status, body, headers=None):
        self.gateway.replies[("POST", "/litellm/chat/completions")] = (status, headers or {}, body)
        with self.assertRaises(ProviderError) as caught:
            self.provider.complete(REQUEST)
        self.assertNotIn(KEY, str(caught.exception) + repr(vars(caught.exception)))
        return caught.exception

    def test_request_goes_to_the_alias_on_the_gateway_with_the_virtual_key(self):
        self.gateway.replies[("GET", "/litellm/models")] = (200, {}, {"data": [{"id": "other"}], "object": "list"})
        self.gateway.replies[("POST", "/litellm/chat/completions")] = (200, {}, ANSWER)
        result = self.provider.complete(REQUEST)  # an unlisted alias is not refused: the gateway decides

        self.assertEqual((result.text, result.incomplete), ('{"verdict": "false_positive"}', False))
        self.assertEqual(result.usage, {"input_tokens": 11, "output_tokens": 7})
        (_, check_path, check, _), (method, path, headers, body) = self.gateway.requests
        self.assertEqual((check_path, check["Authorization"]), ("/litellm/models", f"Bearer {KEY}"))
        self.assertEqual((method, path, headers["Authorization"]), ("POST", "/litellm/chat/completions",
                                                                    f"Bearer {KEY}"))
        sent = json.loads(body)
        self.assertEqual((sent["model"], sent["max_tokens"], sent["stream"]),
                         ("crab-analysis", base.DEFAULT_MAX_OUTPUT_TOKENS, False))
        self.assertEqual(sent["messages"], [{"role": "system", "content": REQUEST.system},
                                            {"role": "user", "content": REQUEST.user}])
        self.assertEqual(sent["response_format"]["json_schema"],
                         {"name": "crab_analysis", "schema": base.answer_schema(nullable_optional=True),
                          "strict": True})
        for secret in (KEY, REQUEST.finding):
            self.assertNotIn(secret.encode(), body)
        self.provider.complete(REQUEST)
        self.assertEqual([request[1] for request in self.gateway.requests].count("/litellm/models"), 1)
        self.assertEqual(self.provider.describe(), {"name": "litellm", "kind": "remote", "origin": self.gateway.url,
                                                    "model": "crab-analysis", "billing": "unknown"})
        notes = " ".join(self.provider.notes())
        self.assertIn("crab-analysis", notes)
        self.assertIn("/litellm", notes)
        self.assertNotIn(KEY, notes)

    def test_rejected_virtual_key_stops_before_any_finding_is_sent(self):
        for body, token in ((error("Authentication Error, Invalid proxy server token passed.",
                                   "token_not_found_in_db", "401"), "authentication"),
                            (error("Authentication Error - Expired Key.", "expired_key", "401"), "expired_key")):
            with self.subTest(token=token):
                provider = provider_for(self.gateway.url + "/litellm")
                self.gateway.replies[("GET", "/litellm/models")] = (401, {}, body)
                with self.assertRaises(ProviderError) as caught:
                    provider.complete(REQUEST)
                self.assertEqual((caught.exception.token, caught.exception.fatal), (token, True))
                self.assertIn("virtual key", provider.advice(token))
        self.assertEqual(self.gateway.posts(), [])

    def test_wrong_base_path_stops_the_run(self):
        self.gateway.replies[("GET", "/litellm/models")] = (404, {}, {"detail": "Not Found"})
        with self.assertRaises(ProviderError) as caught:
            self.provider.complete(REQUEST)
        self.assertEqual((caught.exception.token, caught.exception.fatal), ("wrong_base_url", True))
        self.assertEqual(self.gateway.posts(), [])

    def test_unknown_or_forbidden_alias_stops_the_run(self):
        cases = [
            (400, error("Invalid model name passed in model=crab-analysis. Call `/v1/models` to view available "
                        "models for your key.", "invalid_request_error"), "unknown_alias"),
            (404, error("litellm.NotFoundError: model not found", None, "404"), "unknown_alias"),
            (403, error("key not allowed to access model. This key can only access models=['x'].",
                        "key_model_access_denied", "403"), "alias_not_allowed"),
            (401, error("Not allowed to access model due to tags configuration", None, "401"), "alias_not_allowed"),
        ]
        for status, body, token in cases:
            with self.subTest(status=status, token=token):
                failure = self.failure(status, body, {"x-litellm-call-id": "019b2c4d-e5f6"})
                self.assertEqual((failure.token, failure.fatal), (token, True))

    def test_gateway_and_upstream_failures_are_told_apart(self):
        # (status, body, headers, token, fatal, POSTs sent): only refusals before any generation are sent again.
        cases = [
            (500, error("litellm.APIConnectionError: APIConnectionError: OpenAIException - Connection error.",
                        None, "500"), {}, "server_error", False, 1),
            (500, {"error": {"message": "Internal server error", "type": "internal_server_error"}}, {},
             "server_error", False, 1),
            (503, error("litellm.ServiceUnavailableError: AnthropicException - Overloaded", None, "503"), {},
             "unavailable", True, 3),
            (401, error("litellm.AuthenticationError: AuthenticationError: OpenAIException - Incorrect API key "
                        "provided", None, "401"), {}, "upstream_authentication", True, 1),
            (429, error("litellm.RateLimitError: RateLimitError: OpenAIException - Rate limit reached",
                        "throttling_error", "429"), {}, "rate_limited", True, 3),
            (429, error("No deployments available for selected model, Try again in 5 seconds.", None, "429"),
             {"retry-after": "5"}, "rate_limited", True, 3),
            (400, error("There are no healthy deployments for this model", None, "400"), {}, "unavailable", True, 3),
            (422, error("Budget has been exceeded! Key=crab (sk-...W8TA) Current cost: 0.06, Max budget: 0.05",
                        "budget_exceeded", "422"), {}, "quota_exhausted", True, 1),
            (429, error("No deployments available - crossed budget for model group", None, "429"), {},
             "quota_exhausted", True, 1),
            (400, error("litellm.ContextWindowExceededError: OpenAIException - context length", None,
                        "context_length_exceeded"), {}, "request_too_large", False, 1),
            (408, error("litellm.Timeout: Connection timed out. Timeout passed=600", None, "408"), {}, "timeout",
             False, 1),
        ]
        for status, body, headers, token, fatal, posts in cases:
            with self.subTest(status=status, token=token):
                before, self.sleeps[:] = len(self.gateway.posts()), []
                failure = self.failure(status, body, headers)
                self.assertEqual((failure.token, failure.fatal), (token, fatal))
                self.assertEqual(len(self.gateway.posts()) - before, posts)
                if "retry-after" in headers:
                    self.assertEqual(self.sleeps, [5.0, 5.0])

    def test_failures_inside_a_200_answer(self):
        failure = self.failure(200, {"error": {"message": "litellm.APIConnectionError: OpenAIException - boom",
                                               "type": None, "param": None, "code": "500"}})
        self.assertEqual((failure.token, failure.fatal), ("server_error", False))
        self.gateway.replies[("POST", "/litellm/chat/completions")] = (200, {}, {
            **ANSWER, "choices": [{**ANSWER["choices"][0], "finish_reason": "length"}]})
        result = self.provider.complete(REQUEST)
        self.assertEqual((result.text, result.incomplete, result.usage),
                         ("", True, {"input_tokens": 11, "output_tokens": 7}))
        posts = [request for request in self.gateway.requests if request[0] == "POST"]
        for code in ("429", "503"):  # the gateway accepted the request: the model may already have run
            failure = self.failure(200, error("litellm.RateLimitError: upstream busy", code=code))
            self.assertEqual((failure.token, failure.fatal), ("server_error", False))
        self.assertEqual(len([request for request in self.gateway.requests if request[0] == "POST"]) - len(posts), 2)
        self.assertEqual(self.sleeps, [])

    def test_redirects_are_not_followed(self):
        elsewhere = Stub()
        self.addCleanup(elsewhere.close)
        failure = self.failure(307, b"", {"Location": elsewhere.url + "/chat/completions"})
        self.assertEqual((failure.token, failure.fatal), ("wrong_base_url", True))
        self.assertEqual(elsewhere.requests, [])

    def test_base_url_rules(self):
        accepted = {
            "http://127.0.0.1:4000": ("http://127.0.0.1:4000", "http://127.0.0.1:4000"),
            "http://[::1]:4000/v1/": ("http://[::1]:4000", "http://[::1]:4000/v1"),
            "https://Gateway.Example/litellm/": ("https://gateway.example", "https://gateway.example/litellm"),
            "https://10.0.0.8:8443": ("https://10.0.0.8:8443", "https://10.0.0.8:8443"),
        }
        for url, (origin, base_url) in accepted.items():
            with self.subTest(url=url):
                provider = provider_for(url, policy=None)
                self.assertEqual((provider.origin(), provider.endpoint()), (origin, base_url + "/chat/completions"))
        for url in ("http://gateway.example:4000", "http://localhost:4000", "https://user:pw@gateway.example",
                    "https://gateway.example/?team=a", "https://gateway.example/#x", "ftp://gateway.example",
                    "https://gateway.example/a b", "https://[::1"):
            with self.subTest(url=url), self.assertRaisesRegex(ProviderConfigError, "base_url must be https"):
                provider_for(url, policy=None)
        for url in (None, " ", 4000):
            with self.subTest(url=url), self.assertRaisesRegex(ProviderConfigError, "needs the base_url option"):
                provider_for(url, policy=None)
        with self.assertRaises(ProviderConfigError) as caught:
            provider_for("https://[::1", policy=None)
        self.assertIsNone(caught.exception.__context__)  # the parser's error may quote the URL
        with self.assertRaisesRegex(ProviderConfigError, "unknown litellm option"):
            provider_for(self.gateway.url, policy=None, temperature=0)

    def test_an_answer_that_echoes_the_key_is_refused(self):
        split = '{"reasoning": "' + KEY[:6] + '\\u0001' + KEY[6:] + '"}'  # the core drops U+0001 before writing
        hidden = '{"reasoning": "' + KEY[:6] + '\\u200b' + KEY[6:] + '"}'  # and zero-width characters
        fenced = '```json\n{"reasoning": "\\u0073' + KEY[1:] + '"}\n```'
        for content in (f'{{"verdict": "{KEY}"}}', '{"verdict": "\\u0073' + KEY[1:] + '"}', split, hidden, fenced):
            with self.subTest(content=content[:20]):
                failure = self.failure(200, {**ANSWER, "choices": [{**ANSWER["choices"][0], "message": {
                    "role": "assistant", "content": content}}]})
                self.assertEqual((failure.token, failure.fatal), ("credential_echo", False))
        self.assertEqual(chat_completions.error_status({"code": "\u00b2\u00b2\u00b2"}, 500), 500)

    def test_virtual_key_comes_from_the_environment_only_for_a_run(self):
        preview = provider_for(self.gateway.url, policy=None, environ={})  # the preview needs no key
        self.assertIsNone(preview.api_key)
        with self.assertRaisesRegex(ProviderConfigError, "set LITELLM_API_KEY"):
            provider_for(self.gateway.url, environ={})
        provider = provider_for(self.gateway.url, environ={"TEAM_GATEWAY_KEY": KEY}, api_key_env="TEAM_GATEWAY_KEY")
        self.assertEqual(provider.api_key, KEY)
        self.assertNotIn(KEY, json.dumps(provider.describe()) + " ".join(provider.notes()))


if __name__ == "__main__":
    unittest.main()
