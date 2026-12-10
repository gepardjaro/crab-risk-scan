"""Report Analysis with a ChatGPT plan (#66): preview limits, account pinning, renewal and plan refusals."""
import io
import json
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

from crab_risk_scan import netpolicy
from crab_risk_scan.analysis.chatgpt import oauth, sse
from crab_risk_scan.analysis.chatgpt.store import PLAN_SCOPE, Record, Store, StoreError
from crab_risk_scan.analysis.providers import ProviderConfigError, ProviderError, ProviderRequest
from crab_risk_scan.analysis.remote import base, chatgpt

ACCESS, REFRESH, IDENTITY = "at-plan-canary-93ab", "rt-plan-canary-41fe", "idt-plan-canary-77c0"
ACCESS2, REFRESH2 = "at-plan-rotated-5d1e", "rt-plan-rotated-08aa"
API_KEY = "sk-openai-metered-canary"
VERDICT = '{"verdict": "false_positive"}'
REQUEST = ProviderRequest(system="You review one finding.", user='{"finding": {"rule": "demo"}}', timeout=5.0,
                          max_output_bytes=65536, finding="c" * 64)
UNSUPPORTED = ("background", "conversation", "max_output_tokens", "max_tool_calls", "metadata", "moderation",
               "multi_agent", "prompt", "prompt_cache_retention", "safety_identifier", "temperature",
               "top_logprobs", "top_p", "truncation", "user", "previous_response_id", "tools")


def stream(*events, tail=b""):
    return b"".join(f"event: {name}\ndata: {json.dumps(data)}\n\n".encode() for name, data in events) + tail


def completed(text=VERDICT, status="completed", **extra):
    content = [{"type": "output_text", "text": text, "annotations": []}] if text is not None else []
    return ("response.completed", {"type": "response.completed", "response": {
        "id": "resp_123", "object": "response", "model": "gpt-6.2-sol", "status": status,
        "output": [{"type": "message", "role": "assistant", "content": content}],
        "usage": {"input_tokens": 50, "output_tokens": 20, "total_tokens": 70}, **extra}})


def delta(text):
    return ("response.output_text.delta", {"type": "response.output_text.delta", "delta": text})


def failed(code):
    return ("response.failed", {"type": "response.failed", "response": {
        "id": "resp_9", "status": "failed", "error": {"code": code, "message": "Usage limit reached"}}})


class API:
    """A loopback stand-in for api.openai.com and the token endpoint; replies may be lists (served in order)."""

    def __init__(self):
        self.requests = []
        self.replies = {}
        api = self

        class Handler(BaseHTTPRequestHandler):
            def serve(self):
                length = int(self.headers.get("Content-Length") or 0)
                api.requests.append((self.command, self.path, self.headers, self.rfile.read(length)))
                reply = api.replies.get((self.command, self.path), (404, {}, b"{}"))
                if isinstance(reply, list):
                    reply = reply.pop(0) if len(reply) > 1 else reply[0]
                status, headers, body = reply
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

    def calls(self, method, path):
        return [request for request in self.requests if request[:2] == (method, path)]

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(5)


class Body:
    """A response body read the way the transport's read1 delivers it: whatever has arrived, here `size` bytes."""
    status, headers = 200, {}

    def __init__(self, data, size=64 * 1024, terminal_last=False):
        self.data, self.size, self.terminal_last = io.BytesIO(data), size, terminal_last

    def read1(self, n):
        chunk = self.data.read(min(n, self.size))
        if not chunk and self.terminal_last:
            raise AssertionError("read past the terminal event")  # the server keeps the stream open
        return chunk


SSE = {"Content-Type": "text/event-stream"}
CATALOG = (200, {}, {"object": "list", "models": [
    {"slug": "gpt-6.2-sol", "display_name": "GPT-6.2 Sol", "visibility": "list"},
    {"slug": "gpt-6.2-astra", "display_name": "GPT-6.2 Astra", "visibility": "list"},
    {"slug": "internal-preview", "display_name": "Preview", "visibility": "hide"}]})
REFRESHED = (200, {}, {"access_token": ACCESS2, "refresh_token": REFRESH2, "token_type": "Bearer",
                       "expires_in": 3600, "scope": f"email offline_access openid profile resource.invoke {PLAN_SCOPE}"})


class ChatGPTProviderTest(unittest.TestCase):
    def setUp(self):
        self.api = API()
        self.addCleanup(self.api.close)
        for name, value in (("ISSUER", self.api.url), ("TOKEN_URL", self.api.url + "/api/accounts/oauth/token"),
                            ("API_URL", self.api.url + "/v1")):
            patcher = mock.patch.object(oauth, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.store = Store(Path(folder.name) / "chatgpt")
        self.record = Record(client_id="oaiapp_crab_provider", subject="subject-1", email="dev@example.com",
                             scopes=("email", "offline_access", "openid", PLAN_SCOPE), access_token=ACCESS,
                             refresh_token=REFRESH, id_token=IDENTITY, token_type="Bearer",
                             expires_at=time.time() + 3600, signed_in=True, generation=1)
        self.store.save(self.record)
        self.store.set_active(self.record.id)
        self.sleeps = []
        for patcher in (mock.patch.object(chatgpt, "Store", return_value=self.store),
                        mock.patch.object(base, "_sleep", self.sleeps.append)):
            patcher.start()
            self.addCleanup(patcher.stop)
        self.api.replies[("GET", "/v1/models")] = CATALOG
        self.api.replies[("POST", "/api/accounts/oauth/token")] = REFRESHED
        self.provider = self.build()

    def build(self, model="gpt-6.2-sol", options=None, policy=netpolicy.NO_POLICY):
        return chatgpt.ChatGPTProvider.from_config(options or {}, model=model, policy=policy,
                                                   environ={"OPENAI_API_KEY": API_KEY}, config_dir=None)

    def tearDown(self):
        for _, _, headers, body in self.api.requests:
            self.assertNotIn(API_KEY, str(headers) + body.decode("utf-8", "replace"))

    def transport(self, provider=None):
        return base.Transport(None, origins=(provider or self.provider).origins(), timeout=5)

    def send(self, *replies):
        self.api.replies[("POST", "/v1/responses")] = list(replies)
        return self.provider.complete(REQUEST)

    def failure(self, *replies):
        with self.assertRaises(ProviderError) as caught:
            self.send(*replies)
        text = str(caught.exception) + repr(vars(caught.exception))
        for token in (ACCESS, REFRESH, IDENTITY, ACCESS2, REFRESH2):
            self.assertNotIn(token, text)
        return caught.exception

    def test_request_follows_the_plan_preview_limits(self):
        body = self.provider.body(REQUEST)
        self.assertEqual(list(body), ["model", "instructions", "input", "text", "store", "stream"])
        self.assertEqual((body["store"], body["stream"], body["instructions"]), (False, True, REQUEST.system))
        self.assertEqual(body["input"], [{"role": "user", "content": REQUEST.user}])
        self.assertEqual(body["text"]["format"], {"type": "json_schema", "name": "crab_analysis",
                                                  "schema": base.answer_schema(nullable_optional=True),
                                                  "strict": True})
        for field in UNSUPPORTED:
            self.assertNotIn(field, body)
        self.assertEqual(self.provider.endpoint(), self.api.url + "/v1/responses")
        self.send((200, SSE, stream(completed())))
        (_, _, headers, sent), = self.api.calls("POST", "/v1/responses")
        self.assertEqual((headers["Content-Type"], headers["Accept"]), ("application/json", "text/event-stream"))
        self.assertEqual(sent, base.encode(body))
        self.assertNotIn(REQUEST.finding.encode(), sent)

    def test_description_and_notes_name_the_plan_without_secrets(self):
        self.assertEqual(self.provider.describe(), {"name": "chatgpt", "kind": "remote", "origin": self.api.url,
                                                    "model": "gpt-6.2-sol", "billing": "subscription"})
        self.assertEqual(self.provider.origins(), (self.api.url, self.api.url))
        notes = " ".join(self.provider.notes())
        for expected in ("ChatGPT plan of the signed-in account dev@example.com", "never switches to an API key",
                         oauth.USAGE_URL, "five-hour", "store: false"):
            self.assertIn(expected, notes)
        for secret in (ACCESS, REFRESH, IDENTITY, "subject-1", "oaiapp_crab_provider"):
            self.assertNotIn(secret, notes + json.dumps(self.provider.describe()))

    def test_the_provider_needs_a_signed_in_account_with_plan_usage(self):
        self.store.save(Record(**{**self.record.__dict__, "scopes": ("email", "openid")}))
        with self.assertRaisesRegex(ProviderConfigError, "plan usage is not enabled"):
            self.build(policy=None)  # refused before the preview, too
        self.store.save(self.record.without_tokens())
        with self.assertRaisesRegex(ProviderConfigError, "no ChatGPT account is signed in"):
            self.build()
        with mock.patch.object(Store, "active", side_effect=StoreError("unsafe")), \
                self.assertRaisesRegex(ProviderConfigError, "store is unsafe or unreadable"):
            self.build()
        for options in ({"api_key_env": "OPENAI_API_KEY"}, {"max_output_tokens": 100}, {"account": 3}):
            with self.subTest(options=options), self.assertRaisesRegex(ProviderConfigError, "account"):
                self.build(options=options)

    def test_the_account_option_selects_a_saved_account_and_a_changed_account_stops_the_run(self):
        self.assertEqual(self.build(options={"account": "dev@example.com"}).record_id, self.record.id)
        with self.assertRaisesRegex(ProviderConfigError, "matches the account option"):
            self.build(options={"account": "someone@example.com"})
        self.store.save(Record(**{**self.record.__dict__, "subject": "subject-2"}))
        with self.assertRaises(ProviderError) as caught:
            self.provider.complete(REQUEST)
        self.assertEqual((caught.exception.token, caught.exception.fatal), ("account_changed", True))
        self.assertEqual(self.api.calls("POST", "/v1/responses"), [])

    def test_preflight_requires_the_model_in_the_account_catalog(self):
        self.provider.preflight(self.transport())
        (_, _, headers, _), = self.api.calls("GET", "/v1/models")
        self.assertEqual(headers["Authorization"], f"Bearer {ACCESS}")
        missing = self.build("internal-preview")
        with self.assertRaises(ProviderError) as caught:
            missing.complete(REQUEST)
        self.assertEqual((caught.exception.token, caught.exception.fatal), ("model_not_in_plan_catalog", True))
        self.assertIn("status --models", missing.advice("model_not_in_plan_catalog"))
        self.assertEqual(self.api.calls("POST", "/v1/responses"), [])

    def test_preflight_renews_a_rejected_token_once_and_keeps_credentials_on_a_second_rejection(self):
        self.api.replies[("GET", "/v1/models")] = [(401, {}, {"detail": "Unauthorized"}), CATALOG]
        self.provider.preflight(self.transport())
        first, second = self.api.calls("GET", "/v1/models")
        self.assertEqual((first[2]["Authorization"], second[2]["Authorization"]),
                         (f"Bearer {ACCESS}", f"Bearer {ACCESS2}"))
        self.assertEqual(len(self.api.calls("POST", "/api/accounts/oauth/token")), 1)

        self.api.replies[("GET", "/v1/models")] = (401, {}, {
            "error": {"code": "subscription_sharing_invalid_user", "message": "x"}})
        self.api.replies[("POST", "/api/accounts/oauth/token")] = (200, {}, {
            **REFRESHED[2], "access_token": "at-third", "refresh_token": "rt-third"})
        with self.assertRaises(ProviderError) as caught:
            self.provider.preflight(self.transport())
        self.assertEqual((caught.exception.token, caught.exception.fatal), ("session_rejected", True))
        self.assertTrue(self.store.load(self.record.id).signed_in)

    def test_completed_stream_is_the_only_success(self):
        result = self.send((200, SSE, stream(("response.created", {"type": "response.created"}),
                                             delta('{"verdict": '), delta('"false_positive"}'), completed())))
        self.assertEqual((result.text, result.incomplete, result.usage),
                         (VERDICT, False, {"input_tokens": 50, "output_tokens": 20}))
        (_, _, headers, _), = self.api.calls("POST", "/v1/responses")
        self.assertEqual(headers["Authorization"], f"Bearer {ACCESS}")
        self.assertEqual(self.send((200, SSE, stream(delta(VERDICT), completed(text=None)))).text, VERDICT)
        for line_break in (b"\r\n", b"\r"):  # every line ending the event stream format allows
            framed = stream(delta(VERDICT), completed()).replace(b"\n", line_break)
            self.assertEqual(self.send((200, SSE, framed)).text, VERDICT)
        for echoed in ('{"verdict": "\\u0061' + ACCESS[1:] + '"}',  # the token behind a JSON escape
                       '{"reasoning": "' + REFRESH[:4] + '\\u0007' + REFRESH[4:] + '"}'):  # split by a control
            error = self.failure((200, SSE, stream(completed(text=echoed))))
            self.assertEqual((error.token, error.fatal), ("credential_echo", False))

    def test_exhausted_allowance_stops_the_run_without_switching_billing(self):
        code = "subscription_sharing_usage_limit_exceeded"
        before = self.failure((429, {"x-request-id": "req_1"}, {"error": {"code": code, "message": "limit"}}))
        during = self.failure((200, SSE, stream(delta('{"verdict"'), failed(code))))
        for error in (before, during):
            self.assertEqual((error.token, error.fatal), ("usage_limit", True))
        self.assertEqual(len(self.api.calls("POST", "/v1/responses")), 2)  # neither was sent again
        advice = self.provider.advice("usage_limit")
        self.assertIn("openai provider", advice)
        self.assertIn(oauth.USAGE_URL, advice)

    def test_admission_eligibility_and_capability_failures(self):
        cases = [  # (reply, token, fatal, POSTs sent): only refusals before any generation are sent again
            ((403, {}, {"detail": "Direct routing is not permitted in this region"}), "admission_refused", True, 1),
            ((503, {"Retry-After": "30"}, {"detail": "Direct routing unavailable"}), "unavailable", True, 3),
            ((403, {}, {"error": {"code": "subscription_sharing_user_not_eligible"}}), "not_eligible", True, 1),
            ((400, {}, {"error": {"code": "subscription_sharing_unsupported_capability", "param": "text.format"}}),
             "unsupported_capability", True, 1),
            ((403, {}, {"error": {"code": "chatpass_v2_scope_not_authorized"}}), "scope_not_authorized", True, 1),
            ((503, {}, {"error": {"code": "subscription_sharing_usage_unavailable"}}), "unavailable", True, 3),
            ((429, {}, {"error": {"code": "rate_limit_exceeded"}}), "rate_limited", True, 3),
            ((500, {}, {"error": {"code": "server_error"}}), "server_error", False, 1),
            ((302, {"Location": "https://chatgpt.com/backend-api"}, b""), "invalid_response", False, 1),
        ]
        for reply, token, fatal, posts in cases:
            with self.subTest(token=token, status=reply[0]):
                before, self.sleeps[:] = len(self.api.calls("POST", "/v1/responses")), []
                error = self.failure(reply)
                self.assertEqual((error.token, error.fatal), (token, fatal))
                self.assertEqual(len(self.api.calls("POST", "/v1/responses")) - before, posts)
                if reply[1].get("Retry-After"):
                    self.assertEqual(self.sleeps, [30.0, 30.0])

    def test_event_stream_line_endings_reads_and_line_limit(self):
        expected = [("a", {"n": 1}), ("b", {"n": 2}), ("message", {"n": 3}), ("d", {"n": 4})]
        text = ("\ufeffevent: a\ndata: {\"n\":\ndata: 1}\n\n: comment\nevent: b\ndata: {\"n\": 2}\n\n"
                "data: {\"n\": 3}\n\nevent: d\ndata: {\"n\": 4}\n\n")
        for ending in (b"\n", b"\r\n", b"\r"):
            for size in (1, 2, 7, 4096):  # a CRLF split across two reads is still one line ending
                with self.subTest(ending=ending, size=size):
                    framed = Body(text.encode().replace(b"\n", ending), size)
                    self.assertEqual(list(sse.events(framed, line_limit=16)), expected)
                    for too_long in (b"data: 0123456789ab" + ending * 2, b"event: a" + ending + b"data: 0123456789a"):
                        with self.assertRaises(ProviderError) as caught:  # also the unterminated last line
                            list(sse.events(Body(too_long, size), line_limit=16))
                        self.assertEqual(caught.exception.token, "invalid_response")

    def test_the_answer_does_not_wait_for_the_stream_to_close(self):
        for ending in (b"\n", b"\r"):  # a bare CR, too: the reader does not wait for a LF
            with self.subTest(ending=ending):
                framed = Body(stream(delta(VERDICT), completed()).replace(b"\n", ending), terminal_last=True)
                self.assertEqual(chatgpt.read_stream(framed).text, VERDICT)

    def test_incomplete_refused_and_broken_streams(self):
        incomplete = ("response.incomplete", {"type": "response.incomplete", "response": {
            "status": "incomplete", "incomplete_details": {"reason": "max_output_tokens"}}})
        result = self.send((200, SSE, stream(delta("{"), incomplete)))
        self.assertEqual((result.text, result.incomplete), ("", True))
        filtered = ("response.incomplete", {"type": "response.incomplete", "response": {
            "status": "incomplete", "incomplete_details": {"reason": "content_filter"}}})
        refusal = ("response.completed", {"type": "response.completed", "response": {
            "status": "completed", "output": [{"type": "message", "role": "assistant", "content": [
                {"type": "refusal", "refusal": "I can't help"}]}]}})
        error_event = ("error", {"type": "error", "code": "server_error", "message": "boom"})
        limit = sse.LINE_LIMIT
        prefix, suffix = b'data: {"type": "response.output_text.delta", "delta": "', b'"}'
        at_limit = prefix + b"x" * (limit - len(prefix) - len(suffix)) + suffix
        cases = [
            (stream(filtered), "blocked"),
            (stream(refusal), "blocked"),
            (stream(delta('{"verdict": "tr')), "stream_interrupted"),
            (stream(error_event), "server_error"),
            (b"event: response.output_text.delta\ndata: {not json}\n\n", "invalid_response"),
            (b"data: " + b"x" * (limit + 10) + b"\n\n", "invalid_response"),
            (stream(completed())[:-1], "stream_interrupted"),  # completed, but cut before its end
        ]
        for body, token in cases:
            with self.subTest(token=token, body=body[:40]):
                self.assertEqual(self.failure((200, SSE, body)).token, token)
        self.assertEqual(self.failure((200, {}, {"output": []})).token, "invalid_response")  # not a stream
        error = self.failure((200, SSE, b"event: response.output_text.delta\ndata: \xff\xfe\n\n"))
        self.assertEqual(error.token, "invalid_response")
        self.assertIsNone(error.__context__)  # nothing of the server's bytes rides along with the error
        self.assertIsNone(error.__cause__)
        # A line of exactly the limit, then CRLF, is read whole.
        self.assertEqual(self.send((200, SSE, at_limit + b"\r\n\r\n" + stream(completed()))).text, VERDICT)

    def test_a_rejected_token_is_renewed_once_per_request(self):
        result = self.send((401, {}, {"detail": "token expired"}), (200, SSE, stream(completed())))
        self.assertEqual(result.text, VERDICT)
        first, second = self.api.calls("POST", "/v1/responses")
        self.assertEqual((first[2]["Authorization"], second[2]["Authorization"]),
                         (f"Bearer {ACCESS}", f"Bearer {ACCESS2}"))
        error = self.failure((401, {}, {"detail": "no"}))
        self.assertEqual((error.token, error.fatal), ("session_rejected", True))
        self.assertTrue(self.store.load(self.record.id).signed_in)

    def test_expired_session_stops_before_any_finding_is_sent(self):
        self.store.save(Record(**{**self.record.__dict__, "expires_at": time.time() - 10}))
        self.api.replies[("POST", "/api/accounts/oauth/token")] = (400, {}, {"error": "refresh_token_expired"})
        with self.assertRaises(ProviderError) as caught:
            self.provider.complete(REQUEST)
        self.assertEqual((caught.exception.token, caught.exception.fatal), ("session_expired", True))
        self.assertIn("sign-in", self.provider.advice("session_expired"))
        self.assertEqual(self.api.calls("GET", "/v1/models") + self.api.calls("POST", "/v1/responses"), [])
        self.assertFalse(self.store.load(self.record.id).signed_in)

    def test_a_failure_inside_an_accepted_stream_is_not_sent_again(self):
        # A rate limit or overload after the stream began: the model may already have run on the plan's allowance.
        for code in ("rate_limit_exceeded", "subscription_sharing_usage_unavailable"):
            with self.subTest(code=code):
                before = len(self.api.calls("POST", "/v1/responses"))
                error = self.failure((200, SSE, stream(delta('{"verdict": "fa'), failed(code))))
                self.assertEqual((error.token, error.fatal), ("server_error", False))
                self.assertEqual(len(self.api.calls("POST", "/v1/responses")) - before, 1)
        self.assertEqual(self.sleeps, [])

    def test_the_verdict_is_the_final_answer_never_commentary(self):
        def message(item, phase, text):
            return {"type": "message", "id": item, "role": "assistant", "status": "completed", "phase": phase,
                    "content": [{"type": "output_text", "text": text, "annotations": []}]}

        def streamed(item):
            return ("response.output_text.delta", {"type": "response.output_text.delta", "item_id": item["id"],
                                                   "delta": item["content"][0]["text"]})

        def done(item):
            return ("response.output_item.done", {"type": "response.output_item.done", "item": item})

        commentary = message("msg_1", "commentary", "Checking how the value reaches the call. ")
        final = message("msg_2", "final_answer", VERDICT)
        self.assertEqual(self.send((200, SSE, stream(completed(output=[commentary, final])))).text, VERDICT)
        # A completed event that repeats no output: the finished items choose the message, its deltas the text.
        body = stream(streamed(commentary), done(commentary), streamed(final), done({**final, "content": []}),
                      completed(output=[]))
        self.assertEqual(self.send((200, SSE, body)).text, VERDICT)
        self.assertEqual(self.failure((200, SSE, stream(completed(output=[commentary])))).token, "invalid_response")

    def test_an_ambiguous_renewal_stops_the_run(self):
        token_path = "/api/accounts/oauth/token"
        for reply, token in (((500, {}, {}), "server_error"),
                             ((200, {}, {"access_token": ACCESS2}), "invalid_response")):  # spent, successor unusable
            with self.subTest(token=token):
                before = len(self.api.calls("POST", token_path))
                self.api.replies[("POST", token_path)] = reply
                error = self.failure((401, {}, {"detail": "token expired"}))
                self.assertEqual((error.token, error.fatal), (token, True))  # never sent a second time
                self.assertEqual(len(self.api.calls("POST", token_path)) - before, 1)
        self.assertEqual(self.store.load(self.record.id).refresh_token, REFRESH)

    def test_a_store_inside_the_checkout_is_refused(self):
        with self.assertRaisesRegex(ProviderConfigError, "inside the checkout"):
            chatgpt.ChatGPTProvider.from_config({}, model="gpt-6.2-sol", policy=netpolicy.NO_POLICY, environ={},
                                                config_dir=None, untrusted=(self.store.root.parent,))
        self.assertEqual(self.api.requests, [])


if __name__ == "__main__":
    unittest.main()
