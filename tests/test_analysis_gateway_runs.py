"""`analysis preview` and `analysis run` end to end with the LiteLLM (#64), OpenRouter (#65) and ChatGPT plan (#66)
providers against loopback stand-ins: verdicts, stops before or during a run, advice, and untouched reports."""
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import tempfile
import time
import unittest
from unittest import mock

from analysis_fakes import ASSESSMENT, SHA, answer, cite, make_repo, scan_report, write_config, write_git_dir
from analysis_stub import ProviderStub, Reply
from crab_risk_scan import __main__ as crab_main, netpolicy
from crab_risk_scan.analysis.chatgpt import oauth
from crab_risk_scan.analysis.chatgpt.store import PLAN_SCOPE, Record, Store
from crab_risk_scan.analysis.remote import base, chatgpt, openrouter

KEY = "SYNTHETIC-GATEWAY-KEY-0123456789abcdef"
ACCESS = "at-synthetic-plan-canary-0011"
METERED = "sk-synthetic-metered-canary-9988"  # must never be sent by the chatgpt provider


def setUpModule():
    global SCAN
    SCAN = tempfile.TemporaryDirectory()
    root = make_repo(SCAN.name)
    report_path, report = scan_report(root, Path(SCAN.name) / "out", SHA)
    SCAN.report_path, SCAN.report = report_path, report


def tearDownModule():
    SCAN.cleanup()


def completion(text):
    return {"id": "chatcmpl-1", "choices": [{"index": 0, "finish_reason": "stop",
                                             "message": {"role": "assistant", "content": text}}],
            "usage": {"prompt_tokens": 9, "completion_tokens": 3}}


def events(text):
    body = {"type": "response.completed", "response": {
        "status": "completed", "output": [{"type": "message", "role": "assistant",
                                           "content": [{"type": "output_text", "text": text}]}],
        "usage": {"input_tokens": 9, "output_tokens": 3}}}
    return Reply(raw=f"event: response.completed\ndata: {json.dumps(body)}\n\n".encode(),
                 headers={"Content-Type": "text/event-stream"})


class Runs(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)
        self.root = make_repo(self.folder)
        write_git_dir(self.root)
        self.report_path = self.folder / "report.json"
        shutil.copyfile(SCAN.report_path, self.report_path)
        self.report_digest = hashlib.sha256(self.report_path.read_bytes()).hexdigest()
        environ = {key: value for key, value in os.environ.items() if key != netpolicy.ENVIRONMENT}
        environ.update(LITELLM_API_KEY=KEY, OPENROUTER_API_KEY=KEY, OPENAI_API_KEY=METERED)
        for patcher in (mock.patch.dict(os.environ, environ, clear=True),
                        mock.patch.object(netpolicy, "system_policy_path", return_value=None),
                        mock.patch.object(base, "_sleep")):
            patcher.start()
            self.addCleanup(patcher.stop)

    def main(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            status = crab_main.main([str(arg) for arg in argv])
        return status, out.getvalue(), err.getvalue()

    def verdict(self, request, reply):
        """A true positive for the Python finding and a false positive for the Dockerfile finding."""
        if b"Dockerfile" in request["body"]:
            return reply(answer("false_positive", citations=[cite("Dockerfile", 2)]))
        return reply(answer("true_positive", citations=[cite("app/net.py", 6)], assessment=ASSESSMENT))

    def analyse(self, provider, model, options=None):
        """(preview status, run status, analysis document or None, stderr of both)."""
        config = write_config(self.folder, provider, model=model, options=options)
        number = len(list(self.folder.glob("preview-*.json")))
        status, out, preview_err = self.main("analysis", "preview", self.report_path, "--source", self.root,
                                             "--provider-config", config,
                                             "--output", self.folder / f"preview-{number}.json")
        if status != 0:
            return status, None, None, preview_err
        output = self.folder / f"analysis-{number}.json"
        status, _, run_err = self.main("analysis", "run", self.report_path, "--source", self.root,
                                       "--provider-config", config, "--consent", json.loads(out)["payload_sha256"],
                                       "--output", output)
        document = json.loads(output.read_text(encoding="utf-8")) if output.exists() else None
        self.assertEqual(hashlib.sha256(self.report_path.read_bytes()).hexdigest(), self.report_digest)
        return 0, status, document, preview_err + run_err

    def outcomes(self, document):
        return {row["finding"]["rule"]: (row["status"], row["verdict"], row.get("reason"))
                for row in document["results"] if row["status"] != "not_submitted"}

    def assert_private(self, document, err, *secrets):
        for secret in secrets:
            self.assertNotIn(secret, json.dumps(document) + err)

    # LiteLLM

    def gateway(self, models=None, chat=None):
        def reply(request):
            if request["path"] == "/litellm/models":
                return models or {"data": [], "object": "list"}
            return chat(request) if chat else self.verdict(request, lambda text: completion(text))
        return ProviderStub(reply)

    def test_litellm_reviews_through_the_gateway_alias(self):
        with self.gateway() as stub:
            _, status, document, err = self.analyse("litellm", "crab-analysis", {"base_url": stub.url + "/litellm"})
        self.assertEqual(status, 0, err)
        self.assertEqual(self.outcomes(document), {"CRAB-PY-001": ("analyzed", "true_positive", None),
                                                   "CRAB-CTR-001": ("analyzed", "false_positive", None)})
        self.assertEqual(document["provider"], {"name": "litellm", "kind": "remote", "origin": stub.url,
                                                "model": "crab-analysis", "billing": "unknown"})
        self.assertIn("provider: The LiteLLM gateway forwards each request", err)
        paths = [request["path"] for request in stub.requests]
        self.assertEqual(paths, ["/litellm/models", "/litellm/chat/completions", "/litellm/chat/completions"])
        for request in stub.requests:
            self.assertEqual(request["headers"]["authorization"], f"Bearer {KEY}")
        self.assert_private(document, err, KEY)

    def test_litellm_rejected_key_stops_before_any_finding_is_sent(self):
        rejected = Reply(401, {"error": {"message": "Authentication Error, Invalid proxy server token passed.",
                                         "type": "token_not_found_in_db", "code": "401"}})
        with self.gateway(models=rejected) as stub:
            _, status, document, err = self.analyse("litellm", "crab-analysis", {"base_url": stub.url + "/litellm"})
        self.assertEqual(status, 2)
        self.assertEqual([request["path"] for request in stub.requests], ["/litellm/models"])
        self.assertEqual({outcome[2] for outcome in self.outcomes(document).values()}, {"provider_authentication"})
        self.assertEqual(err.count("provider: The LiteLLM gateway rejected the virtual key"), 1)
        self.assert_private(document, err, KEY)

    def test_litellm_needs_its_base_url_before_the_preview(self):
        status, _, document, err = self.analyse("litellm", "crab-analysis", {})
        self.assertEqual((status, document), (2, None))
        self.assertIn("needs the base_url option", err)

    # OpenRouter

    def router(self, key=None, chat=None):
        def reply(request):
            if request["path"] == "/api/v1/key":
                return key or {"data": {"limit": None, "limit_remaining": None, "effective_budget": None}}
            return chat(request) if chat else self.verdict(request, lambda text: completion(text))
        return ProviderStub(reply)

    def test_openrouter_shows_routing_and_stops_when_credits_run_out(self):
        empty = Reply(402, {"error": {"code": 402, "message": "Insufficient credits"}})
        with self.router(chat=lambda request: empty) as stub, mock.patch.object(openrouter, "BASE_URL", stub.url):
            _, status, document, err = self.analyse("openrouter", "anthropic/claude-sonnet-4.5",
                                                    {"only": ["anthropic"], "allow_fallbacks": False})
        self.assertEqual(status, 2)
        for line in ("provider: routing only: [anthropic]", "provider: routing data_collection: deny",
                     "provider: routing require_parameters: true"):
            self.assertIn(line, err)
        posts = [request for request in stub.requests if request["method"] == "POST"]
        self.assertEqual(len(posts), 1)  # the run stops at the first refusal
        self.assertEqual(json.loads(posts[0]["body"])["provider"],
                         {"only": ["anthropic"], "allow_fallbacks": False, "data_collection": "deny",
                          "require_parameters": True})
        self.assertEqual({outcome[2] for outcome in self.outcomes(document).values()}, {"provider_quota_exhausted"})
        self.assertEqual(err.count("provider: OpenRouter credits"), 1)
        self.assert_private(document, err, KEY)

    def test_openrouter_spent_key_limit_stops_before_any_finding_is_sent(self):
        spent = {"data": {"limit": 5, "limit_remaining": 0, "effective_budget": None}}
        with self.router(key=spent) as stub, mock.patch.object(openrouter, "BASE_URL", stub.url):
            _, status, document, err = self.analyse("openrouter", "anthropic/claude-sonnet-4.5")
        self.assertEqual(status, 2)
        self.assertEqual([request["path"] for request in stub.requests], ["/api/v1/key"])

    # ChatGPT plan

    def signed_in(self, scopes=("email", "offline_access", "openid", PLAN_SCOPE)):
        store = Store(self.folder / "state" / "chatgpt")
        record = Record(client_id="oaiapp_crab_e2e", subject="subject-1", email="dev@example.com", scopes=scopes,
                        access_token=ACCESS, refresh_token="rt-synthetic-plan-canary", token_type="Bearer",
                        expires_at=time.time() + 3600, signed_in=True, generation=1)
        store.save(record)
        store.set_active(record.id)
        patcher = mock.patch.object(chatgpt, "Store", return_value=store)
        patcher.start()
        self.addCleanup(patcher.stop)
        return store

    def plan(self, responses):
        def reply(request):
            if request["path"] == "/v1/models":
                return {"models": [{"slug": "gpt-6.2-sol", "display_name": "GPT-6.2 Sol", "visibility": "list"}]}
            return responses(request)
        stub = ProviderStub(reply)
        for name, value in (("ISSUER", stub.url), ("API_URL", stub.url + "/v1")):
            patcher = mock.patch.object(oauth, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        return stub

    def test_chatgpt_plan_reviews_with_the_signed_in_account(self):
        self.signed_in()
        with self.plan(lambda request: self.verdict(request, events)) as stub:
            _, status, document, err = self.analyse("chatgpt", "gpt-6.2-sol")
        self.assertEqual(status, 0, err)
        self.assertEqual(document["provider"]["billing"], "subscription")
        self.assertEqual({outcome[1] for outcome in self.outcomes(document).values()},
                         {"true_positive", "false_positive"})
        self.assertIn("provider: Uses the ChatGPT plan of the signed-in account dev@example.com", err)
        for request in stub.requests:
            self.assertEqual(request["headers"]["authorization"], f"Bearer {ACCESS}")
            self.assertNotIn(METERED.encode(), request["body"])
        self.assert_private(document, err, ACCESS, METERED)
        self.assertNotIn("dev@example.com", json.dumps(document))  # the record names no account

    def test_chatgpt_plan_stops_at_the_usage_limit_and_never_falls_back_to_an_api_key(self):
        self.signed_in()
        limit = Reply(429, {"error": {"code": "subscription_sharing_usage_limit_exceeded", "message": "x"}})
        with self.plan(lambda request: limit) as stub:
            _, status, document, err = self.analyse("chatgpt", "gpt-6.2-sol")
        self.assertEqual(status, 2)
        self.assertEqual([request["path"] for request in stub.requests], ["/v1/models", "/v1/responses"])
        self.assertEqual({outcome[2] for outcome in self.outcomes(document).values()}, {"provider_usage_limit"})
        self.assertEqual(err.count("provider: Usage limit reached."), 1)
        self.assertIn("configure the openai provider", err)
        self.assert_private(document, err, ACCESS, METERED)

    def test_chatgpt_without_plan_usage_sends_nothing(self):
        self.signed_in(scopes=("email", "openid"))
        with self.plan(lambda request: self.fail("nothing may be sent")) as stub:
            status, _, document, err = self.analyse("chatgpt", "gpt-6.2-sol")
        self.assertEqual((status, document, stub.requests), (2, None, []))
        self.assertIn("sign-in --reconsent", err)

    def test_chatgpt_stops_when_a_renewal_gets_no_clear_answer(self):
        self.signed_in()

        def reply(request):
            if request["path"] == "/oauth/token":  # OpenAI may have rotated the renewal token before failing
                return Reply(500, {"error": "server_error"})
            return Reply(401, {"detail": "token expired"})
        with self.plan(reply) as stub, mock.patch.object(oauth, "TOKEN_URL", stub.url + "/oauth/token"):
            _, status, document, err = self.analyse("chatgpt", "gpt-6.2-sol")
        self.assertEqual(status, 2)
        # Two findings, one renewal: the second finding is never sent with the possibly spent renewal token.
        self.assertEqual([request["path"] for request in stub.requests], ["/v1/models", "/v1/responses",
                                                                          "/oauth/token"])
        self.assertEqual({outcome[2] for outcome in self.outcomes(document).values()}, {"provider_server_error"})
        self.assert_private(document, err, ACCESS, METERED)

    # Consent

    def changed_after_preview(self, provider, model, before, after, change=None):
        """(run status, stderr) when the configuration or the account changes between preview and run."""
        config = write_config(self.folder, provider, model=model, options=before)
        number = len(list(self.folder.glob("preview-*.json")))
        status, out, err = self.main("analysis", "preview", self.report_path, "--source", self.root,
                                     "--provider-config", config,
                                     "--output", self.folder / f"preview-{number}.json")
        self.assertEqual(status, 0, err)
        self.assertIn("provider_settings", out)
        write_config(self.folder, provider, model=model, options=after)
        if change:
            change()
        status, _, err = self.main("analysis", "run", self.report_path, "--source", self.root, "--provider-config",
                                   config, "--consent", json.loads(out)["payload_sha256"],
                                   "--output", self.folder / f"analysis-{number}.json")
        return status, err

    def test_consent_covers_the_gateway_path_the_routing_and_the_account(self):
        with self.gateway() as gateway:
            status, err = self.changed_after_preview("litellm", "crab-analysis", {"base_url": gateway.url + "/a"},
                                                     {"base_url": gateway.url + "/b"})
        self.assertEqual((status, gateway.requests), (2, []))
        self.assertIn("--consent does not match", err)
        with self.router() as router, mock.patch.object(openrouter, "BASE_URL", router.url):
            status, err = self.changed_after_preview("openrouter", "anthropic/claude-sonnet-4.5",
                                                     {"only": ["anthropic"]}, {"only": ["deepinfra"]})
        self.assertEqual((status, router.requests), (2, []))
        store = self.signed_in()
        other = Record(client_id="oaiapp_crab_other", subject="subject-2", email="other@example.com",
                       scopes=("email", "offline_access", "openid", PLAN_SCOPE), access_token="at-other-canary",
                       refresh_token="rt-other-canary", token_type="Bearer", expires_at=time.time() + 3600,
                       signed_in=True, generation=1)
        store.save(other)
        with self.plan(lambda request: self.fail("nothing may be sent")) as plan:
            status, err = self.changed_after_preview("chatgpt", "gpt-6.2-sol", {}, {},
                                                     change=lambda: store.set_active(other.id))
        self.assertEqual((status, plan.requests), (2, []))
        self.assertIn("--consent does not match", err)


if __name__ == "__main__":
    unittest.main()
