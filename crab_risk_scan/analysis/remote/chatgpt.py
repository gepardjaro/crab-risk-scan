"""ChatGPT plan usage through Sign in with ChatGPT, for Report Analysis (#66).

Requests use the signed-in account's ChatGPT plan, not metered API billing: `POST https://api.openai.com/v1/responses`
with the OAuth access token from `crab-risk-scan analysis chatgpt sign-in`, as OpenAI documents for open-source,
locally run apps. The request follows the preview limits: `store: false`, `stream: true`, an `input` array and
`instructions`, and none of the unsupported fields (no `max_output_tokens`, `temperature`, `metadata`, tools ...).
Success is only a `response.completed` event. Usage-limit and eligibility refusals stop the run; CRAB never
switches to an API key or another billing path on its own. The account is resolved when the provider is built,
for the preview and again for the run, and is part of the consented settings.
"""
from pathlib import Path

from ..chatgpt import oauth, sse
from ..chatgpt.store import Store, StoreError
from ..providers import ProviderConfigError, ProviderError, ProviderResult
from . import chat_completions
from .base import RemoteProvider, Retry, answer_schema, error, header, parse_object, retry_after, usage
from .openai import _final_message

STREAM_LIMIT = 8 * 1024 * 1024
SIGN_IN = "Sign in with `crab-risk-scan analysis chatgpt sign-in`."
# Documented Responses and Sign in with ChatGPT error codes: the token and whether the run stops. A rate limit or an
# allowance that is briefly unavailable is retried; every other code is final.
CODES = {
    "subscription_sharing_usage_limit_exceeded": ("usage_limit", True),
    "subscription_sharing_usage_unavailable": None,
    "subscription_sharing_user_unavailable": None,
    "subscription_sharing_user_not_eligible": ("not_eligible", True),
    "subscription_sharing_unsupported_capability": ("unsupported_capability", True),
    "subscription_sharing_route_not_supported": ("route_not_supported", True),
    "subscription_sharing_invalid_user": ("session_rejected", True),
    "chatpass_v2_scope_not_authorized": ("scope_not_authorized", True),
    "chatpass_v2_invalid_authorization_context": ("scope_not_authorized", True),
    "model_not_found": ("model_not_found", True),
    "context_length_exceeded": ("request_too_large", False),
    "rate_limit_exceeded": None,
    "server_error": ("server_error", False),
    "cyber_policy": ("blocked", False),
    "bio_policy": ("blocked", False),
    "misalignment_policy_violation": ("blocked", False),
    "invalid_prompt": ("invalid_request", False),
}
ADVICE = {
    "not_signed_in": SIGN_IN,
    "session_expired": "The ChatGPT session expired or was disconnected. " + SIGN_IN,
    "session_rejected": "OpenAI did not accept the ChatGPT session. " + SIGN_IN,
    "refresh_rejected": "OpenAI did not renew the ChatGPT session. " + SIGN_IN,
    "account_changed": "The ChatGPT account changed after the preview; run analysis preview again.",
    "credential_store": "The ChatGPT account store is unsafe or unreadable; run `crab-risk-scan analysis chatgpt "
                        "status` for details.",
    "plan_usage_disabled": "ChatGPT plan usage is not enabled for this sign-in; run `crab-risk-scan analysis chatgpt "
                           "sign-in --reconsent`, or choose a metered provider such as openai explicitly.",
    "usage_limit": "Usage limit reached. Review your plan or this app's limit in ChatGPT settings "
                   f"({oauth.USAGE_URL}). To use metered API billing instead, configure the openai provider.",
    "not_eligible": "ChatGPT plan usage is not available for this account, workspace or policy (OpenAI names "
                    "ChatGPT Plus and Pro); choose another provider explicitly.",
    "scope_not_authorized": "This sign-in does not authorize ChatGPT plan usage for CRAB; run `crab-risk-scan "
                            "analysis chatgpt sign-in --reconsent`.",
    "unsupported_capability": "ChatGPT plan usage does not support this request; choose another provider.",
    "route_not_supported": "ChatGPT plan usage does not support this route; choose another provider.",
    "admission_refused": "OpenAI refused ChatGPT plan usage for this request; check the account in ChatGPT settings.",
    "model_not_in_plan_catalog": "List the models of your ChatGPT plan with `crab-risk-scan analysis chatgpt status "
                                 "--models` and set one as `model`.",
    "invalid_client": "OpenAI rejected CRAB's registration; sign in again with `crab-risk-scan analysis chatgpt "
                      "sign-in --add-account`.",
}


def _coded(code, headers):
    """The exception for a documented error code (from a JSON error body or a stream event), else None."""
    if code not in CODES:
        return None
    if CODES[code] is None:
        return Retry("rate_limited" if code == "rate_limit_exceeded" else "unavailable", after=retry_after(headers))
    token, fatal = CODES[code]
    return ProviderError(token, fatal=fatal)


def http_failure(status, document, headers):
    """Classify an answer that is not an open stream: structured `error.code` first, then the status. Direct
    admission answers carry only `{"detail": "..."}`, which is diagnostic text and never read. Only refusals that
    come before any generation are retried (429, 503): a request that may have run is not sent again."""
    failure = document.get("error") if isinstance(document, dict) else None
    code = failure.get("code") if isinstance(failure, dict) else None
    if isinstance(code, str) and (coded := _coded(code, headers)) is not None:
        return coded
    if status == 401:
        return ProviderError("session_rejected", fatal=True)
    if status == 403:
        return ProviderError("admission_refused", fatal=True)
    if status == 404:
        return error("model_not_found")
    if status == 413:
        return error("request_too_large")
    if status in (429, 503):
        return Retry("rate_limited" if status == 429 else "unavailable", after=retry_after(headers))
    if status >= 500:
        return error("server_error")
    if status >= 400:
        return error("invalid_request")
    return error("invalid_response")  # 1xx, 3xx (redirects are never followed) and other unexpected codes


def _stream_failure(failure, headers):
    """The failure event of an accepted stream; a refusal is not sent again (see chat_completions.admitted)."""
    code = failure.get("code") if isinstance(failure, dict) else None
    return chat_completions.admitted((_coded(code, headers) if isinstance(code, str) else None)
                                     or error("server_error"))


def _completed(response, items, deltas, refused, secrets):
    """The verdict: the final assistant message, chosen as the openai provider chooses it, so commentary is never
    part of it. The message comes from the completed response, else from the stream's finished output items; its
    text from its content, else from the deltas streamed for it."""
    if not isinstance(response, dict):
        raise error("invalid_response")
    counts = response.get("usage") if isinstance(response.get("usage"), dict) else {}
    counts = usage(counts.get("input_tokens"), counts.get("output_tokens"))
    if response.get("status") == "incomplete":
        return _incomplete(response, counts)
    output = response.get("output")
    output = output if isinstance(output, list) and output else items
    message = _final_message(output)
    content = message.get("content") if message is not None else None
    texts = []
    for part in content if isinstance(content, list) else ():
        if isinstance(part, dict) and part.get("type") == "output_text" and isinstance(part.get("text"), str):
            texts.append(part["text"])
        elif isinstance(part, dict) and part.get("type") == "refusal":
            refused = True
    if refused:
        raise error("blocked")
    if message is not None:
        streamed = deltas.get(message.get("id"), ())
    elif any(isinstance(item, dict) and item.get("type") == "message" for item in output):
        streamed = ()  # messages, but no final one: commentary is never the verdict
    else:
        streamed = deltas[next(reversed(deltas))] if deltas else ()  # no output items: the last item streamed
    text = "".join(texts) or "".join(streamed)
    if not text.strip():
        raise error("invalid_response")
    if chat_completions.carries_credential(text, secrets):
        raise error("credential_echo")
    return ProviderResult(text, usage=counts)


def _incomplete(response, counts):
    details = response.get("incomplete_details") if isinstance(response, dict) else None
    if isinstance(details, dict) and details.get("reason") == "content_filter":
        raise error("blocked")
    return ProviderResult("", incomplete=True, usage=counts)


def read_stream(response, secrets=()):
    """The answer of a Responses event stream; only `response.completed` is a success. A stream that ends without
    a final event fails the finding (`stream_interrupted`). Text deltas are kept per output item."""
    headers = response.headers
    items, deltas, refused = [], {}, False
    for name, data in sse.events(response):
        kind = data.get("type") if isinstance(data.get("type"), str) else name
        if kind == "response.output_text.delta" and isinstance(data.get("delta"), str):
            item = data.get("item_id")
            deltas.setdefault(item if isinstance(item, str) else None, []).append(data["delta"])
        elif kind == "response.output_item.done" and isinstance(data.get("item"), dict):
            items.append(data["item"])
        elif kind in ("response.refusal.delta", "response.refusal.done"):
            refused = True
        elif kind == "response.completed":
            return _completed(data.get("response"), items, deltas, refused, secrets)
        elif kind == "response.incomplete":
            return _incomplete(data.get("response"), None)
        elif kind == "response.failed":
            failed = data.get("response")
            raise _stream_failure(failed.get("error") if isinstance(failed, dict) else None, headers)
        elif kind == "error":
            raise _stream_failure(data.get("error") if isinstance(data.get("error"), dict) else data, headers)
    raise error("stream_interrupted")


class ChatGPTProvider(RemoteProvider):
    name = "chatgpt"
    vendor = "OpenAI"
    billing = "subscription"
    api_key_env = None
    options_allowed = frozenset({"account"})  # no API key, and OpenAI's preview limits take no output cap

    def __init__(self, model, *, policy=None, api_key=None, settings=None):
        super().__init__(model, policy=policy, api_key=api_key, settings=settings)
        self.store = None  # opened by pin()
        self.record_id = self.subject = self.label = None
        self.known = set()

    @classmethod
    def check_options(cls, options):
        if not isinstance(options, dict) or options.keys() - cls.options_allowed:
            raise ProviderConfigError("the chatgpt provider takes only the account option: it uses no API key, and "
                                      "OpenAI's preview limits for plan usage take no max_output_tokens")
        account = options.get("account")
        if account is not None and (not isinstance(account, str) or not account.strip() or len(account) > 400):
            raise ProviderConfigError("account must name a saved account as `crab-risk-scan analysis chatgpt "
                                      "status` shows it")
        return dict(options)

    @classmethod
    def from_config(cls, options, *, model, policy, environ, config_dir, untrusted=()):
        provider = super().from_config(options, model=model, policy=policy, environ=environ, config_dir=config_dir,
                                       untrusted=untrusted)
        provider.pin(untrusted)
        return provider

    def pin(self, untrusted=()):
        """Resolve the account (the `account` option, else the active one) without reading tokens. The preview
        refuses when it is not signed in for plan usage, so nothing is prepared for an account that cannot pay. The
        store must be on this computer (Store refuses a network path) and outside the checkout under analysis."""
        account = self.options.get("account")
        record = inside = False
        try:
            self.store = Store()
            inside = any(self.store.root.resolve().is_relative_to(Path(root).resolve()) for root in untrusted)
            if not inside:
                record = self.store.find(account) if account else self.store.active()
        except (StoreError, OSError, RuntimeError):  # RuntimeError: a link loop in Python 3.11's resolve()
            record = False
        if inside:
            raise ProviderConfigError("the ChatGPT account store is inside the checkout under analysis, which must "
                                      "not supply an account; keep XDG_CONFIG_HOME (LOCALAPPDATA on Windows) outside "
                                      "the checkout")
        if record is False:
            raise ProviderConfigError(ADVICE["credential_store"])
        if record is None or not record.signed_in:
            raise ProviderConfigError(("no saved ChatGPT account matches the account option" if account else
                                       "no ChatGPT account is signed in") + "; " + SIGN_IN)
        if not record.plan_usage:
            raise ProviderConfigError(ADVICE["plan_usage_disabled"])
        self.record_id, self.subject, self.label = record.id, record.subject, record.label

    def settings(self):
        """The account that pays, bound into the consent: a run for another account than the preview's is refused.
        The record id is an opaque hash of CRAB's issued client id, not the e-mail or the subject."""
        return {"account": self.record_id}

    def endpoint(self):
        return oauth.API_URL + "/responses"

    def origins(self):
        return self.origin(), oauth.auth_origin()

    def notes(self):
        return [f"Uses the ChatGPT plan of the signed-in account {self.label}, not metered API billing; CRAB never "
                "switches to an API key or another billing path on its own.",
                f"ChatGPT Plus has a five-hour usage limit shared by every app that uses the plan; manage usage at "
                f"{oauth.USAGE_URL}.",
                "Requests are sent with store: false; auth.openai.com receives only token renewals."]

    def advice(self, token):
        return ADVICE.get(token) or super().advice(token)

    def body(self, request):
        return {"model": self.model, "instructions": request.system,
                "input": [{"role": "user", "content": request.user}],
                "text": {"format": {"type": "json_schema", "name": "crab_analysis",
                                    "schema": answer_schema(nullable_optional=True), "strict": True}},
                "store": False, "stream": True}

    def _token(self, transport, rejected=None):
        """A fresh access token of the pinned account, renewed under the account lock when due."""
        try:
            record = oauth.ensure_fresh(transport, self.store, self.record_id, rejected=rejected)
        except StoreError:
            record = None
        if record is None:  # raised outside the except block, like every provider error
            raise ProviderError("credential_store", fatal=True)
        if record.subject != self.subject:
            raise ProviderError("account_changed", fatal=True)
        if not record.plan_usage:
            raise ProviderError("plan_usage_disabled", fatal=True)
        self.known.update(record.secrets())
        return record.access_token

    def preflight(self, transport):
        """Renew the session if needed and require the model in the account's own catalog before any evidence is
        sent. A rejected token is renewed once; a second rejection keeps the credentials and stops the run."""
        token = self._token(transport)
        status, models, headers, document = oauth.models(transport, token)
        if status == 401:
            token = self._token(transport, rejected=token)
            status, models, headers, document = oauth.models(transport, token)
        if status != 200:
            raise http_failure(status, document, headers)
        if self.model not in {slug for slug, _ in models}:
            raise ProviderError("model_not_in_plan_catalog", fatal=True)

    def _post(self, transport, data, token):
        return transport.request("POST", self.endpoint(), data=data, limit=STREAM_LIMIT, headers={
            "Content-Type": "application/json", "Accept": "text/event-stream", "Authorization": f"Bearer {token}"})

    def exchange(self, transport, request, data):
        token = self._token(transport)
        response = self._post(transport, data, token)
        if response.status == 401:
            with response:
                response.read()
            token = self._token(transport, rejected=token)
            response = self._post(transport, data, token)
        with response:
            if response.status != 200:
                raise http_failure(response.status, parse_object(response.read()), response.headers)
            if not (header(response.headers, "content-type") or "").lower().startswith("text/event-stream"):
                raise error("invalid_response")
            return read_stream(response, tuple(self.known))
