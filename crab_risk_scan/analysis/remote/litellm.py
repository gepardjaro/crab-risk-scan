"""LiteLLM Proxy (AI Gateway) provider for Report Analysis (#64).

Every request goes to the operator's gateway, the `base_url` option of the provider configuration (https, or plain
http only to a numeric loopback address), authenticated with a LiteLLM virtual key and addressed to a model alias
that the gateway maps to its deployments. CRAB holds no upstream URL or upstream key, so the gateway is the only
destination it can reach. Errors are classified as raised by the gateway itself or by the upstream provider behind
it, following LiteLLM's error reference: an upstream failure names a `<Provider>Exception` in `error.message`. The
message is read only to classify; it is never copied. Standard library only; no import-time side effects.
"""
import re
import urllib.parse

from ... import netpolicy
from ..providers import ProviderConfigError, ProviderError
from . import chat_completions
from .base import RemoteProvider, Retry, error, retry_after

_UPSTREAM = re.compile(r"\b(?!Proxy)[A-Z][A-Za-z0-9]*Exception\b")
_BUDGET = "Budget has been exceeded"
ADVICE = {
    "authentication": "The LiteLLM gateway rejected the virtual key in LITELLM_API_KEY (or the variable the "
                      "api_key_env option names).",
    "expired_key": "The LiteLLM virtual key has expired; create a new one with the gateway's /key/generate.",
    "permission": "The LiteLLM gateway refused this virtual key (its key, team or user restrictions).",
    "upstream_authentication": "The gateway's credentials for its upstream provider were rejected; fix the "
                               "deployment in the gateway's configuration.",
    "upstream_permission": "The upstream provider refused the gateway's credentials for this model; fix the "
                           "deployment in the gateway's configuration.",
    "unknown_alias": "The gateway has no such model alias; use a model_name from its configuration as `model`.",
    "alias_not_allowed": "This virtual key may not use the model alias; add the alias to the key's models.",
    "wrong_base_url": "The gateway does not serve this path; check the base_url option and its path prefix.",
    "quota_exhausted": "The virtual key's (or its team's) budget is spent; raise it or wait for the budget period, "
                       "then analyse the remaining findings again.",
}


def _base_url(value):
    """The gateway's base URL without a trailing slash; ProviderConfigError with fixed text otherwise."""
    if not isinstance(value, str) or not value.strip():
        raise ProviderConfigError("the litellm provider needs the base_url option: the gateway's https URL, or "
                                  "http://127.0.0.1:PORT for a gateway on this computer")
    invalid = False
    try:
        parts = urllib.parse.urlsplit(value)
        if parts.query or parts.fragment or "?" in value or "#" in value:
            raise ValueError("query or fragment")
        canonical, rebuilt = netpolicy.origin(value)
        base = rebuilt.rstrip("/")
        if any(netpolicy.origin(base + path)[0] != canonical for path in ("/chat/completions", "/models")):
            raise ValueError("the endpoint leaves the gateway origin")
    except ValueError:
        invalid = True
    if invalid:  # raised outside the except block: the ValueError may quote the URL
        raise ProviderConfigError("base_url must be https, or plain http to a numeric loopback address, without "
                                  "credentials, query or fragment")
    return base


def classify(status, document, headers):
    """ProviderError or Retry for a failed gateway answer: `status` is the HTTP status or the in-body error code."""
    failure = document.get("error") if isinstance(document, dict) else None
    enveloped = isinstance(failure, dict)
    failure = failure if enveloped else {}
    message = failure.get("message") if isinstance(failure.get("message"), str) else ""
    kind = failure.get("type") if isinstance(failure.get("type"), str) else ""
    code = failure.get("code") if isinstance(failure.get("code"), str) else ""
    upstream = _UPSTREAM.search(message) is not None
    wait = retry_after(headers)

    if 300 <= status < 400:
        return ProviderError("wrong_base_url", fatal=True)
    if status == 401:
        if message.startswith("Not allowed to access model due to tags configuration"):
            return ProviderError("alias_not_allowed", fatal=True)
        if upstream:
            return ProviderError("upstream_authentication", fatal=True)
        return ProviderError("expired_key", fatal=True) if kind == "expired_key" else error("authentication")
    if status == 403:
        if upstream:
            return ProviderError("upstream_permission", fatal=True)
        if kind.endswith("_model_access_denied"):
            return ProviderError("alias_not_allowed", fatal=True)
        return error("permission")
    if status == 404:
        return ProviderError("unknown_alias" if enveloped else "wrong_base_url", fatal=True)
    if kind == "budget_exceeded" or message.startswith((_BUDGET, "No deployments available - crossed budget")):
        return error("quota_exhausted")
    if status == 429:  # gateway or upstream rate limit, or every deployment cooling down
        return Retry("rate_limited", after=wait)
    if status == 400:
        if "Invalid model name passed in model=" in message:
            return ProviderError("unknown_alias", fatal=True)
        if message.startswith("There are no healthy deployments for this model"):
            return Retry("unavailable", after=wait)
        if "ContextWindowExceededError" in message or code == "context_length_exceeded":
            return error("request_too_large")
        if "ContentPolicyViolationError" in message or code == "content_policy_violation":
            return error("blocked")
        return error("invalid_request")
    if status == 413:
        return error("request_too_large")
    if status in (503, 529):  # the upstream refused before generating: overloaded or unavailable
        return Retry("unavailable", after=wait)
    if status == 408:  # the upstream timed out after the gateway sent the request: it may be billed, not resent
        return error("timeout")
    if status >= 500:  # a request that may have run upstream is not sent again
        return error("server_error")
    if status >= 400:
        return error("invalid_request")
    return error("invalid_response")


class LiteLLMProvider(RemoteProvider):
    name = "litellm"
    vendor = "The LiteLLM gateway"
    billing = "unknown"  # the gateway's upstream providers bill under its configuration
    api_key_env = "LITELLM_API_KEY"
    options_allowed = RemoteProvider.options_allowed | {"base_url"}

    @classmethod
    def check_options(cls, options):
        checked = super().check_options(options)
        checked["base_url"] = _base_url(checked.get("base_url"))
        return checked

    def settings(self):
        """The base URL, path prefix included, is consented with the payload: describe() names only its origin."""
        return {**super().settings(), "base_url": self.options["base_url"]}

    def endpoint(self):
        return self.options["base_url"] + "/chat/completions"

    def notes(self):
        path = urllib.parse.urlsplit(self.options["base_url"]).path or "/"
        return [f"The LiteLLM gateway forwards each request to the deployments configured for the alias "
                f"{self.model}, including gateway-side routing and fallbacks that CRAB cannot see or restrict.",
                "Billing and data use follow the gateway's upstream providers; the virtual key's budget and limits "
                "apply.",
                f"Requests go to the base path {path} on the gateway: chat/completions for findings, models to check "
                "the virtual key before the first finding is sent."]

    def advice(self, token):
        return ADVICE.get(token) or super().advice(token)

    def credentials(self):
        return {"Authorization": f"Bearer {self.api_key}"}

    def body(self, request):
        return chat_completions.body(self.model, request, self.max_output_tokens)

    def preflight(self, transport):
        """Check the virtual key with the gateway before any evidence leaves: a rejected key stops the run with
        nothing submitted. Whether the alias is listed is not checked: wildcard routes and access groups make the
        list incomplete, so the inference answer decides."""
        status, document, headers = transport.json("GET", self.options["base_url"] + "/models",
                                                   headers=self.credentials())
        if status != 200:
            raise classify(status, document, headers)

    def answer(self, status, document, headers):
        if status != 200:
            raise classify(status, document, headers)
        failure = chat_completions.error_object(document)
        if failure is not None:  # the gateway accepted the request: an overload here is not sent again
            raise chat_completions.admitted(classify(chat_completions.error_status(failure, 500),
                                                     document if "error" in document else {"error": failure}, headers))
        return chat_completions.answer(document, (self.api_key,))
