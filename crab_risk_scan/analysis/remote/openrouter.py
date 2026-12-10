"""OpenRouter provider for Report Analysis (#65).

OpenRouter forwards each Chat Completions request to an upstream provider chosen under the `provider` routing
preferences. CRAB sends the operator's preferences (the provider configuration's options) with every request, plus
two defaults shown in the preview: `data_collection: "deny"` (excerpts must not reach providers that may store or
train on them) and `require_parameters: true` (the request depends on `response_format`). It never sends model
fallbacks (`models`). Billing is prepaid credits, charged per token at the serving provider's price. Errors are
classified by OpenRouter's typed `error.metadata.error_type`, then by status; messages are read only to classify,
never copied. Standard library only; no import-time side effects.
"""
import math
import re

from ..providers import ProviderConfigError, ProviderError
from . import chat_completions
from .base import RemoteProvider, Retry, error, retry_after

BASE_URL = "https://openrouter.ai"
_PART = r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}"
_MODEL = re.compile(rf"{_PART}/{_PART}(?::[A-Za-z0-9._-]{{1,32}})?")
_SLUG = re.compile(r"[a-z0-9][a-z0-9._/-]{0,63}")
_PRICES = ("prompt", "completion", "request")
_BUDGET_SOURCES = {"openrouter_guardrail_budget", "openrouter_workspace_budget", "openrouter_key_limit"}
MAX_SLUGS = 32
ROUTING = ("only", "order", "ignore", "allow_fallbacks", "data_collection", "zdr", "max_price", "require_parameters")
SEMANTICS = [  # each line stays under the 400 characters the command line prints per provider note
    "Only `only` restricts which providers may receive the requests (within the account's allowed providers); "
    "`order` only sets which to try first.",
    "With `allow_fallbacks: false` no other public provider is tried, but with a non-empty `order` the private "
    "endpoints your organization can use stay eligible; without `order` only the top-ranked provider serves it.",
    "`max_price` caps the unit prices (USD per million prompt or completion tokens, USD per request) and refuses "
    "the request when no provider fits.",
    "`data_collection: deny` and `require_parameters: true` are CRAB defaults. `zdr: true` restricts routing to "
    "zero-data-retention endpoints, but account settings may still admit Safety Retention endpoints.",
    "Free and bring-your-own-key routes follow the same preferences."]
ADVICE = {
    "authentication": "OpenRouter rejected the key in OPENROUTER_API_KEY (or the variable the api_key_env option "
                      "names).",
    "quota_exhausted": "OpenRouter credits, the key's credit limit or a guardrail, workspace or key budget are "
                       "spent; add credits at https://openrouter.ai/settings/credits or raise the limit, then "
                       "analyse the remaining findings again.",
    "no_endpoint_for_routing": "No provider of this model meets the routing preferences (only, ignore, "
                               "data_collection, zdr, max_price, require_parameters); relax them or choose another "
                               "model.",
    "model_not_found": "OpenRouter does not know this model id; see https://openrouter.ai/models.",
    "request_too_large": "OpenRouter refused a request as too large for the model or for the key's remaining "
                         "budget; review those findings yourself.",
}


def _slugs(name, values):
    if not isinstance(values, list) or len(values) > MAX_SLUGS or len(set(map(str, values))) != len(values) or \
            not all(isinstance(value, str) and _SLUG.fullmatch(value) for value in values):
        raise ProviderConfigError(f"{name} must list distinct lower-case provider slugs, such as anthropic or "
                                  f"google-vertex (at most {MAX_SLUGS})")
    return values


def _flag(name, value):
    if type(value) is not bool:
        raise ProviderConfigError(f"{name} must be true or false")
    return value


def _max_price(value):
    if not isinstance(value, dict) or not value or value.keys() - set(_PRICES) or \
            not all(type(amount) in (int, float) and math.isfinite(amount) and 0 <= amount <= 1e9
                    for amount in value.values()):
        raise ProviderConfigError("max_price maps prompt, completion and request to non-negative USD amounts")
    return {key: value[key] for key in _PRICES if key in value}


def routing(options):
    """The `provider` object sent with every request, in a fixed member order; ProviderConfigError for bad values."""
    preferences = {}
    for name in ("only", "order", "ignore"):
        if name in options and (values := _slugs(name, options[name])):
            preferences[name] = values
    if "allow_fallbacks" in options:
        preferences["allow_fallbacks"] = _flag("allow_fallbacks", options["allow_fallbacks"])
    collection = options.get("data_collection", "deny")
    if collection not in ("allow", "deny"):
        raise ProviderConfigError("data_collection must be allow or deny")
    preferences["data_collection"] = collection
    if _flag("zdr", options.get("zdr", False)):
        preferences["zdr"] = True
    if "max_price" in options:
        preferences["max_price"] = _max_price(options["max_price"])
    preferences["require_parameters"] = _flag("require_parameters", options.get("require_parameters", True))
    return preferences


def _value(item):
    if isinstance(item, bool):
        return "true" if item else "false"
    if isinstance(item, list):
        return "[" + ", ".join(item) + "]"
    if isinstance(item, dict):
        return "{" + ", ".join(f"{key}: {_value(value)}" for key, value in item.items()) + "}"
    return str(item)


def classify(status, document, headers):
    """ProviderError or Retry for a failed answer: `status` is the HTTP status or the in-body error code."""
    failure = document.get("error") if isinstance(document, dict) else None
    failure = failure if isinstance(failure, dict) else {}
    metadata = failure.get("metadata") if isinstance(failure.get("metadata"), dict) else {}
    typed = metadata.get("error_type") if isinstance(metadata.get("error_type"), str) else ""
    source = metadata.get("limit_source") if isinstance(metadata.get("limit_source"), str) else ""
    reason = metadata.get("reason") if isinstance(metadata.get("reason"), str) else ""
    message = failure.get("message") if isinstance(failure.get("message"), str) else ""
    wait = retry_after(headers)

    if 300 <= status < 400:
        return error("invalid_response")  # redirects are never followed
    if typed == "authentication" or status == 401:
        return error("authentication")
    if status == 402 or typed == "payment_required":
        if source == "openrouter_in_flight_budget" or reason == "in_flight_budget_exhausted":
            return Retry("rate_limited", after=wait)
        if reason == "weight_exceeds_budget":
            return error("request_too_large")  # this finding only: a smaller one may still fit
        return error("quota_exhausted")  # insufficient credits or the key's credit limit
    if typed in ("content_policy_violation", "refusal") or "reasons" in metadata or "flagged_input" in metadata:
        return error("blocked")
    if status == 403 or typed == "permission_denied":
        return error("quota_exhausted" if source in _BUDGET_SOURCES else "permission")
    if typed == "rate_limit_exceeded" or status == 429:
        return Retry("rate_limited", after=wait)
    if typed == "provider_overloaded":  # the provider refused before generating
        return Retry("unavailable", after=wait)
    if typed == "timeout" or status in (408, 504):  # the request may have run and been billed: not sent again
        return error("timeout")
    if typed in ("context_length_exceeded", "string_too_long", "payload_too_large") or status == 413:
        return error("request_too_large")
    if typed == "max_tokens_exceeded":
        return error("incomplete")
    if status == 404 or typed == "not_found":
        if "No endpoints found" in message:
            return ProviderError("no_endpoint_for_routing", fatal=True)
        return error("model_not_found")
    if status == 503:
        # OpenRouter's own 503 means no provider meets the routing requirements. A 503 without OpenRouter's error
        # envelope comes from something in front of it and is temporary.
        return ProviderError("no_endpoint_for_routing", fatal=True) if failure else Retry("unavailable", after=wait)
    if typed in ("provider_unavailable", "server", "unmapped") or status >= 500:
        return error("server_error")  # the model may have run before the failure: not sent again
    if status >= 400:
        return error("invalid_request")
    return error("invalid_response")


def _spent(value):
    return type(value) in (int, float) and math.isfinite(value) and value <= 0


class OpenRouterProvider(RemoteProvider):
    name = "openrouter"
    vendor = "OpenRouter"
    billing = "metered"
    api_key_env = "OPENROUTER_API_KEY"
    options_allowed = RemoteProvider.options_allowed | set(ROUTING)

    @classmethod
    def check_options(cls, options):
        checked = super().check_options(options)
        checked["routing"] = routing(checked)
        return checked

    def settings(self):
        """The effective routing preferences, CRAB's defaults included, are consented with the payload."""
        return {**super().settings(), "routing": self.options["routing"]}

    @classmethod
    def check_model(cls, model):
        if len(model) > 200 or not _MODEL.fullmatch(model):
            raise ProviderConfigError("the openrouter model must be an OpenRouter model id such as "
                                      "anthropic/claude-sonnet-4.5")
        return model

    def endpoint(self):
        return BASE_URL + "/api/v1/chat/completions"

    def notes(self):
        preferences = self.options["routing"]
        prices = preferences.get("max_price")
        return [f"OpenRouter forwards each request for model {self.model} to an upstream provider chosen under the "
                "routing preferences below, which CRAB sends with every request.",
                *(f"routing {key}: {_value(item)}" for key, item in preferences.items()),
                *SEMANTICS,
                "Billing: prepaid OpenRouter credits, each request charged at the per-token price of the provider "
                "that serves it" + (f"; unit prices are capped by max_price {_value(prices)}." if prices else "."),
                "Before the first finding CRAB asks OpenRouter whether the key's credit limit or budget is already "
                "spent (no evidence is sent)."]

    def advice(self, token):
        return ADVICE.get(token) or super().advice(token)

    def credentials(self):
        return {"Authorization": f"Bearer {self.api_key}"}

    def body(self, request):
        return chat_completions.body(self.model, request, self.max_output_tokens, provider=self.options["routing"])

    def preflight(self, transport):
        """Stop before any evidence is sent when the key is rejected or its credit limit or budget is spent. A key
        without its own limit (`limit_remaining: null`) says nothing about the account balance."""
        status, document, headers = transport.json("GET", BASE_URL + "/api/v1/key", headers=self.credentials())
        if status != 200:
            raise classify(status, document, headers)
        data = document.get("data") if isinstance(document, dict) else None
        if not isinstance(data, dict):
            raise error("invalid_response")
        budget = data.get("effective_budget")
        if _spent(data.get("limit_remaining")) or (isinstance(budget, dict) and _spent(budget.get("remaining_usd"))):
            raise error("quota_exhausted")

    def answer(self, status, document, headers):
        if status != 200:
            raise classify(status, document, headers)
        failure = chat_completions.error_object(document)
        if failure is not None:  # OpenRouter accepted the request: an overload here is not sent again
            raise chat_completions.admitted(classify(chat_completions.error_status(failure, 500), {"error": failure},
                                                     headers))
        return chat_completions.answer(document, (self.api_key,))
