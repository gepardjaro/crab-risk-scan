"""Google Gemini Developer API for Report Analysis (#63), with the operator's API key and model.

One `POST /v1beta/models/{model}:generateContent` per finding with a JSON-schema response format and
`store: false`. Safety blocks, missing candidates and exhausted quota are failed analyses; the original
finding is unaffected.
"""
import re

from ..providers import ProviderConfigError, ProviderResult
from .base import RemoteProvider, Retry, answer_schema, error, retry_after, status_error, usage

BASE_URL = "https://generativelanguage.googleapis.com"
MODEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
BLOCKED = frozenset({"SAFETY", "RECITATION", "LANGUAGE", "BLOCKLIST", "PROHIBITED_CONTENT", "SPII", "IMAGE_SAFETY",
                     "ESCALATION"})
TRUNCATED = frozenset({"MAX_TOKENS", "CONTINUATION"})
_DELAY = re.compile(r"([0-9]{1,6}(?:\.[0-9]{1,9})?)s")
_SPEND = re.compile(r"spend(?:ing)?[ -](?:cap|limit)")


class GeminiProvider(RemoteProvider):
    name = "gemini"
    vendor = "Gemini"
    api_key_env = "GEMINI_API_KEY"

    @classmethod
    def check_model(cls, model):
        model = model.removeprefix("models/")
        if not MODEL.fullmatch(model):
            raise ProviderConfigError("invalid gemini model identifier")
        return model

    def endpoint(self):
        return f"{BASE_URL}/v1beta/models/{self.model}:generateContent"

    def notes(self):
        return ["Gemini Developer API usage counts against the Google Cloud project of the API key: free-tier "
                "quota, or billed per token, thinking tokens included, on a paid tier.",
                "On the free tier, outside the EEA, Switzerland and the UK, Google may use prompts and responses "
                "to improve its products and humans may review them: do not send confidential code with a "
                "free-tier key. CRAB sends store: false."]

    def body(self, request):
        return {"systemInstruction": {"parts": [{"text": request.system}]},
                "contents": [{"role": "user", "parts": [{"text": request.user}]}],
                "generationConfig": {"responseFormat": {"text": {"mimeType": "APPLICATION_JSON",
                                                                 "schema": answer_schema()}},
                                     "maxOutputTokens": self.max_output_tokens},
                "store": False}

    def credentials(self):
        return {"x-goog-api-key": self.api_key}

    def answer(self, status, document, headers):
        if status != 200:
            raise _failure(status, document, headers)
        if document is None:
            raise error("invalid_response")
        meta = document.get("usageMetadata") if isinstance(document.get("usageMetadata"), dict) else {}
        answered = [meta.get(key) for key in ("candidatesTokenCount", "thoughtsTokenCount")
                    if type(meta.get(key)) is int and meta[key] >= 0]
        counts = usage(meta.get("promptTokenCount"), sum(answered) if answered else None)
        feedback = document.get("promptFeedback")
        if isinstance(feedback, dict) and feedback.get("blockReason"):
            raise error("blocked")
        candidates = document.get("candidates")
        if not isinstance(candidates, list) or not candidates or not isinstance(candidates[0], dict):
            return ProviderResult("", incomplete=True, usage=counts)  # no candidates: nothing was generated
        candidate = candidates[0]
        finish = candidate.get("finishReason")
        if finish in BLOCKED:
            raise error("blocked")
        if finish == "PUP_LIMITED_DISABLED":
            raise error("permission")  # the account is restricted under the usage policy
        if not finish or finish in TRUNCATED:
            return ProviderResult("", incomplete=True, usage=counts)
        if finish != "STOP":
            raise error("invalid_response")
        content = candidate.get("content")
        parts = content.get("parts") if isinstance(content, dict) else None
        text = "".join(part["text"] for part in parts if isinstance(part, dict) and not part.get("thought")
                       and isinstance(part.get("text"), str)) if isinstance(parts, list) else ""
        if not text.strip():
            raise error("invalid_response")
        return ProviderResult(text, usage=counts)


def _details(failure, suffix):
    details = failure.get("details")
    return [item for item in details if isinstance(item, dict) and isinstance(item.get("@type"), str)
            and item["@type"].endswith(suffix)] if isinstance(details, list) else []


def _failure(status, document, headers):
    failure = document.get("error") if isinstance(document, dict) else None
    failure = failure if isinstance(failure, dict) else {}
    if status == 400:
        if any(item.get("reason") == "API_KEY_INVALID" for item in _details(failure, "google.rpc.ErrorInfo")):
            return error("authentication")
        return error("permission" if failure.get("status") == "FAILED_PRECONDITION" else "invalid_request")
    if status == 402:
        return error("quota_exhausted")  # prepaid credits are used up
    if status == 429:
        quotas = [violation.get("quotaId") for item in _details(failure, "google.rpc.QuotaFailure")
                  for violation in (item.get("violations") if isinstance(item.get("violations"), list) else [])
                  if isinstance(violation, dict) and isinstance(violation.get("quotaId"), str)]
        message = failure.get("message")
        spend = isinstance(message, str) and _SPEND.search(message.lower())  # tested, never copied
        if spend or any("perday" in quota.lower() or "permonth" in quota.lower() for quota in quotas):
            return error("quota_exhausted")
        # A per-minute limit stays temporary however often it repeats; only quota evidence ends the run.
        delays = [float(match[1]) for item in _details(failure, "google.rpc.RetryInfo")
                  if isinstance(item.get("retryDelay"), str) and (match := _DELAY.fullmatch(item["retryDelay"]))]
        return Retry("rate_limited", after=delays[0] if delays else retry_after(headers))
    return status_error(status, headers)
