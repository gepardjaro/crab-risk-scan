"""OpenAI Responses API for Report Analysis (#61): metered OpenAI API usage with the operator's API key and model.

One `POST /v1/responses` per finding with strict JSON-schema output and `store: false`. An answer is taken only
from a `completed` response, from its final assistant message: a message marked as commentary, or one that is
not completed, never becomes a verdict.
"""
from ..providers import ProviderResult
from .base import RemoteProvider, Retry, answer_schema, error, retry_after, status_error, usage

BASE_URL = "https://api.openai.com"
QUOTA = frozenset({"insufficient_quota", "billing_hard_limit_reached", "credit_balance_exhausted",
                   "organization_spend_limit_exceeded", "project_spend_limit_exceeded",
                   "api_key_spend_limit_exceeded", "organization_usage_limit_exceeded"})
POLICY = frozenset({"cyber_policy", "bio_policy", "misalignment_policy_violation"})


class OpenAIProvider(RemoteProvider):
    name = "openai"
    vendor = "OpenAI"
    api_key_env = "OPENAI_API_KEY"
    min_output_tokens = 16  # the Responses API refuses a smaller max_output_tokens

    def endpoint(self):
        return f"{BASE_URL}/v1/responses"

    def notes(self):
        return ["Metered OpenAI API usage: billed per input and output token, reasoning tokens included, to the "
                "organization and project of the API key.",
                "CRAB sends store: false. OpenAI does not train on API data by default; abuse-monitoring logs can "
                "keep prompts and responses for up to 30 days."]

    def body(self, request):
        return {"model": self.model, "instructions": request.system, "input": request.user,
                "text": {"format": {"type": "json_schema", "name": "crab_analysis",
                                    "schema": answer_schema(nullable_optional=True), "strict": True}},
                "max_output_tokens": self.max_output_tokens, "store": False}

    def credentials(self):
        return {"Authorization": f"Bearer {self.api_key}"}

    def answer(self, status, document, headers):
        if status != 200:
            raise _failure(status, _code(document), headers)
        if document is None:
            raise error("invalid_response")
        tokens = document.get("usage") if isinstance(document.get("usage"), dict) else {}
        counts = usage(tokens.get("input_tokens"), tokens.get("output_tokens"))
        state = document.get("status")
        if state == "incomplete":
            details = document.get("incomplete_details")
            if isinstance(details, dict) and details.get("reason") == "content_filter":
                raise error("blocked")
            return ProviderResult("", incomplete=True, usage=counts)
        if state == "failed":
            # The response may already have used tokens, so nothing here is retried.
            code = _code(document)
            if code in POLICY:
                raise error("blocked")
            if code == "rate_limit_exceeded":
                raise error("rate_limited")
            if code == "server_error":
                raise error("server_error")
            raise error("invalid_request" if code == "invalid_prompt" else "invalid_response")
        if state != "completed":
            raise error("invalid_response")
        message = _final_message(document.get("output"))
        content = message.get("content") if message else None
        parts = [part for part in content if isinstance(part, dict)] if isinstance(content, list) else []
        if any(part.get("type") == "refusal" for part in parts):
            raise error("blocked")
        text = "".join(part["text"] for part in parts
                       if part.get("type") == "output_text" and isinstance(part.get("text"), str))
        if not text.strip():
            raise error("invalid_response")
        return ProviderResult(text, usage=counts)


def _final_message(output):
    """The last completed assistant message that is not commentary, preferring one marked final_answer."""
    messages = [item for item in output if isinstance(item, dict) and item.get("type") == "message"
                and item.get("role") == "assistant" and item.get("phase") != "commentary"
                and item.get("status", "completed") == "completed"] if isinstance(output, list) else []
    final = [item for item in messages if item.get("phase") == "final_answer"]
    return (final or messages or [None])[-1]


def _code(document):
    """The error code, or else the error type, as a string; never the message."""
    failure = document.get("error") if isinstance(document, dict) else None
    if not isinstance(failure, dict):
        return None
    for key in ("code", "type"):
        if isinstance(failure.get(key), str):
            return failure[key]
    return None


def _failure(status, code, headers):
    if status == 429:
        if code in QUOTA:
            return error("quota_exhausted")
        return Retry("rate_limited", after=retry_after(headers))
    if status == 404 or code == "model_not_found":
        return error("model_not_found")
    if status in (400, 413):
        if status == 413 or code == "context_length_exceeded":
            return error("request_too_large")
        return error("blocked" if code in POLICY else "invalid_request")
    return status_error(status, headers)
