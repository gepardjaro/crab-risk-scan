"""Anthropic Messages API for Report Analysis (#62): metered Claude API usage with the operator's API key.

One `POST /v1/messages` per finding with `output_config.format` JSON-schema output, which needs no beta header.
The answer is the joined `text` content blocks of an `end_turn` message; thinking blocks are skipped. Tool use,
truncation and refusals are failed analyses. Rate limits (429) and overloads (529) are retried unless the
server sends `x-should-retry: false`; other server errors and processing timeouts are not, because the request
may already have been processed.
"""
from ..providers import ProviderResult
from .base import RemoteProvider, Retry, answer_schema, error, header, retry_after, status_error, usage

BASE_URL = "https://api.anthropic.com"
VERSION = "2026-10-21"
SPEND = frozenset({"enforced_spend_limit_reached", "contract_spend_limit_reached"})
TRUNCATED = frozenset({"max_tokens", "model_context_window_exceeded", "pause_turn"})


class AnthropicProvider(RemoteProvider):
    name = "anthropic"
    vendor = "Anthropic"
    api_key_env = "ANTHROPIC_API_KEY"

    def endpoint(self):
        return f"{BASE_URL}/v1/messages"

    def notes(self):
        return ["Metered Claude API usage: billed per input and output token, thinking tokens included, to the "
                "Claude Console organization and workspace of the API key.",
                "Anthropic deletes API inputs and outputs within 30 days, except under a zero-data-retention "
                "agreement, for policy enforcement or by law, and does not train on them without permission."]

    def headers(self):
        return {"anthropic-version": VERSION}

    def body(self, request):
        # No temperature, top_p or top_k: API version 2026-10-21 refuses them. No assistant prefill.
        return {"model": self.model, "max_tokens": self.max_output_tokens, "system": request.system,
                "messages": [{"role": "user", "content": request.user}],
                "output_config": {"format": {"type": "json_schema", "schema": answer_schema()}}}

    def credentials(self):
        return {"x-api-key": self.api_key}

    def answer(self, status, document, headers):
        if status != 200:
            failure = _failure(status, document, headers)
            if isinstance(failure, Retry) and (header(headers, "x-should-retry") or "").lower() == "false":
                raise error(failure.token)
            raise failure
        if document is None:
            raise error("invalid_response")
        tokens = document.get("usage") if isinstance(document.get("usage"), dict) else {}
        counts = usage(tokens.get("input_tokens"), tokens.get("output_tokens"))
        stop = document.get("stop_reason")
        if stop == "refusal":
            raise error("blocked")
        if stop in TRUNCATED:
            return ProviderResult("", incomplete=True, usage=counts)
        content = document.get("content")
        blocks = [block for block in content if isinstance(block, dict)] if isinstance(content, list) else []
        if stop != "end_turn" or any(block.get("type") == "tool_use" for block in blocks):
            raise error("invalid_response")
        text = "".join(block["text"] for block in blocks
                       if block.get("type") == "text" and isinstance(block.get("text"), str))
        if not text.strip():
            raise error("invalid_response")
        return ProviderResult(text, usage=counts)


def _failure(status, document, headers):
    failure = document.get("error") if isinstance(document, dict) else None
    failure = failure if isinstance(failure, dict) else {}
    kind = failure.get("type")
    details = failure.get("details")
    code = details.get("error_code") if isinstance(details, dict) else None
    message = failure.get("message")
    text = message.lower() if isinstance(message, str) else ""  # only tested for documented phrases, never copied
    if status == 402 or kind == "billing_error":
        return error("quota_exhausted")
    if status == 429:
        return error("quota_exhausted") if code in SPEND else Retry("rate_limited", after=retry_after(headers))
    if status == 400:
        # "You have reached your specified API usage limits" and "... specified workspace API usage limits".
        if "credit balance is too low" in text or "api usage limits" in text:
            return error("quota_exhausted")
        return error("request_too_large" if "prompt is too long" in text else "invalid_request")
    if status == 529 or kind == "overloaded_error":
        return Retry("unavailable", after=retry_after(headers))
    return status_error(status, headers)
