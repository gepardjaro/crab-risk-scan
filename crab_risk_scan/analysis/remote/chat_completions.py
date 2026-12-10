"""OpenAI-compatible Chat Completions request and answer mapping, shared by the LiteLLM and OpenRouter providers.

The provider modules own the endpoint, the credential and the error classification; this module builds the request
body and reads a completion document. Standard library only; no import-time side effects.
"""
import json
import re

from ..providers import ProviderResult
from ..run import CONTROL, FENCE, INVISIBLE
from .base import Retry, answer_schema, error, usage

_STATUS = re.compile(r"[1-5][0-9]{2}")


def body(model, request, max_tokens, **extra):
    """The request document for one finding: system and user message plus the core's answer schema.

    `extra` holds provider-specific top-level members (for example OpenRouter's `provider` routing object),
    appended after the standard members so the serialized bytes stay deterministic."""
    document = {
        "model": model,
        "messages": [{"role": "system", "content": request.system}, {"role": "user", "content": request.user}],
        "response_format": {"type": "json_schema", "json_schema": {
            "name": "crab_analysis", "schema": answer_schema(nullable_optional=True), "strict": True}},
        "max_tokens": max_tokens,
        "stream": False,
    }
    document.update(extra)
    return document


def carries_credential(text, secrets):
    """True when the answer `text` contains one of `secrets`: as written, in a string of its JSON (escapes can hide
    a key), or once the core has removed control and invisible characters from such a string (run._clean), which
    could join a key split by one. Such an answer is refused rather than written to the analysis."""
    secrets = [secret for secret in secrets if secret]
    if not secrets or not isinstance(text, str):
        return False
    strings, body = [text], text.strip()
    fenced = FENCE.match(body)
    try:
        pending = [json.loads(fenced.group(1) if fenced else body)]
    except (ValueError, RecursionError):
        pending = []
    while pending:
        item = pending.pop()
        if isinstance(item, str):
            strings.append(item)
        elif isinstance(item, dict):
            pending.extend(item)
            pending.extend(item.values())
        elif isinstance(item, list):
            pending.extend(item)
    return any(secret in value or secret in INVISIBLE.sub("", CONTROL.sub("", value))
               for value in strings for secret in secrets)


def error_object(document):
    """The error a completion document carries instead of an answer, else None.

    Gateways report failures that happen after the HTTP status was sent inside a 200 body: at the top level or on
    the first choice (`finish_reason: "error"`). Partial output next to such an error is discarded."""
    if not isinstance(document, dict):
        return None
    failure = document.get("error")
    if isinstance(failure, dict):
        return failure
    choices = document.get("choices")
    if isinstance(choices, list) and choices and isinstance(choices[0], dict):
        failure = choices[0].get("error")
        if isinstance(failure, dict):
            return failure
        if choices[0].get("finish_reason") == "error":
            return {}
    return None


def error_status(failure, default):
    """The HTTP-like status an in-body error object names in `code` (int or three ASCII digits), else `default`."""
    code = failure.get("code") if isinstance(failure, dict) else None
    if isinstance(code, str) and _STATUS.fullmatch(code):
        code = int(code)
    return code if type(code) is int and 100 <= code <= 599 else default


def admitted(failure):
    """A failure reported after the request was accepted: inside an HTTP 200 answer or an open event stream. The
    model may already have run and been billed, so a refusal that would be sent again before generation fails only
    this finding (`server_error`) instead; other failures are kept."""
    return error("server_error") if isinstance(failure, Retry) else failure


def _content(value):
    if isinstance(value, str):
        return value
    if isinstance(value, list):
        parts = [part.get("text") for part in value if isinstance(part, dict) and part.get("type") in ("text", None)]
        if parts and all(isinstance(part, str) for part in parts):
            return "".join(parts)
    return None


def answer(document, secrets):
    """The ProviderResult of a successful completion. Refusals and filtered output fail the finding (`blocked`), a
    cut-off answer is incomplete, and malformed documents or answers that echo a credential are invalid. The caller
    has already handled `error_object(document)`."""
    if not isinstance(document, dict):
        raise error("invalid_response")
    choices = document.get("choices")
    if not isinstance(choices, list) or not choices or not isinstance(choices[0], dict):
        raise error("invalid_response")
    choice = choices[0]
    message = choice.get("message")
    if not isinstance(message, dict):
        raise error("invalid_response")
    tokens = document.get("usage") if isinstance(document.get("usage"), dict) else {}
    counts = usage(tokens.get("prompt_tokens"), tokens.get("completion_tokens"))
    finish = choice.get("finish_reason")
    refusal = message.get("refusal")
    if (isinstance(refusal, str) and refusal.strip()) or finish == "content_filter":
        raise error("blocked")
    if finish == "length":
        return ProviderResult("", incomplete=True, usage=counts)
    if finish not in (None, "stop"):
        raise error("invalid_response")
    text = _content(message.get("content"))
    if text is None or not text.strip():
        raise error("invalid_response")
    if carries_credential(text, secrets):
        raise error("credential_echo")
    return ProviderResult(text, usage=counts)
