"""Send a consented Report Analysis plan to its provider and turn each answer into an analysis-v1 result.

Model output is untrusted. It is parsed strictly, its citations are kept only inside the excerpts that
were sent, every string is bounded and value-redacted before it is written, and no part of it (or of
an exception raised while handling it) is ever printed. Nothing here changes the report, exceptions,
suppressions or the policy result.
"""
from datetime import datetime, timezone
import json
import re

from .. import __version__
from . import prompt
from .providers import RESPONSE_LIMIT, ProviderError, ProviderRequest, ProviderResult
from .redact import redact_text

DEFAULT_TIMEOUT = 120.0
VERDICTS = ("true_positive", "false_positive", "inconclusive")
MODEL_REASONS = ("insufficient_context", "model_inconclusive")
ROLES = ("finding", "caller", "source", "sink", "flow", "safeguard", "config")
VULNERABLE = ("yes", "no", "unknown")
LISTS = ("prerequisites", "mitigations", "assumptions")
MAX_CITATIONS = 50
MAX_ITEMS = 20
MAX_REASONING = 4000
MAX_ITEM = 1000
MAX_REMEDIATION = 4000
# One fenced block around the whole answer, as chat models often add; anything else must be bare JSON.
FENCE = re.compile(r"\A```(?:json|JSON)?[ \t]*\r?\n(.*?)\r?\n?```\Z", re.DOTALL)
# C0 and C1 controls and DEL; newline and tab stay so reasoning keeps its paragraphs.
CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")
# C1 controls, plus bidirectional and invisible format characters (compare rawreports._IGNORED). They are
# removed before redaction so that a secret split by a zero-width character is still recognised.
INVISIBLE = re.compile("[\x80-\x9f\xad\u061c\u180e\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]")


class ConsentError(ValueError):
    """--consent is not the payload_sha256 of the recomputed plan. Nothing was sent."""


class RemoteRefused(ValueError):
    """The network policy refuses the configured provider. Nothing was sent."""


def check_policy(provider, policy):
    """Refuse a remote provider the network policy does not allow, before any request.

    Remote providers (#61-#66) still check every request through the policy themselves; this pre-flight
    only makes an offline or narrower policy fail before the first finding is sent.
    """
    if provider.kind != "remote" or policy is None or not policy.active:
        return
    from ..netpolicy import PolicyDenied
    if policy.mode == "offline":
        raise RemoteRefused("the network policy is offline and refuses a remote analysis provider")
    origin = provider.origin()
    if not origin:
        raise RemoteRefused("the network policy refuses a remote analysis provider without an origin")
    try:
        policy.check(origin, "analysis")
    except PolicyDenied:
        raise RemoteRefused("the network policy does not allow analysis transfers to the provider origin") from None


def check_consent(plan, provider, consent):
    """Raise ConsentError unless `consent` is the plan's payload_sha256 and the provider is the planned one."""
    if not isinstance(consent, str) or consent != plan.payload_sha256 or provider.describe() != plan.provider:
        raise ConsentError("consent does not match the payload digest")


def _clean(value, limit):
    """Model text as valid UTF-8 without control or invisible format characters, value-redacted, then bounded."""
    value = INVISIBLE.sub("", CONTROL.sub("", value.encode("utf-8", "replace").decode("utf-8")))
    return redact_text(value)[:limit].strip()


def _no_constants(name):
    raise ValueError("non-finite number")


def _unique(pairs):
    keys = [key for key, _ in pairs]
    if len(keys) != len(set(keys)):
        raise ValueError("duplicate key")
    return dict(pairs)


def _decode(text):
    """The JSON object of a model answer, or None. At most one surrounding code fence is removed."""
    if not isinstance(text, str) or len(text.encode("utf-8", "surrogatepass")) > RESPONSE_LIMIT:
        return None
    body = text.strip()
    fenced = FENCE.match(body)
    if fenced:
        body = fenced.group(1)
    try:
        value = json.loads(body, parse_constant=_no_constants, object_pairs_hook=_unique)
    except (ValueError, RecursionError):
        return None
    return value if isinstance(value, dict) else None


def _position(value):
    return value if type(value) is int and value >= 1 else None


def _citations(rows, excerpts):
    """Citations inside one sent excerpt, each with that excerpt's integrity; others are dropped."""
    kept = []
    for row in rows:
        if len(kept) >= MAX_CITATIONS:
            break
        if not isinstance(row, dict) or row.get("role") not in ROLES or not isinstance(row.get("path"), str):
            continue
        start, end = _position(row.get("start_line")), _position(row.get("end_line"))
        if start is None or end is None or end < start:
            continue
        inside = next((excerpt for excerpt in excerpts if excerpt["path"] == row["path"]
                       and excerpt["start_line"] <= start and end <= excerpt["end_line"]), None)
        if inside is None:
            continue
        citation = {"path": inside["path"], "start_line": start, "end_line": end, "role": row["role"],
                    "integrity": inside["integrity"]}
        if citation not in kept:
            kept.append(citation)
    return kept


def _texts(value):
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        return None
    return [text for text in (_clean(item, MAX_ITEM) for item in value) if text][:MAX_ITEMS]


def _assessment(value):
    """The bounded, redacted assessment of a true positive, or None when it is incomplete."""
    if not isinstance(value, dict) or value.get("vulnerable_in_context") not in VULNERABLE:
        return None
    lists = {key: _texts(value.get(key)) for key in LISTS}
    if any(item is None for item in lists.values()) or not isinstance(value.get("remediation"), str):
        return None
    remediation = _clean(value["remediation"], MAX_REMEDIATION)
    if not remediation:
        return None
    return {"vulnerable_in_context": value["vulnerable_in_context"], **lists, "remediation": remediation}


def parse_response(text, excerpts):
    """The analysis-v1 fields of one model answer: status, verdict and reason, reasoning, citations, assessment.

    `excerpts` are the public excerpts sent with the request. An answer that is not one JSON object of at
    most 64 KiB with a verdict from the enum, a reasoning string and a citations array is failed with
    invalid_response. A true or false positive that does not cite the fingerprint-verified finding span is
    downgraded to inconclusive (unverifiable_citation), and a true positive without a complete assessment
    to inconclusive (invalid_response).
    """
    answer = _decode(text)
    if answer is None or answer.get("verdict") not in VERDICTS or not isinstance(answer.get("reasoning"), str) \
            or not isinstance(answer.get("citations"), list):
        return {"status": "failed", "verdict": None, "reason": "invalid_response"}
    verdict = answer["verdict"]
    result = {"status": "analyzed", "verdict": verdict, "reasoning": _clean(answer["reasoning"], MAX_REASONING)}
    citations = _citations(answer["citations"], excerpts)
    if citations:
        result["citations"] = citations
    if verdict == "inconclusive":
        reason = answer.get("reason")
        result["reason"] = reason if reason in MODEL_REASONS else "model_inconclusive"
        return result
    if not any(row["role"] == "finding" and row["integrity"] == "fingerprint" for row in citations):
        return {**result, "verdict": "inconclusive", "reason": "unverifiable_citation"}
    if verdict == "true_positive":
        assessment = _assessment(answer.get("assessment"))
        if assessment is None:
            return {**result, "verdict": "inconclusive", "reason": "invalid_response"}
        result["assessment"] = assessment
    return result


def _usage(value):
    if not isinstance(value, dict):
        return None
    usage = {key: value[key] for key in ("input_tokens", "output_tokens")
             if type(value.get(key)) is int and value[key] >= 0}
    return usage or None


def _failed(item, reason, usage=None):
    row = {"finding": item["finding"], "status": "failed", "verdict": None, "reason": reason,
           "evidence": item["evidence"]}
    if usage:
        row["usage"] = usage
    return row


def _ask(item, provider, timeout, nonce):
    """One provider call: (analysis-v1 result, fatal token or None). Provider and model text stay local."""
    system = prompt.system(item["request"]["rule_reference"])
    request = ProviderRequest(system=system, user=prompt.envelope(item["request"]["evidence"], nonce),
                              timeout=timeout, max_output_bytes=RESPONSE_LIMIT,
                              finding=item["finding"]["fingerprint"])
    try:
        answer = provider.complete(request)
    except ProviderError as exc:
        return _failed(item, "provider_" + exc.token), exc.token if exc.fatal else None
    except Exception:  # noqa: BLE001 - a provider bug must not print model or source text in a traceback
        return _failed(item, "provider_error"), None
    if not isinstance(answer, ProviderResult):
        return _failed(item, "invalid_response"), None
    usage = _usage(answer.usage)
    if answer.incomplete:
        return _failed(item, "provider_incomplete", usage), None
    try:
        parsed = parse_response(answer.text, item["evidence"]["excerpts"])
    except Exception:  # noqa: BLE001 - never echo the answer
        parsed = {"status": "failed", "verdict": None, "reason": "invalid_response"}
    row = {"finding": item["finding"], **parsed, "evidence": item["evidence"]}
    if usage:
        row["usage"] = usage
    return row, None


def execute(plan, provider, consent, *, timeout=DEFAULT_TIMEOUT, nonce=None, now=None, sent=None):
    """Run a plan.Plan and return the analysis-v1 document.

    Raises ConsentError before any provider call unless `consent` equals plan.payload_sha256. Requests are
    sent one finding at a time, in report order, without follow-up requests. A fatal ProviderError marks
    every finding not yet sent as failed with the same reason and sends nothing more. `nonce` fixes the
    envelope delimiters (tests only); by default each request gets a fresh random nonce. `sent`, when
    given, is a list that receives the fingerprint of each finding actually passed to the provider.
    """
    check_consent(plan, provider, consent)
    results, fatal = [], None
    for item in plan.items:
        if "result" in item:
            results.append(item["result"])
        elif fatal is not None:
            results.append(_failed(item, "provider_" + fatal))
        else:
            if sent is not None:
                sent.append(item["finding"]["fingerprint"])
            row, fatal = _ask(item, provider, timeout, nonce)
            results.append(row)
    created = (now or datetime.now(timezone.utc)).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    return {"analysis_version": 1, "tool": {"name": "crab-risk-scan", "version": __version__},
            "prompt_version": prompt.PROMPT_VERSION, "created_at": created, "subject": plan.subject,
            "provider": plan.provider, "payload_sha256": plan.payload_sha256, "selection": plan.selection,
            "results": results}


def counts(document):
    """Results by outcome: true_positive, false_positive, inconclusive (analyzed), failed and not_submitted."""
    totals = {"true_positive": 0, "false_positive": 0, "inconclusive": 0, "failed": 0, "not_submitted": 0}
    for row in document["results"]:
        totals[row["verdict"] if row["status"] == "analyzed" else row["status"]] += 1
    return totals
