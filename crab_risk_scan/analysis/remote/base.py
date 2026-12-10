"""Shared support for remote Report Analysis providers: HTTPS, retries, errors and the answer schema.

A remote provider turns the core's ProviderRequest into one vendor request and the vendor's answer into a
ProviderResult. It reads its API key from the environment only for `analysis run`; the preview never needs a
key. Every request goes through the network policy's `analysis` purpose to the provider's own origins,
without redirects and, for plain http (allowed only to a numeric loopback address), without proxies.

Only a refusal that the server sends before generating anything is retried: a rate limit (429), an overload
(503, 529) or a request timeout (408). It is sent again at most twice, with the same bytes, after the server's
Retry-After or 2 and 8 seconds; a longer requested wait, or a third refusal, stops the run. Other server
errors, timeouts and dropped connections are never retried, because the metered request may already have run.

Failures are fixed ProviderError tokens (the record's `provider_<token>` reason). Response text, error
messages and the key never reach an exception, its context, a log or the analysis document. Standard library
only.
"""
import copy
import email.utils
import http.client
import json
import re
import socket
import time
import urllib.error
import urllib.request

from ... import __version__, netpolicy
from ..prompt import RESPONSE_CONTRACT
from ..providers import Provider, ProviderConfigError, ProviderError, ProviderResult

# The next request would fail the same way, or the operator has to act first: these tokens stop the run.
FATAL = frozenset({"authentication", "permission", "quota_exhausted", "model_not_found", "network_policy",
                   "rate_limited", "unavailable"})
RETRIES = 2
BACKOFF = (2.0, 8.0)
RETRY_CAP = 60.0
DEFAULT_MAX_OUTPUT_TOKENS = 16384
MAX_OUTPUT_TOKENS = 1_000_000
RESPONSE_LIMIT = 4 * 1024 * 1024  # the vendor's JSON envelope; the core bounds the answer itself to 64 KiB
LINE_LIMIT = 64 * 1024
USER_AGENT = f"crab-risk-scan/{__version__}"
_ENV = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,127}")
_KEY = re.compile(r"[\x21-\x7e]{1,4096}")
_sleep = time.sleep


def error(token):
    """ProviderError(token), fatal for the tokens in FATAL."""
    return ProviderError(token, fatal=token in FATAL)


class Retry(Exception):
    """A refusal the server sent before generating anything. RemoteProvider.complete sends the same bytes again,
    at most twice, after `after` seconds (or 2 and 8 seconds); then, or at once when `after` exceeds 60
    seconds, it raises ProviderError(token, fatal)."""

    def __init__(self, token="rate_limited", *, after=None, fatal=True):
        super().__init__(token)
        self.token = token
        self.after = after
        self.fatal = fatal


def encode(document):
    """Compact JSON bytes for a request body."""
    return json.dumps(document, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _no_constant(name):
    raise ValueError("non-standard JSON constant")


def parse_object(raw):
    """A strict JSON object from bytes, or None."""
    if not raw:
        return None
    try:
        document = json.loads(raw, parse_constant=_no_constant)
    except (ValueError, RecursionError):
        return None
    return document if isinstance(document, dict) else None


def header(headers, *names):
    """The first present header among `names`, stripped and bounded, or None."""
    for name in names:
        value = headers.get(name) if headers is not None else None
        if isinstance(value, str) and value.strip():
            return value.strip()[:256]
    return None


def retry_after(headers, now=None):
    """Seconds from Retry-After (delta seconds or an HTTP date), or None."""
    value = header(headers, "retry-after")
    if value is None:
        return None
    try:
        seconds = float(value)
    except ValueError:
        try:
            moment = email.utils.parsedate_to_datetime(value)
        except (TypeError, ValueError, IndexError):
            return None
        if moment is None or moment.tzinfo is None:
            return None
        seconds = moment.timestamp() - (time.time() if now is None else now)
    if seconds != seconds or seconds in (float("inf"), float("-inf")):
        return None
    return max(0.0, seconds)


def status_error(status, headers=None):
    """The exception for an HTTP status that the provider does not classify more precisely."""
    if status == 429:
        return Retry("rate_limited", after=retry_after(headers))
    if status in (408, 503, 529):
        return Retry("unavailable", after=retry_after(headers))
    if status >= 500:
        return error("server_error")
    if status in (401, 407):
        return error("authentication")
    if status == 403:
        return error("permission")
    if status == 404:
        return error("model_not_found")
    if status == 413:
        return error("request_too_large")
    if 400 <= status < 500:
        return error("invalid_request")
    return error("invalid_response")  # 1xx, 3xx (redirects are never followed) and other unexpected codes


def usage(input_tokens, output_tokens):
    """{input_tokens, output_tokens} with the counts that are non-negative integers, or None."""
    counts = {key: value for key, value in (("input_tokens", input_tokens), ("output_tokens", output_tokens))
              if type(value) is int and value >= 0}
    return counts or None


def _closed(schema, nullable_optional):
    """`schema` in the subset the vendors enforce: objects closed, string enums typed, no length or count limits."""
    if not isinstance(schema, dict):
        return schema
    result = {key: _closed(value, nullable_optional) if key == "items" else value for key, value in schema.items()
              if key not in ("maxLength", "maxItems", "properties", "required")}
    if "enum" in result and all(isinstance(value, str) for value in result["enum"]):
        result["type"] = "string"
    if "properties" in schema:
        required = list(schema.get("required", []))
        properties = {}
        for name, value in schema["properties"].items():
            value = _closed(value, nullable_optional)
            if nullable_optional and name not in required:
                value = {"anyOf": [value, {"type": "null"}],
                         "description": f"Optional in the contract: null when the instructions say to omit {name}."}
            properties[name] = value
        result.update(type="object", properties=properties, additionalProperties=False,
                      required=list(properties) if nullable_optional else required)
    return result


def answer_schema(*, nullable_optional=False):
    """The core's response contract as a JSON schema that structured-output modes accept.

    Every object is closed, string enums carry their type, and length and count limits are dropped because the
    core bounds every value itself. With `nullable_optional` (OpenAI strict mode) every property is required and
    an optional one may be null; the core treats a null `reason` or `assessment` like a missing one."""
    return _closed(copy.deepcopy(RESPONSE_CONTRACT), nullable_optional)


def _failure(exc):
    """The token for an exception raised while sending a request or reading its answer."""
    if isinstance(exc, netpolicy.PolicyDenied):
        return "network_policy"
    if isinstance(exc, urllib.error.URLError):
        return "timeout" if isinstance(exc.reason, (TimeoutError, socket.timeout)) else "connection"
    if isinstance(exc, (TimeoutError, socket.timeout)):
        return "timeout"
    if isinstance(exc, http.client.HTTPException):
        return "invalid_response"
    if isinstance(exc, OSError):
        return "connection"
    return "network_policy"  # ValueError: a URL that urllib refuses


class HTTPResponse:
    """A received response of any status. Reads are bounded by `limit` bytes in total."""

    def __init__(self, raw, status, headers, limit):
        self._raw = raw
        self.status = status
        self.headers = headers
        self._left = limit

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def close(self):
        try:
            self._raw.close()
        except (OSError, http.client.HTTPException):
            pass

    def _guard(self, operation):
        token = None
        try:
            data = operation()
        except (OSError, http.client.HTTPException) as exc:
            token = _failure(exc)
        if token is not None:  # raised outside the handler, so no context keeps what the server sent
            raise error(token)
        if len(data) > self._left:
            self.close()
            raise error("invalid_response")
        self._left -= len(data)
        return data

    def read(self, n=-1):
        want = self._left + 1 if n is None or n < 0 or n > self._left else n
        return self._guard(lambda: self._raw.read(want))

    def read1(self, n=-1):
        """Whatever is available now, up to `n` bytes, for streams whose events end with a bare CR."""
        want = self._left + 1 if n is None or n < 0 or n > self._left else n
        reader = getattr(self._raw, "read1", self._raw.read)
        return self._guard(lambda: reader(want))

    def readline(self, limit=LINE_LIMIT):
        want = min(limit, self._left) + 1
        line = self._guard(lambda: self._raw.readline(want))
        if len(line) > limit and not line.endswith(b"\n"):
            self.close()
            raise error("invalid_response")
        return line


class Transport:
    """HTTPS to a provider's own origins through the network policy's `analysis` purpose.

    A URL must belong to one of `origins` and pass the policy's URL rules even without a policy: https, or plain
    http only to a numeric loopback address. Redirects are never followed. Without a policy, https may use the
    environment's proxies (CONNECT keeps TLS end to end, as for `ci --server`); plain http never does, and under
    a policy CRAB connects directly. Failures before a response arrives raise ProviderError: `network_policy`
    (fatal), `timeout`, `connection` or `invalid_response`."""

    def __init__(self, policy, *, origins, timeout):
        self.policy = policy or netpolicy.NO_POLICY
        self.timeout = timeout
        self.origins = frozenset(netpolicy.origin(value)[0] for value in origins)

    def _target(self, url):
        try:
            canonical, rebuilt = netpolicy.origin(url)
        except ValueError:
            canonical = rebuilt = None
        if canonical not in self.origins:
            raise error("network_policy")
        return rebuilt

    def _open(self, request):
        if self.policy.active:
            return self.policy.open(request, "analysis", timeout=self.timeout)
        handlers = [netpolicy.NoRedirect]
        if request.type == "http":
            handlers.append(urllib.request.ProxyHandler({}))
        return urllib.request.build_opener(*handlers).open(request, timeout=self.timeout)

    def request(self, method, url, *, data=None, headers=None, limit=None):
        """Send one request and return the response, whatever its status. Reads stop after `limit` bytes
        (default RESPONSE_LIMIT)."""
        limit = RESPONSE_LIMIT if limit is None else limit
        target = self._target(url)
        request = urllib.request.Request(target, data=data, method=method,
                                         headers={"User-Agent": USER_AGENT, **(headers or {})})
        token = None
        try:
            raw = self._open(request)
        except urllib.error.HTTPError as exc:
            return HTTPResponse(exc, exc.code, exc.headers, limit)
        except (netpolicy.PolicyDenied, OSError, http.client.HTTPException, ValueError) as exc:
            token = _failure(exc)
        if token is not None:  # raised outside the handler, so no context keeps what the server sent
            raise error(token)
        return HTTPResponse(raw, raw.status, raw.headers, limit)

    def json(self, method, url, *, body=None, headers=None):
        """Exchange JSON: (status, object or None, headers). An error status survives an unreadable body."""
        merged = {"Accept": "application/json", **(headers or {})}
        if body is not None:
            merged.setdefault("Content-Type", "application/json")
        with self.request(method, url, data=body, headers=merged) as response:
            failure = None
            try:
                raw = response.read()
            except ProviderError as exc:
                failure, raw = exc, b""
            if failure is not None and 200 <= response.status < 300:
                raise failure
            return response.status, parse_object(raw), response.headers


class RemoteProvider(Provider):
    """Base of the remote providers.

    A subclass sets `name`, `vendor` and `api_key_env` and implements `endpoint`, `body`, `credentials` and
    `answer`. `answer` returns a ProviderResult, or raises ProviderError for a final outcome or Retry for a
    refusal sent before generation. `origins`, `preflight`, `exchange` and `settings` can be overridden, for
    example for a second origin, a streamed answer or settings that consent must cover."""

    kind = "remote"
    billing = "metered"
    vendor = None
    api_key_env = None  # the default variable of the API key; None: the provider takes no key
    min_output_tokens = 1
    options_allowed = frozenset({"api_key_env", "max_output_tokens"})

    def __init__(self, model, *, policy=None, api_key=None, settings=None):
        super().__init__(model)
        self.policy = policy
        self.api_key = api_key
        self.options = dict(settings or {})
        self.max_output_tokens = self.options.get("max_output_tokens", DEFAULT_MAX_OUTPUT_TOKENS)
        self._prepared = False

    @classmethod
    def check_options(cls, options):
        """The validated options as a dict. Messages are fixed text; option values are never quoted."""
        if not isinstance(options, dict) or options.keys() - cls.options_allowed:
            raise ProviderConfigError(f"unknown {cls.name} option; allowed: {', '.join(sorted(cls.options_allowed))}")
        if "api_key_env" in options:
            if cls.api_key_env is None:
                raise ProviderConfigError(f"the {cls.name} provider takes no API key")
            if not isinstance(options["api_key_env"], str) or not _ENV.fullmatch(options["api_key_env"]):
                raise ProviderConfigError("api_key_env must be an environment variable name")
        if "max_output_tokens" in options:
            value = options["max_output_tokens"]
            if type(value) is not int or not cls.min_output_tokens <= value <= MAX_OUTPUT_TOKENS:
                raise ProviderConfigError(f"max_output_tokens must be an integer from {cls.min_output_tokens} "
                                          f"to {MAX_OUTPUT_TOKENS}")
        return dict(options)

    @classmethod
    def check_model(cls, model):
        return model

    @classmethod
    def read_key(cls, environ, name):
        """The API key from `environ[name]`: printable ASCII without spaces. Messages name the variable, never
        its value."""
        value = environ.get(name, "")
        if not value:
            raise ProviderConfigError(f"set {name} to the {cls.name} API key, or name another variable with "
                                      "the api_key_env option; nothing was sent")
        if not _KEY.fullmatch(value):
            raise ProviderConfigError(f"{name} does not hold a usable API key; nothing was sent")
        return value

    @classmethod
    def from_config(cls, options, *, model, policy, environ, config_dir, untrusted=()):
        """Validate options and model. Only `analysis run` (a policy is given) reads the key; nothing connects."""
        settings = cls.check_options(options)
        model = cls.check_model(model)
        key = None
        if policy is not None and cls.api_key_env is not None:
            key = cls.read_key(environ, settings.get("api_key_env") or cls.api_key_env)
        return cls(model, policy=policy, api_key=key, settings=settings)

    def settings(self):
        """The key variable and the output cap: consent covers them, so changing either needs a new preview."""
        return {"api_key_env": self.options.get("api_key_env") or self.api_key_env,
                "max_output_tokens": self.max_output_tokens}

    def endpoint(self):
        """The URL of one analysis request."""
        raise NotImplementedError

    def origin(self):
        """The endpoint's origin, without the scheme's default port."""
        canonical = netpolicy.origin(self.endpoint())[0]
        scheme, _, location = canonical.partition("://")
        host, _, port = location.rpartition(":")
        return f"{scheme}://{host}" if port == ("443" if scheme == "https" else "80") else canonical

    def origins(self):
        """Every origin the provider contacts; requests elsewhere are refused."""
        return (self.origin(),)

    def headers(self):
        """Request headers without credentials."""
        return {}

    def body(self, request):
        """The vendor request body for one ProviderRequest. Never includes `request.finding`."""
        raise NotImplementedError

    def credentials(self):
        """The headers that carry the API key."""
        raise NotImplementedError

    def answer(self, status, document, headers):
        """A ProviderResult for one vendor response, or raise ProviderError or Retry."""
        raise NotImplementedError

    def preflight(self, transport):
        """Checks before the first request, such as an account or model probe. Default: none."""

    def exchange(self, transport, request, data):
        """Send one request body and interpret the answer."""
        status, document, received = transport.json("POST", self.endpoint(), body=data,
                                                    headers={**self.headers(), **self.credentials()})
        return self.answer(status, document, received)

    def complete(self, request):
        transport = Transport(self.policy, origins=self.origins(), timeout=request.timeout)
        data = encode(self.body(request))
        attempt = 0
        while True:
            refusal = None
            try:
                if not self._prepared:
                    self.preflight(transport)
                    self._prepared = True
                result = self.exchange(transport, request, data)
            except Retry as exc:
                refusal = exc
            if refusal is not None:
                delay = BACKOFF[attempt] if attempt < RETRIES and refusal.after is None else refusal.after
                if attempt < RETRIES and delay <= RETRY_CAP:
                    _sleep(delay)
                    attempt += 1
                    continue
                raise ProviderError(refusal.token, fatal=refusal.fatal)
            if not isinstance(result, ProviderResult):
                raise error("invalid_response")
            return result

    def advice(self, token):
        """Fixed guidance for the tokens of this module; never response, model or source text."""
        vendor = self.vendor or self.name
        return {
            "authentication": f"{vendor} rejected the API key; check the variable the configuration names "
                              "(api_key_env) and that the key is active.",
            "permission": f"{vendor} refused this key, project, account or region for the model; check its access.",
            "quota_exhausted": f"{vendor} refused for billing, credit, spend-limit or quota reasons; check the "
                               "account's usage and limits, then analyse the remaining findings again.",
            "model_not_found": f"{vendor} does not offer this model to this key; check `model` in the "
                               "provider configuration.",
            "rate_limited": f"{vendor} kept rate-limiting the requests; wait or raise the rate limit, then "
                            "analyse the remaining findings again.",
            "unavailable": f"{vendor} was unavailable or overloaded; try again later.",
            "server_error": f"{vendor} reported a server error; such requests are not retried, so analyse those "
                            "findings again later.",
            "network_policy": "The network policy refused the provider's origin for the analysis purpose.",
            "blocked": f"{vendor} refused or filtered the request; review those findings yourself.",
            "incomplete": f"{vendor} returned no complete answer; a higher max_output_tokens in the provider "
                          "configuration can help.",
        }.get(token)
