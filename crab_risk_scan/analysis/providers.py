"""The provider interface for Report Analysis and the offline replay provider. No network code.

Remote and local providers (#61-#66) subclass Provider. In-process providers are listed in REGISTRY;
remote ones live in `crab_risk_scan.analysis.remote`, are listed in REMOTE and are imported only when a
configuration names them. Each one validates its own options and resolves its own credentials; the core
never reads API keys. A provider receives the trusted system text and the enveloped evidence, never the
report itself.
"""
from dataclasses import dataclass
import importlib
import os
from pathlib import Path
import re

from ..evidence import INVALID, load_json, network_path, token

CONFIG_LIMIT = 64 * 1024
RESPONSES_LIMIT = 8 * 1024 * 1024
RESPONSE_LIMIT = 64 * 1024
CONFIG_KEYS = {"version", "provider", "model", "options"}
ERROR_TOKEN = re.compile(r"[a-z][a-z0-9_]{0,47}")
FINGERPRINT = re.compile(r"[0-9a-f]{64}")


class ProviderConfigError(ValueError):
    """A provider configuration was refused. Messages are fixed text and never quote the file."""


@dataclass(frozen=True)
class ProviderRequest:
    """One finding's request. `finding` is a local key (the fingerprint) for offline providers; it is
    not part of the prompt, and providers that send data must not transmit it."""
    system: str
    user: str
    timeout: float
    max_output_bytes: int
    finding: str | None = None


@dataclass(frozen=True)
class ProviderResult:
    text: str
    incomplete: bool = False
    usage: dict | None = None


class ProviderError(Exception):
    """A provider call failed. `token` becomes the provider_<token> reason; a fatal error stops the run."""

    def __init__(self, token, fatal=False):
        if not isinstance(token, str) or not ERROR_TOKEN.fullmatch(token):
            token = "error"
        super().__init__(token)
        self.token = token
        self.fatal = bool(fatal)


class Provider:
    """Base class. `kind` is remote, local or replay; `describe()` is what the preview and consent show."""

    name = None
    kind = None
    billing = "unknown"

    def __init__(self, model):
        self.model = model

    @classmethod
    def from_config(cls, options, *, model, policy, environ, config_dir, untrusted=()):
        """Build a provider from its `options` mapping.

        `policy` is the loaded network policy, or None for commands that never connect (preview).
        `environ` is where a provider may look up its own credential variables. `config_dir` resolves
        relative files; `untrusted` lists directories (the checkout) that must not supply configuration.
        """
        raise NotImplementedError

    def origin(self):
        return None

    def describe(self):
        return {"name": self.name, "kind": self.kind, "origin": self.origin(), "model": self.model,
                "billing": self.billing}

    def settings(self):
        """Request settings outside describe() that consent must cover, such as an output token cap or the
        variable that holds the key: the preview shows them and payload_sha256 includes them. JSON values only;
        never a secret."""
        return {}

    def notes(self):
        """Fixed lines that `analysis preview` and `analysis run` print before consent and submission, such as
        billing and data use. They are not part of the payload digest; `describe()` is."""
        return []

    def advice(self, token):
        """One fixed line of guidance for a provider_<token> failure, or None. Never model or source text."""
        return None

    def complete(self, request):
        raise NotImplementedError


def _outside(path, untrusted):
    return not any(path.is_relative_to(Path(root).resolve()) for root in untrusted)


def _response(value):
    if isinstance(value, str):
        return value if len(value.encode("utf-8", "surrogatepass")) <= RESPONSE_LIMIT else None
    if not isinstance(value, dict):
        return None
    if value.keys() == {"incomplete"} and isinstance(value["incomplete"], str):
        return value
    if value.keys() in ({"error"}, {"error", "fatal"}) and isinstance(value["error"], str) \
            and ERROR_TOKEN.fullmatch(value["error"]) and isinstance(value.get("fatal", False), bool):
        return value
    return None


class ReplayProvider(Provider):
    """Recorded responses keyed by finding fingerprint, for tests and demonstrations. Not a model."""

    name = "replay"
    kind = "replay"
    billing = "none"

    def __init__(self, model, responses):
        super().__init__(model)
        self.responses = responses

    @classmethod
    def from_config(cls, options, *, model, policy, environ, config_dir, untrusted=()):
        if not isinstance(options, dict) or options.keys() != {"responses"} or not isinstance(options["responses"], str):
            raise ProviderConfigError("replay options must be {\"responses\": \"/absolute/path.json\"}")
        raw = options["responses"]
        if network_path(raw) or not os.path.isabs(raw):
            raise ProviderConfigError("replay responses must be a local absolute path")
        try:
            path = Path(raw).resolve()
        except (OSError, RuntimeError, ValueError):  # Python < 3.13 raises RuntimeError on a symlink loop
            raise ProviderConfigError("cannot read replay responses") from None
        if not _outside(path, untrusted):
            raise ProviderConfigError("replay responses must be outside the checkout")
        try:
            data = load_json(path, RESPONSES_LIMIT)
        except INVALID:
            raise ProviderConfigError("cannot read replay responses") from None
        if not isinstance(data, dict) or not all(isinstance(key, str) and FINGERPRINT.fullmatch(key) for key in data):
            raise ProviderConfigError("replay responses must map finding fingerprints to responses")
        responses = {key: _response(value) for key, value in data.items()}
        if any(value is None for value in responses.values()):
            raise ProviderConfigError("invalid replay response")
        return cls(model, responses)

    def complete(self, request):
        value = self.responses.get(request.finding)
        if value is None:
            raise ProviderError("no_response")
        if isinstance(value, str):
            return ProviderResult(value)
        if "incomplete" in value:
            return ProviderResult(value["incomplete"], incomplete=True)
        raise ProviderError(value["error"], value.get("fatal", False))


# In-process providers; no entry-point loading.
REGISTRY = {"replay": ReplayProvider}
# Remote providers (#61-#66) by name: (module, class), imported on first use.
REMOTE = {"openai": ("crab_risk_scan.analysis.remote.openai", "OpenAIProvider"),
          "anthropic": ("crab_risk_scan.analysis.remote.anthropic", "AnthropicProvider"),
          "gemini": ("crab_risk_scan.analysis.remote.gemini", "GeminiProvider"),
          "litellm": ("crab_risk_scan.analysis.remote.litellm", "LiteLLMProvider"),
          "openrouter": ("crab_risk_scan.analysis.remote.openrouter", "OpenRouterProvider"),
          "chatgpt": ("crab_risk_scan.analysis.remote.chatgpt", "ChatGPTProvider")}


def provider_class(name):
    """The provider class registered under `name`, or None."""
    if not isinstance(name, str):
        return None
    if name in REGISTRY:
        return REGISTRY[name]
    if name in REMOTE:
        module, attribute = REMOTE[name]
        return getattr(importlib.import_module(module), attribute)
    return None


def load_config(path, source_root, *, policy=None, environ=None):
    """The provider described by a JSON file {version: 1, provider, model, options}.

    The file must be local and outside the checkout under analysis, as image reference policies are.
    """
    if network_path(str(path)):
        raise ProviderConfigError("provider configuration must be a local file")
    try:
        resolved = Path(path).resolve()
        root = Path(source_root).resolve()
    except (OSError, RuntimeError, ValueError):
        raise ProviderConfigError("cannot read provider configuration") from None
    if resolved.is_relative_to(root):
        raise ProviderConfigError("provider configuration must be outside the checkout")
    try:
        doc = load_json(resolved, CONFIG_LIMIT)
    except INVALID:
        raise ProviderConfigError("cannot read provider configuration") from None
    if not isinstance(doc, dict):
        raise ProviderConfigError("invalid provider configuration")
    if doc.keys() - CONFIG_KEYS:
        raise ProviderConfigError("unknown provider configuration key")
    if doc.get("version") != 1 or type(doc.get("version")) is not int:
        raise ProviderConfigError("unsupported provider configuration version")
    provider = provider_class(doc.get("provider"))
    if provider is None:
        raise ProviderConfigError("unknown provider")
    try:
        model = token(doc.get("model"))
    except ValueError:
        raise ProviderConfigError("invalid model identifier") from None
    return provider.from_config(doc.get("options", {}), model=model, policy=policy,
                                environ={} if environ is None else environ, config_dir=resolved.parent,
                                untrusted=(root,))
