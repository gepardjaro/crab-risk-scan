"""Validation shared by the saved-report adapters, fingerprints and package identities."""
import hashlib
import hmac
import json
import math
import os
import re
import stat
from pathlib import Path, PurePosixPath, PureWindowsPath
from urllib.parse import quote, unquote, unquote_to_bytes, urlsplit

LEVELS = ("critical", "high", "medium", "low", "info", "unknown")
INVALID = (KeyError, TypeError, AttributeError, ValueError, OSError, RecursionError, IndexError)
CATEGORIES = {"Claws": "sast", "Sniffer": "secrets", "Burrow": "iac", "Shell": "sca", "Exoskeleton": "container"}
SOURCE_LIMIT = 16 * 1024 * 1024
# Fixed detail tokens for CRAB's own ValueError messages; the message is only looked up, never copied.
VALUE_ERRORS = {
    "invalid span": "invalid_span", "invalid columns": "invalid_columns", "invalid offset": "invalid_offset",
    "unsupported trace step": "unsupported_trace_step", "invalid trace endpoints": "invalid_trace_endpoints",
    "missing trace sink": "missing_trace_sink", "invalid Checkov summary": "invalid_checkov_summary",
    "unexpected unattributed checks": "unexpected_unattributed_checks",
    "invalid Checkov framework": "invalid_checkov_framework",
    "invalid Dockerfile resource": "invalid_dockerfile_resource",
    "invalid resource address": "invalid_resource_address", "unsupported Trivy document": "unsupported_trivy_document",
    "unexpected archive image ID": "unexpected_archive_image_id",
    "missing or ambiguous manifest digest": "ambiguous_manifest_digest",
    "expected vulnerability-only report": "expected_vulnerability_report",
    "invalid package URL": "invalid_package_url", "expected OSV lockfile": "expected_osv_lockfile",
    "invalid tool component": "invalid_tool_component", "invalid rule index": "invalid_rule_index",
    "invalid artifact index": "invalid_artifact_index", "unsupported SARIF version": "unsupported_sarif_version",
    "SARIF result limit": "sarif_result_limit", "invalid image inventory": "invalid_image_inventory",
    "expected regular file": "not_regular_file", "file size limit": "size_limit",
    "expected JSON array": "expected_array", "expected JSON object": "expected_object",
    "invalid identifier": "invalid_identifier", "invalid text": "invalid_text", "invalid path": "invalid_path",
    "network path": "network_path", "parent traversal": "parent_traversal",
    "path outside the target": "path_outside_target", "invalid trace path": "invalid_trace_path",
    "incomplete data flow": "incomplete_data_flow", "invalid data flow location": "invalid_data_flow_location",
    "invalid position": "invalid_position", "invalid number": "invalid_number",
    "unsupported manifest": "unsupported_manifest", "invalid producer metadata": "invalid_producer_metadata",
    "report outside manifest folder": "outside_manifest_folder", "report file required": "missing_report_file",
    "invalid repository URL": "invalid_repository_url", "snapshot mismatch": "snapshot_mismatch",
    "version mismatch": "version_mismatch", "unexpected Checkov framework": "unexpected_checkov_framework"}
VALUE_ERRORS.update({f"non-standard JSON constant {name}": "non_standard_json_constant"
                     for name in ("NaN", "Infinity", "-Infinity")})
ERROR_CLASSES = {json.JSONDecodeError: "json_syntax", UnicodeDecodeError: "json_encoding",
                 RecursionError: "nesting_limit", KeyError: "missing_field", TypeError: "unexpected_type",
                 AttributeError: "unexpected_type", IndexError: "unexpected_type", FileNotFoundError: "not_found",
                 PermissionError: "permission_denied", OSError: "unreadable"}


def error_detail(exc):
    """A fixed token naming why `exc` rejected an input, or None; never text taken from the exception."""
    if type(exc) is ValueError:
        message = exc.args[0] if len(exc.args) == 1 else None
        return VALUE_ERRORS.get(message) if type(message) is str else None
    return next((ERROR_CLASSES[cls] for cls in type(exc).__mro__ if cls in ERROR_CLASSES), None)


def error_reason(base, exc):
    detail = error_detail(exc)
    return f"{base}.{detail}" if detail else base


def reject_constant(name):
    raise ValueError(f"non-standard JSON constant {name}")


def load_json(path, limit=16 * 1024 * 1024):
    """Parse a bounded regular JSON file. NaN and Infinity are rejected, as strict JSON requires."""
    path = Path(path)
    if not stat.S_ISREG(path.lstat().st_mode):
        raise ValueError("expected regular file")
    with path.open("rb") as stream:
        raw = stream.read(limit + 1)
    if len(raw) > limit:
        raise ValueError("file size limit")
    return json.loads(raw, parse_constant=reject_constant)


def array(value):
    if not isinstance(value, list):
        raise ValueError("expected JSON array")
    return value


def mapping(value):
    if not isinstance(value, dict):
        raise ValueError("expected JSON object")
    return value


def token(value):
    if not isinstance(value, str) or not re.fullmatch(r"[\w@.+:/~^!-]{1,256}", value, re.ASCII):
        raise ValueError("invalid identifier")
    return value


def text(value, limit=256):
    """A bounded single-line string without control characters."""
    if (not isinstance(value, str) or not value.strip() or len(value) > limit
            or any(ord(c) < 32 or 0x7f <= ord(c) < 0xa0 for c in value)):
        raise ValueError("invalid text")
    return value


def network_path(value):
    """True for UNC and device paths: \\\\server\\share, //server/share, \\\\?\\ and \\\\.\\ prefixes.

    They never name files in a local checkout, and touching one makes Windows open an SMB
    connection that can disclose the account's NTLM credentials to the named host.
    """
    return value.replace("\\", "/").startswith("//") or PureWindowsPath(value).drive.startswith("\\\\")


def root_forms(root):
    """The scanned directory as given and fully resolved.

    Producers report either form: macOS reaches /var through /private/var, and Windows
    temporary folders can appear with 8.3 short names.
    """
    forms = []
    for form in (Path(os.path.abspath(root)), Path(root).resolve()):
        if form not in forms:
            forms.append(form)
    return forms


def relative_path(value, root=None):
    """Validate a repository-relative path. Absolute paths must lie inside `root`.

    The check is lexical: a report-supplied path is never resolved or opened here.
    """
    if not isinstance(value, str) or not value or any(ord(c) < 32 for c in value):
        raise ValueError("invalid path")
    if network_path(value):
        raise ValueError("network path")
    if ".." in PurePosixPath(value.replace("\\", "/")).parts:
        raise ValueError("parent traversal")
    if root is not None and Path(value).is_absolute():
        for form in root_forms(root):
            try:
                value = Path(value).relative_to(form).as_posix()
                break
            except ValueError:
                continue
        else:
            raise ValueError("path outside the target")
    path = PurePosixPath(value.replace("\\", "/"))
    if not path.parts or path.is_absolute() or PureWindowsPath(value).drive or ":" in str(path):
        raise ValueError("invalid path")
    return path.as_posix()


def flow_path(value, root=None):
    """Normalize native paths; saved evidence (no root) must already be canonical."""
    path = relative_path(value, root)
    if len(path) > 4096 or (root is None and path != value) or re.search(r"[\ud800-\udfff]", path):
        raise ValueError("invalid trace path")
    return path


def validate_saved_flow(flow):
    if len(array(flow)) < 2:
        raise ValueError("incomplete data flow")
    for step in flow:
        if mapping(step).keys() != {"path", "line"}:
            raise ValueError("invalid data flow location")
        flow_path(step["path"])
        positive_integer(step["line"])


def positive_integer(value):
    if type(value) is not int or value < 1:
        raise ValueError("invalid position")
    return value


def number(value, low, high):
    """A finite JSON number (or numeric string) inside [low, high]."""
    if isinstance(value, str) and re.fullmatch(r"\d{1,3}(\.\d{1,12})?", value.strip()):
        value = float(value)
    if type(value) not in (int, float) or not math.isfinite(value) or not low <= value <= high:
        raise ValueError("invalid number")
    return value


def http_uri(value):
    """Return value when it is a usable http(s) URL, else None.

    At most 2040 characters may follow `scheme://`, as the report schema's httpUri allows."""
    if (not isinstance(value, str) or len(value) > 2048
            or any(c.isspace() or ord(c) < 32 or ord(c) == 0x7f for c in value)):
        return None
    try:
        parts = urlsplit(value)
    except ValueError:
        return None
    if (parts.scheme not in ("http", "https") or not parts.netloc or not value.startswith(parts.scheme + "://")
            or len(value) - len(parts.scheme) - 3 > 2040):
        return None
    return value


def cwe_id(value):
    """Normalize 79, "79", "CWE-79" or "CWE-79: description" to "CWE-79"."""
    if type(value) is int:
        value = str(value)
    if not isinstance(value, str):
        return None
    match = re.match(r"\s*(?:external/cwe/)?(?:cwe[-_ ]?)?0*([1-9][0-9]{0,5})(?![0-9])\s*(?::|$)", value, re.I)
    return "CWE-" + match[1] if match else None


def cwe_list(values):
    found = []
    for value in values:
        cwe = cwe_id(value)
        if cwe and cwe not in found:
            found.append(cwe)
    return found


def fingerprint(parts):
    encoded = json.dumps(parts, separators=(",", ":"), ensure_ascii=True).encode()
    return hashlib.sha256(encoded).hexdigest()


def package_url(ecosystem, name, version):
    kind = {"npm": "npm", "pip": "pypi", "pypi": "pypi", "poetry": "pypi",
            "cargo": "cargo", "crates.io": "cargo", "yarn": "npm", "pnpm": "npm"}.get(ecosystem.lower())
    if kind is None:
        return None
    if kind == "pypi":
        name = re.sub(r"[-_.]+", "-", name).lower()
    return "pkg:" + kind + "/" + quote(name, safe="/.-_") + "@" + quote(version, safe=".-_")


# Package URL types whose names compare case-insensitively (purl-spec type definitions).
CASELESS_PURL_TYPES = {"bitbucket", "composer", "github", "golang", "hex", "npm", "nuget", "pypi"}


# Lone surrogates: JSON escapes and undecodable file names can produce them, but UTF-8 cannot encode them.
_SURROGATES = re.compile("[\ud800-\udfff]")


def purl_key(purl, version=None):
    """Canonical join key: lowercase type, normalized name, no qualifiers or subpath.

    The key is used only for grouping and inventory joins; reports keep the original purl.
    """
    if not isinstance(purl, str) or not purl.startswith("pkg:"):
        return None
    body = purl[4:].split("#", 1)[0].split("?", 1)[0].lstrip("/")
    if "/" not in body:
        return None
    kind, rest = body.split("/", 1)
    kind = kind.lower()
    found = None
    if "@" in rest.rsplit("/", 1)[-1]:
        rest, found = rest.rsplit("@", 1)
        found = unquote(found)
    segments = [unquote(s) for s in rest.strip("/").split("/") if s]
    if not segments or not kind:
        return None
    if kind in CASELESS_PURL_TYPES:
        segments = [s.lower() for s in segments]
    if kind == "pypi":
        segments[-1] = re.sub(r"[-_.]+", "-", segments[-1])
    found = found or version
    return "pkg:" + kind + "/" + "/".join(segments) + ("@" + found if found else "")


def purl_identity(purl, version):
    """(purl_key, sorted qualifier pairs, subpath) of a package URL, or None when it cannot be parsed.

    Unlike purl_key, qualifiers and the subpath are kept: two distributions with the same base PURL need not
    be the same package. A lone surrogate cannot be percent-decoded, so such a package URL is not parsed."""
    if not purl or _SURROGATES.search(purl):
        return None
    base, _, suffix = purl.partition("#")
    base, _, qualifiers = base.partition("?")
    normalized = purl_key(base, version)
    if not normalized or (version and not normalized.endswith("@" + version)):
        return None
    pairs = []
    seen = set()
    if qualifiers:
        for field in qualifiers.split("&"):
            name, sep, value = field.partition("=")
            name = name.lower()
            if not name or not sep or not value or name in seen:
                return None
            seen.add(name)
            pairs.append((name, unquote_to_bytes(value)))
    return normalized, tuple(sorted(pairs)), tuple(map(unquote_to_bytes, suffix.split("/")))


class SourceLines:
    """Read flagged lines of the target to build line-independent content hashes.

    Files are read once, bounded in size, and only when they resolve inside the target.
    Only hashes leave this class; source text is never returned to callers.
    """

    def __init__(self, root):
        self.root = Path(root).resolve() if root is not None else None
        self.cache = {}

    def lines(self, path):
        if path not in self.cache:
            self.cache[path] = self.read(path)
        return self.cache[path]

    def read(self, path):
        if self.root is None or path is None:
            return None
        try:
            file = self.root / path
            if not file.resolve().is_relative_to(self.root) or not stat.S_ISREG(file.lstat().st_mode):
                return None
            with file.open("rb") as stream:
                raw = stream.read(SOURCE_LIMIT + 1)
        except (OSError, ValueError):
            return None
        if len(raw) > SOURCE_LIMIT:
            return None
        return re.split(r"\r?\n", raw.decode("utf-8", "surrogateescape").removeprefix("\ufeff"))

    def content_hash(self, path, start, end):
        lines = self.lines(path)
        if lines is None or start is None or end is None or end < start or end > len(lines):
            return None
        selected = "\n".join(" ".join(line.split()) for line in lines[start - 1:end])
        return hashlib.sha256(selected.encode("utf-8", "surrogateescape")).hexdigest()


# Hard-coded password rules and literal Dockerfile ARG/ENV credentials: their flagged lines hold a credential,
# like secret detector matches, although they stay in their own category.
CREDENTIAL_RULES = frozenset({("bandit", "B105"), ("bandit", "B106"), ("bandit", "B107"), ("crab", "CRAB-BUILD-002")})
def credential(hit):
    return hit.get("category") == "secrets" or (hit["producer"], hit["rule"]) in CREDENTIAL_RULES


def exception_eligible(hit):
    return not credential(hit) or hit.get("credential_identity") == "hmac-sha256-v1"


def credential_key():
    """Return (status, key) for CRAB_CREDENTIAL_KEY: status is "present", "missing" or "invalid".

    A value that is not exactly 64 hexadecimal characters is ignored, never partially used.
    """
    configured = os.environ.get("CRAB_CREDENTIAL_KEY", "")
    if not configured:
        return "missing", None
    if re.fullmatch(r"[0-9a-fA-F]{64}", configured):
        return "present", bytes.fromhex(configured)
    return "invalid", None


def credential_key_id():
    """Domain-separated public comparison marker, independent of source material."""
    _, key = credential_key()
    return hmac.digest(key, b"crab-risk-scan/credential-key-id/v1", "sha256").hex() if key else None


def credential_identity_summary(findings):
    """Report-level note on credential findings that carry no credential identity.

    Returns None when every credential finding has an identity and the key, if set, is valid.
    The note names only the key status and a count, never key material or source text.
    """
    status, _ = credential_key()
    unidentified = sum(1 for hit in findings if not exception_eligible(hit))
    if not unidentified and status != "invalid":
        return None
    return {"key": status, "unidentified": unidentified}


def assign_fingerprints(findings, root, sources=None):
    """Fingerprint source findings of one input batch.

    Source: [producer, rule, path, content_hash, occurrence, identity].
    Credential exceptions require a project key and readable source lines. Public tracking
    fingerprints without that evidence never authorize a suppression.
    Findings that already carry a fingerprint (dependency, container) keep it.
    """
    sources = sources or SourceLines(root)
    _, key = credential_key()
    pending = [(i, f) for i, f in enumerate(findings) if "fingerprint" not in f]

    def position(item):
        i, f = item
        return (f.get("line") or 0, f.get("column") or 0, f.get("byte_offset") or 0,
                f.get("end_line") or 0, f.get("end_column") or 0, f.get("end_byte_offset") or 0, i)

    counts = {}
    for _, hit in sorted(pending, key=position):
        identity = hit.pop("_identity", None)
        start, end = hit.get("line"), hit.get("end_line") or hit.get("line")
        if credential(hit):
            lines = sources.lines(hit["path"]) if key else None
            tag = None
            if lines is not None and start and end and 1 <= start <= end <= len(lines):
                material = "\n".join(lines[start - 1:end]).encode("utf-8", "surrogateescape")
                tag = hmac.digest(key, material, "sha256").hex()
                hit["credential_identity"] = "hmac-sha256-v1"
            anchor = (hit["producer"], hit["rule"], hit["path"], tag)
        else:
            digest = sources.content_hash(hit["path"], start, end)
            anchor = (hit["producer"], hit["rule"], hit["path"], digest, json.dumps(identity))
        occurrence = counts.get(anchor, 0)
        counts[anchor] = occurrence + 1
        parts = [*anchor, occurrence] if credential(hit) else [*anchor[:4], occurrence, identity]
        hit["fingerprint"] = fingerprint(parts)
    return findings
