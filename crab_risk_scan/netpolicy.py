"""Outbound network policy: the destinations CRAB itself may contact, and for which purpose.

Without a policy, behaviour is unchanged. The mandatory policy is an operator-owned file at a
fixed system location. `CRAB_NETWORK_POLICY` and `--network-policy` add restrictions: every
loaded policy must allow a transfer, so a policy supplied by a checkout or a caller can only
refuse more, never less. Under a policy CRAB connects directly (no proxies), trusts only the
system certificate store plus the system policy's `ca_file`, and follows redirects only for
credential-free downloads, checking every hop. Standard library only.
"""
import ipaddress
import json
import os
import re
import ssl
import stat
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

VERSION = 1
POLICY_LIMIT = 64 * 1024
ALLOW_LIMIT = 256
PURPOSES = ("upload", "server", "git", "engines", "databases", "analysis")
ENVIRONMENT = "CRAB_NETWORK_POLICY"
MAX_REDIRECTS = 5
SERVER_AUTH = "1.3.6.1.5.5.7.3.1"
KEYS = {"version", "mode", "allow", "engine_network", "ca_file"}
_CONTROL = re.compile(r"[\x00-\x20\x7f\\]")
_LABEL = re.compile(r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?")
_HEX = re.compile(r"0x[0-9a-f]*")
_SYSTEM = object()


class PolicyError(ValueError):
    """A network policy file is unreadable or invalid."""


class PolicyDenied(ValueError):
    """The network policy refuses a destination or an operation."""


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """Never follow redirects: a redirect would resend credentials or data to another location."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def origin(url, *, entry=False):
    """Return (`scheme://host:port`, URL rebuilt on that host) or raise ValueError.

    Hosts are lowercased and IDNA-encoded; a trailing dot, credentials, percent-encoding in the
    host, a numeric host that is not a dotted-quad IPv4 address and an invalid port are refused.
    Plain http is accepted only for numeric loopback addresses. With `entry`, the URL must be a
    bare origin, as in a policy file."""
    if not isinstance(url, str) or not url or _CONTROL.search(url):
        raise ValueError("the URL contains control characters, spaces or backslashes")
    parts = urllib.parse.urlsplit(url)
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https"):
        raise ValueError("only http and https URLs are allowed")
    netloc = parts.netloc
    if not netloc or "@" in netloc or "%" in netloc or netloc.endswith(":"):
        raise ValueError("the URL needs a host without credentials, percent-encoding or an empty port")
    if entry and (parts.path not in ("", "/") or parts.query or parts.fragment or "?" in url or "#" in url):
        raise ValueError("an origin has no path, query or fragment")
    try:
        port = parts.port
    except ValueError:
        raise ValueError("the port is invalid") from None
    if port == 0:
        raise ValueError("the port is invalid")
    host = parts.hostname or ""
    numeric = None
    if netloc.startswith("["):
        try:
            numeric = ipaddress.IPv6Address(host)
        except ValueError:
            raise ValueError("the IPv6 address is invalid") from None
        name = f"[{numeric.compressed}]"
    else:
        if not host or host.endswith(".") or ".." in host:
            raise ValueError("the host name is empty or has an empty label")
        last = host.rsplit(".", 1)[-1]
        if last.isdigit() or _HEX.fullmatch(last):
            try:
                numeric = ipaddress.IPv4Address(host)
            except ValueError:
                raise ValueError("a numeric host must be a dotted-quad IPv4 address") from None
            name = str(numeric)
        else:
            try:
                name = host.encode("idna").decode("ascii").lower()
            except UnicodeError:
                raise ValueError("the host name is invalid") from None
            if len(name) > 253 or not all(_LABEL.fullmatch(label) for label in name.split(".")):
                raise ValueError("the host name is invalid")
    if scheme == "http" and not (numeric is not None and numeric.is_loopback):
        raise ValueError("plain http is allowed only for a numeric loopback address such as 127.0.0.1")
    default = 443 if scheme == "https" else 80
    port = port or default
    rebuilt = urllib.parse.urlunsplit((scheme, name if port == default else f"{name}:{port}", parts.path,
                                       parts.query, ""))
    return f"{scheme}://{name}:{port}", rebuilt


def tls_context(ca_file=None):
    """A hostname-verifying client context from the system trust store and `ca_file`.

    The store comes from the compiled OpenSSL defaults (POSIX) or the Windows CA and ROOT stores,
    never from SSL_CERT_FILE or SSL_CERT_DIR, and no key log is written."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    if hasattr(ssl, "enum_certificates"):
        certificates = []
        for store in ("CA", "ROOT"):
            try:
                entries = ssl.enum_certificates(store)
            except OSError:
                continue
            certificates += [certificate for certificate, encoding, trust in entries
                             if encoding == "x509_asn" and (trust is True or SERVER_AUTH in trust)]
        try:
            if certificates:
                context.load_verify_locations(cadata=b"".join(certificates))
        except ssl.SSLError:
            for certificate in certificates:
                try:
                    context.load_verify_locations(cadata=certificate)
                except ssl.SSLError:
                    continue
    else:
        paths = ssl.get_default_verify_paths()
        cafile = paths.openssl_cafile if paths.openssl_cafile and os.path.isfile(paths.openssl_cafile) else None
        capath = paths.openssl_capath if paths.openssl_capath and os.path.isdir(paths.openssl_capath) else None
        if cafile or capath:
            context.load_verify_locations(cafile, capath)
    if ca_file:
        context.load_verify_locations(cafile=ca_file)
    return context


class NetworkPolicy:
    """The effective policy: the intersection of every loaded policy file."""

    def __init__(self, mode=None, allow=(), engine_network=True, ca_file=None, sources=()):
        self.mode = mode
        self.allow = frozenset(allow)
        self.engine_network = engine_network
        self.ca_file = ca_file
        self.sources = tuple(sources)
        self._context = None

    @property
    def active(self):
        return self.mode is not None

    def check(self, url, purpose):
        """Return the URL to request, rebuilt on its canonical origin, or raise PolicyDenied.
        Without a policy the URL is returned unchanged."""
        if purpose not in PURPOSES:
            raise ValueError(f"unknown network purpose {purpose!r}")
        if not self.active:
            return url
        try:
            canonical, rebuilt = origin(url)
        except ValueError as exc:
            raise PolicyDenied(f"the network policy refuses this {purpose} URL: {exc}") from None
        if self.mode == "offline":
            raise PolicyDenied(f"the network policy is offline and refuses {purpose} transfers to {canonical}")
        if (canonical, purpose) not in self.allow:
            raise PolicyDenied(f"the network policy does not allow {purpose} transfers to {canonical}")
        return rebuilt

    def require_engine_network(self, operation):
        """Refuse an operation whose network traffic comes from an engine, not from CRAB."""
        if self.active and not self.engine_network:
            raise PolicyDenied(f"{operation} is refused by the network policy: engines would contact destinations "
                               "that CRAB cannot check. Set engine_network to allow only where the network "
                               "layer confines engine traffic.")

    def open(self, request, purpose, *, timeout, follow=False):
        """Send one request. Redirects are followed only with `follow`, only for requests without a body
        or an Authorization header, and every hop is checked like the first request."""
        if follow and isinstance(request, urllib.request.Request) and (
                request.data is not None or request.has_header("Authorization")):
            raise ValueError("redirects are never followed for requests with credentials or a body")
        if not self.active:
            return urllib.request.build_opener(*(() if follow else (NoRedirect,))).open(request, timeout=timeout)
        if isinstance(request, urllib.request.Request):
            request.full_url = self.check(request.full_url, purpose)
        else:
            request = self.check(request, purpose)
        return self._opener(purpose, follow).open(request, timeout=timeout)

    def opener(self, purpose):
        """A download function with the `opener(url, timeout=...)` signature used by the engine installer."""
        return lambda url, timeout: self.open(url, purpose, timeout=timeout, follow=True)

    def _opener(self, purpose, follow):
        policy = self

        class Redirects(urllib.request.HTTPRedirectHandler):
            max_redirections = MAX_REDIRECTS

            def redirect_request(self, req, fp, code, msg, headers, newurl):
                if not follow:
                    return None
                try:
                    if req.full_url.startswith("https:") and not newurl.lower().startswith("https:"):
                        raise PolicyDenied("the network policy refuses a redirect from https to http")
                    checked = policy.check(newurl, purpose)
                except PolicyDenied:
                    fp.close()
                    raise
                return super().redirect_request(req, fp, code, msg, headers, checked)

        if self._context is None:
            self._context = tls_context(self.ca_file)
        return urllib.request.build_opener(urllib.request.ProxyHandler({}), Redirects,
                                           urllib.request.HTTPSHandler(context=self._context))


NO_POLICY = NetworkPolicy()


def system_policy_path():
    """The fixed location of the mandatory policy; never taken from the environment."""
    if os.name != "nt":
        return Path("/etc/crab-risk-scan/network-policy.json")
    base = _program_data()
    return None if base is None else Path(base) / "crab-risk-scan" / "network-policy.json"


def _program_data():
    import ctypes
    from ctypes import wintypes

    class GUID(ctypes.Structure):
        _fields_ = [("Data1", wintypes.DWORD), ("Data2", wintypes.WORD), ("Data3", wintypes.WORD),
                    ("Data4", ctypes.c_ubyte * 8)]

    folder = GUID(0x62AB5D82, 0xFDC1, 0x4DC3, (ctypes.c_ubyte * 8)(0xA9, 0xDD, 0x07, 0x0D, 0x1D, 0x49, 0x5D, 0x97))
    shell32, ole32 = ctypes.WinDLL("shell32"), ctypes.WinDLL("ole32")
    shell32.SHGetKnownFolderPath.argtypes = [ctypes.POINTER(GUID), wintypes.DWORD, wintypes.HANDLE,
                                             ctypes.POINTER(ctypes.c_void_p)]
    shell32.SHGetKnownFolderPath.restype = ctypes.c_long
    ole32.CoTaskMemFree.argtypes = [ctypes.c_void_p]
    pointer = ctypes.c_void_p()
    if shell32.SHGetKnownFolderPath(ctypes.byref(folder), 0, None, ctypes.byref(pointer)) != 0:
        return None
    try:
        return ctypes.wstring_at(pointer.value)
    finally:
        ole32.CoTaskMemFree(pointer)


def load(paths=(), *, environ=None, system_path=_SYSTEM):
    """Load the system policy, `CRAB_NETWORK_POLICY` and `paths`. Raises PolicyError."""
    environ = os.environ if environ is None else environ
    loaded = []
    system = system_policy_path() if system_path is _SYSTEM else system_path
    if system is not None:
        source = f"system network policy {system}"
        _local(system, source)
        try:
            os.lstat(system)
        except FileNotFoundError:
            system = None
        except OSError as exc:
            raise PolicyError(f"{source}: cannot read it ({type(exc).__name__})") from None
        if system is not None:
            loaded.append(_read(Path(system), source, system=True))
    if environ.get(ENVIRONMENT):
        loaded.append(_read(Path(environ[ENVIRONMENT]), f"{ENVIRONMENT} {environ[ENVIRONMENT]}", system=False))
    for path in paths or ():
        loaded.append(_read(Path(path), f"--network-policy {path}", system=False))
    if not loaded:
        return NO_POLICY
    mode = "offline" if any(item["mode"] == "offline" for item in loaded) else "restricted"
    restricted = [item for item in loaded if item["mode"] == "restricted"]
    allow = frozenset.intersection(*(item["allow"] for item in restricted)) if mode == "restricted" else ()
    return NetworkPolicy(mode, allow, mode == "restricted" and all(item["engine_network"] for item in restricted),
                         next((item["ca_file"] for item in loaded if item["ca_file"]), None),
                         [item["source"] for item in loaded])


def _local(path, source):
    """Network and device paths are refused before any file system access, which could authenticate."""
    text = os.fspath(path)
    if len(text) >= 2 and text[0] in "\\/" and text[1] in "\\/":
        raise PolicyError(f"{source}: network and device paths are not allowed")


def _protected(path, source):
    """POSIX: the file and its directory must be owned by root or the current user and not writable by others."""
    if os.name != "posix":
        return
    real = os.path.realpath(path)
    for item, label in ((real, "file"), (os.path.dirname(real), "directory")):
        info = os.stat(item)
        if info.st_uid not in (0, os.geteuid()) or info.st_mode & 0o022:
            raise PolicyError(f"{source}: the {label} must be owned by root or the current user and must not be "
                              "writable by group or others")


def _unique(pairs):
    document = {}
    for key, value in pairs:
        if key in document:
            raise ValueError("duplicate key")
        document[key] = value
    return document


def _read(path, source, *, system):
    _local(path, source)
    try:
        if system:
            _protected(path, source)
        handle = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0))
        with os.fdopen(handle, "rb") as stream:
            if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                raise PolicyError(f"{source}: not a regular file")
            data = stream.read(POLICY_LIMIT + 1)
    except FileNotFoundError:
        raise PolicyError(f"{source}: the file does not exist or is a dangling link") from None
    except OSError as exc:
        raise PolicyError(f"{source}: cannot read it ({type(exc).__name__})") from None
    if len(data) > POLICY_LIMIT:
        raise PolicyError(f"{source}: larger than 64 KiB")
    try:
        document = json.loads(data.decode("utf-8"), object_pairs_hook=_unique)
    except ValueError:
        raise PolicyError(f"{source}: not valid JSON or has a duplicate key") from None
    return validate(document, source, system=system)


def validate(document, source="network policy", *, system=False):
    """Check a parsed policy document and return its normalized content. Raises PolicyError."""
    def fail(message):
        raise PolicyError(f"{source}: {message}")

    if not isinstance(document, dict):
        fail("expected a JSON object")
    unknown = sorted(set(document) - KEYS)
    if unknown:
        fail(f"unknown key {unknown[0][:40]!r}")
    if type(document.get("version")) is not int or document["version"] != VERSION:
        fail("version must be 1")
    mode = document.get("mode")
    if mode not in ("offline", "restricted"):
        fail("mode must be offline or restricted")
    if mode == "offline" and set(document) != {"version", "mode"}:
        fail("an offline policy has only version and mode")
    entries = document.get("allow", [])
    if not isinstance(entries, list) or len(entries) > ALLOW_LIMIT:
        fail(f"allow must be a list of at most {ALLOW_LIMIT} entries")
    allow = set()
    for index, entry in enumerate(entries):
        if not isinstance(entry, dict) or set(entry) != {"origin", "purposes"}:
            fail(f"allow[{index}] needs exactly origin and purposes")
        try:
            canonical, _ = origin(entry["origin"], entry=True)
        except ValueError as exc:
            fail(f"allow[{index}].origin: {exc}")
        purposes = entry["purposes"]
        if not isinstance(purposes, list) or not purposes or any(item not in PURPOSES for item in purposes):
            fail(f"allow[{index}].purposes must list one or more of {', '.join(PURPOSES)}")
        allow.update((canonical, purpose) for purpose in purposes)
    engine_network = document.get("engine_network", "deny")
    if engine_network not in ("deny", "allow"):
        fail("engine_network must be deny or allow")
    ca_file = document.get("ca_file")
    if ca_file is not None:
        if not system:
            fail("ca_file is honoured only in the system policy")
        if not isinstance(ca_file, str) or not os.path.isabs(ca_file):
            fail("ca_file must be an absolute path")
        _local(ca_file, f"{source} ca_file")
        try:
            _protected(ca_file, f"{source} ca_file")
            ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).load_verify_locations(cafile=ca_file)
        except (OSError, ssl.SSLError) as exc:
            fail(f"ca_file cannot be loaded ({type(exc).__name__})")
    return {"mode": mode, "allow": frozenset(allow), "engine_network": engine_network == "allow",
            "ca_file": ca_file, "source": source}
