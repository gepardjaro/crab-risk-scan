"""Sign in with ChatGPT for open-source apps: registration and sign-in, renewal, sign-out and the model catalog.

Implements OpenAI's documented flow for ChatGPT plan usage in open-source, locally run apps
(https://developers.openai.com/siwc/token-sharing-open-source): Authorization Code with PKCE (S256) in the system
browser, dynamic client registration on first sign-in (`client_id=dynamic_agent_client`, `agent_name_hint=CRAB`,
this host's `ext_agent_host_id`), an HTTP loopback callback on 127.0.0.1, ID-token verification, and plan usage
only when the token response grants `chatgpt.tokens.use.direct`. Every connection goes through the analysis
Transport (network policy purpose `analysis`, pinned origins, no redirects).

The system browser receives its address as a command-line argument, which Linux shows to every local user. So the
browser gets only a local start address that the loopback listener answers with a redirect to the authorization
request, and on Linux the listener refuses connections from other users' programs. State, nonce, PKCE challenge and
account hints therefore never appear in a process listing, and CRAB never prints them. Standard library only.
"""
import base64
import hashlib
import hmac
import html
import http.server
import math
import os
import re
import secrets
import socket
import socketserver
import sys
import threading
import time
import urllib.parse
import webbrowser
from dataclasses import replace
from datetime import datetime

from ... import netpolicy
from ..providers import ProviderError
from ..remote.base import Retry, error, parse_object, retry_after
from . import idtoken
from .store import PLAN_SCOPE, Record, record_id

ISSUER = "https://auth.openai.com"
AUTHORIZE_URL = ISSUER + "/api/accounts/authorize"
TOKEN_URL = ISSUER + "/api/accounts/oauth/token"
JWKS_URL = ISSUER + "/.well-known/jwks.json"
DISCOVERY_URL = ISSUER + "/.well-known/openid-configuration"
API_URL = "https://api.openai.com/v1"
RESOURCE = "https://api.openai.com/v1"
SCOPES = "openid profile email offline_access resource.invoke chatgpt.tokens.use.direct"
REQUESTED_SCOPES = frozenset(SCOPES.split())
DYNAMIC_CLIENT = "dynamic_agent_client"
AGENT_NAME = "CRAB"
CALLBACK_PATH = "/auth/callback"
START_PATH = "/auth/start"
MAX_CONNECTIONS = 16
DEFAULT_PORT = 1455
USAGE_URL = "https://chatgpt.com/settings/usage"
REFRESH_MARGIN = 300
ACCESS_LIFETIME = 3600  # OpenAI's documented access-token lifetime, used when a refresh answer omits expires_in
UNCONFIRMED = (" OpenAI did not confirm revoking the session this sign-in received; disconnect CRAB in ChatGPT "
               "Settings.")
TERMINAL_REFRESH = frozenset({"invalid_grant", "invalid_refresh_token", "token_expired", "refresh_token_expired",
                              "refresh_token_invalidated", "refresh_token_reused"})
OAUTH_ERRORS = frozenset({"access_denied", "invalid_request", "unauthorized_client", "unsupported_response_type",
                          "invalid_scope", "server_error", "temporarily_unavailable", "login_required",
                          "consent_required", "interaction_required", "account_selection_required"})
WELCOME = ("You're using your ChatGPT plan. Eligible usage in CRAB uses your ChatGPT plan. Manage usage in your "
           f"ChatGPT settings: {USAGE_URL}")
PLAN_DISABLED = ("ChatGPT plan usage is not enabled for this sign-in, so the chatgpt provider will not send "
                 "findings. Run `crab-risk-scan analysis chatgpt sign-in --reconsent` to grant it, or choose a "
                 "metered provider explicitly (for example `--provider openai`, billed per token to an API key).")
_TOKEN = re.compile(r"[\x21-\x7e]{1,16384}")
_CLIENT = re.compile(r"[A-Za-z0-9._~-]{1,256}")
_SLUG = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")


class SignInError(Exception):
    """A sign-in, sign-out or status step failed. The message is fixed text for the operator."""


def auth_origin():
    return netpolicy.origin(ISSUER)[0]


def api_origin():
    return netpolicy.origin(API_URL)[0]


def origins():
    return api_origin(), auth_origin()


def _form(transport, url, fields):
    """POST an application/x-www-form-urlencoded body; returns (status, JSON object or None, headers)."""
    data = urllib.parse.urlencode(fields).encode("ascii")
    with transport.request("POST", url, data=data, headers={
            "Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"}) as response:
        raw = response.read()
        return response.status, parse_object(raw), response.headers


def _oauth_code(document):
    """The machine-readable OAuth error code of a token-endpoint answer, or None."""
    error = document.get("error") if isinstance(document, dict) else None
    if isinstance(error, dict):
        error = error.get("code") or error.get("type")
    return error if isinstance(error, str) and len(error) <= 64 else None


def _moment(value):
    """Unix seconds from a number or an ISO 8601 time, else None."""
    if type(value) in (int, float) and math.isfinite(value):
        return float(value)
    if isinstance(value, str) and len(value) <= 64:
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return None
        return parsed.timestamp() if parsed.tzinfo is not None else None
    return None


def _scopes(value):
    """The requested scopes the token endpoint granted. Anything else it lists is dropped, so no other server text is
    stored (outside the sealed token fields on Windows) or shown by `status`."""
    return tuple(sorted(REQUESTED_SCOPES.intersection(value.split())))


def _tokens(document, now, saved_scopes=None):
    """The token-endpoint fields, or None when no usable access and refresh token came back. Plan usage is decided
    by the token response's `scope` only: without it the first exchange is unusable, while a renewal keeps
    `saved_scopes` (OAuth omits an unchanged grant). A malformed `scope` grants nothing. A missing lifetime is
    OpenAI's documented hour."""
    if not isinstance(document, dict):
        return None
    access, refresh = document.get("access_token"), document.get("refresh_token")
    expires_in = document.get("expires_in", ACCESS_LIFETIME)
    token_type = document.get("token_type", "Bearer")
    if not all(isinstance(v, str) and _TOKEN.fullmatch(v) for v in (access, refresh)) or \
            type(expires_in) is not int or not 0 < expires_in <= 30 * 86400 or \
            not isinstance(token_type, str) or token_type.lower() != "bearer":
        return None
    if "scope" not in document:
        if saved_scopes is None:
            return None
        scopes = tuple(saved_scopes)
    else:
        scopes = _scopes(document["scope"]) if isinstance(document["scope"], str) else ()
    identity = document.get("id_token")
    return {"access_token": access, "refresh_token": refresh,
            "id_token": identity if isinstance(identity, str) and _TOKEN.fullmatch(identity) else None,
            "expires_at": now + expires_in, "earliest_refresh_at": _moment(document.get("earliest_refresh_at")),
            "scopes": scopes}


class _Keys:
    """OpenAI's JWKS from the fixed URL, fetched through the transport and cached for one sign-in."""

    def __init__(self, transport):
        self.transport = transport
        self.document = None

    def __call__(self, force):
        if force or self.document is None:
            status, document, _ = self.transport.json("GET", JWKS_URL)
            if status != 200 or not isinstance(document, dict) or not isinstance(document.get("keys"), list):
                raise SignInError(f"cannot load OpenAI's sign-in keys (HTTP {status})")
            self.document = document
        return self.document


def _peer_uid(client_address, server_port):
    """The uid that owns the client end of a loopback TCP connection to `server_port`, from Linux's socket tables:
    /proc/net/tcp, and /proc/net/tcp6 for an IPv6 socket that reached the IPv4 listener through an IPv4-mapped
    address. None when no socket matches; OSError when the tables cannot be read."""
    def entry(host, port, mapped):
        raw = (bytes(10) + b"\xff\xff" if mapped else b"") + socket.inet_aton(host)
        words = "".join(f"{int.from_bytes(raw[at:at + 4], sys.byteorder):08X}" for at in range(0, len(raw), 4))
        return f"{words}:{port:04X}"

    for table, mapped in (("/proc/net/tcp", False), ("/proc/net/tcp6", True)):
        local, remote = entry(client_address[0], client_address[1], mapped), entry("127.0.0.1", server_port, mapped)
        try:
            handle = open(table, encoding="ascii")
        except FileNotFoundError:
            if mapped:  # a kernel without IPv6
                continue
            raise
        with handle:
            for line in handle:
                fields = line.split()
                if len(fields) > 7 and fields[1] == local and fields[2] == remote:
                    return int(fields[7])
    return None


def _on_wsl():
    return "microsoft" in os.uname().release.lower()


def _socket_tables_readable():
    try:
        with open("/proc/net/tcp", encoding="ascii") as table:
            table.readline()
    except OSError:
        return False
    return True


def _peer_allowed(client_address, server_port):
    """Whether a loopback connection may use the sign-in listener. Linux shows every process's command line, the
    browser's start address included, to all users, so there the client socket must be found in the kernel's
    tables and belong to this user. macOS and Windows show a command line only to its user and administrators. On
    WSL a browser on the Windows side arrives through a relay owned by root or from outside this system's tables;
    other Windows users cannot read this user's command lines."""
    if not sys.platform.startswith("linux"):
        return True
    try:
        owner = _peer_uid(client_address, server_port)
    except (OSError, ValueError):  # unreadable tables (such as procfs mounted with subset=pid)
        return _on_wsl()
    if owner == os.geteuid():
        return True
    return owner in (None, 0) and _on_wsl()


class _Server(socketserver.ThreadingMixIn, socketserver.TCPServer):
    """The loopback listener. Each connection has its own thread, so a slow client cannot delay the real callback,
    up to MAX_CONNECTIONS at a time; further connections are closed at once. A plain TCPServer, because
    http.server.HTTPServer would resolve the host name of 127.0.0.1 on bind."""
    allow_reuse_address = False
    daemon_threads = True
    block_on_close = False

    def __init__(self, address, handler):
        self.slots = threading.BoundedSemaphore(MAX_CONNECTIONS)
        self.connections = {}
        self.connections_lock = threading.Lock()
        super().__init__(address, handler)

    def server_bind(self):
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        socketserver.TCPServer.server_bind(self)
        self.server_port = self.server_address[1]

    def verify_request(self, request, client_address):
        return _peer_allowed(client_address, self.server_port)

    def process_request(self, request, client_address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        thread = threading.Thread(target=self.process_request_thread, args=(request, client_address), daemon=True)
        with self.connections_lock:
            self.connections[request] = thread
        try:
            thread.start()
        except BaseException:
            self._release(request)
            self.shutdown_request(request)
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._release(request)

    def _release(self, request):
        with self.connections_lock:
            self.connections.pop(request, None)
        self.slots.release()

    def close_connections(self):
        """End every connection still being served and wait for its thread, so no handler outlives the sign-in.
        Called after shutdown(), when no new connection can be accepted. A shut-down socket wakes a blocked read on
        POSIX at once; on Windows the read ends at the handler's timeout, which bounds the wait."""
        with self.connections_lock:
            serving = list(self.connections.items())
        for connection, _ in serving:
            try:
                connection.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        deadline = time.monotonic() + self.RequestHandlerClass.timeout + 1
        for _, thread in serving:
            thread.join(max(0.0, deadline - time.monotonic()))

    def handle_error(self, request, client_address):
        pass  # a broken or hostile loopback connection is not worth a traceback on the operator's terminal


FOREIGN = "This request is not part of a CRAB sign-in."


class _Handler(http.server.BaseHTTPRequestHandler):
    """The start address and the callback of one sign-in attempt; everything else gets a fixed page."""
    server_version = "CRAB"
    sys_version = ""
    timeout = 2  # per read or write; a browser sends its request at once. The sign-in deadline is the waiter's

    def log_message(self, *args):
        pass

    def send_error(self, code, message=None, explain=None):
        self._page(code if 400 <= code < 600 else 400, FOREIGN)

    def _headers(self, status, length):
        self.send_response(status)
        self.send_header("Content-Length", str(length))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Connection", "close")

    def _page(self, status, text):
        body = ("<!doctype html><html><head><meta charset=\"utf-8\"><title>CRAB</title></head><body><p>"
                f"{html.escape(text)}</p></body></html>").encode("utf-8")
        self._headers(status, len(body))
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Security-Policy", "default-src 'none'")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_GET(self):
        server = self.server
        if (self.headers.get_all("Host") or []) != [f"127.0.0.1:{server.server_port}"]:
            return self._page(400, FOREIGN)
        parts = urllib.parse.urlsplit(self.path)
        if parts.path not in (START_PATH, CALLBACK_PATH):
            return self._page(404, "Not found.")
        try:
            params = urllib.parse.parse_qs(parts.query, keep_blank_values=True, strict_parsing=True,
                                           max_num_fields=20)
        except ValueError:
            return self._page(400, "This sign-in request is malformed.")
        if any(len(values) != 1 for values in params.values()):
            return self._page(400, "This sign-in request is malformed.")
        values = {key: items[0] for key, items in params.items()}
        if parts.path == START_PATH:
            return self._start(values.get("t", ""))
        state = values.get("state", "")
        if not server.started or not hmac.compare_digest(state.encode("utf-8", "replace"),
                                                         server.expected_state.encode("ascii")):
            return self._page(400, "This sign-in answer does not belong to the current sign-in attempt.")
        with server.lock:
            first = server.result is None
            if first:
                server.result = values
        try:
            if not first:
                return self._page(200, "This sign-in was already handled. You can close this window.")
            if "error" in values:
                return self._page(200, "The sign-in was not completed. You can close this window and return to "
                                       "CRAB.")
            return self._page(200, "Signed in. You can close this window and return to CRAB.")
        finally:
            if first:  # only now: the waiting thread ends every open connection when it wakes up
                server.done.set()

    def _start(self, token):
        """Send the browser on to the authorization request. Repeatable, so a browser that loads the address twice
        still signs in; only this user's programs get here (see _Server.verify_request)."""
        server = self.server
        if server.authorize_url is None or \
                not hmac.compare_digest(token.encode("utf-8", "replace"), server.start_token.encode("ascii")):
            return self._page(400, FOREIGN)
        server.started = True
        self._headers(302, 0)
        self.send_header("Location", server.authorize_url)
        self.end_headers()


class _Callback:
    """The loopback listener, bound before the browser opens and kept until the callback is consumed."""

    def __init__(self, port, state):
        try:
            server = _Server(("127.0.0.1", port), _Handler)
        except OSError:
            server = _Server(("127.0.0.1", 0), _Handler)
        server.expected_state, server.start_token = state, secrets.token_urlsafe(32)
        server.authorize_url, server.started, server.result = None, False, None
        server.lock, server.done = threading.Lock(), threading.Event()
        self.server, self.port = server, server.server_port
        self.start_url = f"http://127.0.0.1:{self.port}{START_PATH}?t={server.start_token}"
        self.thread = threading.Thread(target=server.serve_forever, args=(0.1,), daemon=True)
        self.thread.start()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.server.shutdown()
        self.server.close_connections()
        self.server.server_close()
        self.thread.join(5)

    def wait(self, deadline, clock):
        while not self.server.done.is_set():
            remaining = deadline - clock()
            if remaining <= 0:
                raise SignInError("timed out waiting for the browser sign-in; nothing was changed")
            self.server.done.wait(min(remaining, 0.5))
        return self.server.result


def _notify(text):
    print(text, file=sys.stderr)


def _revoke(transport, client_id, refresh_token, *, sleep, attempts):
    """Revoke a renewable session. True when OpenAI confirmed it; temporary failures are retried with backoff."""
    endpoint = None
    for attempt in range(attempts):
        if attempt:
            sleep(min(2 ** attempt, 8))
        try:
            endpoint = endpoint or _revocation_endpoint(transport)
            if endpoint is None:
                return False
            status, _, _ = _form(transport, endpoint, {"token": refresh_token, "token_type_hint": "refresh_token",
                                                       "client_id": client_id})
        except ProviderError as exc:
            if exc.token in ("connection", "timeout", "unavailable"):
                continue
            return False
        if status == 200:
            return True
        if status != 429 and status < 500:
            return False
    return False


def sign_in(transport, store, *, add_account=False, account=None, reconsent=False, open_browser=None,
            now=time.time, timeout=300, port=DEFAULT_PORT, notify=_notify, clock=time.monotonic, sleep=time.sleep):
    """Sign in in the system browser and store the validated credentials.

    Without options the active account signs in again (a new registration when there is none); `account` selects a
    saved registration, also one whose sign-in did not complete; `add_account` always registers anew. The active
    account changes only after the new credentials are verified and saved."""
    open_browser = open_browser or webbrowser.open
    host_id = store.host_id()
    if account:
        selected = store.find(account)
        if selected is None:
            raise SignInError("no saved ChatGPT account matches --account (see `crab-risk-scan analysis chatgpt "
                              "status`)")
    else:
        selected = None if add_account else store.active()
    signouts = selected.signouts if selected else 0
    keys = _Keys(transport)
    keys(False)  # a network policy that refuses the sign-in origin stops here, before the browser opens
    if sys.platform.startswith("linux") and not _on_wsl() and not _socket_tables_readable():
        raise SignInError("CRAB cannot tell which user's program would connect to the sign-in on this system "
                          "(/proc/net/tcp is not readable). Sign in on another computer and copy the account as "
                          "described in docs/analysis-providers.md")
    state, nonce, verifier = secrets.token_urlsafe(32), secrets.token_urlsafe(32), secrets.token_urlsafe(64)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).rstrip(b"=")
    with _Callback(port, state) as callback:
        redirect_uri = f"http://127.0.0.1:{callback.port}{CALLBACK_PATH}"
        params = {"client_id": selected.client_id if selected else DYNAMIC_CLIENT}
        if selected is None:
            params["agent_name_hint"] = AGENT_NAME
        params.update(ext_agent_host_id=host_id, response_type="code", redirect_uri=redirect_uri, scope=SCOPES,
                      resource=RESOURCE, state=state, nonce=nonce, code_challenge_method="S256",
                      code_challenge=challenge.decode("ascii"))
        if reconsent:
            params["prompt"] = "consent"
        callback.server.authorize_url = AUTHORIZE_URL + "?" + urllib.parse.urlencode(params)
        try:
            opened = open_browser(callback.start_url)
        except Exception:  # noqa: BLE001 - webbrowser raises several types
            opened = False
        if not opened:
            raise SignInError("cannot open a web browser for the sign-in. Sign in on a computer with a browser, "
                              "then copy the account as described in docs/analysis-providers.md")
        result = callback.wait(clock() + timeout, clock)

    if "error" in result:
        code = result["error"] if result["error"] in OAUTH_ERRORS else "oauth_error"
        if code == "access_denied":
            raise SignInError("the ChatGPT sign-in was declined. " + PLAN_DISABLED)
        raise SignInError(f"the ChatGPT sign-in failed ({code}); nothing was changed")
    code = result.get("code")
    if not isinstance(code, str) or not _TOKEN.fullmatch(code):
        raise SignInError("the sign-in returned no authorization code; nothing was changed")
    returned = result.get("client_id")
    if selected is not None:
        if returned is not None and returned != selected.client_id:
            raise SignInError("the sign-in answered for a different client; the saved account was not changed")
        client_id = selected.client_id
    else:
        if not isinstance(returned, str) or not _CLIENT.fullmatch(returned) or returned == DYNAMIC_CLIENT:
            raise SignInError("the registration is incomplete: the sign-in returned no issued client id")
        client_id = returned
        # The registration exists at OpenAI from here on: keep its issued client id, so that a failed code exchange
        # can be retried with it (`--account`). It becomes active only after a successful sign-in.
        with store.lock(record_id(client_id)):
            if store.load(record_id(client_id), include_tokens=False) is None:
                store.save(Record(client_id=client_id, host_id=host_id, saved_at=now()))

    status, document, _ = _form(transport, TOKEN_URL, {
        "grant_type": "authorization_code", "client_id": client_id, "code": code, "code_verifier": verifier,
        "redirect_uri": redirect_uri, "resource": RESOURCE})
    if status != 200:
        if _oauth_code(document) == "invalid_grant":
            if selected is not None:
                raise SignInError("the authorization code was refused; run the same sign-in command again")
            label = store.load(record_id(client_id), include_tokens=False).label
            raise SignInError("the authorization code was refused. The registration is kept: continue it with "
                              f"`crab-risk-scan analysis chatgpt sign-in --account {label}`")
        raise SignInError(f"the ChatGPT token endpoint refused the sign-in (HTTP {status}); nothing was changed")
    moment = now()
    tokens = _tokens(document, moment)
    issued = document.get("refresh_token") if isinstance(document, dict) else None

    def rejected(problem):
        """The error for a sign-in that is not saved; the session OpenAI issued for it is revoked first, so it
        does not stay usable anywhere."""
        if not isinstance(issued, str) or not _TOKEN.fullmatch(issued) or \
                _revoke(transport, client_id, issued, sleep=sleep, attempts=3):
            return SignInError(problem)
        return SignInError(problem + UNCONFIRMED)

    if tokens is None or tokens["id_token"] is None:
        raise rejected("the ChatGPT token endpoint returned an unusable answer; nothing was changed.")
    invalid = None
    try:
        claims = idtoken.verify(tokens["id_token"], keys=keys, client_id=client_id, nonce=nonce, now=moment)
    except idtoken.InvalidToken as exc:
        invalid = f"the ChatGPT ID token is not valid ({exc.reason}); nothing was changed."
    except (SignInError, ProviderError):  # the signing keys could not be loaded again for a rotated key
        invalid = "cannot load OpenAI's sign-in keys to check the ID token; nothing was changed."
    if invalid:  # raised outside the except blocks, so no exception context keeps the token's text
        raise rejected(invalid)

    identifier = record_id(client_id)
    problem = None
    with store.lock(identifier):
        current = store.load(identifier, include_tokens=False)
        known = (current.subject if current else None) or (selected.subject if selected else None)
        if known and known != claims["sub"]:
            problem = ("this sign-in belongs to a different ChatGPT account than the saved registration; nothing "
                       "was changed. Use --add-account to add another account.")
        elif current is not None and current.signouts != signouts:
            problem = "this account was signed out while the sign-in was in progress; nothing was saved."
        else:
            email = claims.get("email") if isinstance(claims.get("email"), str) and len(claims["email"]) <= 320 \
                else (current.email if current else None)
            plan = PLAN_SCOPE in tokens["scopes"]
            welcomed = bool(current and current.welcomed)
            store.save(Record(client_id=client_id, subject=claims["sub"], email=email, host_id=host_id,
                              scopes=tokens["scopes"], access_token=tokens["access_token"],
                              refresh_token=tokens["refresh_token"], id_token=tokens["id_token"],
                              token_type="Bearer", expires_at=tokens["expires_at"],
                              earliest_refresh_at=tokens["earliest_refresh_at"], saved_at=moment,
                              generation=(current.generation if current else 0) + 1, welcomed=welcomed or plan,
                              signed_in=True, signouts=current.signouts if current else 0))
    if problem:  # revoked outside the account lock
        raise rejected(problem)
    store.set_active(identifier)
    if plan and not welcomed:
        notify(WELCOME)
    if not plan:
        notify(PLAN_DISABLED)
    return store.load(identifier, include_tokens=False)


def ensure_fresh(transport, store, record_id, *, now=time.time, margin=REFRESH_MARGIN, force=False, rejected=None):
    """The registration with a usable access token, renewed under the account lock when it expires within `margin`
    seconds, when `force` is set, or when it still holds the `rejected` access token. Another process's renewal is
    reused. Terminal refresh errors clear the tokens (the registration and host id stay). The verified ID token from
    the sign-in is kept: an ID token in a refresh answer is not adopted."""
    with store.lock(record_id):
        record = store.load(record_id, include_tokens=True)
        if record is None or not record.signed_in:
            raise ProviderError("not_signed_in", fatal=True)
        moment = now()
        if rejected is not None:
            due = record.access_token == rejected
        else:
            expired = record.expires_at is None or record.expires_at <= moment
            due = force or expired or record.expires_at - margin <= moment
            if due and not force and not expired and record.earliest_refresh_at is not None:
                due = record.earliest_refresh_at <= moment
        if not due:
            return record
        failed = None
        try:
            status, document, headers = _form(transport, TOKEN_URL, {
                "grant_type": "refresh_token", "client_id": record.client_id, "refresh_token": record.refresh_token,
                "resource": RESOURCE})
        except ProviderError as exc:
            failed = exc.token
        if failed is not None:  # the refresh token may have reached OpenAI and been rotated: never send it again
            raise ProviderError(failed, fatal=True)
        if status == 200:
            tokens = _tokens(document, moment, record.scopes)
            if tokens is None:  # the refresh token was spent, and its successor is unusable
                raise ProviderError("invalid_response", fatal=True)
            record = replace(record, access_token=tokens["access_token"], refresh_token=tokens["refresh_token"],
                             expires_at=tokens["expires_at"], earliest_refresh_at=tokens["earliest_refresh_at"],
                             scopes=tokens["scopes"], saved_at=moment, generation=record.generation + 1,
                             signed_in=True)
            store.save(record)
            if PLAN_SCOPE not in record.scopes:
                raise ProviderError("plan_usage_disabled", fatal=True)
            return record
        code = _oauth_code(document)
        if code in TERMINAL_REFRESH:
            store.save(replace(record.without_tokens(), generation=record.generation + 1, saved_at=moment))
            raise ProviderError("session_expired", fatal=True)
        if code == "invalid_client":
            raise ProviderError("invalid_client", fatal=True)
        if status in (429, 503):  # refused before the refresh token was used
            raise Retry("unavailable", after=retry_after(headers))
        if status >= 500:  # the token may have been rotated before the failure: the run stops instead of reusing it
            raise ProviderError("server_error", fatal=True)
        raise ProviderError("refresh_rejected", fatal=True)


def _revocation_endpoint(transport):
    """The discovered revocation endpoint when it is on the issuer's own origin (https in production), else None:
    the refresh token is never sent anywhere else. A temporary discovery failure raises `unavailable`."""
    status, document, _ = transport.json("GET", DISCOVERY_URL)
    if status == 429 or status >= 500:
        raise ProviderError("unavailable")
    endpoint = document.get("revocation_endpoint") if status == 200 and isinstance(document, dict) else None
    try:
        if isinstance(endpoint, str) and netpolicy.origin(endpoint)[0] == auth_origin():
            return endpoint
    except ValueError:
        pass
    return None


def sign_out(transport, store, record_id, *, sleep=time.sleep, attempts=3):
    """Revoke the renewable session and clear the tokens locally (always). Returns whether OpenAI confirmed the
    revocation. The registration (client id, account identity) and this host's id are kept for a later sign-in; a
    sign-in that was in progress for this account will not save its credentials."""
    with store.lock(record_id):
        record = store.load(record_id, include_tokens=True)
        if record is None:
            raise SignInError("no such ChatGPT account")
        confirmed = bool(record.refresh_token) and _revoke(transport, record.client_id, record.refresh_token,
                                                           sleep=sleep, attempts=attempts)
        store.save(replace(record.without_tokens(), generation=record.generation + 1, signouts=record.signouts + 1,
                           saved_at=time.time()))
        return confirmed


def listed_models(document, secrets=()):
    """(slug, display name) of the account's catalog entries meant for display, in the server's order. An entry
    that contains a token of the session is left out, so an echo is never printed."""
    models = document.get("models") if isinstance(document, dict) else None
    found = []
    for model in models if isinstance(models, list) else ():
        if isinstance(model, dict) and model.get("visibility") == "list" and isinstance(model.get("slug"), str) \
                and _SLUG.fullmatch(model["slug"]):
            slug, name = model["slug"], model.get("display_name")
            if not isinstance(name, str) or not name.isprintable() or len(name) > 100:
                name = slug
            if not any(secret and (secret in slug or secret in name) for secret in secrets):
                found.append((slug, name))
    return found


def models(transport, access_token, secrets=()):
    """GET the account-specific model catalog: (status, [(slug, display name)], headers, document). Entries that
    contain one of `secrets` are left out."""
    status, document, headers = transport.json("GET", API_URL + "/models",
                                               headers={"Authorization": f"Bearer {access_token}"})
    return status, listed_models(document, secrets) if status == 200 else [], headers, document
