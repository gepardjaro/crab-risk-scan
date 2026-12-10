"""Sign in with ChatGPT (#66): registration and sign-in, ID-token checks, renewal, sign-out and the account store."""
import argparse
import base64
import contextlib
import functools
import hashlib
import http.client
import io
import json
import os
import random
import socket
import stat
import sys
import tempfile
import threading
import time
import unittest
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

from crab_risk_scan.analysis.chatgpt import commands, idtoken, oauth
from crab_risk_scan.analysis.chatgpt.store import PLAN_SCOPE, Record, Store, StoreError
from crab_risk_scan.analysis.providers import ProviderError
from crab_risk_scan.analysis.remote import base

ISSUED = "oaiapp_crab_test_client"
SUBJECT = "user-subject-1"
ACCESS, REFRESH = "at-canary-0d9f6c-access", "rt-canary-51b2e7-refresh"
ACCESS2, REFRESH2 = "at-canary-2-rotated", "rt-canary-2-rotated"


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _prime(bits, rng):
    while True:
        candidate = rng.getrandbits(bits) | (1 << (bits - 1)) | (1 << (bits - 2)) | 1
        if all(candidate % p for p in (3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37)) and all(
                pow(rng.randrange(2, candidate - 2), candidate - 1, candidate) == 1 for _ in range(16)):
            return candidate


@functools.lru_cache(maxsize=None)
def rsa_key(bits=2048, seed=6466):
    """A synthetic RSA key from a seeded generator: deterministic, nothing committed."""
    rng = random.Random(seed)
    while True:
        p, q = _prime(bits // 2, rng), _prime(bits // 2, rng)
        phi = (p - 1) * (q - 1)
        if p != q and phi % 65537:
            return p * q, 65537, pow(65537, -1, phi)


def jwk(kid="k1", key=None, **extra):
    n, e, _ = key or rsa_key()
    return {"kty": "RSA", "kid": kid, "use": "sig", "alg": "RS256", "n": b64(n.to_bytes((n.bit_length() + 7) // 8,
                                                                                       "big")),
            "e": b64(e.to_bytes(3, "big")), **extra}


def sign(claims, kid="k1", key=None, header=None):
    n, _, d = key or rsa_key()
    head = {"alg": "RS256", "kid": kid, "typ": "JWT", **(header or {})}
    signing_input = f"{b64(json.dumps(head).encode())}.{b64(json.dumps(claims).encode())}"
    size = (n.bit_length() + 7) // 8
    digest = idtoken.DIGEST_INFO + hashlib.sha256(signing_input.encode()).digest()
    encoded = b"\x00\x01" + b"\xff" * (size - len(digest) - 3) + b"\x00" + digest
    return signing_input + "." + b64(pow(int.from_bytes(encoded, "big"), d, n).to_bytes(size, "big"))


def claims(nonce, **changes):
    now = int(time.time())
    return {"iss": "https://auth.openai.com", "aud": ISSUED, "sub": SUBJECT, "email": "dev@example.com",
            "iat": now, "exp": now + 3600, "nonce": nonce, **changes}


class OpenAI:
    """A loopback stand-in for auth.openai.com and api.openai.com. Replies are tuples or callables."""

    def __init__(self):
        self.requests = []
        self.replies = {}
        stub = self

        class Handler(BaseHTTPRequestHandler):
            def serve(self):
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length)
                form = dict(urllib.parse.parse_qsl(body.decode())) if b"=" in body else {}
                stub.requests.append((self.command, self.path, self.headers, form))
                reply = stub.replies.get((self.command, self.path), (404, {"error": "not_found"}))
                if callable(reply):
                    reply = reply(form)
                elif isinstance(reply, list):
                    reply = reply.pop(0) if len(reply) > 1 else reply[0]
                status, document = reply
                payload = json.dumps(document).encode() if document is not None else b""
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            do_GET = do_POST = serve

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, args=(0.05,), daemon=True)
        self.thread.start()
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        self.replies[("GET", "/.well-known/jwks.json")] = (200, {"keys": [jwk()]})
        self.replies[("GET", "/.well-known/openid-configuration")] = (
            200, {"issuer": "https://auth.openai.com", "revocation_endpoint": self.url + "/oauth/revoke"})

    def calls(self, method, path):
        return [request for request in self.requests if request[:2] == (method, path)]

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(5)


class Browser:
    """Plays the system browser: opens CRAB's one-time start address, records the authorization request it redirects
    to, then calls the loopback callback with the scripted answers."""

    def __init__(self, answers=None):
        self.opened = []
        self.params = []
        self.pages = []
        self.threads = []
        self.answers = answers or (lambda params: [{"code": "code-1", "state": params["state"],
                                                    "scope": oauth.SCOPES, "client_id": ISSUED}])

    def __call__(self, url):
        self.opened.append(url)
        thread = threading.Thread(target=self.visit, args=(url,), daemon=True)
        thread.start()
        self.threads.append(thread)
        return True

    @staticmethod
    def get(port, target, host=None):
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        connection.putrequest("GET", target, skip_host=True)
        connection.putheader("Host", host or f"127.0.0.1:{port}")
        connection.endheaders()
        response = connection.getresponse()
        page = (response.status, response.read(), dict(response.getheaders()))
        connection.close()
        return page

    def start(self, url):
        parts = urllib.parse.urlsplit(url)
        return self.get(parts.port, f"{parts.path}?{parts.query}")

    def visit(self, url):
        status, _, headers = self.start(url)
        if status != 302:
            return
        params = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(headers["Location"]).query))
        self.params.append(params)
        redirect = urllib.parse.urlsplit(params["redirect_uri"])
        for answer in self.answers(params):
            host = answer.pop("_host", None)
            query = answer.pop("_query", None) or urllib.parse.urlencode(answer)
            self.pages.append(self.get(redirect.port, f"{redirect.path}?{query}", host))

    def join(self):
        for thread in self.threads:
            thread.join(5)


class ChatGPTAuthTest(unittest.TestCase):
    def setUp(self):
        self.openai = OpenAI()
        self.addCleanup(self.openai.close)
        for name, path in (("ISSUER", ""), ("AUTHORIZE_URL", "/api/accounts/authorize"),
                           ("TOKEN_URL", "/api/accounts/oauth/token"), ("JWKS_URL", "/.well-known/jwks.json"),
                           ("DISCOVERY_URL", "/.well-known/openid-configuration"), ("API_URL", "/v1")):
            patcher = mock.patch.object(oauth, name, self.openai.url + path)
            patcher.start()
            self.addCleanup(patcher.stop)
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name) / "chatgpt"
        self.store = Store(self.root)
        self.transport = base.Transport(None, origins=oauth.origins(), timeout=5)
        self.notes = []
        self.browser = Browser()
        self.token_reply = {"scope": " ".join(sorted(oauth.SCOPES.split()))}
        self.openai.replies[("POST", "/api/accounts/oauth/token")] = self.token_endpoint

    def token_endpoint(self, form):
        scope = {} if self.token_reply["scope"] is None else {"scope": self.token_reply["scope"]}
        if form.get("grant_type") == "refresh_token":
            return 200, {"access_token": ACCESS2, "refresh_token": REFRESH2, "token_type": "Bearer",
                         "expires_in": 3600, **scope}
        nonce = self.browser.params[-1]["nonce"]
        return 200, {"access_token": ACCESS, "refresh_token": REFRESH, "token_type": "Bearer", "expires_in": 3600,
                     "id_token": sign(claims(nonce, **self.token_reply.get("claims", {}))), **scope,
                     "earliest_refresh_at": int(time.time()) + 600}

    def sign_in(self, **options):
        try:
            return oauth.sign_in(self.transport, self.store, open_browser=self.browser, notify=self.notes.append,
                                 timeout=options.pop("timeout", 10), **options)
        finally:
            self.browser.join()

    def assert_no_tokens(self, *texts):
        for text in texts:
            for token in (ACCESS, REFRESH, ACCESS2, REFRESH2):
                self.assertNotIn(token, text)

    # --- sign-in ---------------------------------------------------------------------------------------------

    def test_first_sign_in_registers_the_client_and_saves_a_private_record(self):
        record = self.sign_in()

        params = self.browser.params[0]
        opened = urllib.parse.urlsplit(self.browser.opened[0])
        self.assertEqual((opened.hostname, opened.path), ("127.0.0.1", "/auth/start"))
        for secret in (params["state"], params["nonce"], params["code_challenge"], params["ext_agent_host_id"]):
            self.assertNotIn(secret, self.browser.opened[0])  # nothing of the request is in the browser's argv
        redirect = urllib.parse.urlsplit(params["redirect_uri"])
        self.assertEqual((redirect.scheme, redirect.hostname, redirect.port, redirect.path),
                         ("http", "127.0.0.1", opened.port, "/auth/callback"))
        self.assertEqual({k: params[k] for k in ("client_id", "agent_name_hint", "response_type", "scope", "resource",
                                                 "code_challenge_method")},
                         {"client_id": "dynamic_agent_client", "agent_name_hint": "CRAB", "response_type": "code",
                          "scope": oauth.SCOPES, "resource": "https://api.openai.com/v1",
                          "code_challenge_method": "S256"})
        self.assertRegex(params["ext_agent_host_id"], r"^urn:uuid:[0-9a-f-]{36}$")
        self.assertNotIn("id_token_hint", params)
        self.assertNotIn("prompt", params)
        (_, _, _, form), = self.openai.calls("POST", "/api/accounts/oauth/token")
        self.assertEqual({k: form[k] for k in ("grant_type", "client_id", "code", "redirect_uri", "resource")},
                         {"grant_type": "authorization_code", "client_id": ISSUED, "code": "code-1",
                          "redirect_uri": params["redirect_uri"], "resource": "https://api.openai.com/v1"})
        self.assertEqual(b64(hashlib.sha256(form["code_verifier"].encode()).digest()), params["code_challenge"])
        status, page, headers = self.browser.pages[0]
        self.assertEqual(status, 200)
        self.assertEqual((headers["Cache-Control"], headers["Referrer-Policy"]), ("no-store", "no-referrer"))
        self.assertNotIn(b"code-1", page)

        self.assertEqual((record.client_id, record.subject, record.email, record.plan_usage),
                         (ISSUED, SUBJECT, "dev@example.com", True))
        self.assertEqual(self.store.active().id, record.id)
        self.assertEqual(self.notes, [oauth.WELCOME])
        saved = self.store.load(record.id)
        self.assertEqual((saved.access_token, saved.refresh_token, saved.host_id),
                         (ACCESS, REFRESH, params["ext_agent_host_id"]))
        raw = (self.root / "accounts" / f"{record.id}.json").read_text()
        if os.name == "nt":
            self.assert_no_tokens(raw)  # DPAPI-sealed
        else:
            self.assertEqual(stat.S_IMODE(os.stat(self.root / "accounts" / f"{record.id}.json").st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(os.stat(self.root).st_mode), 0o700)

    def test_returning_sign_in_reuses_the_issued_client_without_hints_in_the_browser_url(self):
        first = self.sign_in()
        self.browser.answers = lambda params: [{"code": "code-2", "state": params["state"]}]
        second = self.sign_in()

        params = self.browser.params[1]
        self.assertEqual(params["client_id"], ISSUED)
        self.assertNotIn("agent_name_hint", params)
        # The browser gets the URL as a command-line argument: no ID token and no e-mail in it.
        self.assertNotIn("id_token_hint", params)
        self.assertNotIn("login_hint", params)
        self.assertEqual(params["ext_agent_host_id"], self.browser.params[0]["ext_agent_host_id"])
        self.assertEqual(self.openai.calls("POST", "/api/accounts/oauth/token")[1][3]["client_id"], ISSUED)
        self.assertEqual(second.id, first.id)
        self.assertEqual(self.store.load(first.id).generation, 2)
        self.assertEqual(self.notes, [oauth.WELCOME])  # shown once only

    def test_a_sign_out_during_the_sign_in_wins(self):
        first = self.sign_in()
        self.openai.replies[("POST", "/oauth/revoke")] = (200, None)

        def exchange_after_sign_out(form):
            oauth.sign_out(self.transport, self.store, first.id, sleep=lambda seconds: None)
            return self.token_endpoint(form)
        self.openai.replies[("POST", "/api/accounts/oauth/token")] = exchange_after_sign_out
        self.browser.answers = lambda params: [{"code": "code-3", "state": params["state"]}]
        with self.assertRaisesRegex(oauth.SignInError, "signed out while the sign-in was in progress") as caught:
            self.sign_in()
        self.assertNotIn("did not confirm", str(caught.exception))
        self.assertFalse(self.store.load(first.id).signed_in)
        revoked = [form["token"] for _, _, _, form in self.openai.calls("POST", "/oauth/revoke")]
        self.assertEqual(revoked, [REFRESH, REFRESH])  # the old session, then the one the late sign-in received

        def exchange_then_revocation_fails(form):
            oauth.sign_out(self.transport, self.store, first.id, sleep=lambda seconds: None)
            self.openai.replies[("POST", "/oauth/revoke")] = (503, {"error": "temporarily_unavailable"})
            return self.token_endpoint(form)
        self.openai.replies[("POST", "/api/accounts/oauth/token")] = exchange_then_revocation_fails
        sleeps = []
        with self.assertRaisesRegex(oauth.SignInError, "did not confirm revoking the session"):
            self.sign_in(sleep=sleeps.append)
        self.assertEqual(len(sleeps), 2)  # three attempts before giving up

    def test_a_different_account_or_client_does_not_replace_the_registration(self):
        first = self.sign_in()
        self.token_reply["claims"] = {"sub": "someone-else"}
        with self.assertRaisesRegex(oauth.SignInError, "different ChatGPT account"):
            self.sign_in()
        self.token_reply["claims"] = {}
        self.browser.answers = lambda params: [{"code": "c", "state": params["state"], "client_id": "oaiapp_other"}]
        with self.assertRaisesRegex(oauth.SignInError, "different client"):
            self.sign_in()
        self.assertEqual(self.store.load(first.id).access_token, ACCESS)
        self.assertEqual(self.store.load(first.id).generation, 1)

    def test_callback_ignores_foreign_requests_until_the_valid_one(self):
        def answers(params):
            good = {"code": "code-1", "state": params["state"], "client_id": ISSUED}
            return [{**good, "state": "forged"}, {**good, "_host": "attacker.example:80"},
                    {"_query": urllib.parse.urlencode(good) + "&code=second"}, dict(good)]
        self.browser.answers = answers
        record = self.sign_in()
        self.assertEqual(record.client_id, ISSUED)
        self.assertEqual([status for status, _, _ in self.browser.pages], [400, 400, 400, 200])
        self.assertEqual(len(self.openai.calls("POST", "/api/accounts/oauth/token")), 1)

    def test_declined_consent_changes_nothing(self):
        self.browser.answers = lambda params: [{"error": "access_denied", "state": params["state"]}]
        with self.assertRaisesRegex(oauth.SignInError, "--reconsent"):
            self.sign_in()
        self.assertEqual(self.store.records(), [])
        self.assertEqual(self.openai.calls("POST", "/api/accounts/oauth/token"), [])

    def test_sign_in_without_the_plan_scope_keeps_plan_usage_disabled(self):
        self.token_reply["scope"] = "email offline_access openid profile resource.invoke"
        record = self.sign_in()
        self.assertFalse(record.plan_usage)
        self.assertTrue(record.signed_in)
        self.assertEqual(self.notes, [oauth.PLAN_DISABLED])
        self.sign_in(reconsent=True)
        self.assertEqual(self.browser.params[-1]["prompt"], "consent")

    def test_refused_code_keeps_the_issued_client_without_replacing_the_active_account(self):
        self.openai.replies[("POST", "/api/accounts/oauth/token")] = (400, {"error": "invalid_grant"})
        with self.assertRaises(oauth.SignInError) as caught:
            self.sign_in()
        self.assertIsNone(self.store.active())
        (pending,) = self.store.records()
        self.assertEqual((pending.client_id, pending.signed_in, pending.label),
                         (ISSUED, False, "chatgpt-account#client"))
        self.assertIn("sign-in --account chatgpt-account#client", str(caught.exception))
        self.openai.replies[("POST", "/api/accounts/oauth/token")] = self.token_endpoint
        self.sign_in(account=pending.label)
        self.assertEqual(self.browser.params[-1]["client_id"], ISSUED)  # continued, not registered again
        self.assertNotIn("agent_name_hint", self.browser.params[-1])
        working = self.store.active().id

        self.browser.answers = lambda params: [{"code": "c", "state": params["state"], "client_id": "oaiapp_second"}]
        self.openai.replies[("POST", "/api/accounts/oauth/token")] = (400, {"error": "invalid_grant"})
        with self.assertRaises(oauth.SignInError):
            self.sign_in(add_account=True)
        self.assertEqual(self.store.active().id, working)
        self.assertTrue(self.store.active().plan_usage)
        with self.assertRaises(oauth.SignInError):  # never reuses the incomplete registration: registers anew
            self.sign_in(add_account=True)
        self.assertEqual(self.browser.params[-1]["client_id"], "dynamic_agent_client")
        self.assertIn("agent_name_hint", self.browser.params[-1])

    def test_the_start_address_can_be_loaded_again(self):
        browser, visit = self.browser, self.browser.visit

        def loaded_twice(url):  # a browser that reloads or prefetches still signs in
            browser.pages.append(browser.start(url))
            visit(url)
        browser.visit = loaded_twice
        record = self.sign_in()
        (status, _, headers), (callback, _, _) = browser.pages  # the second load is proven by the completed sign-in
        self.assertEqual((status, callback, record.client_id), (302, 200, ISSUED))
        self.assertEqual(headers["Location"].split("?")[0], oauth.AUTHORIZE_URL)
        self.assertEqual(len(self.openai.calls("POST", "/api/accounts/oauth/token")), 1)

    def test_a_refused_program_learns_nothing(self):
        with oauth._Callback(0, "state") as callback:
            callback.server.authorize_url = oauth.AUTHORIZE_URL + "?state=state"
            start = urllib.parse.urlsplit(callback.start_url)
            target = f"{start.path}?{start.query}"
            with mock.patch.object(oauth, "_peer_allowed", lambda address, port: False), \
                    self.assertRaises((http.client.HTTPException, OSError)):
                Browser.get(callback.port, target)
            self.assertEqual(Browser.get(callback.port, target)[0], 302)

    def test_who_may_use_the_sign_in_listener(self):
        mine, other = 1000, 4242
        cases = [  # (system, kernel release, owner of the client socket or an exception, allowed)
            ("win32", "", other, True),  # other users cannot read a Windows or macOS command line
            ("darwin", "", other, True),
            ("linux", "6.8.0", mine, True),
            ("linux", "6.8.0", other, False),
            ("linux", "6.8.0", None, False),  # in no socket table: refused outside WSL
            ("linux", "6.8.0", 0, False),
            ("linux", "6.8.0", OSError(), False),  # unreadable tables, such as procfs mounted with subset=pid
            ("linux", "5.15.167.4-microsoft-standard-WSL2", OSError(), True),
            ("linux", "6.8.0", ValueError(), False),
            ("linux", "5.15.167.4-microsoft-standard-WSL2", None, True),  # the Windows side of WSL
            ("linux", "5.15.167.4-microsoft-standard-WSL2", 0, True),
            ("linux", "5.15.167.4-microsoft-standard-WSL2", other, False),
        ]
        for system, release, owner, allowed in cases:
            def lookup(address, port, owner=owner):
                if isinstance(owner, Exception):
                    raise owner
                return owner
            with self.subTest(system=system, release=release, owner=owner), \
                    mock.patch.object(oauth.sys, "platform", system), \
                    mock.patch.object(oauth, "_peer_uid", lookup), \
                    mock.patch.object(oauth.os, "geteuid", lambda: mine, create=True), \
                    mock.patch.object(oauth.os, "uname", lambda: mock.Mock(release=release), create=True):
                self.assertEqual(oauth._peer_allowed(("127.0.0.1", 50000), 1455), allowed)

    @unittest.skipUnless(sys.platform.startswith("linux"), "/proc/net/tcp")
    def test_the_owner_of_a_loopback_peer_comes_from_the_kernel(self):
        with socket.socket() as server:
            server.bind(("127.0.0.1", 0))
            server.listen()
            port = server.getsockname()[1]
            with socket.create_connection(("127.0.0.1", port)) as client:
                self.assertEqual(oauth._peer_uid(client.getsockname(), port), os.geteuid())
                self.assertIsNone(oauth._peer_uid(("127.0.0.1", 1), port))
            try:
                mapped = socket.socket(socket.AF_INET6)
            except OSError:
                self.skipTest("no IPv6")
            with mapped:  # an IPv6 socket reaching the IPv4 listener appears in /proc/net/tcp6 only
                mapped.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
                mapped.connect(("::ffff:127.0.0.1", port))
                self.assertEqual(oauth._peer_uid(("127.0.0.1", mapped.getsockname()[1]), port), os.geteuid())

    def test_no_connection_outlives_the_listener(self):
        with socket.socket() as probe:
            with oauth._Callback(0, "state") as callback:
                probe.connect(("127.0.0.1", callback.port))
                probe.sendall(b"GET /auth/callback?state=")  # a request line that never ends
                deadline = time.monotonic() + 5
                while not callback.server.connections and time.monotonic() < deadline:
                    time.sleep(0.01)
                handlers = list(callback.server.connections.values())
            self.assertEqual(len(handlers), 1)
            self.assertFalse(handlers[0].is_alive())

    def test_plan_usage_comes_only_from_the_token_response(self):
        self.token_reply["scope"] = None  # the callback still lists every scope
        self.openai.replies[("POST", "/oauth/revoke")] = (200, None)
        with self.assertRaisesRegex(oauth.SignInError, "unusable answer; nothing was changed.$"):
            self.sign_in()
        self.assertIsNone(self.store.active())
        revoked = [form["token"] for _, _, _, form in self.openai.calls("POST", "/oauth/revoke")]
        self.assertEqual(revoked, [REFRESH])  # the session issued for the refused answer does not stay usable

    def test_a_stalled_connection_does_not_hold_the_callback(self):
        stalled = []

        def answers(params):
            port = urllib.parse.urlsplit(params["redirect_uri"]).port
            connection = socket.create_connection(("127.0.0.1", port))
            connection.sendall(b"GET /auth/callback?state=")  # never finishes its request line
            stalled.append(connection)
            return [{"code": "code-1", "state": params["state"], "client_id": ISSUED}]
        self.browser.answers = answers
        started = time.monotonic()
        self.assertEqual(self.sign_in(timeout=20).client_id, ISSUED)
        self.assertLess(time.monotonic() - started, 4)
        for connection in stalled:
            connection.close()

    def test_busy_default_port_falls_back_to_another_loopback_port(self):
        with socket.socket() as busy:
            busy.bind(("127.0.0.1", 0))
            busy.listen()
            self.sign_in(port=busy.getsockname()[1])
            redirect = urllib.parse.urlsplit(self.browser.params[0]["redirect_uri"])
            self.assertNotEqual(redirect.port, busy.getsockname()[1])
            self.assertEqual(redirect.hostname, "127.0.0.1")

    def test_no_sign_in_where_the_connecting_program_cannot_be_identified(self):
        with mock.patch.object(oauth.sys, "platform", "linux"), \
                mock.patch.object(oauth.os, "uname", lambda: mock.Mock(release="6.8.0"), create=True), \
                mock.patch.object(oauth, "_socket_tables_readable", lambda: False), \
                self.assertRaisesRegex(oauth.SignInError, "/proc/net/tcp is not readable"):
            self.sign_in()
        self.assertEqual(self.browser.opened, [])

    def test_no_browser_means_no_sign_in_and_no_printed_url(self):
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr), contextlib.redirect_stdout(stderr), \
                self.assertRaisesRegex(oauth.SignInError, "cannot open a web browser"):
            oauth.sign_in(self.transport, self.store, open_browser=lambda url: False, notify=self.notes.append)
        self.assertNotIn("authorize", stderr.getvalue())
        self.assertNotIn("state=", stderr.getvalue())

    def test_timeout_when_no_valid_callback_arrives(self):
        self.browser.answers = lambda params: [{"code": "x", "state": "wrong"}]
        with self.assertRaisesRegex(oauth.SignInError, "timed out"):
            self.sign_in(timeout=1)

    # --- ID token --------------------------------------------------------------------------------------------

    def verify(self, token, keys=None, now=None):
        fetches = []

        def fetch(force):
            fetches.append(force)
            return keys(force) if callable(keys) else (keys or {"keys": [jwk()]})
        return idtoken.verify(token, keys=fetch, client_id=ISSUED, nonce="n-1", now=now or time.time()), fetches

    def test_id_token_rules(self):
        good = claims("n-1")
        self.assertEqual(self.verify(sign(good))[0]["sub"], SUBJECT)
        rotated = {"keys": [jwk("k2")]}
        verified, fetches = self.verify(sign(good, kid="k2"), keys=lambda force: rotated if force else
                                        {"keys": [jwk()]})
        self.assertEqual(fetches, [False, True])
        with self.assertRaises(idtoken.InvalidToken) as caught:  # the header is parsed before the signature check
            _, payload, signature = sign(good).split(".")
            self.verify(f"{b64(b'{not json')}.{payload}.{signature}")
        self.assertEqual(caught.exception.reason, "malformed")
        self.assertIsNone(caught.exception.__context__)  # no exception context keeps the token's text
        short = rsa_key(1024, seed=7)
        cases = {
            "bad_signature": sign(good)[:-6] + ("AAAAAA" if not sign(good).endswith("AAAAAA") else "BBBBBB"),
            "unknown_key": sign(good, kid="missing"),
            "invalid_iss": sign({**good, "iss": "https://auth.example"}),
            "invalid_aud": sign({**good, "aud": "oaiapp_other"}),
            "invalid_azp": sign({**good, "aud": [ISSUED, "other"]}),
            "expired": sign({**good, "exp": int(time.time()) - 60}),
            "not_yet_valid": sign({**good, "iat": int(time.time()) + 120}),
            "invalid_exp": sign({**good, "exp": True}),
            "invalid_nonce": sign({**good, "nonce": "n-2"}),
            "invalid_sub": sign({**good, "sub": " "}),
            "unsupported_header": sign(good, header={"crit": ["exp"]}),
        }
        for reason, token in cases.items():
            with self.subTest(reason=reason), self.assertRaises(idtoken.InvalidToken) as caught:
                self.verify(token)
            self.assertEqual(caught.exception.reason, reason)
        self.assertEqual(self.verify(sign({**good, "aud": [ISSUED, "other"], "azp": ISSUED}))[0]["sub"], SUBJECT)
        for reason, token, keys in (
                ("ambiguous_key", sign(good), {"keys": [jwk(), jwk(e="AQAB")]}),
                ("invalid_key", sign(good, key=short), {"keys": [jwk(key=short)]}),
                ("invalid_key", sign(good), {"keys": [jwk(kty="EC")]})):
            with self.subTest(reason=reason), self.assertRaises(idtoken.InvalidToken) as caught:
                self.verify(token, keys=keys)
            self.assertEqual(caught.exception.reason, reason)
        unsigned = b64(json.dumps({"alg": "none", "kid": "k1"}).encode()) + "." + sign(good).split(".")[1] + "."
        with self.assertRaises(idtoken.InvalidToken):
            self.verify(unsigned)
        header, payload, signature = sign(good).split(".")
        with self.assertRaises(idtoken.InvalidToken):
            self.verify(f"{header}={'.'}{payload}.{signature}")

    # --- renewal ---------------------------------------------------------------------------------------------

    def signed_in(self, expires_in=3600, **changes):
        record = self.sign_in()
        saved = self.store.load(record.id)
        self.store.save(Record(**{**saved.__dict__, "expires_at": time.time() + expires_in,
                                  "earliest_refresh_at": None, **changes}))
        self.openai.requests.clear()
        return record.id

    def test_renewal_replaces_every_token_once_near_expiry(self):
        identifier = self.signed_in(expires_in=3600)
        self.assertEqual(oauth.ensure_fresh(self.transport, self.store, identifier).access_token, ACCESS)
        self.assertEqual(self.openai.requests, [])
        self.store.save(Record(**{**self.store.load(identifier).__dict__, "expires_at": time.time() + 60}))
        before = self.store.load(identifier).generation

        threads = [threading.Thread(target=oauth.ensure_fresh, args=(self.transport, self.store, identifier))
                   for _ in range(4)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(10)

        (_, _, _, form), = self.openai.calls("POST", "/api/accounts/oauth/token")
        self.assertEqual(form, {"grant_type": "refresh_token", "client_id": ISSUED, "refresh_token": REFRESH,
                                "resource": "https://api.openai.com/v1"})
        renewed = self.store.load(identifier)
        self.assertEqual((renewed.access_token, renewed.refresh_token, renewed.generation),
                         (ACCESS2, REFRESH2, before + 1))
        self.assertTrue(renewed.id_token)  # the ID token verified at sign-in is kept

    def test_renewal_waits_for_earliest_refresh_at_unless_expired(self):
        identifier = self.signed_in(expires_in=60, earliest_refresh_at=time.time() + 30)
        self.assertEqual(oauth.ensure_fresh(self.transport, self.store, identifier).access_token, ACCESS)
        self.assertEqual(self.openai.requests, [])
        self.store.save(Record(**{**self.store.load(identifier).__dict__, "expires_at": time.time() - 1}))
        self.assertEqual(oauth.ensure_fresh(self.transport, self.store, identifier).access_token, ACCESS2)

    def test_expired_session_clears_tokens_and_asks_for_a_new_sign_in(self):
        for code in ("invalid_grant", "refresh_token_expired", "refresh_token_reused"):
            with self.subTest(code=code):
                identifier = self.signed_in(expires_in=0)
                self.openai.replies[("POST", "/api/accounts/oauth/token")] = (400, {"error": code})
                with self.assertRaises(ProviderError) as caught:
                    oauth.ensure_fresh(self.transport, self.store, identifier)
                self.assertEqual((caught.exception.token, caught.exception.fatal), ("session_expired", True))
                cleared = self.store.load(identifier)
                self.assertEqual((cleared.access_token, cleared.refresh_token, cleared.signed_in), (None, None, False))
                self.assertEqual((cleared.client_id, cleared.subject), (ISSUED, SUBJECT))
                self.openai.replies[("POST", "/api/accounts/oauth/token")] = self.token_endpoint

    def test_refresh_failures_keep_the_credentials_and_ambiguous_ones_stop_the_run(self):
        identifier = self.signed_in(expires_in=0)
        for status, document, token, fatal in (
                (503, {"error": "temporarily_unavailable"}, "unavailable", True),  # refused before use: retried
                (500, {"error": "server_error"}, "server_error", True),  # may have rotated the token: the run stops
                (200, {"access_token": ACCESS2}, "invalid_response", True),  # rotated, but the successor is unusable
                (401, {"error": "invalid_client"}, "invalid_client", True)):
            with self.subTest(status=status):
                self.openai.replies[("POST", "/api/accounts/oauth/token")] = (status, document)
                with self.assertRaises((ProviderError, base.Retry)) as caught:
                    oauth.ensure_fresh(self.transport, self.store, identifier)
                self.assertEqual((caught.exception.token, caught.exception.fatal), (token, fatal))
                self.assertIs(isinstance(caught.exception, base.Retry), status == 503)
                self.assertEqual(self.store.load(identifier).refresh_token, REFRESH)

        class Unanswered:  # the renewal may have reached OpenAI, but no answer came back
            def request(self, *args, **kwargs):
                raise ProviderError("timeout")

        with self.assertRaises(ProviderError) as caught:
            oauth.ensure_fresh(Unanswered(), self.store, identifier)
        self.assertEqual((caught.exception.token, caught.exception.fatal), ("timeout", True))

    def test_renewal_without_the_plan_scope_disables_plan_usage(self):
        identifier = self.signed_in(expires_in=0)
        self.token_reply["scope"] = "openid email"
        with self.assertRaises(ProviderError) as caught:
            oauth.ensure_fresh(self.transport, self.store, identifier)
        self.assertEqual((caught.exception.token, caught.exception.fatal), ("plan_usage_disabled", True))
        self.assertFalse(self.store.load(identifier).plan_usage)

    def test_renewal_keeps_the_grant_and_the_verified_id_token(self):
        identifier = self.signed_in(expires_in=0)
        verified = self.store.load(identifier).id_token
        self.openai.replies[("POST", "/api/accounts/oauth/token")] = (200, {
            "access_token": ACCESS2, "refresh_token": REFRESH2, "token_type": "Bearer", "expires_in": 3600,
            "id_token": "unverified.id.token"})  # no `scope`: the grant is unchanged
        renewed = oauth.ensure_fresh(self.transport, self.store, identifier)
        self.assertEqual((renewed.access_token, renewed.refresh_token, renewed.id_token),
                         (ACCESS2, REFRESH2, verified))
        self.assertTrue(self.store.load(identifier).plan_usage)

    def test_renewal_with_a_malformed_scope_keeps_the_new_tokens_and_disables_plan_usage(self):
        identifier = self.signed_in(expires_in=0)
        self.openai.replies[("POST", "/api/accounts/oauth/token")] = (200, {
            "access_token": ACCESS2, "refresh_token": REFRESH2, "token_type": "Bearer", "expires_in": 3600,
            "scope": []})
        with self.assertRaises(ProviderError) as caught:
            oauth.ensure_fresh(self.transport, self.store, identifier)
        self.assertEqual((caught.exception.token, caught.exception.fatal), ("plan_usage_disabled", True))
        renewed = self.store.load(identifier)
        self.assertEqual((renewed.refresh_token, renewed.plan_usage), (REFRESH2, False))

    def test_only_requested_scopes_are_kept(self):
        identifier = self.signed_in(expires_in=0)
        self.openai.replies[("POST", "/api/accounts/oauth/token")] = (200, {
            "access_token": ACCESS2, "refresh_token": REFRESH2, "token_type": "Bearer", "expires_in": 3600,
            "scope": f"openid email offline_access {PLAN_SCOPE} api.connectors.read {REFRESH2}"})
        renewed = oauth.ensure_fresh(self.transport, self.store, identifier)
        self.assertEqual(renewed.scopes, (PLAN_SCOPE, "email", "offline_access", "openid"))
        self.assertEqual(self.store.load(identifier).scopes, renewed.scopes)

    def test_a_rejected_token_is_renewed_only_if_still_current(self):
        identifier = self.signed_in()
        self.assertEqual(oauth.ensure_fresh(self.transport, self.store, identifier, rejected="older").access_token,
                         ACCESS)
        self.assertEqual(self.openai.requests, [])
        self.assertEqual(oauth.ensure_fresh(self.transport, self.store, identifier, rejected=ACCESS).access_token,
                         ACCESS2)

    # --- sign-out --------------------------------------------------------------------------------------------

    def test_sign_out_revokes_and_keeps_the_registration(self):
        identifier = self.signed_in()
        host = self.store.host_id()
        self.openai.replies[("POST", "/oauth/revoke")] = (200, None)
        self.assertTrue(oauth.sign_out(self.transport, self.store, identifier, sleep=lambda seconds: None))
        (_, _, _, form), = self.openai.calls("POST", "/oauth/revoke")
        self.assertEqual(form, {"token": REFRESH, "token_type_hint": "refresh_token", "client_id": ISSUED})
        record = self.store.load(identifier)
        self.assertEqual((record.access_token, record.refresh_token, record.id_token, record.signed_in),
                         (None, None, None, False))
        self.assertEqual((record.client_id, record.subject, record.email), (ISSUED, SUBJECT, "dev@example.com"))
        self.assertEqual(self.store.host_id(), host)

    def test_unconfirmed_revocation_still_clears_the_tokens(self):
        identifier = self.signed_in()
        self.openai.replies[("POST", "/oauth/revoke")] = (503, {"error": "temporarily_unavailable"})
        sleeps = []
        self.assertFalse(oauth.sign_out(self.transport, self.store, identifier, sleep=sleeps.append))
        self.assertEqual(len(self.openai.calls("POST", "/oauth/revoke")), 3)
        self.assertEqual(len(sleeps), 2)
        self.assertFalse(self.store.load(identifier).signed_in)
        identifier = self.signed_in()
        self.openai.replies[("GET", "/.well-known/openid-configuration")] = (
            200, {"revocation_endpoint": "https://elsewhere.example/revoke"})
        self.assertFalse(oauth.sign_out(self.transport, self.store, identifier, sleep=sleeps.append))
        self.assertFalse(self.store.load(identifier).signed_in)

    def test_sign_out_retries_a_temporary_discovery_failure(self):
        identifier = self.signed_in()
        self.openai.replies[("GET", "/.well-known/openid-configuration")] = [
            (503, {"error": "temporarily_unavailable"}),
            (200, {"revocation_endpoint": self.openai.url + "/oauth/revoke"})]
        self.openai.replies[("POST", "/oauth/revoke")] = (200, None)
        sleeps = []
        self.assertTrue(oauth.sign_out(self.transport, self.store, identifier, sleep=sleeps.append))
        self.assertEqual(len(sleeps), 1)
        self.assertEqual(len(self.openai.calls("POST", "/oauth/revoke")), 1)

    def test_status_never_prints_tokens(self):
        self.signed_in()
        output = io.StringIO()
        self.openai.replies[("GET", "/v1/models")] = (200, {"models": [
            {"slug": "gpt-6.2-sol", "display_name": "GPT-6.2 Sol", "visibility": "list"},
            {"slug": ACCESS, "display_name": "Echo", "visibility": "list"},  # a session token is never printed
            {"slug": "gpt-echo", "display_name": f"Echo {REFRESH}", "visibility": "list"},
            {"slug": "hidden-model", "display_name": "Hidden", "visibility": "hide"}]})
        with mock.patch("crab_risk_scan.analysis.chatgpt.store.state_dir", return_value=self.root), \
                mock.patch.object(commands, "_transport", return_value=self.transport), \
                contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
            status = commands.run_status(argparse.Namespace(models=True, network_policy=[]))
        self.assertEqual(status, 0)
        text = output.getvalue()
        self.assertIn("dev@example.com (active)", text)
        self.assertIn("ChatGPT plan usage: enabled", text)
        self.assertIn("gpt-6.2-sol (GPT-6.2 Sol)", text)
        self.assertNotIn("hidden-model", text)
        self.assertNotIn("gpt-echo", text)
        self.assert_no_tokens(text)
        self.assertNotIn(self.store.load(self.store.active().id).id_token, text)


class StoreTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name) / "chatgpt"
        self.store = Store(self.root)

    def test_host_id_is_created_once(self):
        first = self.store.host_id()
        self.assertRegex(first, r"^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-4")
        self.assertEqual(Store(self.root).host_id(), first)

    def test_records_round_trip_and_same_email_registrations_get_distinct_labels(self):
        one = Record(client_id="oaiapp_one_111111", subject="s1", email="dev@example.com", scopes=(PLAN_SCOPE,),
                     access_token=ACCESS, refresh_token=REFRESH, id_token="id.token.x", signed_in=True)
        two = Record(client_id="oaiapp_two_222222", subject="s2", email="dev@example.com")
        self.store.save(one)
        self.store.save(two)
        loaded = self.store.load(one.id)
        self.assertEqual((loaded.access_token, loaded.refresh_token, loaded.plan_usage), (ACCESS, REFRESH, True))
        self.assertIsNone(self.store.load(one.id, include_tokens=False).access_token)
        self.assertTrue(self.store.load(one.id, include_tokens=False).plan_usage)
        self.assertEqual(sorted(r.label for r in self.store.records()),
                         ["dev@example.com#111111", "dev@example.com#222222"])
        self.assertIsNone(self.store.find("dev@example.com"))
        self.assertEqual(self.store.find("dev@example.com#222222").client_id, two.client_id)

    @unittest.skipUnless(os.name == "nt", "Windows data protection")
    def test_windows_tokens_are_sealed_for_the_current_user(self):
        record = Record(client_id="oaiapp_sealed", access_token=ACCESS, refresh_token=REFRESH, signed_in=True)
        self.store.save(record)
        path = self.root / "accounts" / f"{record.id}.json"
        raw = path.read_text()
        self.assertNotIn(ACCESS, raw)
        self.assertNotIn(REFRESH, raw)
        document = json.loads(raw)
        document["access_token"]["dpapi"] = base64.b64encode(b"not sealed").decode()
        path.write_text(json.dumps(document))
        self.assertIsNone(self.store.load(record.id).access_token)
        self.assertFalse(self.store.load(record.id).signed_in)

    @unittest.skipUnless(os.name == "nt", "Windows network paths")
    def test_store_refuses_a_network_path_before_touching_it(self):
        for root in (r"\\fileserver\share\crab", "//fileserver/share/crab", "\\\\?\\UNC\\fileserver\\share\\crab"):
            with self.subTest(root=root), self.assertRaisesRegex(StoreError, "local disk"):
                Store(root)
        with mock.patch.dict(os.environ, {"LOCALAPPDATA": r"\\fileserver\share"}), \
                self.assertRaisesRegex(StoreError, "local disk"):
            Store()

    @unittest.skipIf(os.name == "nt", "POSIX permissions")
    def test_posix_store_fails_closed_when_not_private(self):
        record = Record(client_id="oaiapp_private", access_token=ACCESS, refresh_token=REFRESH, signed_in=True)
        self.store.save(record)
        path = self.root / "accounts" / f"{record.id}.json"
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(os.stat(self.root / "accounts").st_mode), 0o700)
        os.chmod(path, 0o644)
        with self.assertRaisesRegex(StoreError, "chmod 600"):
            self.store.load(record.id)
        os.chmod(path, 0o600)
        os.chmod(self.root, 0o755)
        with self.assertRaisesRegex(StoreError, "chmod 700"):
            self.store.load(record.id)
        os.chmod(self.root, 0o700)
        target = path.with_name("elsewhere.json")
        path.rename(target)
        os.symlink(target, path)
        with self.assertRaisesRegex(StoreError, "not a link"):
            self.store.load(record.id)

    @unittest.skipIf(os.name == "nt", "POSIX links")
    def test_store_refuses_a_linked_application_folder(self):
        real = self.root.parent / "synced-folder"
        real.mkdir()
        os.symlink(real, self.root.parent / "linked")
        with self.assertRaisesRegex(StoreError, "not a link"):
            Store(self.root.parent / "linked" / "chatgpt").save(Record(client_id="oaiapp_x", access_token=ACCESS))
        self.assertEqual(list(real.iterdir()), [])

    @unittest.skipIf(os.name == "nt", "POSIX permissions")
    def test_store_refuses_an_application_folder_others_can_write(self):
        os.chmod(self.root.parent, 0o775)
        self.addCleanup(os.chmod, self.root.parent, 0o700)
        with self.assertRaisesRegex(StoreError, "writable by group or others"):
            self.store.save(Record(client_id="oaiapp_x", access_token=ACCESS))

    @unittest.skipIf(os.name == "nt", "POSIX links")
    def test_store_refuses_a_link_inside_a_folder_others_can_change(self):
        real = self.root.parent / "real"
        real.mkdir(mode=0o700)
        shared = self.root.parent / "shared"
        shared.mkdir()
        os.symlink(real, shared / "config")  # whoever can write `shared` can point `config` elsewhere later
        os.chmod(shared, 0o777)
        with self.assertRaisesRegex(StoreError, "can be changed by other users"):
            Store(shared / "config" / "crab-risk-scan" / "chatgpt").save(
                Record(client_id="oaiapp_x", access_token=ACCESS))
        self.assertEqual(list(real.iterdir()), [])
        os.chmod(shared, 0o755)
        record = Record(client_id="oaiapp_x", access_token=ACCESS)
        Store(shared / "config" / "crab-risk-scan" / "chatgpt").save(record)  # followed through the link
        self.assertTrue((real / "crab-risk-scan" / "chatgpt" / "accounts" / f"{record.id}.json").is_file())

    @unittest.skipIf(os.name == "nt", "POSIX permissions")
    def test_store_refuses_a_folder_above_it_that_others_can_change(self):
        shared = self.root.parent / "shared"
        shared.mkdir()
        store = Store(shared / "crab-risk-scan" / "chatgpt")
        for mode in (0o777, 0o775):  # group write counts too, whatever the group
            os.chmod(shared, mode)
            with self.subTest(mode=oct(mode)), self.assertRaisesRegex(StoreError, "can be changed by other users"):
                store.save(Record(client_id="oaiapp_x", access_token=ACCESS))
        self.assertEqual(list(shared.iterdir()), [])
        os.chmod(shared, 0o1777)  # sticky, like /tmp: others cannot rename what they do not own
        record = Record(client_id="oaiapp_x", access_token=ACCESS)
        store.save(record)
        self.assertEqual(store.load(record.id).access_token, ACCESS)

    @unittest.skipIf(os.name == "nt", "POSIX permissions")
    def test_missing_folders_above_the_store_are_created_private(self):
        previous = os.umask(0o002)  # a user-private-group umask leaves mkdir -p folders group-writable
        self.addCleanup(os.umask, previous)
        record = Record(client_id="oaiapp_x", access_token=ACCESS)
        Store(self.root.parent / "new" / "deeper" / "crab-risk-scan" / "chatgpt").save(record)
        for folder in ("new", "new/deeper", "new/deeper/crab-risk-scan"):
            self.assertEqual(stat.S_IMODE(os.stat(self.root.parent / folder).st_mode), 0o700, folder)

    def test_lock_serializes_holders(self):
        order = []
        identifier = Record(client_id="oaiapp_lock").id

        def hold(name):
            with self.store.lock(identifier):
                order.append(f"{name}+")
                time.sleep(0.05)
                order.append(f"{name}-")
        threads = [threading.Thread(target=hold, args=(name,)) for name in "ab"]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(10)
        self.assertIn(order, (["a+", "a-", "b+", "b-"], ["b+", "b-", "a+", "a-"]))


if __name__ == "__main__":
    unittest.main()
