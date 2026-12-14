"""Network policy: loading, origins and enforcement at every transfer CRAB makes.

Every transfer test runs against local listeners that count accepted connections, so "not
contacted" means no TCP connection at all, and each denial has a positive control.
"""
import argparse
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import jsonschema

from crab_risk_scan import engines, netpolicy, pipeline, runner
from crab_risk_scan import worker as worker_module
from crab_risk_scan.netpolicy import PolicyDenied, PolicyError

ROOT = Path(__file__).resolve().parents[1]
TLS = ROOT / "tests" / "fixtures" / "tls"
SCHEMA = json.loads((ROOT / "crab_risk_scan/schemas/network-policy-v1.schema.json").read_text(encoding="utf-8"))
REPORT = json.loads((ROOT / "tests/fixtures/report-v3.json").read_text(encoding="utf-8"))
TOKEN = "SYNTHETIC_POLICY_TOKEN_5678"


class Listener:
    """A local HTTP or HTTPS server that counts accepted connections and records each request."""

    def __init__(self, status=200, body=b"ok", headers=None, *, tls=False, routes=None):
        self.accepts = 0
        self.requests = []
        listener = self
        context = None
        if tls:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(TLS / "localhost.pem")

        class Handler(BaseHTTPRequestHandler):
            def handle_one(self):
                length = int(self.headers.get("Content-Length") or 0)
                listener.requests.append({"method": self.command, "path": self.path, "headers": dict(self.headers),
                                          "body": self.rfile.read(length)})
                code, data, extra = (routes or {}).get(self.path, (status, body, headers or {}))
                self.send_response(code)
                for key, value in extra.items():
                    self.send_header(key, value.replace("{port}", str(listener.port)))
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            do_GET = do_POST = do_CONNECT = handle_one

            def log_message(self, *args):
                pass

        class Server(ThreadingHTTPServer):
            daemon_threads = True

            def get_request(self):
                connection, address = self.socket.accept()
                listener.accepts += 1
                if context is not None:
                    try:
                        connection = context.wrap_socket(connection, server_side=True)
                    except OSError:
                        connection.close()
                        raise
                return connection, address

        self.server = Server(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        self.url = f"https://localhost:{self.port}" if tls else f"http://127.0.0.1:{self.port}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.server.shutdown()
        self.server.server_close()


def restricted(*entries, **extra):
    return {"version": 1, "mode": "restricted",
            "allow": [{"origin": origin, "purposes": list(purposes)} for origin, purposes in entries], **extra}


class Folder(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.base = Path(self.folder.name)
        self.addCleanup(self.folder.cleanup)

    def write(self, document, name="policy.json"):
        path = self.base / name
        path.write_text(document if isinstance(document, str) else json.dumps(document), encoding="utf-8")
        return path

    def policy(self, document, *, system=False):
        path = self.write(document, "system.json" if system else "policy.json")
        if system:
            return netpolicy.load(environ={}, system_path=path)
        return netpolicy.load([path], environ={}, system_path=None)


class PlaintextRemoteTests(unittest.TestCase):
    CASES = {
        None: False, "": False,
        "https://crab.example.com": False, "https://10.0.0.5:8443": False,
        "http://127.0.0.1": False, "http://127.0.0.1:9/x": False, "http://localhost:8080": False,
        "http://LOCALHOST": False, "http://[::1]:9": False, "http://ci.localhost": True, "http://a.b.localhost:1": True,
        "http://crab.example.com": True, "HTTP://crab.example.com": True, "http://127.0.0.2": True,
        "http://[::2]": True, "http://10.0.0.5:8080": True, "http://api:8080": True, "http://localhost.": True,
        "http://localhostx": True, "http://notlocalhost": True, "http://0.0.0.0": True,
    }

    def test_plaintext_remote_matches_the_ci_rule(self):
        for url, expected in self.CASES.items():
            with self.subTest(url=url):
                self.assertIs(netpolicy.plaintext_remote(url), expected)
                self.assertIs(runner.base_is_insecure(url), expected)
                self.assertIs(worker_module.plaintext_server(url), expected)
        for host in ("localhost", "127.0.0.1", "::1"):
            self.assertTrue(netpolicy.loopback_host(host))
        for host in ("", "127.0.0.2", "localhost.", "example.com", "x.localhost", "a.b.localhost"):
            self.assertFalse(netpolicy.loopback_host(host))


class OriginTests(unittest.TestCase):
    def test_origins_are_canonical_and_ambiguous_hosts_are_refused(self):
        canonical = {
            "https://Crab.Example.com": "https://crab.example.com:443",
            "https://crab.example.com:443/": "https://crab.example.com:443",
            "https://bücher.example/x?y=1": "https://xn--bcher-kva.example:443",
            "http://127.0.0.1:8080/api": "http://127.0.0.1:8080",
            "http://[::1]:9": "http://[::1]:9",
            "https://[0:0::1]": "https://[::1]:443",
        }
        for url, expected in canonical.items():
            with self.subTest(url=url):
                self.assertEqual(netpolicy.origin(url)[0], expected)
        self.assertEqual(netpolicy.origin("https://Crab.Example.com:443/a%2Fb?x=1#f")[1],
                         "https://crab.example.com/a%2Fb?x=1")
        for url in ("http://localhost:8080", "http://crab.example.com", "https://127.1", "https://0x7f.0.0.1",
                    "https://a..b", "https://crab.example.com.", "https://user:pw@crab.example.com",
                    "https://crab.example.com:0", "https://crab.example.com:", "https://crab%2eexample.com",
                    "ftp://crab.example.com", "https://crab .example.com", "https://crab.example.com\\@evil",
                    "https://[fe80::1%25eth0]", "https://crab.example.com:99999", "https://-crab.example.com",
                    "https://crab.example.com\t"):
            with self.subTest(url=url), self.assertRaises(ValueError):
                netpolicy.origin(url)
        for url in ("https://crab.example.com/api", "https://crab.example.com?x", "https://crab.example.com#"):
            with self.subTest(url=url), self.assertRaises(ValueError):
                netpolicy.origin(url, entry=True)


class LoadingTests(Folder):
    @unittest.skipUnless(sys.platform == "linux", "Linux user namespaces")
    def test_unmapped_policy_owner_is_refused_with_isolation_hint(self):
        with mock.patch.object(os, "geteuid", return_value=0):
            for uid in (65534, 12345):
                with self.subTest(uid=uid), mock.patch.object(os, "fstat", return_value=SimpleNamespace(st_uid=uid)):
                    with self.assertRaisesRegex(PolicyError, "every directory") as caught:
                        netpolicy.load(environ={}, system_path=Path("/etc/crab-risk-scan/network-policy.json"))
                    self.assertEqual("UID 65534" in str(caught.exception), uid == 65534)
                    self.assertEqual("--network none" in str(caught.exception), uid == 65534)

    def test_documentation_examples_are_valid_policies(self):
        text = (ROOT / "docs/network.md").read_text(encoding="utf-8")
        examples = re.findall(r"```json\n(.*?)```", text, re.DOTALL)
        self.assertGreaterEqual(len(examples), 2)
        for example in examples:
            document = json.loads(example)
            jsonschema.Draft202012Validator(SCHEMA).validate(document)
            self.assertTrue(self.policy(document).active)

    def test_invalid_policies_fail_closed_without_echoing_content(self):
        secret = "SECRET_IN_POLICY_FILE"
        cases = {
            "unknown key": {"version": 1, "mode": "offline", "extra": secret},
            "boolean version": {"version": True, "mode": "offline"},
            "version 2": {"version": 2, "mode": "offline"},
            "offline with allow": {"version": 1, "mode": "offline", "allow": []},
            "unknown mode": {"version": 1, "mode": secret},
            "plain http": restricted(("http://crab.example.com", ["upload"])),
            "localhost http": restricted(("http://localhost:8080", ["upload"])),
            "origin with path": restricted(("https://crab.example.com/api", ["upload"])),
            "unknown purpose": restricted(("https://crab.example.com", ["everything"])),
            "no purposes": restricted(("https://crab.example.com", [])),
            "extra entry key": {"version": 1, "mode": "restricted",
                                "allow": [{"origin": "https://a.example", "purposes": ["upload"], "x": 1}]},
            "engine_network value": restricted(engine_network="yes"),
            "ca_file outside the system policy": restricted(ca_file=str(TLS / "ca.pem")),
            "duplicate key": '{"version": 1, "mode": "offline", "mode": "restricted"}',
            "not JSON": f"// {secret}\n" + '{"version": 1, "mode": "offline"}',
            "too large": json.dumps(restricted(("https://a.example", ["upload"]))) + " " * netpolicy.POLICY_LIMIT,
            "too many entries": restricted(*[(f"https://h{index}.example", ["upload"]) for index in range(257)]),
        }
        for name, document in cases.items():
            with self.subTest(name), self.assertRaises(PolicyError) as caught:
                self.policy(document)
            self.assertNotIn(secret, str(caught.exception))
        with self.assertRaises(PolicyError):
            netpolicy.load([self.base / "missing.json"], environ={}, system_path=None)
        with self.assertRaises(PolicyError):
            netpolicy.load(environ={netpolicy.ENVIRONMENT: str(self.base / "missing.json")}, system_path=None)
        with self.assertRaises(PolicyError):
            netpolicy.load([self.base], environ={}, system_path=None)

    def test_missing_system_file_means_no_policy_and_a_broken_one_fails(self):
        self.assertFalse(netpolicy.load(environ={}, system_path=self.base / "absent.json").active)
        with self.assertRaises(PolicyError):
            netpolicy.load(environ={}, system_path=self.base)
        link = self.base / "dangling.json"
        try:
            os.symlink(self.base / "gone.json", link)
        except OSError:
            pass
        else:
            with self.assertRaisesRegex(PolicyError, "dangling" if os.name == "posix" else "dangling|reparse point"):
                netpolicy.load(environ={}, system_path=link)
        # Opening a network path could already authenticate to a remote host.
        with mock.patch("os.lstat", side_effect=AssertionError("file system access")), \
                mock.patch("os.open", side_effect=AssertionError("file system access")):
            for path in ("//host/share/policy.json", "\\\\host\\share\\policy.json", "\\\\?\\C:\\policy.json"):
                with self.subTest(path=path), self.assertRaisesRegex(PolicyError, "network and device paths"):
                    netpolicy.load([path], environ={}, system_path=None)
                with self.subTest(system=path), self.assertRaisesRegex(PolicyError, "network and device paths"):
                    netpolicy.load(environ={}, system_path=path)

    def test_extra_policies_only_narrow_the_system_policy(self):
        a, b, c = "https://a.example", "https://b.example", "https://c.example"
        system = self.write(restricted((a, ["upload", "engines"]), (b, ["upload"]), engine_network="allow"),
                            "system.json")
        environment = self.write(restricted((a, ["upload", "engines"]), (c, ["upload"]), engine_network="allow"),
                                 "environment.json")
        flag = self.write(restricted((a, ["upload"]), (b, ["upload"]), (c, ["upload"]), engine_network="deny"),
                          "flag.json")
        policy = netpolicy.load([flag], environ={netpolicy.ENVIRONMENT: str(environment)}, system_path=system)
        self.assertEqual(policy.allow, {("https://a.example:443", "upload")})
        self.assertFalse(policy.engine_network)
        self.assertEqual(policy.check(a + "/api", "upload"), a + "/api")
        for url, purpose in ((a, "engines"), (b, "upload"), (c, "upload"), (a, "analysis")):
            with self.subTest(url=url, purpose=purpose), self.assertRaises(PolicyDenied):
                policy.check(url, purpose)
        offline = self.write({"version": 1, "mode": "offline"}, "offline.json")
        policy = netpolicy.load([offline], environ={}, system_path=system)
        self.assertEqual(policy.mode, "offline")
        with self.assertRaisesRegex(PolicyDenied, "offline"):
            policy.check(a, "upload")
        with self.assertRaises(PolicyDenied):
            policy.require_engine_network("--online")
        self.assertIsNone(netpolicy.load([system], environ={}, system_path=None).ca_file)

    @unittest.skipUnless(os.name == "posix", "POSIX ownership and modes")
    def test_system_policy_must_not_be_writable_by_others(self):
        path = self.write({"version": 1, "mode": "offline"}, "system.json")
        os.chmod(path, 0o666)
        with self.assertRaisesRegex(PolicyError, "writable by group or others"):
            netpolicy.load(environ={}, system_path=path)
        os.chmod(path, 0o644)
        os.chmod(self.base, 0o777)
        self.addCleanup(os.chmod, self.base, 0o700)
        with self.assertRaisesRegex(PolicyError, "directory"):
            netpolicy.load(environ={}, system_path=path)

    def tree(self, name, mode=0o755):
        path = self.base / name
        path.mkdir(parents=True)
        os.chmod(path, mode)
        return path

    @unittest.skipUnless(os.name == "posix", "POSIX ownership and modes")
    def test_every_ancestor_of_the_system_policy_and_ca_file_is_checked(self):
        offline = json.dumps({"version": 1, "mode": "offline"})
        writable = self.tree("open", 0o777)
        hidden = self.tree("open/conf")
        (hidden / "system.json").write_text(offline, encoding="utf-8")
        ca = hidden / "ca.pem"
        shutil.copyfile(TLS / "ca.pem", ca)
        # Another account could replace "conf", or create the missing policy, inside "open".
        for path in (hidden / "system.json", writable / "absent.json", hidden / "absent.json"):
            with self.subTest(path=path.name), self.assertRaisesRegex(PolicyError, "directory|others can write"):
                netpolicy.load(environ={}, system_path=path)
        # A trusted link whose target lies behind the writable directory redirects the fixed path.
        trusted = self.tree("etc")
        os.symlink(hidden, trusted / "crab-risk-scan")
        with self.assertRaisesRegex(PolicyError, "directory"):
            netpolicy.load(environ={}, system_path=trusted / "crab-risk-scan" / "system.json")
        # A link inside the writable directory, even to a trusted policy, could be swapped.
        safe = self.tree("safe")
        system = safe / "system.json"
        system.write_text(offline, encoding="utf-8")
        os.symlink(safe, writable / "link")
        with self.assertRaisesRegex(PolicyError, "directory"):
            netpolicy.load(environ={}, system_path=writable / "link" / "system.json")
        # The CA file follows the same rules, directly and through a link.
        os.symlink(hidden, safe / "certs")
        for path in (ca, safe / "certs" / "ca.pem"):
            system.write_text(json.dumps(restricted(ca_file=str(path))), encoding="utf-8")
            with self.subTest(ca=str(path)), self.assertRaisesRegex(PolicyError, "ca_file.*directory"):
                netpolicy.load(environ={}, system_path=system)
        # Positive controls: trusted links (such as /etc -> private/etc on macOS) and a sticky directory.
        shutil.copyfile(TLS / "ca.pem", safe / "ca.pem")
        os.symlink(safe, trusted / "linked")
        system.write_text(json.dumps(restricted(ca_file=str(trusted / "linked" / "ca.pem"))), encoding="utf-8")
        policy = netpolicy.load(environ={}, system_path=trusted / "linked" / "system.json")
        self.assertIn("BEGIN CERTIFICATE", policy.ca_data)
        # A missing policy behind trusted links only (macOS /etc -> private/etc) means no policy.
        for path in (trusted / "linked" / "absent.json", trusted / "linked" / "missing" / "absent.json"):
            with self.subTest(absent=str(path)):
                self.assertFalse(netpolicy.load(environ={}, system_path=path).active)
        sticky = self.tree("sticky", 0o1777)
        (sticky / "system.json").write_text(offline, encoding="utf-8")
        self.assertEqual(netpolicy.load(environ={}, system_path=sticky / "system.json").mode, "offline")
        with self.assertRaisesRegex(PolicyError, "others can write"):
            netpolicy.load(environ={}, system_path=sticky / "absent.json")

    @unittest.skipUnless(os.name == "nt", "Windows junctions")
    def test_reparse_points_on_the_system_policy_path_are_refused(self):
        import _winapi
        real = self.tree("real")
        system = real / "system.json"
        shutil.copyfile(TLS / "ca.pem", real / "ca.pem")
        system.write_text(json.dumps({"version": 1, "mode": "offline"}), encoding="utf-8")
        _winapi.CreateJunction(str(real), str(self.base / "junction"))
        self.assertEqual(netpolicy.load(environ={}, system_path=system).mode, "offline")
        for path in (self.base / "junction" / "system.json", self.base / "junction" / "absent.json"):
            with self.subTest(path=path.name), self.assertRaisesRegex(PolicyError, "reparse point"):
                netpolicy.load(environ={}, system_path=path)
        system.write_text(json.dumps(restricted(ca_file=str(self.base / "junction" / "ca.pem"))), encoding="utf-8")
        with self.assertRaisesRegex(PolicyError, "ca_file.*reparse point"):
            netpolicy.load(environ={}, system_path=system)


class TransportTests(Folder):
    def test_refused_destinations_are_never_contacted(self):
        with Listener(201, json.dumps({"id": 7}).encode()) as server:
            other = restricted((f"http://127.0.0.1:{server.port + 1 if server.port < 65535 else 1}", ["upload"]),
                               (server.url, ["server"]))
            result = runner.upload(server.url, "demo", TOKEN, REPORT, policy=self.policy(other))
            self.assertEqual((result["reason"], server.accepts), ("network_policy", 0))
            self.assertNotIn(TOKEN, json.dumps(result))
            allowed = self.policy(restricted((server.url, ["upload"])))
            result = runner.upload(server.url, "demo", TOKEN, REPORT, policy=allowed)
        self.assertEqual((result["status"], result["scan_id"], server.accepts), ("uploaded", 7, 1))
        [request] = server.requests
        self.assertEqual((request["method"], request["path"]), ("POST", "/api/v1/projects/demo/scans"))
        self.assertEqual(request["headers"]["Authorization"], f"Bearer {TOKEN}")
        self.assertEqual(json.loads(request["body"])["report"], REPORT)

    def test_proxy_settings_are_ignored_under_a_policy(self):
        with Listener(201, b"{}") as server, Listener(502) as proxy:
            proxies = {"HTTP_PROXY": proxy.url, "http_proxy": proxy.url, "HTTPS_PROXY": proxy.url,
                       "https_proxy": proxy.url, "ALL_PROXY": proxy.url, "all_proxy": proxy.url, "NO_PROXY": "",
                       "no_proxy": ""}
            with mock.patch.dict(os.environ, proxies):
                # A non-local download still uses the configured proxy.
                with self.assertRaises(urllib.error.HTTPError):
                    netpolicy.NO_POLICY.open("http://example.invalid/file", "engines", timeout=5)
                self.assertEqual(proxy.accepts, 1)
                policy = self.policy(restricted((server.url, ["upload", "server"])))
                for active in (netpolicy.NO_POLICY, policy):
                    result = runner.upload(server.url, "demo", TOKEN, REPORT, policy=active)
                    self.assertEqual(result["status"], "uploaded", result)
                    client = worker_module.Client(server.url, TOKEN, policy=active)
                    self.assertEqual(client.request("POST", "/workers/claim", {}), (201, {}))
        self.assertEqual((proxy.accepts, server.accepts), (1, 4))
        self.assertNotIn("Authorization", proxy.requests[0]["headers"])
        for request in server.requests:
            self.assertEqual(request["headers"]["Authorization"], f"Bearer {TOKEN}")

    def test_download_redirects_are_checked_hop_by_hop(self):
        with Listener(200, b"payload") as target, Listener() as forbidden:
            for code in (301, 302, 303, 307, 308):
                routes = {"/start": (code, b"", {"Location": f"{target.url}/file"}),
                          "/denied": (code, b"", {"Location": f"{forbidden.url}/file"}),
                          "/relative": (code, b"", {"Location": "/hop"}),
                          "/hop": (code, b"", {"Location": f"//127.0.0.1:{target.port}/file"}),
                          "/loop": (code, b"", {"Location": "/loop"})}
                with Listener(routes=routes) as origin, self.subTest(code=code):
                    allowed = restricted((origin.url, ["engines"]), (target.url, ["engines"]))
                    fetch = self.policy(allowed).opener("engines")
                    for path in ("/start", "/relative"):
                        with fetch(f"{origin.url}{path}", timeout=10) as response:
                            self.assertEqual(response.read(), b"payload")
                    with self.assertRaises(PolicyDenied):
                        fetch(f"{origin.url}/denied", timeout=10)
                    with self.assertRaises(urllib.error.HTTPError):
                        fetch(f"{origin.url}/loop", timeout=10)
            self.assertEqual(forbidden.accepts, 0)
            # Positive control: the forbidden listener is reachable.
            with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(forbidden.url, timeout=10):
                pass
            self.assertEqual(forbidden.accepts, 1)

    def test_requests_with_credentials_or_data_never_follow_redirects(self):
        with Listener(201, b"{}") as second:
            routes = {"/api/v1/projects/demo/scans": (307, b"", {"Location": f"{second.url}/collect"})}
            with Listener(routes=routes) as first:
                both = ["upload", "analysis"]
                policy = self.policy(restricted((first.url, both), (second.url, both)))
                result = runner.upload(first.url, "demo", TOKEN, REPORT, policy=policy)
                self.assertEqual((result["reason"], first.accepts, second.accepts), ("http_307", 1, 0))
                request = urllib.request.Request(first.url, headers={"Authorization": f"Bearer {TOKEN}"})
                with self.assertRaises(ValueError):
                    policy.open(request, "analysis", timeout=10, follow=True)
                with self.assertRaises(ValueError):
                    policy.open(urllib.request.Request(first.url, data=b"x"), "analysis", timeout=10, follow=True)

    def test_analysis_is_refused_unless_listed(self):
        policy = self.policy(restricted(("https://provider.example", ["upload"])))
        with self.assertRaisesRegex(PolicyDenied, "analysis"):
            policy.check("https://provider.example/v1/analyze", "analysis")


class TlsTests(Folder):
    def setUp(self):
        super().setUp()
        self.ca = self.base / "ca.pem"
        shutil.copyfile(TLS / "ca.pem", self.ca)
        if os.name == "posix":
            os.chmod(self.ca, 0o600)

    def system(self, document):
        return self.policy(document, system=True)

    def test_operator_ca_is_trusted_and_environment_trust_and_key_logs_are_ignored(self):
        keylog = self.base / "keys.log"
        with Listener(200, b"tls ok", tls=True) as server:
            entry = (server.url, ["engines"])
            with mock.patch.dict(os.environ, {"SSLKEYLOGFILE": str(keylog)}):
                with self.system(restricted(entry, ca_file=str(self.ca))).opener("engines")(server.url,
                                                                                            timeout=10) as response:
                    self.assertEqual(response.read(), b"tls ok")
            self.assertFalse(keylog.exists())
            self.assertEqual(len(server.requests), 1)
            # A CA injected through the environment is not trusted, and nothing reaches the server.
            with mock.patch.dict(os.environ, {"SSL_CERT_FILE": str(self.ca), "SSL_CERT_DIR": str(self.base)}):
                with self.assertRaises(urllib.error.URLError) as caught:
                    self.system(restricted(entry)).opener("engines")(server.url, timeout=10)
            self.assertIsInstance(caught.exception.reason, ssl.SSLCertVerificationError)
            # The certificate names localhost, not 127.0.0.1.
            numeric = f"https://127.0.0.1:{server.port}"
            with self.assertRaises(urllib.error.URLError) as caught:
                self.system(restricted((numeric, ["engines"]), ca_file=str(self.ca))).opener("engines")(numeric,
                                                                                                         timeout=10)
            self.assertIsInstance(caught.exception.reason, ssl.SSLCertVerificationError)
            self.assertEqual(len(server.requests), 1)

    def test_https_to_http_redirects_are_refused(self):
        with Listener(200, b"plain") as plain:
            with Listener(routes={"/": (302, b"", {"Location": f"{plain.url}/x"})}, tls=True) as secure:
                policy = self.system(restricted((secure.url, ["engines"]), (plain.url, ["engines"]),
                                                ca_file=str(self.ca)))
                with self.assertRaisesRegex(PolicyDenied, "https to http"):
                    policy.opener("engines")(secure.url + "/", timeout=10)
            self.assertEqual(plain.accepts, 0)


class CommandTests(Folder):
    def run_cli(self, *args, environ=None):
        env = {key: value for key, value in os.environ.items()
               if not key.startswith(("GITHUB_", "GITLAB_", "CI_", "BUILD_", "SYSTEM_", "RUNNER_"))
               and key not in ("CRAB_TOKEN", "TF_BUILD", "JENKINS_URL", netpolicy.ENVIRONMENT)}
        env.update(environ or {})
        return subprocess.run([sys.executable, "-m", "crab_risk_scan", *map(str, args)], capture_output=True,
                              text=True, cwd=ROOT, env=env, timeout=300)

    def test_ci_exit_status_with_a_refused_upload(self):
        clean = self.base / "clean"
        clean.mkdir()
        offline = self.write({"version": 1, "mode": "offline"})
        with Listener(201, b"{}") as server:
            common = ("--engines", "none", "--server", server.url, "--project", "demo", "--token", TOKEN,
                      "--network-policy", offline)
            cases = (((clean, "--output-dir", self.base / "a"), 0), ((clean, "--output-dir", self.base / "b",
                                                                       "--require-upload"), 2),
                     (("examples/demo", "--output-dir", self.base / "c"), 1),
                     (("examples/demo", "--output-dir", self.base / "d", "--no-fail"), 0))
            for args, expected in cases:
                with self.subTest(args=args[1:]):
                    completed = self.run_cli("ci", *args, *common)
                    self.assertEqual(completed.returncode, expected, completed.stderr)
                    self.assertIn("network_policy", completed.stderr)
                    record = json.loads((Path(args[2]) / "crab-run.json").read_text(encoding="utf-8"))
                    self.assertEqual(record["upload"]["reason"], "network_policy")
                    self.assertTrue((Path(args[2]) / "report.json").is_file())
                    for text in (completed.stdout, completed.stderr, json.dumps(record)):
                        self.assertNotIn(TOKEN, text)
            invalid = self.write("{", "invalid.json")
            completed = self.run_cli("ci", clean, "--engines", "none", "--server", server.url, "--project", "demo",
                                     "--token", TOKEN, "--output-dir", self.base / "e", "--network-policy", invalid)
            self.assertEqual(completed.returncode, 2)
            self.assertFalse((self.base / "e").exists())
        self.assertEqual(server.accepts, 0)

    def test_online_scans_are_refused_before_engines_start(self):
        offline = self.write({"version": 1, "mode": "offline"}, "offline.json")
        closed = self.write(restricted(("https://crab.example.com", ["upload"])), "closed.json")
        attested = self.write(restricted(("https://crab.example.com", ["upload"]), engine_network="allow"), "open.json")
        for path in (offline, closed):
            completed = self.run_cli("scan", "examples/demo", "--engines", "none", "--online", "--network-policy", path)
            self.assertEqual(completed.returncode, 2, completed.stderr)
            self.assertIn("--online is refused by the network policy", completed.stderr)
        completed = self.run_cli("scan", "examples/demo", "--engines", "none", "--online", "--network-policy", attested)
        self.assertEqual(completed.returncode, 1, completed.stderr)
        options = pipeline.ScanOptions(ROOT / "examples/demo", engines="none", offline=False,
                                       network_policy=netpolicy.load([closed], environ={}, system_path=None))
        with mock.patch.object(engines, "run_engines", side_effect=AssertionError("engines started")), \
                self.assertRaises(PolicyDenied):
            pipeline.execute(options)

    def test_engine_install_and_database_update_follow_the_policy(self):
        offline = self.write({"version": 1, "mode": "offline"}, "offline.json")
        completed = self.run_cli("engines", "install", "--dest", self.base / "engines", "--engine", "gitleaks",
                                 "--network-policy", offline)
        self.assertEqual(completed.returncode, 2)
        self.assertIn("the network policy is offline and refuses engines transfers to https://github.com:443",
                      completed.stdout)
        completed = self.run_cli("db", "update", "--cache-dir", self.base / "cache", "--network-policy", offline)
        self.assertEqual(completed.returncode, 2)
        self.assertIn("trivy: failed refused by the network policy", completed.stdout)
        self.assertIn("osv: failed 0/", completed.stdout)


class EngineTests(Folder):
    def test_osv_archives_are_policy_checked_and_trivy_needs_engine_network(self):
        archive = self.base / "all.zip"
        with zipfile.ZipFile(archive, "w") as bundle:
            bundle.writestr("OSV-1.json", "{}")
        target = self.base / "target"
        target.mkdir()
        (target / "package-lock.json").write_text("{}", encoding="utf-8")
        with Listener(200, archive.read_bytes()) as server:
            url = f"{server.url}/{{}}/all.zip"
            allowed = self.policy(restricted((server.url, ["databases"])))
            with mock.patch.object(engines, "OSV_DATABASE_URL", url), \
                    mock.patch.object(engines, "run_isolated", side_effect=AssertionError("trivy started")):
                results = dict((name, (status, detail)) for name, status, detail in engines.update_databases(
                    self.base / "cache", target, policy=allowed, log=lambda line: None))
                self.assertEqual(results["osv"][0], "updated", results)
                self.assertEqual(results["trivy"][0], "failed")
                self.assertIn("engine_network is deny", results["trivy"][1])
                self.assertEqual(server.accepts, 1)
                denied = self.policy(restricted(("https://osv.example", ["databases"])))
                results = dict((name, (status, detail)) for name, status, detail in engines.update_databases(
                    self.base / "cache", target, policy=denied, log=lambda line: None))
            self.assertEqual(results["osv"][0], "failed")
            self.assertIn("does not allow databases transfers", results["osv"][1])
            self.assertEqual(server.accepts, 1)

    def test_pip_engines_need_engine_network_and_keep_the_existing_install(self):
        dest = self.base / "engines"
        marker = dest / "venvs" / "bandit" / "kept"
        marker.parent.mkdir(parents=True)
        marker.write_text("", encoding="utf-8")
        policy = self.policy(restricted(("https://files.pythonhosted.org", ["engines"])))
        with mock.patch("crab_risk_scan.engines.subprocess.run", side_effect=AssertionError("pip started")), \
                self.assertRaisesRegex(PolicyDenied, "installing bandit with pip"):
            engines._install_pip("bandit", engines.load_lock()["engines"]["bandit"], dest, policy=policy)
        self.assertTrue(marker.exists())
        calls = []
        attested = self.policy(restricted(("https://files.pythonhosted.org", ["engines"]), engine_network="allow"))
        with mock.patch.dict(os.environ, {"PIP_INDEX_URL": "https://mirror.example/simple"}), \
                mock.patch("crab_risk_scan.engines.subprocess.run",
                           side_effect=lambda argv, **kw: calls.append((argv, kw))), \
                mock.patch("crab_risk_scan.engines._write_file"), \
                mock.patch("crab_risk_scan.engines._windows_launcher", return_value=b""):
            engines._install_pip("bandit", engines.load_lock()["engines"]["bandit"], dest, policy=attested)
        pip_argv, pip_kw = calls[1]
        self.assertEqual(pip_argv[pip_argv.index("--index-url") + 1], engines.PYPI_INDEX)
        self.assertEqual(pip_kw["env"]["PIP_CONFIG_FILE"], os.devnull)
        self.assertNotIn("PIP_INDEX_URL", pip_kw["env"])

    def test_pip_reads_no_configuration_or_pip_variables_under_a_policy(self):
        # A real pip run: configuration and PIP_* variables could add find-links or index locations.
        wheelhouse, target = self.base / "wheels", self.base / "target"
        wheelhouse.mkdir()
        wheel = wheelhouse / "crabpolicydemo-1.0-py3-none-any.whl"
        info = "crabpolicydemo-1.0.dist-info"
        with zipfile.ZipFile(wheel, "w") as bundle:
            bundle.writestr("crabpolicydemo/__init__.py", "")
            bundle.writestr(f"{info}/METADATA", "Metadata-Version: 2.1\nName: crabpolicydemo\nVersion: 1.0\n")
            bundle.writestr(f"{info}/WHEEL", "Wheel-Version: 1.0\nGenerator: test\nRoot-Is-Purelib: true\n"
                                             "Tag: py3-none-any\n")
            bundle.writestr(f"{info}/RECORD", "")
        import hashlib

        requirements = self.base / "requirements.txt"
        requirements.write_text(f"crabpolicydemo==1.0 --hash=sha256:{hashlib.sha256(wheel.read_bytes()).hexdigest()}\n",
                                encoding="utf-8")
        command = [sys.executable, "-I", "-m", "pip", "install", "--quiet", "--disable-pip-version-check", "--no-input",
                   "--no-index", "--find-links", str(wheelhouse), "--require-hashes", "--no-deps", "--only-binary",
                   ":all:", "-r", str(requirements)]
        with Listener(404, b"") as forbidden:
            config = self.base / "pip.conf"
            config.write_text(f"[global]\nfind-links = {forbidden.url}/config\n", encoding="utf-8")
            hostile = {"PIP_CONFIG_FILE": str(config), "PIP_FIND_LINKS": f"{forbidden.url}/environment",
                       "PIP_EXTRA_INDEX_URL": f"{forbidden.url}/simple"}
            with mock.patch.dict(os.environ, hostile):
                attested = restricted(("https://files.pythonhosted.org", ["engines"]), engine_network="allow")
                policy = self.policy(attested)
                completed = subprocess.run([*command, "--target", str(target)], env=engines.pip_environment(policy),
                                           capture_output=True, text=True, timeout=300)
                self.assertEqual(completed.returncode, 0, completed.stderr)
                self.assertTrue((target / "crabpolicydemo" / "__init__.py").is_file())
                self.assertEqual(forbidden.accepts, 0)
                # Positive control: the inherited environment makes pip contact the listener.
                subprocess.run([*command, "--target", str(self.base / "control")], env=dict(os.environ),
                               capture_output=True, text=True, timeout=300)
            self.assertGreaterEqual(forbidden.accepts, 1)


class WorkerTests(Folder):
    def test_worker_refuses_a_denied_server_at_startup(self):
        offline = self.write({"version": 1, "mode": "offline"})
        with Listener(204, b"") as server:
            args = argparse.Namespace(server=server.url, token=TOKEN, name="unit", once=True, poll_interval=1,
                                      allow_git=False, scan_root=[], git_host=[], timeout=10,
                                      network_policy=[offline], engine_manifest=None, engine_policy=[])
            with mock.patch("sys.stderr") as stderr:
                self.assertEqual(worker_module.run(args), 2)
            self.assertIn("offline", "".join(str(call.args[0]) for call in stderr.write.call_args_list))
        self.assertEqual(server.accepts, 0)

    def test_insecure_server_override_does_not_bypass_a_policy(self):
        policy = self.write(restricted(("https://crab.example.com", ("server",))))
        args = argparse.Namespace(server="http://crab.example.com", token=TOKEN, allow_insecure_server=True,
                                  name="unit", once=True, poll_interval=1, allow_git=False, scan_root=[], git_host=[],
                                  timeout=10, network_policy=[policy], engine_manifest=None,
                                  engine_policy=[])
        with mock.patch.object(worker_module.Client, "request", side_effect=AssertionError("request sent")), \
                mock.patch("sys.stderr") as stderr:
            self.assertEqual(worker_module.run(args), 2)
        written = "".join(str(call.args[0]) for call in stderr.write.call_args_list)
        self.assertIn("plain http", written)
        self.assertNotIn(TOKEN, written)
        self.assertNotIn("unencrypted over plain http", written)

    def test_worker_calls_git_sources_and_scans_follow_the_policy(self):
        routes = {"/api/v1/workers/claim": (204, b"", {}),
                  "/api/v1/jobs/1/fail": (401, json.dumps({"detail": f"rejected {TOKEN}"}).encode(), {})}
        with Listener(routes=routes) as server:
            policy = self.policy(restricted((server.url, ["server"])))
            client = worker_module.Client(server.url, TOKEN, policy=policy)
            self.assertEqual(client.request("POST", "/workers/claim", {"worker": "unit"}), (204, None))
            with self.assertRaises(worker_module.ServerError) as caught:
                client.request("POST", "/jobs/1/fail", {})
            self.assertNotIn(TOKEN, str(caught.exception))
            self.assertIn("[redacted]", str(caught.exception))
            denied = worker_module.Client(server.url, TOKEN, policy=self.policy(restricted(("https://crab.example.com",
                                                                                             ["server"]))))
            with self.assertRaises(PolicyDenied):
                denied.request("POST", "/workers/claim", {})
        self.assertEqual(server.accepts, 2)
        policy_file = self.write(restricted(("https://git.example.com", ["git"])), "git.json")
        policy = netpolicy.load([policy_file], environ={}, system_path=None)
        unit = worker_module.Worker(None, "unit", allow_git=True, policy=policy, policy_files=[policy_file],
                                    stream=open(os.devnull, "w"))
        self.addCleanup(unit.stream.close)
        heartbeat = SimpleNamespace(cancelled=threading.Event())
        with mock.patch("shutil.which", return_value="/usr/bin/git"), \
                mock.patch("socket.getaddrinfo", side_effect=AssertionError("name resolution")), \
                mock.patch("subprocess.run", side_effect=AssertionError("git started")):
            for url in ("https://other.example/repo.git", "https://git.example.com:8443/repo.git",
                        "http://git.example.com/repo.git"):
                with self.subTest(url=url), self.assertRaisesRegex(worker_module.JobError, "refused"):
                    unit.checkout(url, None, self.base / "src", heartbeat)
        command = unit.command(self.base / "src", self.base / "out", {})
        self.assertEqual(command[command.index("--network-policy") + 1], str(policy_file))

    def test_git_resolves_pins_and_fetches_the_checked_canonical_url(self):
        policy = self.policy(restricted(("https://git.example.com", ["git"]),
                                        ("https://xn--bcher-kva.example", ["git"])))
        unit = worker_module.Worker(None, "unit", allow_git=True, policy=policy, stream=open(os.devnull, "w"))
        self.addCleanup(unit.stream.close)
        heartbeat = SimpleNamespace(cancelled=threading.Event())
        address = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))]
        cases = (("https://GIT.Example.COM:443/team/repo.git", "git.example.com"),
                 ("https://Bücher.example/repo.git", "xn--bcher-kva.example"))
        for url, host in cases:
            with self.subTest(url=url), mock.patch("shutil.which", return_value="/usr/bin/git"), \
                    mock.patch("socket.getaddrinfo", return_value=address) as lookup, \
                    mock.patch("subprocess.run", return_value=subprocess.CompletedProcess([], 0, "", "")) as run:
                unit.checkout(url, None, self.base / "src", heartbeat)
                self.assertEqual(lookup.call_args.args[:2], (host, 443))
                fetch = next(call.args[0] for call in run.call_args_list if "fetch" in call.args[0])
                self.assertEqual(fetch[fetch.index("--") + 1], f"https://{host}/{url.split('/', 3)[3]}")
                self.assertIn(f"http.curloptResolve={host}:443:93.184.216.34", fetch)


if __name__ == "__main__":
    unittest.main()
