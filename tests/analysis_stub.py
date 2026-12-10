"""A loopback HTTP stand-in for remote Report Analysis providers: scripted replies, every request recorded."""
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class Reply:
    """One scripted answer. `body` is JSON-encoded unless `raw` bytes are given."""

    def __init__(self, status=200, body=None, headers=None, raw=None):
        self.status = status
        self.body = raw if raw is not None else b"" if body is None else json.dumps(body).encode("utf-8")
        self.headers = {"Content-Type": "application/json", **(headers or {})}


class ProviderStub:
    """Serve `replies` on 127.0.0.1, one per request in order; the last one repeats. A reply can be a Reply, a
    JSON-serialisable body, or a function of the recorded request that returns either. Each request's method,
    path, lower-cased headers and exact body bytes are recorded."""

    def __init__(self, *replies):
        self.replies = list(replies) or [Reply()]
        self.requests = []
        stub = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def _serve(self):
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length) if length else b""
                request = {"method": self.command, "path": self.path, "body": body,
                           "headers": {key.lower(): value for key, value in self.headers.items()}}
                stub.requests.append(request)
                reply = stub.replies[min(len(stub.requests), len(stub.replies)) - 1]
                reply = reply(request) if callable(reply) else reply
                reply = reply if isinstance(reply, Reply) else Reply(body=reply)
                self.send_response(reply.status)
                for key, value in reply.headers.items():
                    self.send_header(key, value)
                self.send_header("Content-Length", str(len(reply.body)))
                self.end_headers()
                self.wfile.write(reply.body)

            do_GET = do_POST = _serve

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.server.shutdown()
        self.server.server_close()

    def body(self, index=-1):
        return json.loads(self.requests[index]["body"])
