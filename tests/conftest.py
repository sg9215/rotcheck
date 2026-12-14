"""Shared fixtures: offline fake transport, fake resolver, and a real
loopback HTTP server for socket-level tests (loopback explicitly allowed
in those tests only - nothing outside 127.0.0.1 is ever contacted)."""
import ipaddress
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from rotcheck.fetch import OnceResult, RedirectSignal, TransportError

FAKE_PUBLIC_IP = "93.184.216.34"


class FakeOnce:
    """Scripted transport: url -> action dict.

    Actions:
      {"status": int, ...}                      respond
      {"redirect": str, "status": 30x}          raise RedirectSignal
      {"error": "timeout"|"refused"|...}        raise TransportError
    """

    def __init__(self, plan):
        self.plan = plan
        self.calls = []                # (url, method)

    def __call__(self, url, method, cfg):
        self.calls.append((url, method))
        action = self.plan.get(url)
        if action is None:
            raise TransportError("refused", "no plan for %s" % url)
        if "by_method" in action:
            action = action["by_method"].get(method, {"status": 405})
        if "error" in action:
            raise TransportError(action["error"], "fake transport")
        if "redirect" in action:
            raise RedirectSignal(action["redirect"],
                                 action.get("status", 302))
        return OnceResult(action.get("status", 200),
                          action.get("content_type", "text/html"),
                          action.get("bytes", 10),
                          action.get("truncated", False),
                          action.get("body", b""))


def fake_resolver(host, port=None, proto=None):
    """Offline resolver: numeric IPs resolve normally; named hosts map
    to a public-looking address."""
    try:
        ipaddress.ip_address(host)
        return socket.getaddrinfo(host, port, proto=proto or 6)
    except ValueError:
        pass
    return [(socket.AF_INET, socket.SOCK_STREAM, proto or 6, "",
             (FAKE_PUBLIC_IP, port or 0))]


@pytest.fixture
def fake_once():
    def factory(plan):
        return FakeOnce(plan)
    return factory


@pytest.fixture
def fake_resolver_fx():
    return fake_resolver


class _Routes:
    """Mutable route table shared with the handler."""

    def __init__(self):
        self.routes = {}            # path -> (status, body, headers|None)
        self.requests = []          # (method, path)


def _make_handler(routes: _Routes):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_HEAD(self):
            self._respond()

        def do_GET(self):
            self._respond()

        def _respond(self):
            routes.requests.append((self.command, self.path))
            entry = routes.routes.get(self.path.split("?")[0])
            if entry is None:
                self.send_response(404)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            status, body, headers = entry
            payload = body if isinstance(body, bytes) else body.encode()
            self.send_response(status)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(payload)))
            for key, value in (headers or {}).items():
                self.send_header(key, value)
            self.end_headers()
            if self.command == "GET":
                self.wfile.write(payload)

    return Handler


@pytest.fixture
def local_server():
    """Real HTTP server on 127.0.0.1 (ephemeral port).

    Returns (base_url, routes). Tests that use it pass
    allow_loopback=True; no other destination is contacted.
    """
    routes = _Routes()
    server = ThreadingHTTPServer(("127.0.0.1", 0), _make_handler(routes))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        base = "http://127.0.0.1:%d" % server.server_address[1]
        yield base, routes
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
