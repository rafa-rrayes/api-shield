"""Verify non-protected domains pass through normally.

Uses a second local echo server bound to 'localhost' (not 127.0.0.1)
so its hostname doesn't match the protected domain config.
"""

import json
import threading
from http.server import HTTPServer, BaseHTTPRequestHandler

import httpx
import pytest

PROXY = "http://127.0.0.1:18080"


class SimpleHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        self._respond()

    def do_POST(self):
        self._respond()

    def do_DELETE(self):
        self._respond()

    def _respond(self):
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps({"method": self.command}).encode())

    def log_message(self, *args):
        pass


@pytest.fixture(scope="module")
def unprotected_server():
    """A second echo server that is NOT in the protected domains list.

    Bound to 127.0.0.1 but accessed via 'localhost' URL so the hostname
    doesn't match the protected domain '127.0.0.1'.
    """
    server = HTTPServer(("127.0.0.1", 0), SimpleHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"localhost:{port}"
    server.shutdown()


class TestPassthrough:
    def test_unprotected_get(self, proxy_with_config, unprotected_server):
        resp = httpx.get(
            f"http://{unprotected_server}/get", proxy=PROXY, timeout=5
        )
        assert resp.status_code == 200

    def test_unprotected_post(self, proxy_with_config, unprotected_server):
        resp = httpx.post(
            f"http://{unprotected_server}/post", proxy=PROXY, timeout=5
        )
        assert resp.status_code == 200

    def test_unprotected_delete(self, proxy_with_config, unprotected_server):
        resp = httpx.delete(
            f"http://{unprotected_server}/delete", proxy=PROXY, timeout=5
        )
        assert resp.status_code == 200
