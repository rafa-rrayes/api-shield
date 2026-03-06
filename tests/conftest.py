"""Shared test fixtures: local HTTP server and proxy management."""

import json
import os
import shutil
import subprocess
import sys
import time
import threading
from http.server import HTTPServer, BaseHTTPRequestHandler
from pathlib import Path

import pytest


class EchoHandler(BaseHTTPRequestHandler):
    """Returns the HTTP method used, so tests can verify what arrived."""

    def do_GET(self):
        self._respond()

    def do_POST(self):
        self._respond()

    def do_PUT(self):
        self._respond()

    def do_DELETE(self):
        self._respond()

    def do_PATCH(self):
        self._respond()

    def do_HEAD(self):
        self._respond(body=False)

    def do_OPTIONS(self):
        self._respond()

    def _respond(self, body=True):
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        if body:
            self.wfile.write(
                json.dumps(
                    {
                        "method": self.command,
                        "path": self.path,
                    }
                ).encode()
            )

    def log_message(self, *args):
        pass  # Silence logs


@pytest.fixture(scope="session")
def echo_server():
    """Start a local HTTP server on a random port."""
    server = HTTPServer(("127.0.0.1", 0), EchoHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"127.0.0.1:{port}"
    server.shutdown()


@pytest.fixture(scope="session")
def proxy_with_config(echo_server, tmp_path_factory):
    """Start mitmproxy with a config that protects the echo server."""
    host, port_str = echo_server.rsplit(":", 1)
    config = {
        "protected_domains": [
            {
                "domain": host,
                "allowed_methods": ["GET", "HEAD", "OPTIONS"],
                "rate_limit": "10/min",
            }
        ],
        "proxy": {
            "port": 18080,
            "log_file": "/tmp/test-api-shield.log",
            "log_format": "jsonl",
        },
    }

    # Clean up old log
    log_path = Path("/tmp/test-api-shield.log")
    if log_path.exists():
        log_path.unlink()

    config_path = tmp_path_factory.mktemp("config") / "config.json"
    config_path.write_text(json.dumps(config))

    env = os.environ.copy()
    env["API_SHIELD_CONFIG"] = str(config_path)

    addon_path = Path(__file__).parent.parent / "api_shield" / "proxy.py"

    # Use the mitmdump from the same venv as the test runner
    mitmdump_bin = shutil.which("mitmdump") or str(
        Path(sys.executable).parent / "mitmdump"
    )

    proc = subprocess.Popen(
        [
            mitmdump_bin,
            "--mode", "regular",
            "--listen-port", "18080",
            "-s", str(addon_path),
        ],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )

    # Wait for proxy to start
    time.sleep(3)

    yield proc, config

    proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
