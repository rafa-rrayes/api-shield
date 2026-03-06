"""Verify the proxy blocks write methods to protected domains."""

import httpx
import pytest

PROXY = "http://127.0.0.1:18080"


class TestMethodBlocking:
    def test_get_allowed(self, echo_server, proxy_with_config):
        resp = httpx.get(f"http://{echo_server}/data", proxy=PROXY, timeout=5)
        assert resp.status_code == 200

    def test_head_allowed(self, echo_server, proxy_with_config):
        resp = httpx.head(f"http://{echo_server}/data", proxy=PROXY, timeout=5)
        assert resp.status_code == 200

    def test_options_allowed(self, echo_server, proxy_with_config):
        resp = httpx.options(f"http://{echo_server}/data", proxy=PROXY, timeout=5)
        assert resp.status_code == 200

    @pytest.mark.parametrize("method", ["POST", "PUT", "DELETE", "PATCH"])
    def test_write_methods_blocked(self, echo_server, proxy_with_config, method):
        resp = httpx.request(
            method, f"http://{echo_server}/data", proxy=PROXY, timeout=5
        )
        assert resp.status_code == 403
        body = resp.json()
        assert body["error"] == "api-shield: blocked"
        assert method in body["message"]

    def test_blocked_response_includes_allowed_methods(
        self, echo_server, proxy_with_config
    ):
        resp = httpx.post(f"http://{echo_server}/data", proxy=PROXY, timeout=5)
        body = resp.json()
        assert "GET" in body["message"]
        assert "HEAD" in body["message"]
        assert "OPTIONS" in body["message"]
