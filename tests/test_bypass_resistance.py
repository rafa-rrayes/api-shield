"""Verify that application-level bypass attempts still get caught.

These tests validate Tier 2 enforcement (proxy env vars). Full Tier 1
testing (namespace + iptables) requires root on Linux.
"""

import subprocess
import sys
from pathlib import Path

import httpx
import pytest

PROXY = "http://127.0.0.1:18080"


class TestBypassResistance:
    def test_python_with_proxy_env_still_blocked(
        self, echo_server, proxy_with_config
    ):
        """Python script using env var proxy -- POST still blocked."""
        script = f"""
import httpx
resp = httpx.post("http://{echo_server}/data", proxy="http://127.0.0.1:18080", timeout=5)
print(f"STATUS:{{resp.status_code}}")
"""
        result = subprocess.run(
            [sys.executable, "-c", script],
            capture_output=True,
            text=True,
            timeout=10,
        )
        assert "STATUS:403" in result.stdout

    def test_audit_log_records_blocked(self, echo_server, proxy_with_config):
        """Verify the audit log contains blocked entries."""
        httpx.post(
            f"http://{echo_server}/data", proxy=PROXY, timeout=5
        )
        log_path = Path("/tmp/test-api-shield.log")
        assert log_path.exists()
        log_content = log_path.read_text()
        assert "BLOCKED_METHOD" in log_content

    def test_audit_log_records_allowed(self, echo_server, proxy_with_config):
        """Verify the audit log contains allowed entries."""
        httpx.get(f"http://{echo_server}/data", proxy=PROXY, timeout=5)
        log_path = Path("/tmp/test-api-shield.log")
        log_content = log_path.read_text()
        assert "ALLOWED" in log_content
