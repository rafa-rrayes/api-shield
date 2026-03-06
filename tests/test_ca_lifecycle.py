"""Verify CA cert generation and env var setup."""

from pathlib import Path
from unittest.mock import patch

from api_shield import ca


class TestCAEnvVars:
    def test_get_env_vars_returns_all_keys(self):
        env = ca.get_env_vars()
        assert "REQUESTS_CA_BUNDLE" in env
        assert "NODE_EXTRA_CA_CERTS" in env
        assert "SSL_CERT_FILE" in env
        assert "CURL_CA_BUNDLE" in env

    def test_env_vars_point_to_cert_path(self):
        env = ca.get_env_vars()
        cert_path = str(ca.CA_CERT)
        for key, value in env.items():
            assert value == cert_path

    def test_cert_dir_is_in_home(self):
        assert str(ca.CERT_DIR).startswith(str(Path.home()))
        assert ".api-shield" in str(ca.CERT_DIR)
