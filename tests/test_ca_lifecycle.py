"""Verify CA cert generation and env var setup."""

from pathlib import Path
from unittest.mock import patch

from api_shield import ca


class TestCAEnvVars:
    def test_get_env_vars_returns_only_additive_keys(self):
        """Only NODE_EXTRA_CA_CERTS (additive). No SSL_CERT_FILE etc. (replacements)."""
        env = ca.get_env_vars()
        assert "NODE_EXTRA_CA_CERTS" in env
        # These REPLACE the CA bundle, breaking non-intercepted TLS
        assert "SSL_CERT_FILE" not in env
        assert "REQUESTS_CA_BUNDLE" not in env
        assert "CURL_CA_BUNDLE" not in env

    def test_env_vars_point_to_cert_path(self):
        env = ca.get_env_vars()
        cert_path = str(ca.CA_CERT)
        for key, value in env.items():
            assert value == cert_path

    def test_cert_dir_is_in_home(self):
        assert str(ca.CERT_DIR).startswith(str(Path.home()))
        assert ".api-shield" in str(ca.CERT_DIR)
