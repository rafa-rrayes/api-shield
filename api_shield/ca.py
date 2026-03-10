"""CA certificate lifecycle management.

The CA is needed for mitmproxy to intercept HTTPS traffic in transparent
mode. This module handles generation, trust, and cleanup.

Security considerations:
- CA cert is stored in ~/.api-shield/certs/ with restricted permissions
- CA is REMOVED from system trust store on teardown
- CA key file is chmod 600
"""

import os
import subprocess
import platform
import logging
from pathlib import Path

logger = logging.getLogger("api-shield")

CERT_DIR = Path.home() / ".api-shield" / "certs"
CA_CERT = CERT_DIR / "mitmproxy-ca-cert.pem"
CA_KEY = CERT_DIR / "mitmproxy-ca.pem"


def generate_ca():
    """Generate mitmproxy CA certificate if it doesn't exist."""
    CERT_DIR.mkdir(parents=True, exist_ok=True)
    os.chmod(CERT_DIR, 0o700)

    if CA_CERT.exists():
        logger.info("CA cert already exists, skipping generation.")
        return

    # Generate using mitmproxy's Python API directly
    from mitmproxy.certs import CertStore

    CertStore.create_store(CERT_DIR, "mitmproxy", key_size=2048)

    # Lock down the key file
    if CA_KEY.exists():
        os.chmod(CA_KEY, 0o600)

    logger.info(f"CA cert generated at {CA_CERT}")


def trust_ca():
    """Add CA cert to system trust store. Requires elevated privileges."""
    system = platform.system()

    is_root = os.geteuid() == 0
    sudo = [] if is_root else ["sudo"]

    if system == "Darwin":
        subprocess.run([
            *sudo, "security", "add-trusted-cert",
            "-d", "-r", "trustRoot",
            "-k", "/Library/Keychains/System.keychain",
            str(CA_CERT),
        ], check=True)
    elif system == "Linux":
        dest = Path("/usr/local/share/ca-certificates/api-shield-ca.crt")
        subprocess.run([*sudo, "cp", str(CA_CERT), str(dest)], check=True)
        subprocess.run([*sudo, "update-ca-certificates"], check=True)
    else:
        logger.warning(
            f"Unsupported OS '{system}' for automatic CA trust. "
            "Manually add the CA cert to your trust store."
        )
        return

    logger.info("CA cert added to system trust store.")


def untrust_ca():
    """Remove CA cert from system trust store. Called on teardown."""
    system = platform.system()

    is_root = os.geteuid() == 0
    sudo = [] if is_root else ["sudo"]

    if system == "Darwin":
        subprocess.run([
            *sudo, "security", "remove-trusted-cert",
            "-d", str(CA_CERT),
        ], check=False)
    elif system == "Linux":
        dest = Path("/usr/local/share/ca-certificates/api-shield-ca.crt")
        subprocess.run([*sudo, "rm", "-f", str(dest)], check=False)
        subprocess.run([*sudo, "update-ca-certificates", "--fresh"], check=False)

    logger.info("CA cert removed from system trust store.")


def prepare_certs_for_proxy_user():
    """Make cert dir and files accessible to the proxy user (nobody) on macOS.

    Called before launching mitmproxy as nobody. Relaxes permissions
    so the proxy process can read the CA cert and key for HTTPS interception.
    """
    if CERT_DIR.exists():
        os.chmod(CERT_DIR, 0o755)
        for f in CERT_DIR.iterdir():
            os.chmod(f, 0o644)


def restore_cert_permissions():
    """Restore restrictive cert directory permissions after proxy shutdown."""
    if CERT_DIR.exists():
        os.chmod(CERT_DIR, 0o700)
    if CA_KEY.exists():
        os.chmod(CA_KEY, 0o600)


def get_env_vars() -> dict:
    """Return env vars that add our CA cert to HTTP libraries' trust.

    Only uses NODE_EXTRA_CA_CERTS which is ADDITIVE (appends to the
    built-in CA bundle). We avoid SSL_CERT_FILE, REQUESTS_CA_BUNDLE,
    and CURL_CA_BUNDLE because those REPLACE the entire CA bundle,
    which breaks TLS for non-intercepted domains.

    The CA is also added to the system trust store via trust_ca(),
    so tools using the system store (curl, Python requests on Linux)
    will trust it automatically.
    """
    cert_path = str(CA_CERT)
    return {
        "NODE_EXTRA_CA_CERTS": cert_path,
    }
