"""Health check: verify proxy is running and enforcing rules before launching Claude."""

import socket
import time
import logging

import httpx

logger = logging.getLogger("api-shield")


def verify_pf_rules() -> bool:
    """Verify macOS pf rules are loaded and active."""
    from api_shield import namespace

    return namespace.verify_pf_active()


def wait_for_proxy(
    proxy_host: str = "127.0.0.1",
    proxy_port: int = 8080,
    timeout: float = 15.0,
    interval: float = 0.5,
) -> bool:
    """Wait for the proxy to become responsive."""
    from api_shield import namespace

    if namespace.is_macos():
        if not verify_pf_rules():
            logger.error("pf rules not loaded. Kernel enforcement is not active.")
            return False

    last_error = None
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            sock = socket.create_connection((proxy_host, proxy_port), timeout=2.0)
            sock.close()
            logger.info("Proxy is responsive.")
            return True
        except Exception as e:
            last_error = e
        time.sleep(interval)

    logger.error(f"Proxy did not respond within {timeout}s (last error: {last_error})")
    return False


def verify_enforcement(
    proxy_host: str = "127.0.0.1",
    proxy_port: int = 8080,
    test_domain: str = None,
) -> bool:
    """Verify the proxy correctly blocks a POST to a protected domain.

    If no test_domain is configured, skip this check (proxy is
    still verified as running via wait_for_proxy).
    """
    if not test_domain:
        return True

    try:
        resp = httpx.post(
            f"https://{test_domain}/api-shield-health-check",
            proxy=f"http://{proxy_host}:{proxy_port}",
            timeout=5.0,
            verify=False,
        )
        if resp.status_code == 403 and "api-shield" in resp.text:
            logger.info(f"Enforcement verified: POST to {test_domain} blocked.")
            return True
        else:
            logger.error(
                f"Enforcement check FAILED: POST to {test_domain} "
                f"returned {resp.status_code}, expected 403."
            )
            return False
    except Exception as e:
        logger.error(f"Enforcement check failed with error: {e}")
        return False
