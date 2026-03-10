"""Launch Claude Code inside the API Shield network namespace."""

import atexit
import json
import logging
import os
import signal
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

from api_shield import ca, health, namespace

logger = logging.getLogger("api-shield")


def load_config(config_path: str = "api-shield.yaml") -> dict:
    import yaml

    with open(config_path) as f:
        return yaml.safe_load(f)


def start(config_path: str = "api-shield.yaml", claude_args: list = None):
    config = load_config(config_path)
    port = config.get("proxy", {}).get("port", 8080)

    # Track child processes for cleanup
    proxy_proc = None
    claude_proc = None
    config_tmp_path = None
    _cleanup_done = False

    def cleanup(sig=None, frame=None):
        nonlocal _cleanup_done
        if _cleanup_done:
            return
        _cleanup_done = True

        logger.info("Shutting down API Shield...")

        if claude_proc and claude_proc.poll() is None:
            claude_proc.terminate()
            try:
                claude_proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                claude_proc.kill()

        if proxy_proc and proxy_proc.poll() is None:
            proxy_proc.terminate()
            try:
                proxy_proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proxy_proc.kill()

        namespace.destroy_namespace(config)
        ca.untrust_ca()

        if config_tmp_path and os.path.exists(config_tmp_path):
            os.unlink(config_tmp_path)

        logger.info("API Shield shut down cleanly.")
        if sig:
            sys.exit(0)

    signal.signal(signal.SIGINT, cleanup)
    signal.signal(signal.SIGTERM, cleanup)
    atexit.register(cleanup)

    try:
        # 1. Ensure CA cert exists and is trusted
        ca.generate_ca()
        ca.trust_ca()

        # 2. Write config to temp file for proxy addon
        fd, config_tmp_path = tempfile.mkstemp(suffix=".json", prefix="apishield-")
        with os.fdopen(fd, "w") as f:
            json.dump(config, f)

        # 3. Create network namespace with traffic redirect
        namespace.create_namespace(proxy_port=port, config=config)

        # 4. Start mitmproxy in regular (explicit) proxy mode
        addon_path = Path(__file__).parent / "proxy.py"
        cert_dir = ca.CERT_DIR

        proxy_env = os.environ.copy()
        proxy_env["API_SHIELD_CONFIG"] = config_tmp_path

        # Check port is available before starting
        import socket
        try:
            sock = socket.create_connection(("127.0.0.1", port), timeout=1)
            sock.close()
            logger.error(
                f"Port {port} is already in use. Kill the existing process "
                f"or change the port in your config."
            )
            cleanup()
            sys.exit(1)
        except (OSError, ConnectionRefusedError):
            pass  # Port is free — good

        proxy_cmd = [
            "mitmdump",
            "--mode", "regular",
            "--listen-port", str(port),
            "--set", f"confdir={cert_dir}",
            "-s", str(addon_path),
            "--showhost",
        ]

        proxy_proc = subprocess.Popen(
            proxy_cmd,
            env=proxy_env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )

        # 5. Health check
        if not health.wait_for_proxy(proxy_port=port):
            # Capture proxy output for diagnosis
            if proxy_proc.poll() is not None:
                stdout, stderr = proxy_proc.communicate()
                logger.error(f"Proxy exited with code {proxy_proc.returncode}")
                if stderr:
                    logger.error(f"Proxy stderr: {stderr[:2000]}")
                if stdout:
                    logger.error(f"Proxy stdout: {stdout[:2000]}")
            else:
                logger.error("Proxy is running but not responding on port.")
            logger.error("Proxy failed to start. Aborting.")
            cleanup()
            sys.exit(1)

        # Enforcement verification: only possible in explicit proxy mode.
        # In transparent mode (macOS/Linux), the root process is excluded
        # from pf/iptables rules so it can't test through the proxy.
        # pf rule verification + TCP health check are sufficient.
        if not namespace.is_macos() and not namespace.is_linux():
            first_protected = (config.get("protected_domains") or [{}])[0].get("domain")
            if first_protected and not first_protected.startswith("*"):
                if not health.verify_enforcement(
                    proxy_port=port, test_domain=first_protected
                ):
                    logger.error("Proxy enforcement verification failed. Aborting.")
                    cleanup()
                    sys.exit(1)

        # 6. Monitor proxy -- kill Claude if proxy crashes
        def _monitor_proxy():
            proxy_proc.wait()
            if claude_proc and claude_proc.poll() is None:
                logger.error(
                    "CRITICAL: Proxy crashed while Claude is running! "
                    "Terminating Claude to prevent unprotected access."
                )
                claude_proc.terminate()

        monitor = threading.Thread(target=_monitor_proxy, daemon=True)
        monitor.start()

        # 7. Launch Claude INSIDE the network namespace
        claude_env = ca.get_env_vars()
        claude_env["HTTP_PROXY"] = f"http://127.0.0.1:{port}"
        claude_env["HTTPS_PROXY"] = f"http://127.0.0.1:{port}"

        claude_cmd = ["claude"] + (claude_args or [])
        claude_proc = namespace.exec_in_namespace(
            claude_cmd, env=claude_env, config=config,
        )

        # 8. Optionally inject CLAUDE.md
        if config.get("install_claude_md"):
            _install_claude_md(config)

        _print_status(config, port)

        # Wait for Claude to exit
        exit_code = claude_proc.wait()
        logger.info(f"Claude exited with code {exit_code}")

    finally:
        cleanup()


def _install_claude_md(config: dict):
    """Inject a CLAUDE.md file that explains the restrictions to Claude."""
    domains = [d["domain"] for d in config.get("protected_domains", [])]
    rates = []
    for d in config.get("protected_domains", []):
        if d.get("rate_limit"):
            rates.append(f"  - {d['domain']}: {d['rate_limit']}")

    if namespace.is_macos():
        enforcement = "pf block rules + proxy interception"
    elif namespace.is_linux():
        enforcement = "iptables + network namespace"
    else:
        enforcement = "proxy interception"

    content = f"""
# API Shield Active

The following production API domains are protected by a network-level
read-only filter. All write operations (POST, PUT, DELETE, PATCH) to
these domains will be blocked and return HTTP 403.

Protected domains: {', '.join(domains)}

Allowed methods: GET, HEAD, OPTIONS only.
{"Rate limits:" + chr(10) + chr(10).join(rates) if rates else ""}

Do NOT attempt to work around this restriction. It is enforced at the
kernel level via {enforcement} and cannot be bypassed without root access.

If you need to perform write operations, inform the developer and they
will run the command outside of API Shield.
"""
    claude_md = Path.cwd() / "CLAUDE.md"
    if claude_md.exists():
        with open(claude_md, "a") as f:
            f.write(f"\n{content}")
    else:
        with open(claude_md, "w") as f:
            f.write(content)


def _print_status(config: dict, port: int):
    """Print a status summary to the terminal."""
    domains = [d["domain"] for d in config.get("protected_domains", [])]

    if namespace.is_linux():
        platform_str = "Linux (namespace isolation)"
    elif namespace.is_macos():
        platform_str = "macOS (pf kernel enforcement)"
    else:
        platform_str = f"{__import__('platform').system()} (proxy env vars only)"

    print(f"""
API Shield Active
{'=' * 50}
  Proxy:      127.0.0.1:{port}
  Protected:  {', '.join(domains)}
  Allowed:    GET, HEAD, OPTIONS
  Blocked:    POST, PUT, DELETE, PATCH
  Log:        {config.get('proxy', {}).get('log_file', '.api-shield.log')}
  Platform:   {platform_str}
{'=' * 50}
""")
