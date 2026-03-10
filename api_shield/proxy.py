"""mitmproxy addon that enforces read-only access to protected domains.

This is the core enforcement engine. It inspects every HTTP request and:
- Blocks write methods (POST, PUT, DELETE, PATCH) to protected domains
- Allows read methods (GET, HEAD, OPTIONS) to protected domains
- Passes through all traffic to non-protected domains
- Rate-limits requests to protected domains
- Enforces max response size for protected domains
- Logs all protected-domain traffic to an audit log
"""

import fnmatch
import json
import os
import time
import logging
from collections import defaultdict
from datetime import datetime, timezone
from mitmproxy import http, ctx, tls

logger = logging.getLogger("api-shield")


class ReadOnlyFilter:
    def __init__(self, config: dict):
        self.rules = []
        for entry in config.get("protected_domains", []):
            self.rules.append({
                "domain": entry["domain"].lower(),
                "allowed": set(
                    m.upper()
                    for m in entry.get("allowed_methods", ["GET", "HEAD", "OPTIONS"])
                ),
                "rate_limit": entry.get("rate_limit"),
                "max_response_bytes": entry.get("max_response_bytes"),
            })

        proxy_cfg = config.get("proxy", {})
        self.log_file = proxy_cfg.get("log_file", ".api-shield.log")
        self.log_format = proxy_cfg.get("log_format", "jsonl")

        # Rate limiting state: domain -> list of request timestamps
        self._rate_windows: dict[str, list[float]] = defaultdict(list)

    def _matches_domain(self, pattern: str, host: str) -> bool:
        """Support wildcard domains like *.myshopify.com. Case-insensitive."""
        return fnmatch.fnmatch(host.lower(), pattern)

    def _find_rule(self, host: str):
        for rule in self.rules:
            if self._matches_domain(rule["domain"], host):
                return rule
        return None

    def _check_rate_limit(self, rule: dict, host: str) -> bool:
        """Returns True if request should be rate-limited (blocked)."""
        spec = rule.get("rate_limit")
        if not spec:
            return False

        count_str, period = spec.split("/")
        max_count = int(count_str)
        window_seconds = {"sec": 1, "min": 60, "hour": 3600}.get(period, 60)

        now = time.monotonic()
        key = host.lower()
        self._rate_windows[key] = [
            t for t in self._rate_windows[key] if now - t < window_seconds
        ]
        if len(self._rate_windows[key]) >= max_count:
            return True
        self._rate_windows[key].append(now)
        return False

    def tls_clienthello(self, data: tls.ClientHelloData) -> None:
        """Only intercept TLS for protected domains.

        All other HTTPS traffic passes through as raw TCP — no MITM,
        no certificate substitution. This ensures OAuth, package managers,
        and other non-protected traffic work normally.
        """
        sni = data.client_hello.sni
        if sni and not self._find_rule(sni):
            data.ignore_connection = True

    def request(self, flow: http.HTTPFlow) -> None:
        host = flow.request.pretty_host
        method = flow.request.method.upper()

        # CONNECT establishes HTTPS tunnels in regular proxy mode.
        # Allow it — method enforcement happens inside the tunnel
        # after TLS interception.
        if method == "CONNECT":
            return

        rule = self._find_rule(host)

        if not rule:
            return  # Not a protected domain, pass through

        # Check method allowlist
        if method not in rule["allowed"]:
            self._log(host, method, flow.request.path, status="BLOCKED_METHOD")
            flow.response = http.Response.make(
                403,
                json.dumps({
                    "error": "api-shield: blocked",
                    "message": (
                        f"Method {method} is not allowed for {host}. "
                        f"Allowed: {sorted(rule['allowed'])}"
                    ),
                    "domain": host,
                    "method": method,
                }),
                {"Content-Type": "application/json"},
            )
            ctx.log.warn(f"BLOCKED {method} {host}{flow.request.path}")
            return

        # Check rate limit (even for allowed methods)
        if self._check_rate_limit(rule, host):
            self._log(host, method, flow.request.path, status="BLOCKED_RATE")
            flow.response = http.Response.make(
                429,
                json.dumps({
                    "error": "api-shield: rate limited",
                    "message": f"Rate limit exceeded for {host}. Limit: {rule['rate_limit']}",
                }),
                {"Content-Type": "application/json"},
            )
            ctx.log.warn(f"RATE LIMITED {method} {host}{flow.request.path}")
            return

        # Allowed -- log and forward
        self._log(host, method, flow.request.path, status="ALLOWED")

    def response(self, flow: http.HTTPFlow) -> None:
        """Enforce max response size for protected domains."""
        host = flow.request.pretty_host
        rule = self._find_rule(host)
        if not rule or not rule.get("max_response_bytes"):
            return

        max_bytes = rule["max_response_bytes"]
        if (
            flow.response
            and flow.response.content
            and len(flow.response.content) > max_bytes
        ):
            self._log(host, flow.request.method, flow.request.path, status="BLOCKED_SIZE")
            flow.response = http.Response.make(
                502,
                json.dumps({
                    "error": "api-shield: response too large",
                    "message": (
                        f"Response from {host} exceeded "
                        f"{max_bytes} bytes limit."
                    ),
                }),
                {"Content-Type": "application/json"},
            )

    def _log(self, host, method, path, status):
        ts = datetime.now(timezone.utc).isoformat()
        if self.log_format == "jsonl":
            entry = json.dumps({
                "ts": ts, "status": status, "method": method,
                "host": host, "path": path,
            }) + "\n"
        else:
            entry = f"{ts} | {status} | {method} {host}{path}\n"
        try:
            with open(self.log_file, "a") as f:
                f.write(entry)
        except Exception as e:
            ctx.log.error(f"Failed to write audit log: {e}")


def _load_config() -> dict:
    """Load config from API_SHIELD_CONFIG env var."""
    config_path = os.environ.get("API_SHIELD_CONFIG")
    if not config_path:
        logger.warning("API_SHIELD_CONFIG env var not set")
        return {}
    with open(config_path) as f:
        return json.load(f)


# Module-level addons list for mitmproxy discovery.
# Only instantiate if running inside mitmproxy (API_SHIELD_CONFIG is set).
addons = []
if os.environ.get("API_SHIELD_CONFIG"):
    addons = [ReadOnlyFilter(_load_config())]
