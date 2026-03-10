# API Shield

Network-level read-only enforcement for [Claude Code](https://docs.anthropic.com/en/docs/claude-code). Prevents AI agents from making write operations (POST, PUT, DELETE, PATCH) to protected APIs — enforced at the kernel level so it can't be bypassed by application code.

## Why

When Claude Code has access to production APIs, you want a hard guarantee that it can only **read** data, never modify it. Environment variables and prompt instructions can be circumvented. API Shield enforces read-only access at the OS kernel level.

## How It Works

API Shield uses a three-tier defense-in-depth approach:

| Tier | Mechanism | Bypass Difficulty |
|------|-----------|-------------------|
| **1. Kernel enforcement** | Linux: iptables in network namespace / macOS: pf block rules | Requires root access |
| **2. Proxy interception** | `HTTP_PROXY` / `HTTPS_PROXY` → mitmproxy inspects and blocks write methods | Moderate (unset vars — but Tier 1 blocks direct connections) |
| **3. Claude Code hooks** | PreToolUse hook blocks obvious write commands | Trivial (rephrase) |

Tier 1 is the real security boundary. Tiers 2 and 3 provide early feedback to Claude so it doesn't waste tokens on requests that will be blocked.

### Architecture

```
┌─────────────────────────────────────────────────┐
│  Claude Code (non-root, pf-enforced)            │
│                                                 │
│  HTTP_PROXY / HTTPS_PROXY → mitmproxy:8080      │
│        │                                        │
│        ▼                                        │
│  mitmproxy (regular proxy mode)                 │
│    ├─ Protected domains: TLS intercepted        │
│    │   ├─ GET, HEAD, OPTIONS  →  forward        │
│    │   └─ POST, PUT, DELETE   →  HTTP 403       │
│    └─ Other domains: TLS passthrough            │
│                                                 │
│  pf blocks direct :80/:443 (kernel backup)      │
└─────────────────────────────────────────────────┘
```

## Platform Support

| Platform | Enforcement | How |
|----------|-------------|-----|
| **Linux** | Full namespace isolation | Network namespace + iptables DNAT. Claude runs in a separate network stack where all HTTP/HTTPS traffic is redirected to the proxy. |
| **macOS** | Full kernel enforcement | pf `block` rules prevent all direct TCP connections to ports 80/443 from non-root users. Claude (non-root) must use the proxy. The proxy runs as root (excluded from pf rules). |

## Quick Start

### Install

```bash
# With uv (recommended)
uv tool install api-shield

# With pip
pip install api-shield
```

### Setup (one-time)

```bash
# Generate and trust the CA certificate (required for HTTPS interception)
sudo api-shield setup
```

### Configure

```bash
# Interactive config generator
api-shield init
```

Or create `api-shield.yaml` manually:

```yaml
protected_domains:
  - domain: "api.example.com"
    allowed_methods: ["GET", "HEAD", "OPTIONS"]
    rate_limit: 60/min

  - domain: "*.myshopify.com"
    allowed_methods: ["GET", "HEAD", "OPTIONS"]

proxy:
  port: 8080
  log_file: ".api-shield.log"
  log_format: "jsonl"

install_hooks: true
install_claude_md: true
```

### Run

```bash
# Launch Claude Code behind the shield (requires sudo)
sudo api-shield start

# Pass arguments to Claude
sudo api-shield start -- --model sonnet
```

### Verify

```bash
# Test that writes are blocked (while shield is running)
sudo api-shield test https://api.example.com/resource

# View audit log
api-shield log
api-shield log --blocked-only
```

### Teardown

```bash
# Remove pf rules and untrust CA
sudo api-shield teardown
```

## Configuration Reference

### `protected_domains`

| Field | Type | Description |
|-------|------|-------------|
| `domain` | string | Domain pattern. Supports wildcards: `*.example.com` |
| `allowed_methods` | list | HTTP methods to allow. Default: `["GET", "HEAD", "OPTIONS"]` |
| `rate_limit` | string | Optional. Format: `count/period` (e.g., `60/min`, `100/hour`) |
| `max_response_bytes` | int | Optional. Max response body size in bytes |

### `proxy`

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `port` | int | `8080` | Local proxy port |
| `log_file` | string | `.api-shield.log` | Audit log path |
| `log_format` | string | `jsonl` | `jsonl` or `text` |

### `namespace` (Linux only)

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `name` | string | `apishield` | Network namespace name |
| `veth_host_ip` | string | `10.200.1.1` | Host-side veth IP |
| `veth_ns_ip` | string | `10.200.1.2` | Namespace-side veth IP |

## Templates

The `templates/` directory contains reference configurations:

- **`api-shield.yaml`** — Example config with all options
- **`CLAUDE.md`** — Instructions injected into Claude's context explaining the restrictions
- **`settings.json`** — Claude Code hook configuration for Tier 3 defense

## How the macOS Enforcement Works

macOS lacks Linux-style network namespaces, but its `pf` packet filter provides kernel-level enforcement:

1. **Block rule**: `block return out proto tcp from any to any port {80, 443} user != root` — all non-root TCP connections to HTTP/HTTPS ports are blocked with an immediate RST
2. **Proxy env vars**: `HTTP_PROXY` / `HTTPS_PROXY` point Claude to mitmproxy on port 8080
3. **Selective TLS interception**: Only protected domains have TLS intercepted (via `tls_clienthello` SNI check). OAuth, npm, git, and other non-protected traffic passes through without MITM
4. **Privilege separation**: mitmproxy runs as root (excluded from block rule). Claude runs as the original user via `setuid` (caught by block rule)

The result: Claude **must** use the proxy for all HTTP/HTTPS traffic. The proxy inspects methods and blocks writes to protected domains. Direct connections are blocked at the kernel level.

## Security Model

**What API Shield protects against:**
- Claude writing/deleting production data via API calls
- Bypassing proxy via environment variable manipulation (pf blocks direct connections)
- Bypassing proxy via raw socket connections to ports 80/443
- Bypassing proxy via alternative HTTP libraries

**What API Shield does NOT protect against:**
- Actions requiring root access (the threat model assumes Claude doesn't have root)
- Non-HTTP protocols on non-standard ports
- DNS-based data exfiltration

## Requirements

- Python 3.10+
- Root/sudo access (for pf rules and CA trust)
- [mitmproxy](https://mitmproxy.org/) (installed automatically as dependency)

## License

MIT
