# API Shield

Network-level read-only enforcement for [Claude Code](https://docs.anthropic.com/en/docs/claude-code). Prevents AI agents from making write operations (POST, PUT, DELETE, PATCH) to protected APIs — enforced at the kernel level so it can't be bypassed by application code.

## Why

When Claude Code has access to production APIs, you want a hard guarantee that it can only **read** data, never modify it. Environment variables and prompt instructions can be circumvented. API Shield enforces read-only access at the OS kernel level using transparent proxy interception.

## How It Works

API Shield uses a three-tier defense-in-depth approach:

| Tier | Mechanism | Bypass Difficulty |
|------|-----------|-------------------|
| **1. Kernel enforcement** | Linux: iptables in network namespace / macOS: pf packet filter with route-to rules | Requires root access |
| **2. Proxy env vars** | `HTTP_PROXY` / `HTTPS_PROXY` set for Claude process | Trivial (unset vars) |
| **3. Claude Code hooks** | PreToolUse hook blocks obvious write commands | Trivial (rephrase) |

Tier 1 is the real security boundary. Tiers 2 and 3 provide early feedback to Claude so it doesn't waste tokens on requests that will be blocked.

### Architecture

```
┌─────────────────────────────────────────────────┐
│  Claude Code (isolated network / pf-enforced)   │
│                                                 │
│  Any outbound HTTP/HTTPS request                │
│        │                                        │
│        ▼                                        │
│  iptables DNAT / pf route-to (kernel-level)     │
│        │                                        │
│        ▼                                        │
│  mitmproxy (transparent mode)                   │
│    ├─ GET, HEAD, OPTIONS  →  forward to origin  │
│    └─ POST, PUT, DELETE   →  HTTP 403 blocked   │
│                                                 │
│  Non-protected domains pass through unmodified  │
└─────────────────────────────────────────────────┘
```

## Platform Support

| Platform | Enforcement | How |
|----------|-------------|-----|
| **Linux** | Full namespace isolation | Network namespace + iptables DNAT. Claude runs in a separate network stack. |
| **macOS** | Full kernel enforcement | pf `route-to` rules redirect all TCP 80/443 traffic. Proxy runs as `nobody` user (excluded from rules to prevent loops). |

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
# Launch Claude Code behind the shield
sudo api-shield start

# Pass arguments to Claude
sudo api-shield start -- --model sonnet
```

### Verify

```bash
# Test that writes are blocked (while shield is running)
api-shield test https://api.example.com/resource

# View audit log
api-shield log
api-shield log --blocked-only
```

### Teardown

```bash
# Remove network rules and untrust CA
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

## How the macOS pf Enforcement Works

macOS lacks Linux-style network namespaces, but its `pf` packet filter provides equivalent kernel-level enforcement:

1. **Redirect rule** (`rdr`): All TCP traffic on ports 80/443 arriving on `lo0` is sent to mitmproxy
2. **Route rule** (`pass out route-to lo0`): All outbound TCP 80/443 traffic is forced through `lo0` — this is what makes it kernel-enforced
3. **Loop prevention** (`user != nobody`): mitmproxy runs as the `nobody` user, whose traffic is excluded from the route-to rule

The result: every process on the system has its HTTP/HTTPS traffic pass through the proxy. No environment variable, library setting, or application code can bypass it.

## Security Model

**What API Shield protects against:**
- Claude writing/deleting production data via API calls
- Bypassing proxy via environment variable manipulation
- Bypassing proxy via raw socket connections
- Bypassing proxy via alternative HTTP libraries

**What API Shield does NOT protect against:**
- Actions requiring root access (the threat model assumes Claude doesn't have root)
- Non-HTTP protocols on non-standard ports
- DNS-based data exfiltration

## Requirements

- Python 3.10+
- Root/sudo access (for network rules and CA trust)
- [mitmproxy](https://mitmproxy.org/) (installed automatically as dependency)

## License

MIT
