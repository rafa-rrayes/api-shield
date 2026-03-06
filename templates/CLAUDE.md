# API Shield Active

## Read-Only API Access

This session runs under API Shield. The following restrictions are
enforced at the **network level** (iptables/pf + transparent proxy)
and cannot be bypassed by any application code, library setting,
or environment variable.

### Rules

- **Protected domains:** [auto-populated from config]
- **Allowed methods:** GET, HEAD, OPTIONS
- **Blocked methods:** POST, PUT, DELETE, PATCH -> HTTP 403
- **Rate limits:** [auto-populated from config]

### What this means for you

1. You CAN read data from protected APIs (GET requests).
2. You CANNOT create, update, or delete data on protected APIs.
3. This applies to ALL tools: curl, python, node, wget, any binary.
4. Unsetting HTTP_PROXY has no effect -- enforcement is at the kernel.
5. If you need to perform a write operation, tell the developer.

### Do NOT attempt

- Writing scripts that bypass proxy settings
- Using raw sockets to avoid the proxy
- Unsetting environment variables
- Any other workaround

All of the above will still be caught and blocked. The proxy sees the
actual HTTP method inside decrypted HTTPS traffic at the kernel level.
