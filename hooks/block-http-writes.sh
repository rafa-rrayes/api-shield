#!/bin/bash
# Tier 3: PreToolUse hook for Claude Code.
# This is a UX layer that gives Claude context about blocked operations.
# It is NOT the security boundary -- that's iptables + mitmproxy (Tier 1).
INPUT=$(cat)
TOOL_NAME=$(echo "$INPUT" | jq -r '.tool_name')

if [ "$TOOL_NAME" = "Bash" ]; then
    CMD=$(echo "$INPUT" | jq -r '.tool_input.command')

    # Detect obvious HTTP write patterns
    if echo "$CMD" | grep -qiE 'curl.+(-X\s*(POST|PUT|DELETE|PATCH)|--data\b|-d\s)'; then
        echo '{"result": "block", "reason": "api-shield: HTTP write operation detected. Write methods (POST/PUT/DELETE/PATCH) to protected domains are blocked by network policy. Use GET for read operations only."}'
        exit 0
    fi

    # Detect attempts to unset proxy env vars
    if echo "$CMD" | grep -qiE 'unset.*(HTTP_PROXY|HTTPS_PROXY|http_proxy|https_proxy)'; then
        echo '{"result": "block", "reason": "api-shield: Unsetting proxy variables is not permitted. Network enforcement is at the kernel level regardless of proxy settings."}'
        exit 0
    fi
fi

# Allow everything else
echo '{"result": "allow"}'
exit 0
