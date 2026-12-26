#!/bin/sh
set -eu
DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
: "${HOMELAB_MCP_URL:?Set HOMELAB_MCP_URL to your Streamable HTTP MCP URL}"
set -- \
  --url "$HOMELAB_MCP_URL" \
  --auth-mode "${HOMELAB_MCP_AUTH_MODE:-auto}" \
  --client-id "${HOMELAB_MCP_CLIENT_ID:-homelab-mcp-agents}" \
  --scope "${HOMELAB_MCP_SCOPE:-openid profile groups mcp:trusted}" \
  --headers-helper "${HOMELAB_MCP_HEADERS_HELPER:-$HOME/.claude/bin/homelab-mcp-headers.sh}"
if [ -n "${HOMELAB_MCP_FALLBACK_URL:-}" ]; then
  set -- "$@" --fallback-url "$HOMELAB_MCP_FALLBACK_URL"
fi
exec python3 "$DIR/stdio_bridge.py" "$@"
