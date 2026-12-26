#!/bin/sh
set -eu
DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
: "${KB_MCP_URL:?Set KB_MCP_URL to your Streamable HTTP KB MCP URL}"
set -- \
  --url "$KB_MCP_URL" \
  --auth-mode "${KB_MCP_AUTH_MODE:-auto}" \
  --client-id "${KB_MCP_CLIENT_ID:-knowledge-base}" \
  --scope "${KB_MCP_SCOPE:-openid profile kb:trusted}" \
  --headers-helper "${KB_MCP_HEADERS_HELPER:-$HOME/.claude/bin/kb-mcp-headers.sh}"
if [ -n "${KB_MCP_FALLBACK_URL:-}" ]; then
  set -- "$@" --fallback-url "$KB_MCP_FALLBACK_URL"
fi
exec python3 "$DIR/stdio_bridge.py" "$@"
