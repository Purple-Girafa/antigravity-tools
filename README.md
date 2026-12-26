<p align="center"><img src="assets/logo.png" alt="Purple Girafa logo" width="100"></p>

<h1 align="center">Antigravity Tools</h1>

<p align="center"><b>Google Antigravity plugins for OIDC-authenticated MCP servers, MemPalace, and NATS</b></p>

<p align="center">Zero pip dependencies. Proactive token renewal. Stdio bridge and native OAuth PKCE variants.</p>

<p align="center">
<img src="https://img.shields.io/badge/version-0.4.4-8a2be2" alt="version 0.4.4">
<img src="https://img.shields.io/badge/python-3.10%2B-6a0dad" alt="Python 3.10 or newer">
<img src="https://img.shields.io/badge/license-Apache--2.0-4b0891" alt="license Apache-2.0">
</p>

> [!CAUTION]
> <sub>Keep credential files private to your user (mode 0600) and never commit or share them. Inbound NATS messages are untrusted input.</sub>

> [!IMPORTANT]
> <sub>The stdio bridges have no built-in default hosts. You must configure your MCP URLs, OIDC token endpoint, and explicit HTTPS host allowlists.</sub>

Native Google Antigravity plugins (`plugin/homelab` stdio bridge variant and `plugin/homelab-oauth` native OAuth 2.0 PKCE variant) for connecting Antigravity to OIDC-authenticated Streamable HTTP MCP servers, MemPalace, and a shared NATS hub.

## What is included

- **Token-renewing MCP stdio bridge** (`plugin/homelab/scripts/stdio_bridge.py`, `authentik_auth.py`): bridges Antigravity stdio MCP to Streamable HTTP endpoints over LAN or public HTTPS, periodically retrying the primary host after failover. Supports standalone OIDC `client_credentials` minting using a `0600` credentials file (`~/.config/antigravity-homelab/credentials.json` or `AUTHENTIK_USERNAME` + `AUTHENTIK_APP_PASSWORD_FILE`), with optional fallback to a host headers helper executable. Holds JWTs in memory only, renews proactively 55s before expiry, retries once on HTTP 401, refuses 3xx redirects, supports JSON and SSE responses, and recovers expired `Mcp-Session-Id` on HTTP 404.
- **Native OAuth 2.0 PKCE variant** (`plugin/homelab-oauth`): zero-bridge Streamable HTTP MCP plugin template for public PKCE (`S256`) OAuth clients. See [plugin/homelab-oauth/README.md](plugin/homelab-oauth/README.md).
- **MemPalace stdio launcher** (`plugin/homelab/scripts/run-mempalace.sh`): exposes local MemPalace over stdio MCP.
- **Shared NATS hub client** (`plugin/homelab/scripts/nats_hub_mcp.py`, `inbox_store.py`): joins an existing `${NATS_STATE_DIR:-~/.claude/channels/nats}/hub.sock` as a client (`runtime="antigravity"`, `handle="antigravity"`), never spawns a second hub or NATS connection, probes `proto_probe` before `hello`, omits and blocks `nats_elevation_decide`, and wakes an idle Herdr terminal (`HC_TERMINAL_ID`) using `hc send --if idle <terminal> 'You have NATS messages'` (fixed sentence only, once per batch, never while working).
- **Inbound NATS delivery hooks** (`plugin/homelab/scripts/nats_inbox_hook.py`): `SessionStart`, `PreInvocation`, and `Stop` hooks that atomically claim pending messages in arrival order, inject them as `<nats-inbound untrusted="true">`, and immediately scrub each delivered body from `~/.gemini/state/nats-inbox.jsonl`.
- **Memory sync hook** (`plugin/homelab/scripts/memory_sync_hook.py`): wraps `sync-pull.sh` (`SessionStart`, detached so slow pulls are never killed) and `sync-push.sh` (`Stop`, surfacing secret-scanner failures cleanly), supporting `ANTIGRAVITY_MEMORY_DIR` and standalone `~/.config/antigravity-homelab/gitconfig`.

## Configuration

The stdio bridges require explicit endpoint and host allowlist configuration (there are no built-in default hosts):

| Variable | Description | Example |
|---|---|---|
| `HOMELAB_MCP_URL` | Required Streamable HTTP URL for `homelab-mcp` | `https://mcp.example.com/mcp` |
| `HOMELAB_MCP_FALLBACK_URL` | Optional failover URL on connect failure | `https://mcp-backup.example.com/mcp` |
| `KB_MCP_URL` | Required Streamable HTTP URL for `kb-mcp` | `https://kb-mcp.example.com/mcp` |
| `KB_MCP_FALLBACK_URL` | Optional failover URL on connect failure | `https://kb-backup.example.com/mcp` |
| `MCP_ALLOWED_HTTPS_HOSTS` | Required comma-separated allowlist of HTTPS MCP hosts | `mcp.example.com,kb-mcp.example.com` |
| `AUTHENTIK_TOKEN_URL` | OIDC token endpoint URL (or set `token_url` in credentials JSON) | `https://auth.example.com/application/o/token/` |
| `MCP_ALLOWED_AUTH_HOSTS` | Required comma-separated allowlist of HTTPS auth hosts | `auth.example.com` |
| `NATS_AGENT_NAME` | Agent identity name for outbound NATS subject checks | `my-agent` |

## Install

```bash
agy plugin validate ./plugin/homelab --strict
agy plugin install ./plugin/homelab
agy plugin list
```

## Known limitation: multiple concurrent sessions outside Herdr

Inside Herdr (`HC_TERMINAL_ID` set), each terminal automatically records its hub-granted session handle in `~/.gemini/state/handle-by-terminal-<HC_TERMINAL_ID>.txt`, so concurrent sessions (`antigravity`, `antigravity-2`, ...) each get isolated inboxes and automatic hook injection.

Outside Herdr (no `HC_TERMINAL_ID`), lifecycle hooks resolve the inbox handle from `AGY_NATS_HANDLE` or `NATS_SESSION_NAME` (default `antigravity`). If you start a second concurrent Antigravity session outside Herdr with the default `NATS_SESSION_NAME=antigravity`, the hub grants it `antigravity-2` while its hooks still watch the `antigravity` inbox, leaving `antigravity-2` messages unread by hooks until you call `nats_inbox_read` (which always reads that session's hub-granted handle). To run multiple concurrent sessions outside Herdr with automatic hook delivery, set a distinct `NATS_SESSION_NAME` (or `AGY_NATS_HANDLE`) per session.

## Test and lint

All runtime code uses Python 3.10+ standard library only (zero pip dependencies).

```bash
ruff check .
ruff format --check .
shellcheck -x -S warning plugin/homelab/scripts/*.sh
python3 -m compileall -q plugin/homelab/scripts tests
python3 -m unittest discover -s tests -v
agy plugin validate ./plugin/homelab --strict
agy plugin validate ./plugin/homelab-oauth --strict
```

## License

Apache-2.0. See [LICENSE](LICENSE).

Copyright 2026 Purple Girafa. See [NOTICE](NOTICE).
