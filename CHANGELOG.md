# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.4.4] - 2026-12-26

### Changed
- Preserve executable (`0755`) script file modes in published release snapshots and bump version to `0.4.4` across `plugin/homelab/plugin.json`, `plugin/homelab-oauth/plugin.json`, and `README.md`.

## [0.4.3] - 2026-12-26

### Added
- Add `ruff.toml` with explicit `target-version = "py310"` and `[lint]` rule selection (`E4`, `E7`, `E9`, `F`) so `ruff check .` runs cleanly across Ruff versions (`0.15.x` and `0.17.x`).

### Changed
- Bump version to `0.4.3` across `plugin/homelab/plugin.json`, `plugin/homelab-oauth/plugin.json`, and `README.md`.

## [0.4.2] - 2026-12-26

### Changed
- Normalize public GitHub repository name and metadata to `Purple-Girafa/antigravity-tools` (`Antigravity Tools`) across `.gitlab-ci.yml`, `README.md`, `NOTICE`, `plugin/homelab/plugin.json`, and `plugin/homelab-oauth/plugin.json`.
- Bump version to `0.4.2` across `plugin/homelab/plugin.json`, `plugin/homelab-oauth/plugin.json`, and `README.md`.

## [0.4.1] - 2026-12-26

### Added
- Purple Girafa logo (`assets/logo.png`) and Apache-2.0 copyright `NOTICE`.

### Changed
- Standardize `README.md` header, badges, callouts, and License footer to match the Purple Girafa GitHub README template.
- Bump `plugin/homelab/plugin.json` version to `0.4.1`.

## [0.4.0] - 2026-12-25

### Changed
- Relicense under Apache-2.0 and parameterize MCP URLs, OIDC token URL, HTTPS host allowlists, and NATS agent identity via environment configuration (removing hardcoded defaults).

### Added
- Native OAuth 2.0 PKCE (`S256`) plugin variant (`plugin/homelab-oauth`).
- Standalone OIDC `client_credentials` token minter (`plugin/homelab/scripts/authentik_auth.py`) with strict HTTPS host allowlist, `0600` credential-file permission enforcement, 3xx redirect refusal, and zero secret logging.
- `--auth-mode auto|authentik|helper`, `--client-id`, `--scope`, `--token-url`, and `--credentials-file` flags on `stdio_bridge.py`, plus optional fallback URL support on `run-homelab-mcp.sh` and `run-kb-mcp.sh`.
- Marketplace-ready metadata (`$schema`, `displayName`, `suggestedPrompts`, `homepage`, `repository`, `license`, `keywords`) in `plugin/homelab/plugin.json` (`v0.4.0`).
- Standalone `ANTIGRAVITY_MEMORY_DIR` and `~/.config/antigravity-homelab/gitconfig` support in `memory_sync_hook.py`.
- Native Google Antigravity plugin `plugin/homelab` passing `agy plugin validate --strict`.
- Pure Python 3 stdlib stdio-to-Streamable-HTTP MCP bridge (`stdio_bridge.py`) with proactive JWT renewal, single-retry on HTTP 401, 3xx redirect refusal, SSE streaming, and HTTP 404 session recovery.
- MemPalace stdio launcher (`run-mempalace.sh`).
- Shared NATS hub client (`nats_hub_mcp.py`) joining `~/.claude/channels/nats/hub.sock` without opening a second NATS connection, with `proto_probe` negotiation and policy block on `nats_elevation_decide`.
- Ephemeral 0600 inbox store (`inbox_store.py`) that immediately scrubs delivered message bodies from disk, paired with `SessionStart`, `PreInvocation`, and `Stop` lifecycle hooks (`nats_inbox_hook.py`).
- Herdr idle wake-up (`HerdrWaker`) sending only the fixed notice `"You have NATS messages"` via `hc send --if idle` at most once per batch and never while working.
- Memory sync lifecycle hook (`memory_sync_hook.py`) wrapping `sync-pull.sh` and `sync-push.sh`.
- Hermetic unit test suite (`tests/`) and CI verification pipeline.

### Fixed
- Harden `authentik_auth.py` and `stdio_bridge.py`: gate loopback HTTP token URLs behind `allow_loopback_http=False` by default, enforce verified TLS via `default_tls_context()`, refuse already-expired minted tokens, and periodically retry the primary host after failover (`lan_retry_after_s=300`).
- Enforce literal `agents.<self>.>` subject allowlist on `nats_publish` and `nats_request` (prevents publishing to `bridge.elevation.*` or wildcard subjects).
- Restrict `stdio_bridge.py` HTTPS upstreams to the explicit allowlist of configured MCP hosts, trigger fallback only on TCP/TLS connect failure (never after request transmission/timeout), and return JSON-RPC error `-32002` when a cut SSE stream closes without a matching response.
- Escape XML/HTML characters in inbound NATS content and metadata, inject via `userMessage` instead of `systemMessage`, and explicitly label `nats_inbox_read` output as untrusted data.
- Isolate inbox files per granted hub handle (`nats-inbox-<handle>.jsonl`) with terminal-to-handle lookup so sibling sessions never steal messages or cross-wake.
- Add sliding hourly wake cap (`max_wakes_per_hour`, default 12), suppress Herdr wakes on broadcasts, and treat Herdr `status.state == "done"` the same as `"idle"`.
- Use two-phase delivery (lease -> flush stdout -> scrub bodies) so a hook crash or timeout does not lose messages, and track/surface overflow drops above 200 unread.
- Surface all non-zero exits (including exit 1) in `memory_sync_hook.py`, sanitize scanner output to file path + rule name only (never secret lines), and kill the entire child process group on timeout.
- Make `tests/test_memory_sync_hook.py` hermetic (injectable runner, no `git` binary dependency in minimal Linux CI containers).
- Stop retrying a Herdr wake-up batch after `hc send` times out so a human's half-typed draft is never concatenated and sent; restrict `done`-state fallback to `status_mismatch` only.
- Verify the Herdr terminal's input line is clearly empty via `hc read --json` (between the two horizontal rules after `>`) before every wake send and again before the `done` fallback send, failing closed on any draft text or unreadable screen.
- Let slow `SessionStart` `sync-pull.sh` runs finish detached in the background (with an unlinked temp stdout file, no SIGPIPE) instead of killing them mid-stash or mid-rebase.
- Document multi-session inbox handle behavior outside Herdr in `README.md`.
