#!/usr/bin/env python3
"""Stdio-to-Streamable-HTTP MCP bridge with automatic JWT renewal.

Bridges an MCP client speaking newline-delimited JSON-RPC over stdio (such as
Google Antigravity) to a remote MCP Streamable HTTP endpoint authenticated by a
short-lived Bearer token minted by an external headers-helper executable.

Security properties:
- Tokens are held in memory only; never written to disk, logged, or echoed.
- Upstream HTTPS hosts are restricted to an explicit allowlist of known homelab
  and KB MCP endpoints (plain HTTP is accepted only for loopback IPs in tests).
- HTTP redirects (3xx) are never followed so Authorization headers cannot leak.
- Fallback URLs are attempted ONLY when TCP/TLS connection establishment fails
  (never after a request has been transmitted or timed out).
- Single-flight token refresh with proactive renewal before JWT expiry and
  one-shot re-mint + retry on HTTP 401.
"""

from __future__ import annotations

import argparse
import base64
import concurrent.futures
import http.client
import ipaddress
import json
import os
import signal
import ssl
import sys
import threading
import time
import urllib.parse
from typing import Any, Callable

import authentik_auth as aa

DEFAULT_TIMEOUT_S = 120.0
DEFAULT_RENEW_BEFORE_S = (
    55.0  # Strictly < helper's 60s cache window so helper mints fresh.
)
DEFAULT_FALLBACK_TTL_S = 60.0
GRACE_FLOOR_S = 5.0
MIN_HELPER_RECHECK_S = 2.0
HELPER_TIMEOUT_S = 15.0
MAX_WORKERS = 8
USER_AGENT = "antigravity-mcp-stdio-bridge/1.1"

ALLOWED_HTTPS_HOSTS: frozenset[str] = frozenset()


def allowed_https_hosts(
    env: dict[str, str] | os._Environ[str] | None = None,
) -> frozenset[str]:
    e = env if env is not None else os.environ
    raw = (
        e.get("MCP_ALLOWED_HTTPS_HOSTS") or e.get("ALLOWED_HTTPS_HOSTS") or ""
    ).strip()
    if not raw:
        return ALLOWED_HTTPS_HOSTS
    return frozenset(h.strip().lower().rstrip(".") for h in raw.split(",") if h.strip())


class BridgeError(Exception):
    """Safe-to-log error carrying a short reason code (never secret values)."""

    def __init__(self, message: str, code: int = -32000):
        super().__init__(message)
        self.code = code


def log(msg: str) -> None:
    print(f"[mcp-stdio-bridge] {msg}", file=sys.stderr, flush=True)


def require_secure_url(
    url: str,
    label: str = "upstream url",
    *,
    allowed_hosts: frozenset[str] | None = None,
) -> urllib.parse.SplitResult:
    hosts = allowed_hosts if allowed_hosts is not None else allowed_https_hosts()
    parts = urllib.parse.urlsplit(url)
    if parts.scheme == "https" and parts.hostname:
        host = parts.hostname.lower().rstrip(".")
        if host in hosts:
            return parts
        raise ValueError(f"{label} host '{host}' is not in the allowed MCP hosts")
    if parts.scheme == "http" and parts.hostname:
        try:
            if ipaddress.ip_address(parts.hostname).is_loopback:
                return parts
        except ValueError:
            pass
    raise ValueError(
        f"{label} must use https to an allowed host (or http to a loopback IP)"
    )


def jwt_exp(token: str) -> float | None:
    """Decode unverified JWT `exp` claim for renewal scheduling only."""
    try:
        segs = token.split(".")
        if len(segs) < 2:
            return None
        payload = segs[1]
        payload += "=" * (-len(payload) % 4)
        claims = json.loads(base64.urlsafe_b64decode(payload))
        exp = claims.get("exp")
        if isinstance(exp, (int, float)):
            return float(exp)
    except Exception:
        pass
    return None


def extract_bearer_token(headers: dict[str, str]) -> str | None:
    for k, v in headers.items():
        if k.lower() == "authorization" and isinstance(v, str):
            parts = v.strip().split(None, 1)
            if len(parts) == 2 and parts[0].lower() == "bearer" and parts[1]:
                return parts[1]
    return None


def run_headers_helper(
    helper_path: str, timeout: float = HELPER_TIMEOUT_S
) -> dict[str, str]:
    """Execute the headers helper and map auth errors into BridgeError."""
    try:
        return aa.run_headers_helper(helper_path, timeout=timeout)
    except aa.AuthentikAuthError as exc:
        raise BridgeError(str(exc), -32001) from None


class HelperTokenCache:
    """In-memory single-flight cache for headers returned by a helper executable."""

    def __init__(
        self,
        fetcher: Callable[[], dict[str, str]],
        *,
        renew_before: float = DEFAULT_RENEW_BEFORE_S,
        fallback_ttl: float = DEFAULT_FALLBACK_TTL_S,
        clock: Callable[[], float] = time.monotonic,
        wall: Callable[[], float] = time.time,
    ):
        self._fetcher = fetcher
        self._renew_before = renew_before
        self._fallback_ttl = fallback_ttl
        self._clock = clock
        self._wall = wall
        self._lock = threading.Lock()
        self._headers: dict[str, str] | None = None
        self._auth_value: str | None = None
        self._expires_at: float = 0.0
        self._last_fetch_at: float = 0.0

    def _get_auth(self, headers: dict[str, str]) -> str | None:
        for k, v in headers.items():
            if k.lower() == "authorization":
                return v
        return None

    def get(self, rejected_auth: str | None = None) -> dict[str, str]:
        with self._lock:
            now = self._clock()
            if rejected_auth is not None and rejected_auth == self._auth_value:
                self._headers = None
                self._auth_value = None
                self._expires_at = 0.0

            if self._headers is not None:
                if now < self._expires_at - self._renew_before:
                    return dict(self._headers)
                if (
                    rejected_auth is None
                    and now < self._expires_at - GRACE_FLOOR_S
                    and (now - self._last_fetch_at) < MIN_HELPER_RECHECK_S
                ):
                    return dict(self._headers)

            started_mono = self._clock()
            started_wall = self._wall()
            try:
                headers = self._fetcher()
            except BridgeError:
                if (
                    self._headers is not None
                    and rejected_auth is None
                    and now < self._expires_at - GRACE_FLOOR_S
                ):
                    return dict(self._headers)
                raise

            token = extract_bearer_token(headers)
            exp = jwt_exp(token) if token else None
            if exp is not None:
                lifetime = exp - started_wall
                if lifetime <= 0:
                    raise BridgeError("minted_token_already_expired", -32001)
                expires_at = started_mono + lifetime
            else:
                expires_at = started_mono + self._fallback_ttl

            self._headers = headers
            self._auth_value = self._get_auth(headers)
            self._expires_at = expires_at
            self._last_fetch_at = self._clock()
            return dict(headers)


class StreamableHttpClient:
    """Thread-safe MCP Streamable HTTP client with 401 retry and session recovery."""

    def __init__(
        self,
        url: str,
        tokens: HelperTokenCache,
        *,
        fallback_url: str | None = None,
        timeout: float = DEFAULT_TIMEOUT_S,
        ssl_context: ssl.SSLContext | None = None,
        lan_retry_after_s: float = 300.0,
        clock: Callable[[], float] = time.monotonic,
    ):
        self.urls: list[urllib.parse.SplitResult] = [require_secure_url(url, "url")]
        if fallback_url:
            self.urls.append(require_secure_url(fallback_url, "fallback_url"))
        self.tokens = tokens
        self.timeout = timeout
        self.ssl_context = ssl_context or aa.default_tls_context()
        self._lan_retry_after_s = lan_retry_after_s
        self._clock = clock
        self._fallback_since: float = 0.0

        self._active_url_idx = 0
        self._state_lock = threading.Lock()
        self._reinit_lock = threading.Lock()
        self._session_id: str | None = None
        self._protocol_version: str | None = None
        self._init_params: dict[str, Any] | None = None

    def _open_connection(
        self, parsed: urllib.parse.SplitResult
    ) -> http.client.HTTPConnection:
        if parsed.scheme == "https":
            return http.client.HTTPSConnection(
                parsed.hostname,
                parsed.port or 443,
                timeout=self.timeout,
                context=self.ssl_context,
            )
        return http.client.HTTPConnection(
            parsed.hostname,
            parsed.port or 80,
            timeout=self.timeout,
        )

    def _target_path(self, parsed: urllib.parse.SplitResult) -> str:
        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"
        return path

    def _connect_endpoint(
        self,
    ) -> tuple[http.client.HTTPConnection, urllib.parse.SplitResult]:
        """Connect to primary endpoint; try fallback ONLY if TCP/TLS connect itself fails."""
        now = self._clock()
        with self._state_lock:
            start_idx = self._active_url_idx
            if (
                start_idx != 0
                and len(self.urls) > 1
                and self._lan_retry_after_s > 0
                and (now - self._fallback_since) >= self._lan_retry_after_s
            ):
                start_idx = 0

        last_err: Exception | None = None
        for offset in range(len(self.urls)):
            idx = (start_idx + offset) % len(self.urls)
            parsed = self.urls[idx]
            conn = self._open_connection(parsed)
            try:
                conn.connect()
                with self._state_lock:
                    prev = self._active_url_idx
                    self._active_url_idx = idx
                    if idx != 0 and (prev == 0 or start_idx == 0):
                        self._fallback_since = now
                if idx != prev:
                    log(
                        f"switched upstream endpoint to index {idx} after connect failure"
                    )
                return conn, parsed
            except Exception as exc:
                conn.close()
                last_err = exc
                continue

        raise BridgeError(f"upstream_unreachable: {type(last_err).__name__}", -32002)

    def _send_once(
        self,
        method: str,
        body: bytes | None,
        auth_headers: dict[str, str],
        session_id: str | None,
        protocol_version: str | None,
    ) -> tuple[http.client.HTTPConnection, http.client.HTTPResponse]:
        # Phase 1: connect only (safe to try fallback URL before sending any bytes).
        conn, parsed = self._connect_endpoint()

        # Phase 2: transmit request and read response headers. Never fail over after
        # connect succeeds so a timeout/error cannot execute a write twice.
        req_headers: dict[str, str] = {
            "Accept": "application/json, text/event-stream",
            "User-Agent": USER_AGENT,
        }
        if body is not None:
            req_headers["Content-Type"] = "application/json"
            req_headers["Content-Length"] = str(len(body))
        if session_id:
            req_headers["Mcp-Session-Id"] = session_id
        if protocol_version:
            req_headers["Mcp-Protocol-Version"] = protocol_version
        for k, v in auth_headers.items():
            req_headers[k] = v

        try:
            conn.request(
                method, self._target_path(parsed), body=body, headers=req_headers
            )
            resp = conn.getresponse()
            return conn, resp
        except Exception as exc:
            conn.close()
            raise BridgeError(
                f"upstream_request_failed: {type(exc).__name__}", -32002
            ) from None

    def _send_with_auth_retry(
        self,
        method: str,
        body: bytes | None,
        session_id: str | None,
        protocol_version: str | None,
    ) -> tuple[http.client.HTTPConnection, http.client.HTTPResponse]:
        auth_headers = self.tokens.get()
        used_auth = next(
            (v for k, v in auth_headers.items() if k.lower() == "authorization"), None
        )
        conn, resp = self._send_once(
            method, body, auth_headers, session_id, protocol_version
        )
        if resp.status == 401:
            try:
                resp.read()
            except Exception:
                pass
            conn.close()
            log("upstream returned 401; refreshing token and retrying once")
            auth_headers = self.tokens.get(rejected_auth=used_auth)
            conn, resp = self._send_once(
                method, body, auth_headers, session_id, protocol_version
            )
            if resp.status == 401:
                try:
                    resp.read()
                except Exception:
                    pass
                conn.close()
                raise BridgeError("upstream_auth_rejected_after_retry", -32001)
        return conn, resp

    def _capture_response_metadata(
        self,
        resp: http.client.HTTPResponse,
        parsed_msgs: list[dict[str, Any]],
        is_initialize: bool,
    ) -> None:
        sid = resp.getheader("Mcp-Session-Id")
        proto: str | None = None
        if is_initialize:
            for m in parsed_msgs:
                res = m.get("result")
                if isinstance(res, dict) and isinstance(
                    res.get("protocolVersion"), str
                ):
                    proto = res["protocolVersion"]
                    break
        if sid or proto:
            with self._state_lock:
                if sid:
                    self._session_id = sid
                if proto:
                    self._protocol_version = proto

    def _reinitialize_session(self, stale_session_id: str | None) -> bool:
        """Transparently re-establish an expired MCP session on HTTP 404."""
        with self._reinit_lock:
            with self._state_lock:
                if self._session_id and self._session_id != stale_session_id:
                    return True
                init_params = self._init_params
                self._session_id = None
            if init_params is None:
                return False

            log("upstream session expired (404); re-initializing session")
            init_req = {
                "jsonrpc": "2.0",
                "id": "__bridge_reinit__",
                "method": "initialize",
                "params": init_params,
            }
            conn, resp = self._send_with_auth_retry(
                "POST", json.dumps(init_req).encode("utf-8"), None, None
            )
            try:
                if resp.status != 200:
                    resp.read()
                    return False
                msgs = self._collect_messages(resp)
                self._capture_response_metadata(resp, msgs, is_initialize=True)
            finally:
                conn.close()

            with self._state_lock:
                new_sid = self._session_id
                new_proto = self._protocol_version

            notif = {"jsonrpc": "2.0", "method": "notifications/initialized"}
            conn2, resp2 = self._send_with_auth_retry(
                "POST", json.dumps(notif).encode("utf-8"), new_sid, new_proto
            )
            try:
                resp2.read()
            finally:
                conn2.close()
            return True

    def _collect_messages(self, resp: http.client.HTTPResponse) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        self._stream_response(resp, out.append)
        return out

    def _stream_response(
        self,
        resp: http.client.HTTPResponse,
        emit: Callable[[dict[str, Any]], None],
    ) -> None:
        if resp.status in (202, 204):
            resp.read()
            return

        ctype = (resp.getheader("Content-Type") or "").split(";", 1)[0].strip().lower()
        if ctype == "text/event-stream":
            data_lines: list[str] = []

            def flush_event() -> None:
                if not data_lines:
                    return
                payload = "\n".join(data_lines).strip()
                data_lines.clear()
                if not payload:
                    return
                try:
                    parsed = json.loads(payload)
                except Exception:
                    return
                if isinstance(parsed, dict):
                    emit(parsed)
                elif isinstance(parsed, list):
                    for item in parsed:
                        if isinstance(item, dict):
                            emit(item)

            while True:
                raw_line = resp.readline()
                if not raw_line:
                    flush_event()
                    break
                line = raw_line.decode("utf-8", errors="replace").rstrip("\r\n")
                if line == "":
                    flush_event()
                    continue
                if line.startswith(":"):
                    continue
                if line.startswith("data:"):
                    val = line[5:]
                    if val.startswith(" "):
                        val = val[1:]
                    data_lines.append(val)
            return

        raw = resp.read()
        if not raw or not raw.strip():
            return
        parsed = json.loads(raw.decode("utf-8"))
        if isinstance(parsed, dict):
            emit(parsed)
        elif isinstance(parsed, list):
            for item in parsed:
                if isinstance(item, dict):
                    emit(item)

    def send_jsonrpc(
        self,
        msg: dict[str, Any],
        emit: Callable[[dict[str, Any]], None],
    ) -> None:
        method_name = msg.get("method")
        msg_id = msg.get("id")
        expects_reply = (
            "id" in msg and msg_id is not None and isinstance(method_name, str)
        )
        is_initialize = method_name == "initialize"
        if is_initialize and isinstance(msg.get("params"), dict):
            with self._state_lock:
                self._init_params = msg["params"]

        body = json.dumps(msg, separators=(",", ":")).encode("utf-8")

        for attempt in range(2):
            with self._state_lock:
                sid = None if is_initialize else self._session_id
                proto = None if is_initialize else self._protocol_version

            conn, resp = self._send_with_auth_retry("POST", body, sid, proto)
            try:
                if 300 <= resp.status < 400:
                    resp.read()
                    raise BridgeError(
                        f"upstream_redirect_refused_{resp.status}", -32002
                    )

                if resp.status == 404 and not is_initialize and sid and attempt == 0:
                    resp.read()
                    conn.close()
                    if self._reinitialize_session(sid):
                        continue
                    raise BridgeError("upstream_session_not_found", -32002)

                if resp.status >= 400:
                    resp.read()
                    raise BridgeError(f"upstream_http_{resp.status}", -32002)

                seen: list[dict[str, Any]] = []
                got_reply = False

                def on_msg(m: dict[str, Any]) -> None:
                    nonlocal got_reply
                    seen.append(m)
                    if expects_reply and m.get("id") == msg_id:
                        got_reply = True
                    emit(m)

                self._stream_response(resp, on_msg)
                self._capture_response_metadata(resp, seen, is_initialize=is_initialize)
                if expects_reply and not got_reply:
                    raise BridgeError("upstream_stream_truncated_no_response", -32002)
                return
            finally:
                conn.close()

    def close_session(self) -> None:
        with self._state_lock:
            sid = self._session_id
            proto = self._protocol_version
            self._session_id = None
        if not sid:
            return
        try:
            auth_headers = self.tokens.get()
            conn, resp = self._send_once("DELETE", None, auth_headers, sid, proto)
            try:
                resp.read()
            finally:
                conn.close()
        except Exception:
            pass


def run_stdio_loop(client: StreamableHttpClient, stdin=None, stdout=None) -> int:
    in_stream = stdin if stdin is not None else sys.stdin.buffer
    out_stream = stdout if stdout is not None else sys.stdout.buffer
    write_lock = threading.Lock()

    def emit(obj: dict[str, Any]) -> None:
        line = (json.dumps(obj, separators=(",", ":")) + "\n").encode("utf-8")
        with write_lock:
            out_stream.write(line)
            out_stream.flush()

    def handle_message(msg: dict[str, Any]) -> None:
        msg_id = msg.get("id")
        is_request = "id" in msg and msg_id is not None and "method" in msg
        try:
            client.send_jsonrpc(msg, emit)
        except BridgeError as exc:
            log(f"request error: {exc}")
            if is_request:
                emit(
                    {
                        "jsonrpc": "2.0",
                        "id": msg_id,
                        "error": {"code": exc.code, "message": str(exc)},
                    }
                )
        except Exception as exc:
            log(f"unexpected error: {type(exc).__name__}")
            if is_request:
                emit(
                    {
                        "jsonrpc": "2.0",
                        "id": msg_id,
                        "error": {
                            "code": -32603,
                            "message": f"bridge_error: {type(exc).__name__}",
                        },
                    }
                )

    with concurrent.futures.ThreadPoolExecutor(max_workers=MAX_WORKERS) as pool:
        futures: set[concurrent.futures.Future[None]] = set()
        for raw_line in in_stream:
            line = raw_line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line.decode("utf-8"))
            except Exception:
                log("ignoring malformed JSON line on stdin")
                continue

            if not isinstance(msg, dict):
                continue

            method = msg.get("method")
            if method in ("initialize", "notifications/initialized"):
                handle_message(msg)
            else:
                fut = pool.submit(handle_message, msg)
                futures.add(fut)
                futures = {f for f in futures if not f.done()}

        concurrent.futures.wait(futures, timeout=15.0)

    client.close_session()
    return 0


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="Stdio-to-Streamable-HTTP MCP bridge with automatic JWT renewal."
    )
    p.add_argument(
        "--url",
        default=os.environ.get("MCP_BRIDGE_URL"),
        help="Primary Streamable HTTP MCP URL (https://...)",
    )
    p.add_argument(
        "--fallback-url",
        default=os.environ.get("MCP_BRIDGE_FALLBACK_URL"),
        help="Optional fallback Streamable HTTP MCP URL if primary connect fails",
    )
    p.add_argument(
        "--auth-mode",
        choices=("auto", "authentik", "helper"),
        default=os.environ.get("MCP_BRIDGE_AUTH_MODE", "auto"),
        help="Auth mode: auto (standalone Authentik then helper), authentik, or helper",
    )
    p.add_argument(
        "--headers-helper",
        default=os.environ.get("MCP_BRIDGE_HEADERS_HELPER"),
        help="Optional helper executable printing JSON headers (fallback in auto mode)",
    )
    p.add_argument(
        "--client-id",
        default=os.environ.get("MCP_BRIDGE_CLIENT_ID"),
        help="Authentik OAuth2 client_id for standalone client_credentials minting",
    )
    p.add_argument(
        "--scope",
        default=os.environ.get("MCP_BRIDGE_SCOPE"),
        help="Authentik OAuth2 scope string for standalone client_credentials minting",
    )
    p.add_argument(
        "--token-url",
        default=os.environ.get("MCP_BRIDGE_TOKEN_URL"),
        help="Override OIDC token URL (e.g. https://auth.example.com/application/o/token/)",
    )
    p.add_argument(
        "--credentials-file",
        default=os.environ.get("MCP_BRIDGE_CREDENTIALS_FILE"),
        help="Path to 0600 JSON credentials file (default: ~/.config/antigravity-homelab/credentials.json)",
    )
    p.add_argument(
        "--timeout",
        type=float,
        default=float(os.environ.get("MCP_BRIDGE_TIMEOUT", str(DEFAULT_TIMEOUT_S))),
        help=f"Upstream HTTP timeout in seconds (default: {DEFAULT_TIMEOUT_S})",
    )
    p.add_argument(
        "--renew-before",
        type=float,
        default=float(
            os.environ.get("MCP_BRIDGE_RENEW_BEFORE", str(DEFAULT_RENEW_BEFORE_S))
        ),
        help=f"Proactively renew JWT this many seconds before exp (default: {DEFAULT_RENEW_BEFORE_S})",
    )
    args = p.parse_args(argv)
    if not args.url:
        p.error("--url (or MCP_BRIDGE_URL) is required")
    if args.auth_mode == "helper" and not args.headers_helper:
        p.error("--headers-helper is required when --auth-mode=helper")
    if args.auth_mode == "authentik" and (not args.client_id or not args.scope):
        p.error("--client-id and --scope are required when --auth-mode=authentik")
    if (
        args.auth_mode == "auto"
        and not args.headers_helper
        and (not args.client_id or not args.scope)
    ):
        p.error(
            "provide --client-id/--scope for standalone Authentik auth or --headers-helper"
        )
    return args


def build_header_fetcher(
    args: argparse.Namespace, *, allow_loopback_http: bool = False
) -> Callable[[], dict[str, str]]:
    """Build the token fetcher according to --auth-mode (auto, authentik, helper)."""

    def fetch_authentik() -> dict[str, str]:
        try:
            creds = aa.load_credentials(
                credentials_file=args.credentials_file,
                token_url_override=args.token_url,
                allow_loopback_http=allow_loopback_http,
            )
            return aa.mint_bearer_headers(
                creds,
                client_id=args.client_id or "",
                scope=args.scope or "",
                timeout=min(args.timeout, HELPER_TIMEOUT_S),
                allow_loopback_http=allow_loopback_http,
            )
        except (aa.AuthentikAuthError, ValueError) as exc:
            raise BridgeError(str(exc), -32001) from None

    if args.auth_mode == "authentik":
        return fetch_authentik
    if args.auth_mode == "helper":
        return lambda: run_headers_helper(args.headers_helper)

    # auto: prefer standalone Authentik credentials if present; fall back to helper.
    def fetch_auto() -> dict[str, str]:
        if (
            args.client_id
            and args.scope
            and aa.has_standalone_credentials(credentials_file=args.credentials_file)
        ):
            return fetch_authentik()
        if args.headers_helper:
            expanded = os.path.expanduser(args.headers_helper)
            if os.path.isfile(expanded):
                return run_headers_helper(args.headers_helper)
        raise BridgeError("no_auth_source_configured", -32001)

    return fetch_auto


def main(argv: list[str] | None = None) -> int:
    signal.signal(signal.SIGPIPE, signal.SIG_DFL)
    args = parse_args(argv)
    tokens = HelperTokenCache(
        build_header_fetcher(args),
        renew_before=args.renew_before,
    )
    client = StreamableHttpClient(
        args.url,
        tokens,
        fallback_url=args.fallback_url,
        timeout=args.timeout,
    )
    return run_stdio_loop(client)


if __name__ == "__main__":
    raise SystemExit(main())
