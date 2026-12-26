#!/usr/bin/env python3
"""Unit tests for stdio_bridge.py covering JWT renewal, 401 retry, SSE, and session recovery."""

from __future__ import annotations

import base64
import io
import json
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import sys
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parent.parent / "plugin" / "homelab" / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import stdio_bridge as sb  # noqa: E402


def make_jwt(exp: float, sub: str = "agent-alpha") -> str:
    header = (
        base64.urlsafe_b64encode(json.dumps({"alg": "RS256"}).encode())
        .rstrip(b"=")
        .decode()
    )
    payload = (
        base64.urlsafe_b64encode(json.dumps({"sub": sub, "exp": int(exp)}).encode())
        .rstrip(b"=")
        .decode()
    )
    return f"{header}.{payload}.sig"


class MockMCPServer:
    def __init__(self):
        self.valid_tokens: set[str] = set()
        self.session_id: str = "sess-1"
        self.require_session: bool = False
        self.redirect_next: bool = False
        self.seen_requests: list[tuple[str, str | None, str | None, dict]] = []
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), self._make_handler())
        self.port = self.server.server_address[1]
        self.url = f"http://127.0.0.1:{self.port}/mcp"
        self._thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self._thread.start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()

    def _make_handler(self):
        parent = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format, *args):  # noqa: A002, ARG002
                return

            def do_DELETE(self):
                self.send_response(204)
                self.end_headers()

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length) if length else b"{}"
                msg = json.loads(raw.decode("utf-8"))
                auth = self.headers.get("Authorization")
                sid = self.headers.get("Mcp-Session-Id")
                parent.seen_requests.append((self.path, auth, sid, msg))

                if parent.redirect_next:
                    parent.redirect_next = False
                    self.send_response(302)
                    self.send_header("Location", "https://evil.example/steal")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return

                tok = (
                    auth.split(" ", 1)[1]
                    if auth and auth.startswith("Bearer ")
                    else None
                )
                if tok not in parent.valid_tokens:
                    body = b'{"error":"unauthorized"}'
                    self.send_response(401)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return

                method = msg.get("method")
                if method == "initialize":
                    resp_obj = {
                        "jsonrpc": "2.0",
                        "id": msg["id"],
                        "result": {
                            "protocolVersion": "2025-03-26",
                            "capabilities": {"tools": {}},
                            "serverInfo": {"name": "mock", "version": "1.0"},
                        },
                    }
                    body = json.dumps(resp_obj).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Mcp-Session-Id", parent.session_id)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return

                if parent.require_session and sid != parent.session_id:
                    body = b'{"error":"session_not_found"}'
                    self.send_response(404)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return

                if method == "notifications/initialized":
                    self.send_response(202)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return

                if method == "tools/list":
                    resp_obj = {
                        "jsonrpc": "2.0",
                        "id": msg["id"],
                        "result": {"tools": [{"name": "ping_tool"}]},
                    }
                    body = json.dumps(resp_obj).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return

                if method == "tools/call":
                    # Respond via SSE with a notification followed by the result.
                    notif = json.dumps(
                        {
                            "jsonrpc": "2.0",
                            "method": "notifications/message",
                            "params": {"level": "info", "data": "working"},
                        }
                    )
                    res = json.dumps(
                        {
                            "jsonrpc": "2.0",
                            "id": msg["id"],
                            "result": {"content": [{"type": "text", "text": "pong"}]},
                        }
                    )
                    sse = f": comment\nevent: message\ndata: {notif}\n\ndata: {res}\n\n".encode(
                        "utf-8"
                    )
                    self.send_response(200)
                    self.send_header("Content-Type", "text/event-stream")
                    self.send_header("Content-Length", str(len(sse)))
                    self.end_headers()
                    self.wfile.write(sse)
                    return

                self.send_response(400)
                self.send_header("Content-Length", "0")
                self.end_headers()

        return Handler


class StdioBridgeTests(unittest.TestCase):
    def setUp(self):
        self.mock = MockMCPServer()

    def tearDown(self):
        self.mock.close()

    def test_proactive_jwt_renewal_past_expiry(self):
        now = [1000.0]
        mints = [0]

        def fetcher():
            mints[0] += 1
            # Each token lives 600s from current simulated wall time.
            tok = make_jwt(now[0] + 600.0, sub=f"tok-{mints[0]}")
            return {"Authorization": f"Bearer {tok}"}

        cache = sb.HelperTokenCache(
            fetcher,
            renew_before=55.0,
            clock=lambda: now[0],
            wall=lambda: now[0],
        )

        h1 = cache.get()
        self.assertEqual(mints[0], 1)

        # 500s later (100s left > 55s): still cached.
        now[0] += 500.0
        h2 = cache.get()
        self.assertEqual(h1, h2)
        self.assertEqual(mints[0], 1)

        # 50s later (50s left < 55s): proactively renews!
        now[0] += 50.0
        h3 = cache.get()
        self.assertNotEqual(h1, h3)
        self.assertEqual(mints[0], 2)

        # Advance 15 minutes past original expiry: renews cleanly again.
        now[0] += 900.0
        h4 = cache.get()
        self.assertNotEqual(h3, h4)
        self.assertEqual(mints[0], 3)

    def test_stdio_json_and_sse_roundtrip(self):
        tok = make_jwt(time.time() + 600)
        self.mock.valid_tokens.add(tok)
        cache = sb.HelperTokenCache(lambda: {"Authorization": f"Bearer {tok}"})
        client = sb.StreamableHttpClient(self.mock.url, cache)

        msgs = [
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {"protocolVersion": "2025-03-26"},
            },
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "ping_tool"},
            },
        ]
        stdin = io.BytesIO(
            ("\n".join(json.dumps(m) for m in msgs) + "\n").encode("utf-8")
        )
        stdout = io.BytesIO()

        rc = sb.run_stdio_loop(client, stdin=stdin, stdout=stdout)
        self.assertEqual(rc, 0)

        out_lines = [
            json.loads(line)
            for line in stdout.getvalue().decode("utf-8").splitlines()
            if line
        ]
        ids = [m.get("id") for m in out_lines]
        self.assertIn(1, ids)
        self.assertIn(2, ids)
        self.assertIn(3, ids)
        # SSE notification also surfaced
        self.assertTrue(
            any(m.get("method") == "notifications/message" for m in out_lines)
        )

    def test_401_triggers_single_remint_and_retry(self):
        stale_tok = make_jwt(time.time() + 600, sub="stale")
        fresh_tok = make_jwt(time.time() + 600, sub="fresh")
        self.mock.valid_tokens.add(fresh_tok)
        tokens_to_return = [stale_tok, fresh_tok]

        def fetcher():
            t = tokens_to_return.pop(0) if tokens_to_return else fresh_tok
            return {"Authorization": f"Bearer {t}"}

        cache = sb.HelperTokenCache(fetcher)
        client = sb.StreamableHttpClient(self.mock.url, cache)

        emitted: list[dict] = []
        client.send_jsonrpc(
            {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
            emitted.append,
        )
        self.assertEqual(len(emitted), 1)
        self.assertEqual(emitted[0]["result"]["tools"][0]["name"], "ping_tool")
        self.assertEqual(len(self.mock.seen_requests), 2)  # first 401, second 200

    def test_session_404_reinitializes_transparently(self):
        tok = make_jwt(time.time() + 600)
        self.mock.valid_tokens.add(tok)
        self.mock.require_session = True
        cache = sb.HelperTokenCache(lambda: {"Authorization": f"Bearer {tok}"})
        client = sb.StreamableHttpClient(self.mock.url, cache)

        emitted: list[dict] = []
        client.send_jsonrpc(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {"clientInfo": {"name": "t"}},
            },
            emitted.append,
        )
        # Simulate server rotating/evicting old session ID.
        self.mock.session_id = "sess-2"
        emitted.clear()
        client.send_jsonrpc(
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
            emitted.append,
        )
        self.assertEqual(len(emitted), 1)
        self.assertEqual(emitted[0]["id"], 2)
        self.assertEqual(emitted[0]["result"]["tools"][0]["name"], "ping_tool")

    def test_redirect_refused(self):
        tok = make_jwt(time.time() + 600)
        self.mock.valid_tokens.add(tok)
        self.mock.redirect_next = True
        cache = sb.HelperTokenCache(lambda: {"Authorization": f"Bearer {tok}"})
        client = sb.StreamableHttpClient(self.mock.url, cache)

        with self.assertRaises(sb.BridgeError) as ctx:
            client.send_jsonrpc(
                {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
                lambda _: None,
            )
        self.assertIn("redirect_refused", str(ctx.exception))

    def test_rejects_non_https_non_loopback_url(self):
        with self.assertRaises(ValueError):
            sb.require_secure_url(
                "http://mcp.example.com/mcp",
                allowed_hosts=frozenset({"mcp.example.com"}),
            )

    def test_https_host_allowlist_rejects_unknown_hosts(self):
        # Empty allowlist fails closed for any remote HTTPS host.
        with self.assertRaises(ValueError):
            sb.require_secure_url("https://mcp.example.com/mcp")
        allowed = frozenset(
            {
                "mcp.example.com",
                "mcp-backup.example.com",
                "kb-mcp.example.com",
                "kb-backup.example.com",
            }
        )
        for good in (
            "https://mcp.example.com/mcp",
            "https://mcp-backup.example.com/mcp",
            "https://kb-mcp.example.com/mcp",
            "https://kb-backup.example.com/mcp",
        ):
            sb.require_secure_url(good, allowed_hosts=allowed)
        for bad in (
            "https://evil.example/mcp",
            "https://mcp.example.com.evil.com/mcp",
            "https://attacker.example.com/mcp",
        ):
            with self.assertRaises(ValueError, msg=f"should reject {bad}"):
                sb.require_secure_url(bad, allowed_hosts=allowed)

    def test_fallback_not_used_after_request_sent_timeout(self):
        import socket

        tok = make_jwt(time.time() + 600)
        fallback = MockMCPServer()
        fallback.valid_tokens.add(tok)
        primary_received = threading.Event()
        release_primary = threading.Event()

        # Raw TCP server that accepts, reads the POST request, then stalls past timeout.
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", 0))
        port = srv.getsockname()[1]
        srv.listen(2)

        def slow_primary():
            try:
                conn, _ = srv.accept()
                conn.settimeout(2.0)
                conn.recv(4096)
                primary_received.set()
                release_primary.wait(timeout=3.0)
                conn.close()
            except OSError:
                pass

        t = threading.Thread(target=slow_primary, daemon=True)
        t.start()
        try:
            cache = sb.HelperTokenCache(lambda: {"Authorization": f"Bearer {tok}"})
            client = sb.StreamableHttpClient(
                f"http://127.0.0.1:{port}/mcp",
                cache,
                fallback_url=fallback.url,
                timeout=0.3,
            )
            with self.assertRaises(sb.BridgeError):
                client.send_jsonrpc(
                    {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "tools/call",
                        "params": {"name": "write_op"},
                    },
                    lambda _: None,
                )
            self.assertTrue(primary_received.is_set())
            # Critical: fallback must NEVER receive a replayed write after timeout!
            self.assertEqual(len(fallback.seen_requests), 0)
        finally:
            release_primary.set()
            srv.close()
            fallback.close()

    def test_fallback_used_only_on_connect_failure(self):
        import socket

        tok = make_jwt(time.time() + 600)
        self.mock.valid_tokens.add(tok)
        # Allocate and immediately close a port so TCP connect fails with ECONNREFUSED.
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.bind(("127.0.0.1", 0))
        dead_port = s.getsockname()[1]
        s.close()

        cache = sb.HelperTokenCache(lambda: {"Authorization": f"Bearer {tok}"})
        client = sb.StreamableHttpClient(
            f"http://127.0.0.1:{dead_port}/mcp",
            cache,
            fallback_url=self.mock.url,
            timeout=2.0,
        )
        emitted: list[dict] = []
        client.send_jsonrpc(
            {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
            emitted.append,
        )
        self.assertEqual(len(emitted), 1)
        self.assertEqual(emitted[0]["id"], 1)

    def test_cut_sse_stream_without_reply_returns_error(self):
        import socket

        tok = make_jwt(time.time() + 600)
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", 0))
        port = srv.getsockname()[1]
        srv.listen(2)

        def cut_sse():
            try:
                conn, _ = srv.accept()
                conn.settimeout(2.0)
                buf = b""
                while b"\r\n\r\n" not in buf:
                    chunk = conn.recv(4096)
                    if not chunk:
                        break
                    buf += chunk
                hdr, rest = buf.split(b"\r\n\r\n", 1)
                clen = 0
                for line in hdr.decode("iso-8859-1").splitlines():
                    if line.lower().startswith("content-length:"):
                        clen = int(line.split(":", 1)[1].strip())
                while len(rest) < clen:
                    chunk = conn.recv(4096)
                    if not chunk:
                        break
                    rest += chunk
                notif = json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "method": "notifications/message",
                        "params": {"data": "partial"},
                    }
                )
                resp = (
                    "HTTP/1.1 200 OK\r\n"
                    "Content-Type: text/event-stream\r\n"
                    "Connection: close\r\n\r\n"
                    f"data: {notif}\n\n"
                ).encode("utf-8")
                conn.sendall(resp)
                conn.shutdown(socket.SHUT_WR)
                conn.close()
            except OSError:
                pass

        t = threading.Thread(target=cut_sse, daemon=True)
        t.start()
        try:
            cache = sb.HelperTokenCache(lambda: {"Authorization": f"Bearer {tok}"})
            client = sb.StreamableHttpClient(
                f"http://127.0.0.1:{port}/mcp", cache, timeout=2.0
            )
            req = {
                "jsonrpc": "2.0",
                "id": 77,
                "method": "tools/call",
                "params": {"name": "ping"},
            }
            stdin = io.BytesIO((json.dumps(req) + "\n").encode("utf-8"))
            stdout = io.BytesIO()
            sb.run_stdio_loop(client, stdin=stdin, stdout=stdout)
            outs = [
                json.loads(line)
                for line in stdout.getvalue().decode("utf-8").splitlines()
                if line
            ]
            err_replies = [m for m in outs if m.get("id") == 77 and "error" in m]
            self.assertEqual(len(err_replies), 1)
            self.assertIn("truncated", err_replies[0]["error"]["message"])
        finally:
            srv.close()

    def test_resolve_header_fetcher_auto_prefers_standalone_authentik(self):
        import os
        import tempfile

        from test_authentik_auth import MockAuthentikServer

        auth_srv = MockAuthentikServer()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                cred_path = Path(tmp) / "credentials.json"
                cred_path.write_text(
                    json.dumps(
                        {
                            "username": "test-agent",
                            "app_password": "synthetic-app-secret-for-test-only",
                            "token_url": auth_srv.url,
                        }
                    ),
                    encoding="utf-8",
                )
                os.chmod(cred_path, 0o600)

                args = sb.parse_args(
                    [
                        "--url",
                        "https://mcp.example.com/mcp",
                        "--auth-mode",
                        "auto",
                        "--client-id",
                        "homelab-mcp-agents",
                        "--scope",
                        "openid profile groups mcp:trusted",
                        "--credentials-file",
                        str(cred_path),
                        "--headers-helper",
                        "/nonexistent/helper.sh",
                    ]
                )
                fetcher = sb.build_header_fetcher(args, allow_loopback_http=True)
                headers = fetcher()
                self.assertIn("Authorization", headers)
                self.assertTrue(headers["Authorization"].startswith("Bearer "))
                self.assertEqual(len(auth_srv.seen_posts), 1)
        finally:
            auth_srv.close()

    def test_auto_mode_fails_closed_without_calling_helper_on_failed_mint(self):
        import os
        import tempfile

        from test_authentik_auth import MockAuthentikServer

        auth_srv = MockAuthentikServer()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                cred_path = Path(tmp) / "credentials.json"
                cred_path.write_text(
                    json.dumps(
                        {
                            "username": "test-agent",
                            "app_password": "wrong-synthetic-password",
                            "token_url": auth_srv.url,
                        }
                    ),
                    encoding="utf-8",
                )
                os.chmod(cred_path, 0o600)
                marker = Path(tmp) / "helper-called.txt"
                helper = Path(tmp) / "helper.sh"
                helper.write_text(
                    f'#!/bin/sh\necho called > "{marker}"\nprintf \'{{"Authorization":"Bearer x"}}\'\n',
                    encoding="utf-8",
                )
                os.chmod(helper, 0o700)

                args = sb.parse_args(
                    [
                        "--url",
                        "https://mcp.example.com/mcp",
                        "--auth-mode",
                        "auto",
                        "--client-id",
                        "homelab-mcp-agents",
                        "--scope",
                        "openid profile groups mcp:trusted",
                        "--credentials-file",
                        str(cred_path),
                        "--headers-helper",
                        str(helper),
                    ]
                )
                fetcher = sb.build_header_fetcher(args, allow_loopback_http=True)
                with self.assertRaises(sb.BridgeError):
                    fetcher()
                self.assertFalse(
                    marker.exists(),
                    "helper must never be called after a failed Authentik mint",
                )
        finally:
            auth_srv.close()

    def test_fallback_retries_primary_lan_host_after_cooldown(self):
        import socket

        # Reserve a free port for primary (closed at first), start fallback server.
        s_tmp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s_tmp.bind(("127.0.0.1", 0))
        lan_port = s_tmp.getsockname()[1]
        s_tmp.close()

        fallback_srv = MockMCPServer()
        tok = make_jwt(time.time() + 600)
        fallback_srv.valid_tokens.add(tok)
        now_box = [100.0]

        try:
            cache = sb.HelperTokenCache(lambda: {"Authorization": f"Bearer {tok}"})
            client = sb.StreamableHttpClient(
                f"http://127.0.0.1:{lan_port}/mcp",
                cache,
                fallback_url=fallback_srv.url,
                timeout=2.0,
                lan_retry_after_s=60.0,
                clock=lambda: now_box[0],
            )
            # First call fails over to fallback (index 1) at t=100.
            seen1: list[dict] = []
            client.send_jsonrpc(
                {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
                seen1.append,
            )
            self.assertEqual(client._active_url_idx, 1)

            # Steady traffic every 30s must NOT reset _fallback_since before cooldown!
            now_box[0] = 130.0
            seen_mid: list[dict] = []
            client.send_jsonrpc(
                {"jsonrpc": "2.0", "id": 10, "method": "initialize", "params": {}},
                seen_mid.append,
            )
            self.assertEqual(client._active_url_idx, 1)

            # Bring primary LAN server up on lan_port and advance to t=165 (>= 60s since t=100, < 60s since t=130).
            lan_srv = MockMCPServer()
            lan_srv.server.shutdown()
            lan_srv.server.server_close()
            lan_srv.server = ThreadingHTTPServer(
                ("127.0.0.1", lan_port), lan_srv._make_handler()
            )
            lan_srv.valid_tokens.add(tok)
            lan_srv._thread = threading.Thread(
                target=lan_srv.server.serve_forever, daemon=True
            )
            lan_srv._thread.start()
            try:
                now_box[0] = 165.0
                seen2: list[dict] = []
                client.send_jsonrpc(
                    {"jsonrpc": "2.0", "id": 2, "method": "initialize", "params": {}},
                    seen2.append,
                )
                self.assertEqual(client._active_url_idx, 0)
                self.assertEqual(len(lan_srv.seen_requests), 1)
            finally:
                lan_srv.close()
        finally:
            fallback_srv.close()

    def test_resolve_header_fetcher_auto_falls_back_to_helper_when_creds_missing(self):
        import os
        import tempfile

        tok = make_jwt(time.time() + 600)
        with tempfile.TemporaryDirectory() as tmp:
            helper = Path(tmp) / "helper.sh"
            helper.write_text(
                f'#!/bin/sh\nprintf \'{{"Authorization":"Bearer {tok}"}}\'\n',
                encoding="utf-8",
            )
            os.chmod(helper, 0o700)
            missing_creds = Path(tmp) / "does-not-exist.json"

            args = sb.parse_args(
                [
                    "--url",
                    "https://mcp.example.com/mcp",
                    "--auth-mode",
                    "auto",
                    "--client-id",
                    "homelab-mcp-agents",
                    "--scope",
                    "openid profile groups mcp:trusted",
                    "--credentials-file",
                    str(missing_creds),
                    "--headers-helper",
                    str(helper),
                ]
            )
            fetcher = sb.build_header_fetcher(args)
            headers = fetcher()
            self.assertEqual(headers, {"Authorization": f"Bearer {tok}"})


if __name__ == "__main__":
    unittest.main()
