#!/usr/bin/env python3
"""Unit tests for authentik_auth.py (standalone client_credentials minter)."""

from __future__ import annotations

import base64
import json
import os
import ssl
import sys
import tempfile
import threading
import time
import unittest
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parent.parent / "plugin" / "homelab" / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import authentik_auth as aa  # noqa: E402


def make_jwt(exp: float, sub: str = "test-agent") -> str:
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


class MockAuthentikServer:
    def __init__(self):
        self.expected_user = "test-agent"
        self.expected_pass = "synthetic-app-secret-for-test-only"
        self.expected_client_id = "homelab-mcp-agents"
        self.redirect_next = False
        self.return_crlf_token = False
        self.expired_next = False
        self.next_status: int | None = None
        self.seen_posts: list[dict[str, list[str]]] = []
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), self._make_handler())
        self.port = self.server.server_address[1]
        self.url = f"http://127.0.0.1:{self.port}/application/o/token/"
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

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length).decode("utf-8") if length else ""
                form = urllib.parse.parse_qs(raw, keep_blank_values=True)
                parent.seen_posts.append(form)

                if parent.redirect_next:
                    parent.redirect_next = False
                    self.send_response(302)
                    self.send_header("Location", "https://evil.example/steal")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return

                if parent.next_status is not None:
                    code = parent.next_status
                    parent.next_status = None
                    body = b'{"error":"server_error"}'
                    self.send_response(code)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return

                ok = (
                    form.get("grant_type") == ["client_credentials"]
                    and form.get("client_id") == [parent.expected_client_id]
                    and form.get("username") == [parent.expected_user]
                    and form.get("password") == [parent.expected_pass]
                )
                if not ok:
                    body = b'{"error":"invalid_client"}'
                    self.send_response(401)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return

                exp = time.time() - 30 if parent.expired_next else time.time() + 600
                parent.expired_next = False
                tok = make_jwt(exp, sub=parent.expected_user)
                if parent.return_crlf_token:
                    parent.return_crlf_token = False
                    tok = f"{tok}\r\nX-Injected: yes"
                body = json.dumps({"access_token": tok, "expires_in": 600}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        return Handler


class AuthentikAuthTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.srv = MockAuthentikServer()

    def tearDown(self):
        self.srv.close()
        self.tmp.cleanup()

    def test_require_token_url_allowlist(self):
        # Empty allowlist fails closed for remote HTTPS hosts.
        with self.assertRaises(ValueError):
            aa.require_token_url("https://auth.example.com/application/o/token/")
        aa.require_token_url(
            "https://auth.example.com/application/o/token/",
            allowed_hosts=frozenset({"auth.example.com"}),
        )
        aa.require_token_url(
            "https://auth.example.com/application/o/token/",
            env={"MCP_ALLOWED_AUTH_HOSTS": "auth.example.com"},
        )
        with self.assertRaises(ValueError):
            aa.require_token_url("http://127.0.0.1:8080/application/o/token/")
        aa.require_token_url(
            "http://127.0.0.1:8080/application/o/token/", allow_loopback_http=True
        )
        with self.assertRaises(ValueError):
            aa.require_token_url(
                "https://evil.example/application/o/token/",
                allowed_hosts=frozenset({"auth.example.com"}),
            )
        with self.assertRaises(ValueError):
            aa.require_token_url(
                "http://auth.example.com/application/o/token/",
                allowed_hosts=frozenset({"auth.example.com"}),
            )

    def test_default_tls_context_enforces_hostname_and_cert_required(self):
        ctx = aa.default_tls_context()
        self.assertTrue(ctx.check_hostname)
        self.assertEqual(ctx.verify_mode, ssl.CERT_REQUIRED)

    def test_load_credentials_enforces_0600_mode(self):
        cred_path = Path(self.tmp.name) / "credentials.json"
        cred_path.write_text(
            json.dumps(
                {
                    "username": "test-agent",
                    "app_password": "synthetic-app-secret-for-test-only",
                    "token_url": "https://auth.example.com/application/o/token/",
                }
            ),
            encoding="utf-8",
        )
        os.chmod(cred_path, 0o644)
        with self.assertRaises(aa.AuthentikAuthError) as ctx:
            aa.load_credentials(
                credentials_file=str(cred_path),
                allowed_hosts=frozenset({"auth.example.com"}),
            )
        self.assertIn("permissions", str(ctx.exception))

        os.chmod(cred_path, 0o600)
        creds = aa.load_credentials(
            credentials_file=str(cred_path),
            allowed_hosts=frozenset({"auth.example.com"}),
        )
        self.assertEqual(creds.username, "test-agent")
        self.assertEqual(creds.app_password, "synthetic-app-secret-for-test-only")

    def test_load_credentials_from_env_password_file(self):
        pw_path = Path(self.tmp.name) / "app-password"
        pw_path.write_text("synthetic-app-secret-for-test-only\n", encoding="utf-8")
        os.chmod(pw_path, 0o600)
        env = {
            "AUTHENTIK_USERNAME": "test-agent",
            "AUTHENTIK_APP_PASSWORD_FILE": str(pw_path),
            "AUTHENTIK_TOKEN_URL": self.srv.url,
        }
        creds = aa.load_credentials(env=env, allow_loopback_http=True)
        self.assertEqual(creds.username, "test-agent")
        self.assertEqual(creds.app_password, "synthetic-app-secret-for-test-only")
        self.assertEqual(creds.token_url, self.srv.url)

    def test_mint_bearer_headers_success_and_form_fields(self):
        creds = aa.AuthentikCredentials(
            username="test-agent",
            app_password="synthetic-app-secret-for-test-only",
            token_url=self.srv.url,
        )
        headers = aa.mint_bearer_headers(
            creds,
            client_id="homelab-mcp-agents",
            scope="openid profile groups mcp:trusted",
            timeout=5.0,
            allow_loopback_http=True,
        )
        self.assertIn("Authorization", headers)
        self.assertTrue(headers["Authorization"].startswith("Bearer "))
        self.assertEqual(len(self.srv.seen_posts), 1)
        form = self.srv.seen_posts[0]
        self.assertEqual(form["grant_type"], ["client_credentials"])
        self.assertEqual(form["client_id"], ["homelab-mcp-agents"])
        self.assertEqual(form["scope"], ["openid profile groups mcp:trusted"])

    def test_mint_refuses_redirect_and_never_leaks_secret_in_error(self):
        self.srv.redirect_next = True
        secret = "synthetic-app-secret-for-test-only"
        creds = aa.AuthentikCredentials(
            username="test-agent",
            app_password=secret,
            token_url=self.srv.url,
        )
        with self.assertRaises(aa.AuthentikAuthError) as ctx:
            aa.mint_bearer_headers(
                creds,
                client_id="homelab-mcp-agents",
                scope="openid profile groups mcp:trusted",
                timeout=5.0,
                allow_loopback_http=True,
            )
        self.assertIn("redirect", str(ctx.exception))
        self.assertNotIn(secret, str(ctx.exception))

        # Network connection failure must also never leak the secret
        bad_net = aa.AuthentikCredentials(
            username="test-agent",
            app_password=secret,
            token_url="http://127.0.0.1:1/application/o/token/",
        )
        with self.assertRaises(aa.AuthentikAuthError) as ctx2:
            aa.mint_bearer_headers(
                bad_net,
                client_id="homelab-mcp-agents",
                scope="openid profile groups mcp:trusted",
                timeout=0.5,
                allow_loopback_http=True,
            )
        self.assertNotIn(secret, str(ctx2.exception))

    def test_mint_rejects_crlf_token_and_401(self):
        self.srv.return_crlf_token = True
        creds = aa.AuthentikCredentials(
            username="test-agent",
            app_password="synthetic-app-secret-for-test-only",
            token_url=self.srv.url,
        )
        with self.assertRaises(aa.AuthentikAuthError):
            aa.mint_bearer_headers(
                creds,
                client_id="homelab-mcp-agents",
                scope="openid profile groups mcp:trusted",
                timeout=5.0,
                allow_loopback_http=True,
            )

        bad_creds = aa.AuthentikCredentials(
            username="test-agent",
            app_password="wrong-synthetic-value",
            token_url=self.srv.url,
        )
        with self.assertRaises(aa.AuthentikAuthError) as ctx:
            aa.mint_bearer_headers(
                bad_creds,
                client_id="homelab-mcp-agents",
                scope="openid profile groups mcp:trusted",
                timeout=5.0,
                allow_loopback_http=True,
            )
        self.assertIn("401", str(ctx.exception))
        self.assertNotIn("wrong-synthetic-value", str(ctx.exception))

    def test_mint_refuses_already_expired_token(self):
        self.srv.expired_next = True
        creds = aa.AuthentikCredentials(
            username="test-agent",
            app_password="synthetic-app-secret-for-test-only",
            token_url=self.srv.url,
        )
        with self.assertRaises(aa.AuthentikAuthError) as ctx:
            aa.mint_bearer_headers(
                creds,
                client_id="homelab-mcp-agents",
                scope="openid profile groups mcp:trusted",
                timeout=5.0,
                allow_loopback_http=True,
            )
        self.assertIn("expired", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
