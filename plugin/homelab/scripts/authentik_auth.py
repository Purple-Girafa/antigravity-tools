#!/usr/bin/env python3
"""Standalone Authentik client_credentials token minter (pure Python stdlib).

Allows Antigravity MCP bridges to mint short-lived Authentik JWTs over the
public internet with zero Claude Code dependency.

Security properties:
- Token endpoint host is restricted to an explicit HTTPS allowlist
  (configured via `MCP_ALLOWED_AUTH_HOSTS` / `ALLOWED_AUTH_HOSTS`, or loopback
  IP over HTTP in unit tests).
- HTTP redirects (3xx) are never followed so credentials cannot leak.
- Credential files must be owner-only (`mode & 0o077 == 0`) on POSIX systems.
- Secrets and minted tokens are never written to disk, logged, or included in
  exception messages.
"""

from __future__ import annotations

import base64
import http.client
import ipaddress
import json
import os
import ssl
import stat
import subprocess
import time
import urllib.parse
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping

DEFAULT_TOKEN_URL = ""
DEFAULT_CREDENTIALS_FILE = "~/.config/antigravity-homelab/credentials.json"
DEFAULT_TIMEOUT_S = 15.0
HELPER_TIMEOUT_S = 15.0
USER_AGENT = "antigravity-authentik-auth/1.0"

ALLOWED_AUTH_HOSTS: frozenset[str] = frozenset()


def allowed_auth_hosts(env: Mapping[str, str] | None = None) -> frozenset[str]:
    """Parse allowed HTTPS auth hosts from MCP_ALLOWED_AUTH_HOSTS or ALLOWED_AUTH_HOSTS."""
    e = env if env is not None else os.environ
    raw = (e.get("MCP_ALLOWED_AUTH_HOSTS") or e.get("ALLOWED_AUTH_HOSTS") or "").strip()
    if not raw:
        return ALLOWED_AUTH_HOSTS
    return frozenset(h.strip().lower().rstrip(".") for h in raw.split(",") if h.strip())


class AuthentikAuthError(Exception):
    """Safe-to-log authentication error (never includes secret values)."""


@dataclass(frozen=True)
class AuthentikCredentials:
    username: str
    app_password: str
    token_url: str = DEFAULT_TOKEN_URL


def default_tls_context() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx


def _jwt_exp(token: str) -> float | None:
    try:
        segs = token.split(".")
        if len(segs) < 2:
            return None
        payload = segs[1] + "=" * (-len(segs[1]) % 4)
        claims = json.loads(base64.urlsafe_b64decode(payload))
        exp = claims.get("exp")
        if isinstance(exp, (int, float)):
            return float(exp)
    except Exception:
        pass
    return None


def require_token_url(
    url: str,
    *,
    allowed_hosts: frozenset[str] | None = None,
    allow_loopback_http: bool = False,
    env: Mapping[str, str] | None = None,
) -> urllib.parse.SplitResult:
    cleaned = (url or "").strip()
    if not cleaned:
        raise ValueError(
            "token url is required (set AUTHENTIK_TOKEN_URL or token_url in credentials)"
        )
    hosts = allowed_hosts if allowed_hosts is not None else allowed_auth_hosts(env)
    parts = urllib.parse.urlsplit(cleaned)
    if parts.scheme == "https" and parts.hostname:
        host = parts.hostname.lower().rstrip(".")
        if host in hosts:
            return parts
        raise ValueError(f"token url host '{host}' is not in the allowed auth hosts")
    if allow_loopback_http and parts.scheme == "http" and parts.hostname:
        try:
            if ipaddress.ip_address(parts.hostname).is_loopback:
                return parts
        except ValueError:
            pass
    raise ValueError("token url must use https to an allowed auth host")


def _check_owner_only_permissions(path: Path) -> None:
    try:
        st = path.stat()
    except OSError:
        raise AuthentikAuthError("credentials_file_unreadable") from None
    if os.name == "posix":
        mode = stat.S_IMODE(st.st_mode)
        if mode & 0o077:
            raise AuthentikAuthError(
                f"credentials_file_insecure_permissions: mode {oct(mode)} (must be 0600)"
            )


def resolve_credentials_path(
    credentials_file: str | None = None,
    env: Mapping[str, str] | None = None,
) -> Path:
    e = env if env is not None else os.environ
    raw = (
        credentials_file
        or e.get("HOMELAB_AUTH_CONFIG")
        or e.get("ANTIGRAVITY_HOMELAB_CREDENTIALS")
        or DEFAULT_CREDENTIALS_FILE
    )
    return Path(os.path.expanduser(raw))


def has_standalone_credentials(
    credentials_file: str | None = None,
    env: Mapping[str, str] | None = None,
) -> bool:
    e = env if env is not None else os.environ
    if e.get("AUTHENTIK_USERNAME") and e.get("AUTHENTIK_APP_PASSWORD_FILE"):
        return Path(os.path.expanduser(e["AUTHENTIK_APP_PASSWORD_FILE"])).is_file()
    return resolve_credentials_path(credentials_file, e).is_file()


def load_credentials(
    credentials_file: str | None = None,
    *,
    token_url_override: str | None = None,
    env: Mapping[str, str] | None = None,
    allowed_hosts: frozenset[str] | None = None,
    allow_loopback_http: bool = False,
) -> AuthentikCredentials:
    """Load standalone Authentik credentials from env+password-file or 0600 JSON."""
    e = env if env is not None else os.environ
    env_user = (e.get("AUTHENTIK_USERNAME") or "").strip()
    env_pw_file = (e.get("AUTHENTIK_APP_PASSWORD_FILE") or "").strip()
    env_token_url = (e.get("AUTHENTIK_TOKEN_URL") or "").strip()

    if env_user and env_pw_file:
        pw_path = Path(os.path.expanduser(env_pw_file))
        if not pw_path.is_file():
            raise AuthentikAuthError("app_password_file_not_found")
        _check_owner_only_permissions(pw_path)
        try:
            app_password = pw_path.read_text(encoding="utf-8").strip()
        except OSError:
            raise AuthentikAuthError("app_password_file_unreadable") from None
        if not app_password:
            raise AuthentikAuthError("app_password_empty")
        t_url = token_url_override or env_token_url or DEFAULT_TOKEN_URL
        require_token_url(
            t_url,
            allowed_hosts=allowed_hosts,
            allow_loopback_http=allow_loopback_http,
            env=e,
        )
        return AuthentikCredentials(
            username=env_user,
            app_password=app_password,
            token_url=t_url,
        )

    cred_path = resolve_credentials_path(credentials_file, e)
    if not cred_path.is_file():
        raise AuthentikAuthError("credentials_file_not_found")
    _check_owner_only_permissions(cred_path)
    try:
        data = json.loads(cred_path.read_text(encoding="utf-8"))
    except Exception:
        raise AuthentikAuthError("credentials_file_invalid_json") from None
    if not isinstance(data, dict):
        raise AuthentikAuthError("credentials_file_invalid_shape")

    username = str(data.get("username") or "").strip()
    app_password = str(data.get("app_password") or "").strip()
    file_token_url = str(data.get("token_url") or "").strip()
    if not username or not app_password:
        raise AuthentikAuthError("credentials_missing_username_or_password")

    t_url = token_url_override or env_token_url or file_token_url or DEFAULT_TOKEN_URL
    require_token_url(
        t_url,
        allowed_hosts=allowed_hosts,
        allow_loopback_http=allow_loopback_http,
        env=e,
    )
    return AuthentikCredentials(
        username=username,
        app_password=app_password,
        token_url=t_url,
    )


def mint_bearer_headers(
    creds: AuthentikCredentials,
    *,
    client_id: str,
    scope: str,
    timeout: float = DEFAULT_TIMEOUT_S,
    ssl_context: ssl.SSLContext | None = None,
    allowed_hosts: frozenset[str] | None = None,
    allow_loopback_http: bool = False,
    env: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Mint a short-lived Authentik JWT via client_credentials grant."""
    if not client_id or not client_id.strip():
        raise AuthentikAuthError("authentik_missing_client_id")
    if not scope or not scope.strip():
        raise AuthentikAuthError("authentik_missing_scope")

    parsed = require_token_url(
        creds.token_url,
        allowed_hosts=allowed_hosts,
        allow_loopback_http=allow_loopback_http,
        env=env,
    )
    form_body = urllib.parse.urlencode(
        {
            "grant_type": "client_credentials",
            "client_id": client_id.strip(),
            "username": creds.username,
            "password": creds.app_password,
            "scope": scope.strip(),
        }
    ).encode("utf-8")

    path = parsed.path or "/application/o/token/"
    if parsed.query:
        path = f"{path}?{parsed.query}"

    if parsed.scheme == "https":
        conn: http.client.HTTPConnection = http.client.HTTPSConnection(
            parsed.hostname,
            parsed.port or 443,
            timeout=timeout,
            context=ssl_context or default_tls_context(),
        )
    else:
        conn = http.client.HTTPConnection(
            parsed.hostname,
            parsed.port or 80,
            timeout=timeout,
        )

    try:
        conn.request(
            "POST",
            path,
            body=form_body,
            headers={
                "Content-Type": "application/x-www-form-urlencoded",
                "Content-Length": str(len(form_body)),
                "Accept": "application/json",
                "User-Agent": USER_AGENT,
            },
        )
        resp = conn.getresponse()
        raw = resp.read()
        status = resp.status
    except Exception as exc:
        raise AuthentikAuthError(
            f"authentik_token_request_failed: {type(exc).__name__}"
        ) from None
    finally:
        conn.close()

    if 300 <= status < 400:
        raise AuthentikAuthError(f"authentik_redirect_refused_{status}")
    if status != 200:
        raise AuthentikAuthError(f"authentik_token_http_{status}")

    try:
        payload = json.loads(raw.decode("utf-8"))
    except Exception:
        raise AuthentikAuthError("authentik_token_invalid_json") from None

    token = payload.get("access_token") if isinstance(payload, dict) else None
    if not isinstance(token, str) or not token.strip():
        raise AuthentikAuthError("authentik_missing_access_token")
    if any(c in token for c in ("\r", "\n", " ", "\t")):
        raise AuthentikAuthError("authentik_invalid_token_characters")

    exp = _jwt_exp(token)
    if exp is not None and exp <= time.time():
        raise AuthentikAuthError("authentik_minted_token_already_expired")

    return {"Authorization": f"Bearer {token}"}


def run_headers_helper(
    helper_path: str, timeout: float = HELPER_TIMEOUT_S
) -> dict[str, str]:
    """Execute an external headers-helper executable and parse its JSON dict."""
    expanded = os.path.expanduser(helper_path)
    try:
        proc = subprocess.run(
            [expanded],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except FileNotFoundError:
        raise AuthentikAuthError("headers_helper_not_found") from None
    except subprocess.TimeoutExpired:
        raise AuthentikAuthError("headers_helper_timeout") from None
    except Exception:
        raise AuthentikAuthError("headers_helper_exec_failed") from None

    if proc.returncode != 0:
        raise AuthentikAuthError(f"headers_helper_exit_{proc.returncode}")

    try:
        data = json.loads(proc.stdout)
    except Exception:
        raise AuthentikAuthError("headers_helper_invalid_json") from None

    if not isinstance(data, dict) or not data:
        raise AuthentikAuthError("headers_helper_empty")

    cleaned: dict[str, str] = {}
    for k, v in data.items():
        if not isinstance(k, str) or not isinstance(v, str):
            continue
        if any(c in k or c in v for c in ("\r", "\n")):
            raise AuthentikAuthError("headers_helper_invalid_header_value")
        cleaned[k] = v

    if not any(k.lower() == "authorization" and v.strip() for k, v in cleaned.items()):
        raise AuthentikAuthError("headers_helper_missing_authorization")

    return cleaned
