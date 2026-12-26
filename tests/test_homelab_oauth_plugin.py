"""Tests for the native OAuth 2.0 PKCE plugin variant (plugin/homelab-oauth)."""

from __future__ import annotations

import json
import pathlib
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
PLUGIN_DIR = REPO_ROOT / "plugin" / "homelab-oauth"


class TestHomelabOAuthPlugin(unittest.TestCase):
    def test_plugin_manifest_has_required_marketplace_fields(self) -> None:
        manifest = json.loads((PLUGIN_DIR / "plugin.json").read_text(encoding="utf-8"))
        self.assertEqual(
            manifest["$schema"], "https://antigravity.google/schemas/v1/plugin.json"
        )
        self.assertEqual(manifest["name"], "homelab-oauth")
        self.assertTrue(manifest["displayName"])
        self.assertTrue(manifest["version"])
        self.assertEqual(manifest["logo"], "assets/logo.svg")
        self.assertTrue((PLUGIN_DIR / manifest["logo"]).is_file())
        self.assertIsInstance(manifest["suggestedPrompts"], list)
        self.assertGreaterEqual(len(manifest["suggestedPrompts"]), 1)

    def test_mcp_config_uses_public_https_pkce_without_client_secrets_or_bridges(
        self,
    ) -> None:
        cfg = json.loads((PLUGIN_DIR / "mcp_config.json").read_text(encoding="utf-8"))
        servers = cfg["mcpServers"]
        self.assertEqual(set(servers), {"homelab-mcp", "kb-mcp"})

        expected = {
            "homelab-mcp": (
                "https://mcp.example.com/mcp",
                "homelab-mcp-antigravity",
            ),
            "kb-mcp": (
                "https://kb-mcp.example.com/mcp",
                "kb-mcp-antigravity",
            ),
        }
        for name, (want_url, want_client_id) in expected.items():
            entry = servers[name]
            self.assertEqual(entry.get("url"), want_url)
            self.assertNotIn(
                "command", entry, "OAuth variant must not use local stdio bridges"
            )
            oauth = entry.get("oauth")
            self.assertIsInstance(oauth, dict)
            self.assertEqual(oauth.get("clientId"), want_client_id)
            self.assertNotIn(
                "clientSecret",
                oauth,
                "Public PKCE clients must never embed a clientSecret",
            )

    def test_zero_bridge_scripts_and_no_em_dashes(self) -> None:
        self.assertFalse((PLUGIN_DIR / "scripts").exists())
        for rel in ("plugin.json", "mcp_config.json", "README.md", "rules/AGENTS.md"):
            target = PLUGIN_DIR / rel
            if not target.is_file():
                continue
            text = target.read_text(encoding="utf-8")
            self.assertNotIn("\u2014", text, f"em dash found in {rel}")


if __name__ == "__main__":
    unittest.main()
