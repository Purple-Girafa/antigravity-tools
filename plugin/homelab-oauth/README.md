# homelab-oauth (Native OAuth 2.0 PKCE Plugin)

Zero-bridge, zero-local-secret Google Antigravity plugin template for connecting directly to Streamable HTTP MCP servers using OAuth 2.0 PKCE (`S256`).

## Servers

Update `mcp_config.json` with your own Streamable HTTP MCP URLs and OAuth client IDs before installing:

| Server | Example Streamable HTTP URL | Public OAuth Client ID |
|---|---|---|
| `homelab-mcp` | `https://mcp.example.com/mcp` | `homelab-mcp-antigravity` |
| `kb-mcp` | `https://kb-mcp.example.com/mcp` | `kb-mcp-antigravity` |

## Usage

1. Edit `plugin/homelab-oauth/mcp_config.json` to point to your MCP server URLs.
2. Install this plugin (`agy plugin install ./plugin/homelab-oauth`).
3. Run `/mcp` in Antigravity CLI, or open **Settings -> Customizations -> MCP Servers** in the Antigravity App/IDE.
4. Click **Authenticate** on each server to complete the OIDC PKCE `S256` browser login.
   - Cloud Remote Agents: sign in with a dedicated, independently revocable cloud identity.

## Switching from the `homelab` Bridge Plugin

If you already have the `homelab` stdio bridge plugin installed, disable it first (`agy plugin disable homelab`) so `homelab-mcp` and `kb-mcp` are not registered twice, then install `homelab-oauth` (`agy plugin install ./plugin/homelab-oauth`) and complete `/mcp` Authenticate. Remove `~/.config/antigravity-homelab/credentials.json` if you no longer use the stdio bridge or standalone NATS client.

## Why No Local Credentials

Both OAuth clients are `public` PKCE `S256` clients:
- No `clientSecret` is stored in `mcp_config.json`.
- No local stdio bridge scripts, Python dependencies, or `~/.config/antigravity-homelab/credentials.json` files are required.
- Works identically on fresh laptops, Antigravity App/IDE, and Antigravity Cloud Remote Agents.
