---
title: Codewire MCP Server
description: Connect AI agents to Codewire's hosted Streamable HTTP Model Context Protocol server at /mcp using OAuth 2.1 or API keys.
updated: 2026-12-21
weight: 8
---

Codewire runs a hosted Streamable HTTP [Model Context Protocol (MCP)](https://modelcontextprotocol.io/) server at `https://codewire.sh/mcp`. Connect Antigravity (`agy`), Claude Code, Codex, Grok Build, or any Streamable HTTP MCP client to create, inspect, and control isolated cloud sandboxes directly without shelling out to `cw`.

## Connect your client

Pick your client below. Every interactive client supports OAuth 2.1 sign-in with no static API keys stored on disk, or you can pass an organization API key (`cw_...`) for headless and CI workflows.

{% tabs(labels=["Antigravity (agy)", "Claude Code", "Codex", "Grok Build", "Other clients"]) %}
**CLI (`agy`):** Register the hosted server with OAuth 2.1 discovery:

```sh
agy mcp add codewire https://codewire.sh/mcp
```

Open `agy` (or start a new session), run `/mcp`, select `codewire` (shown as `[Auth Needed]`), press **Enter**, and choose **Authenticate**. Complete sign-in in your browser and paste the authorization code back into the prompt. Antigravity uses Codewire's OAuth 2.1 Client ID Metadata Document (CIMD) and PKCE (`S256`) flow automatically.

**Antigravity App:** Open **Plugins > Installed > MCP Servers > Add MCP Server (`+`) > + Custom**, enter `https://codewire.sh/mcp`, leave **OAuth client** on **Automatic**, click **Add**, and then click **Authenticate**.

**Organization API key (headless or CI):** Attach a bearer header (written to `~/.gemini/config/mcp_config.json`, or use `.agents/mcp_config.json` per workspace):

```sh
agy mcp add -H "Authorization: Bearer $CODEWIRE_API_KEY" codewire https://codewire.sh/mcp
```
<!-- tab -->
**OAuth 2.1 (recommended):** Register the server at user scope:

```sh
claude mcp add --transport http --scope user codewire https://codewire.sh/mcp
```

Start `claude`, run `/mcp`, select `codewire`, and choose **Authenticate** to sign in through your browser.

**Organization API key:**

```sh
claude mcp add --transport http --scope user codewire https://codewire.sh/mcp \
  --header "Authorization: Bearer $CODEWIRE_API_KEY"
```
<!-- tab -->
**OAuth 2.1 (recommended):** Register the server and complete the browser sign-in:

```sh
codex mcp add codewire --url https://codewire.sh/mcp
codex mcp login codewire
```

**Organization API key:** Add to `~/.codex/config.toml` so Codex reads your API key from the environment without storing it in the file:

```toml
[mcp_servers.codewire]
url = "https://codewire.sh/mcp"
bearer_token_env_var = "CODEWIRE_API_KEY"
```
<!-- tab -->
Grok Build (formerly Cursor) supports both the native `grok` CLI / `~/.grok/config.toml` and `.cursor/mcp.json` files.

**Grok Build CLI and TUI (OAuth 2.1):**

```sh
grok mcp add --transport http codewire https://codewire.sh/mcp
```

Or add to `~/.grok/config.toml` (global) or `.grok/config.toml` (project):

```toml
[mcp_servers.codewire]
url = "https://codewire.sh/mcp"
```

**Grok Build Desktop (`mcp.json`):** Open **Settings > Customize > MCPs > Add Custom MCP**, or add to `~/.cursor/mcp.json` (global) or `.cursor/mcp.json` (project). Omit `headers` to use OAuth 2.1 discovery, or pass an API key header:

```json
{
  "mcpServers": {
    "codewire": {
      "url": "https://codewire.sh/mcp",
      "headers": {
        "Authorization": "Bearer ${env:CODEWIRE_API_KEY}"
      }
    }
  }
}
```
<!-- tab -->
**Any Streamable HTTP client:** Point your client at `https://codewire.sh/mcp` using Streamable HTTP transport (`2025-11-25`, `2025-06-18`, `2025-03-26`, or `2024-11-05`). Omit `headers` if your client supports RFC 9728 OAuth 2.1 discovery, or pass a bearer API key:

```json
{
  "mcpServers": {
    "codewire": {
      "url": "https://codewire.sh/mcp",
      "headers": {
        "Authorization": "Bearer cw_your_api_key"
      }
    }
  }
}
```

**Verify from the terminal with `cw`:** If you are already signed in to `cw`, check `tools/list` without printing your token:

```sh
cw auth token | awk '{printf "header = \"Authorization: Bearer %s\"\n", $0}' | \
  curl -sS -K - -X POST https://codewire.sh/mcp \
    -H "Content-Type: application/json" \
    -d '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}' | \
  jq '.result.tools | length'
```
{% end %}

Once authenticated, ask your agent to list your sandboxes or create one and run a command (for example: `"List my Codewire sandboxes"`).

{% aside(kind="tip") %}
**Multiple organizations:** An organization-scoped `cw_` API key and single-organization accounts resolve `organization_id` automatically. If your OAuth account belongs to more than one organization, your agent calls `list_organizations` first and passes `organization_id` on org-scoped tools such as `list_sandboxes` and `create_sandbox`.
{% end %}

## Authentication

Every `POST /mcp` request requires an `Authorization: Bearer <token>` header. Browser session cookies are ignored; unauthenticated requests receive `401 Unauthorized` with `Cache-Control: no-store, private` and a `WWW-Authenticate` header pointing to `/.well-known/oauth-protected-resource/mcp`.

Three bearer token modes are supported:

1. **OAuth 2.1 (recommended for interactive clients):** Clients discover `/.well-known/oauth-protected-resource/mcp`, run PKCE (`S256`) authorization with `scope=codewire.api` and RFC 8707 `resource=https://codewire.sh/mcp`, and receive scoped access tokens. Both Client ID Metadata Documents (CIMD) and Dynamic Client Registration (RFC 7591 at `/api/oauth/register`) are supported with interactive user consent.
2. **Organization API keys (`cw_...`):** Create a key in the Codewire dashboard or with `cw api-keys create NAME` and send it as `Authorization: Bearer cw_...`. Every tool call enforces organization membership, `ApiKeyPermissions`, revocation, rate limits, and audit logging.
3. **Short-lived user tokens (`cw auth token`):** Issue a temporary bearer token from your `cw login` session for one-off scripts and terminal smoke checks.

## Available tools

The server exposes 19 cloud sandbox tools with self-contained Draft-07 JSON schemas.

### Organizations and sandbox lifecycle

| Tool | Required arguments | Summary |
| --- | --- | --- |
| `list_organizations` | None | List organizations accessible to the caller |
| `create_sandbox` | None | Create a cloud sandbox (optional `name`, `preset_id`, `image`, `source_snapshot_id`, `ttl_seconds`, `labels`, `wait_ready`, `wait_timeout_seconds`) |
| `list_sandboxes` | None | List cloud sandboxes (optional `organization_id`, `labels`, `include_destroyed`, `page_size`, `page_token`) |
| `get_sandbox` | `sandbox_id` | Get status, resources, preview ports, and daemon health |
| `control_sandbox` | `sandbox_id`, `action` | Change lifecycle state (`start`, `stop`, `suspend`, `resume`, `hibernate`; optional `wait_ready`, `wait_timeout_seconds`) |
| `delete_sandbox` | `sandbox_id` | Permanently delete a cloud sandbox and its workspace disk |

### Commands and durable sessions

| Tool | Required arguments | Summary |
| --- | --- | --- |
| `exec_command` | `sandbox_id` | Run a command via `command` (`sh -lc`) or `argv` (optional `working_dir`, `env`, `timeout_seconds` up to 300; stdout and stderr truncated to 64 KiB each) |
| `launch_session` | `sandbox_id` | Start a durable background command or PTY session (`command` or `argv`, optional `name`, `working_dir`, `env`, `pty`, `columns`, `rows`) |
| `list_sessions` | `sandbox_id` | List durable background sessions in a running sandbox |
| `read_session_output` | `sandbox_id`, `session_id` | Read retained session output from byte `offset` (default `limit` 16 KiB, max 64 KiB; optional `allow_history_gap`) |
| `send_session_input` | `sandbox_id`, `session_id`, `input` | Write UTF-8 input to a running session's stdin or PTY (max 64 KiB) |
| `stop_session` | `sandbox_id`, `session_id` | Stop a durable background session and its child processes |

### Files

| Tool | Required arguments | Summary |
| --- | --- | --- |
| `read_file` | `sandbox_id`, `path` | Read a file as UTF-8 or `base64` (optional `offset`, `limit`; capped at 256 KiB per call) |
| `write_file` | `sandbox_id` | Write one file (`path` + `content`) or an atomic `files` batch (optional `base64`; max 1 MiB total, up to 100 files) |
| `list_files` | `sandbox_id` | List directory entries (default `path`: `/workspace`; optional `page_size` up to 500, `page_token`) |

### Snapshots, preview ports, and logs

| Tool | Required arguments | Summary |
| --- | --- | --- |
| `create_snapshot` | `sandbox_id` | Capture a disk snapshot of a stopped sandbox (optional `name`, `wait_ready`, `wait_timeout_seconds`) |
| `list_snapshots` | None | List saved disk snapshots in the organization |
| `expose_port` | `sandbox_id`, `port` | Idempotently expose a TCP port and return its HTTPS `preview_url` (optional `label`, `access`: `org_members`, `public`, or `creator`) |
| `get_sandbox_logs` | `sandbox_id` | Read bounded recent lifecycle and setup logs (optional `max_lines`: default 100, max 500) |

## MCP resources

Clients can read live organization and sandbox state through MCP resources and templates:

- `codewire://organizations`
- `codewire://sandboxes`
- `codewire://sandboxes/{sandbox_id}` (exposed via `resources/templates/list`)

## Endpoints and protocol details

| Endpoint | Purpose |
| --- | --- |
| `POST https://codewire.sh/mcp` | Streamable HTTP JSON-RPC 2.0 MCP endpoint (`initialize`, `ping`, `tools/list`, `tools/call`, `resources/list`, `resources/templates/list`, `resources/read`) |
| `GET https://codewire.sh/.well-known/mcp/server-card.json` | Public read-only MCP Server Card advertising server identity, transport, OAuth 2.1 requirements, and static tool catalog |
| `GET https://codewire.sh/.well-known/oauth-protected-resource/mcp` | RFC 9728 OAuth 2.0 Protected Resource Metadata (also served at `/.well-known/oauth-protected-resource`) |
| `GET https://codewire.sh/.well-known/oauth-authorization-server` | OAuth 2.1 Authorization Server Metadata (Dynamic Client Registration at `/api/oauth/register` and CIMD) |
| `GET https://codewire.sh/openapi.json` | OpenAPI 3.1 API specification |
| `GET https://codewire.sh/.well-known/api-catalog` | RFC 9727 API catalog linkset |

The server is stateless: `GET /mcp` returns `405 Method Not Allowed`, `DELETE /mcp` returns `204 No Content`, and notifications such as `notifications/initialized` return `202 Accepted`. Protocol versions `2025-11-25`, `2025-06-18`, `2025-03-26`, and `2024-11-05` are supported and echoed in the `MCP-Protocol-Version` response header.

{% details(title="Troubleshooting") %}
- **`Unauthorized [Auth Needed]` before sign-in:** Expected until you complete OAuth login. In Antigravity (`agy`) or Claude Code, run `/mcp`, select `codewire`, and choose **Authenticate**. In Codex, run `codex mcp login codewire`.
- **`multiple organizations available; specify organization_id`:** Call `list_organizations` first and pass `organization_id`, or switch to an organization-scoped `cw_` API key.
- **Permission error on `create_sandbox` or `delete_sandbox`:** Check the key's `ApiKeyPermissions` on the API keys page. Read-only keys can list and inspect sandboxes without mutating them.
- **Self-hosted Codewire:** Replace `https://codewire.sh` with your own origin. `/mcp` and `/.well-known/oauth-protected-resource/mcp` are served at the same paths.
{% end %}

## Related resources

- [Documentation for agents](@/reference/for-agents.md): `llms.txt`, `llms-full.txt`, and Markdown copies of every page
- [SDKs](@/reference/sdks.md): TypeScript, Python, Go, and Rust client libraries
- [CLI reference](@/reference/cli/_index.md): `cw` command-line interface
