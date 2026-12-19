---
title: Hosted MCP server
description: Connect AI agents to Codewire's hosted Streamable HTTP Model Context Protocol server at /mcp using OAuth 2.1 or API keys.
updated: 2026-12-19
weight: 8
---

Codewire exposes a hosted Streamable HTTP [Model Context Protocol (MCP)](https://modelcontextprotocol.io/) server at `https://codewire.sh/mcp`. Any MCP-compatible client can discover, authenticate against, and manage isolated Codewire cloud sandboxes directly without shelling out to `cw`.

## Endpoints and discovery

| Endpoint | Purpose |
| --- | --- |
| `POST https://codewire.sh/mcp` | Streamable HTTP JSON-RPC 2.0 MCP endpoint (`initialize`, `ping`, `tools/list`, `tools/call`, `resources/list`, `resources/templates/list`, `resources/read`) |
| `GET https://codewire.sh/.well-known/oauth-protected-resource/mcp` | RFC 9728 OAuth 2.0 Protected Resource Metadata (also served at `/.well-known/oauth-protected-resource`) |
| `GET https://codewire.sh/.well-known/oauth-authorization-server` | OAuth 2.1 Authorization Server Metadata (Dynamic Client Registration at `/api/oauth/register` and CIMD) |
| `GET https://codewire.sh/openapi.json` | OpenAPI 3.1 API specification |
| `GET https://codewire.sh/.well-known/api-catalog` | RFC 9727 API catalog linkset |

The server is stateless: `GET /mcp` returns `405 Method Not Allowed`, `DELETE /mcp` returns `204 No Content`, and notifications such as `notifications/initialized` return `202 Accepted`. Protocol versions `2025-11-25`, `2025-06-18`, `2025-03-26`, and `2024-11-05` are supported and echoed in the `MCP-Protocol-Version` response header.

## Authentication

Every `POST /mcp` request requires an `Authorization: Bearer <token>` header. Browser session cookies are intentionally ignored; unauthenticated requests receive `401 Unauthorized` with a `WWW-Authenticate` header pointing to `/.well-known/oauth-protected-resource/mcp`.

Two bearer token modes are supported:

1. **OAuth 2.1 (recommended for interactive clients):** Clients supporting RFC 9728 discovery automatically read `/.well-known/oauth-protected-resource/mcp`, perform PKCE (`S256`) authorization with `scope=codewire.api`, and obtain scoped access tokens. Both Dynamic Client Registration (RFC 7591) and Client ID Metadata Documents (CIMD) are supported with interactive user consent.
2. **Organization API keys (`cw_...`):** Create an API key in the Codewire dashboard or with `cw api-keys create NAME` and pass it as `Authorization: Bearer cw_...`. All organization membership checks, `ApiKeyPermissions`, revocation, rate limits, and audit logs are enforced on every tool call.

## Client configuration

### Claude Code

Using OAuth 2.1 (interactive browser sign-in):

```sh
claude mcp add --transport http codewire https://codewire.sh/mcp
```

Using an organization API key:

```sh
claude mcp add --transport http codewire https://codewire.sh/mcp \
  --header "Authorization: Bearer $CODEWIRE_API_KEY"
```

### Codex

Using OAuth 2.1:

```sh
codex mcp add codewire --url https://codewire.sh/mcp
```

Or in `~/.codex/config.toml` with an API key from your environment:

```toml
[mcp_servers.codewire]
url = "https://codewire.sh/mcp"
bearer_token_env_var = "CODEWIRE_API_KEY"
```

### Cursor

Add to `.cursor/mcp.json` (or global Cursor MCP settings). Omit `headers` to use OAuth 2.1 discovery, or pass an API key header:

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

### Windsurf and other Streamable HTTP clients

Point your MCP client at `https://codewire.sh/mcp` with Streamable HTTP transport and either OAuth 2.1 or a `Bearer` API key header:

```json
{
  "mcpServers": {
    "codewire": {
      "serverUrl": "https://codewire.sh/mcp",
      "headers": {
        "Authorization": "Bearer cw_your_api_key"
      }
    }
  }
}
```

## Available tools

The hosted MCP server exposes 19 cloud sandbox tools with self-contained Draft-07 JSON schemas. `organization_id` is optional on every tool when using an organization-scoped `cw_` API key or a single-organization account; multi-organization OAuth callers can discover IDs with `list_organizations`.

| Tool | Required arguments | Summary |
| --- | --- | --- |
| `list_organizations` | — | List organizations accessible to the caller |
| `create_sandbox` | — | Create a cloud sandbox (optional `name`, `preset_id`, `image`, `source_snapshot_id`, `ttl_seconds`, `labels`, `wait_ready`, `wait_timeout_seconds`) |
| `list_sandboxes` | — | List cloud sandboxes (optional `labels`, `include_destroyed`, `page_size`, `page_token`) |
| `get_sandbox` | `sandbox_id` | Get status, resources, preview ports, and daemon health |
| `control_sandbox` | `sandbox_id`, `action` | Change lifecycle state (`start`, `stop`, `suspend`, `resume`, `hibernate`; optional `wait_ready`, `wait_timeout_seconds`) |
| `delete_sandbox` | `sandbox_id` | Permanently delete a cloud sandbox and its workspace disk |
| `exec_command` | `sandbox_id` | Run a command via `command` (`sh -lc`) or `argv` (optional `working_dir`, `env`, `timeout_seconds` up to 300; stdout/stderr truncated to 64 KiB each) |
| `launch_session` | `sandbox_id` | Start a durable background command or PTY session (`command` or `argv`, optional `name`, `working_dir`, `env`, `pty`, `columns`, `rows`) |
| `list_sessions` | `sandbox_id` | List durable background sessions in a running sandbox |
| `read_session_output` | `sandbox_id`, `session_id` | Read retained session output from byte `offset` (default `limit` 16 KiB, max 64 KiB; optional `allow_history_gap`) |
| `send_session_input` | `sandbox_id`, `session_id`, `input` | Write UTF-8 input to a running session's stdin or PTY (max 64 KiB) |
| `stop_session` | `sandbox_id`, `session_id` | Stop a durable background session and its child processes |
| `read_file` | `sandbox_id`, `path` | Read a file as UTF-8 or `base64` (optional `offset`, `limit`; capped at 256 KiB per call) |
| `write_file` | `sandbox_id` | Write one file (`path` + `content`) or an atomic `files` batch (optional `base64`; max 1 MiB total, up to 100 files) |
| `list_files` | `sandbox_id` | List directory entries (default `path`: `/workspace`; optional `page_size` up to 500, `page_token`) |
| `create_snapshot` | `sandbox_id` | Capture a disk snapshot of a stopped sandbox (optional `name`, `wait_ready`, `wait_timeout_seconds`) |
| `list_snapshots` | — | List saved disk snapshots in the organization |
| `expose_port` | `sandbox_id`, `port` | Idempotently expose a TCP port and return its HTTPS `preview_url` (optional `label`, `access`: `org_members`, `public`, or `creator`) |
| `get_sandbox_logs` | `sandbox_id` | Read bounded recent lifecycle and setup logs (optional `max_lines`: default 100, max 500) |

## MCP resources

Clients can also read live organization and sandbox state through MCP resources and templates:

- `codewire://organizations`
- `codewire://sandboxes`
- `codewire://sandboxes/{sandbox_id}` (exposed via `resources/templates/list`)

## Related resources

- [Documentation for agents](@/reference/for-agents.md) — `llms.txt`, `llms-full.txt`, and Markdown copies of every page
- [SDKs](@/reference/sdks.md) — TypeScript, Python, Go, and Rust client libraries
- [CLI reference](@/reference/cli/_index.md) — `cw` command-line interface
