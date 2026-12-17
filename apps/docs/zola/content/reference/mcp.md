---
title: Hosted MCP server
description: Connect AI agents to Codewire's hosted Streamable HTTP Model Context Protocol server at /mcp using OAuth 2.1 or API keys.
updated: 2026-12-17
weight: 8
---

Codewire exposes a hosted Streamable HTTP [Model Context Protocol (MCP)](https://modelcontextprotocol.io/) server at `https://codewire.sh/mcp`. Any MCP-compatible client can discover, authenticate against, and manage isolated Codewire microVM sandboxes directly without shelling out to `cw`.

## Endpoints and discovery

| Endpoint | Purpose |
| --- | --- |
| `POST https://codewire.sh/mcp` | Streamable HTTP JSON-RPC 2.0 MCP endpoint (`initialize`, `tools/list`, `tools/call`, `resources/list`, `resources/read`) |
| `GET https://codewire.sh/.well-known/oauth-protected-resource/mcp` | RFC 9728 OAuth 2.0 Protected Resource Metadata |
| `GET https://codewire.sh/.well-known/oauth-authorization-server` | OAuth 2.1 Authorization Server Metadata (Dynamic Client Registration and CIMD) |
| `GET https://codewire.sh/openapi.json` | OpenAPI 3.1 API specification |
| `GET https://codewire.sh/.well-known/api-catalog` | RFC 9727 API catalog linkset |

## Authentication

Every `POST /mcp` request requires an `Authorization: Bearer <token>` header. Browser session cookies are intentionally ignored.

Two bearer token modes are supported:

1. **OAuth 2.1 (recommended for interactive clients):** Clients supporting RFC 9728 discovery automatically read `/.well-known/oauth-protected-resource/mcp`, perform PKCE (`S256`) authorization with `scope=codewire.api`, and obtain scoped access tokens.
2. **Organization API keys (`cw_...`):** Create an API key in the Codewire dashboard or with `cw api-keys create` and pass it as `Authorization: Bearer cw_...`. All organization membership checks, `ApiKeyPermissions`, revocation, rate limits, and audit logs are enforced on every tool call.

## Available tools

The hosted MCP server exposes 19 sandbox tools with self-contained JSON schemas:

- **Organizations & sandboxes:** `list_organizations`, `create_sandbox`, `list_sandboxes`, `get_sandbox`, `control_sandbox`, `delete_sandbox`
- **Command execution & sessions:** `exec_command`, `launch_session`, `list_sessions`, `read_session_output`, `send_session_input`, `stop_session`
- **Files:** `read_file`, `write_file`, `list_files`
- **Snapshots, ports & logs:** `create_snapshot`, `list_snapshots`, `expose_port`, `get_sandbox_logs`

## MCP resources

Clients can also read live organization and sandbox state through MCP resources:

- `codewire://organizations`
- `codewire://sandboxes`
- `codewire://sandboxes/{id}`

## Related resources

- [Documentation for agents](@/reference/for-agents.md) — `llms.txt`, `llms-full.txt`, and Markdown copies of every page
- [SDKs](@/reference/sdks.md) — TypeScript, Python, Go, and Rust client libraries
- [CLI reference](@/reference/cli/_index.md) — `cw` command-line interface
