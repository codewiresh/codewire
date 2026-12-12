# Hosted MCP server

What an agent or MCP client sees when it connects to Codewire's hosted
Streamable HTTP MCP endpoint at `/mcp` (`SPEC.md`, section 11). The format is
in [README.md](README.md).

## Where it stands

Updated 2026-12-12. Written first; every step is not yet observed.

| ID | Dev | Production |
| --- | --- | --- |
| `mcp-discovery-and-auth` | not yet observed | not yet observed |
| `mcp-oauth-cimd-and-dcr` | not yet observed | not yet observed |
| `mcp-sandbox-lifecycle` | not yet observed | not yet observed |
| `mcp-exec-and-files` | not yet observed | not yet observed |
| `mcp-sessions` | not yet observed | not yet observed |
| `mcp-snapshots-ports-logs` | not yet observed | not yet observed |
| `mcp-permissions-and-bounds` | not yet observed | not yet observed |

## Before the walk

- On Dev, `scripts/runtime/dev/with-dev-smoke-auth.sh -- COMMAND` runs one
  command as the synthetic Dev identity. Never use a person's sign-in.
- Use a `cw_` API key and/or OAuth bearer token against Dev's `/mcp` endpoint.
- Remove every Sandbox, snapshot, and registered OAuth client created during
  the walk by exact ID afterwards.

## `mcp-discovery-and-auth`: metadata, bearer enforcement, protocol negotiation, and resources

- **Entry points:** `GET /.well-known/oauth-protected-resource/mcp`,
  `GET /.well-known/oauth-authorization-server`, `POST /mcp`.
- **Driving it:**
  1. Fetch `/.well-known/oauth-protected-resource/mcp` and
     `/.well-known/oauth-authorization-server`.
  2. `POST /mcp` with `initialize` and no `Authorization` header.
  3. `POST /mcp` with a valid browser `Cookie: codewire.session_token=...` and
     no `Authorization` header.
  4. `POST /mcp` with `Authorization: Bearer <cw_api_key>` for `initialize`,
     `notifications/initialized`, `tools/list`, `resources/list`,
     `resources/templates/list`, `resources/read` (`codewire://organizations`
     and `codewire://sandboxes`), a JSON-RPC batch array, and a negative call
     sending an unsupported `MCP-Protocol-Version` header.
- **What must be seen:**
  - Protected Resource Metadata returns JSON naming `resource` (`<origin>/mcp`),
    `authorization_servers` (`[<origin>]`), `scopes_supported` (`["codewire.api"]`),
    and `bearer_methods_supported` (`["header"]`).
  - Authorization Server Metadata advertises `registration_endpoint` and
    `client_id_metadata_document_supported: true`.
  - Steps 2 and 3 return HTTP `401` with
    `WWW-Authenticate: Bearer resource_metadata="<origin>/.well-known/oauth-protected-resource/mcp"`
    and `Cache-Control: no-store, private`.
  - Step 4 returns HTTP `200`, `Cache-Control: no-store, private`, server
    capabilities, and all 19 sandbox tools with self-contained object JSON
    schemas (no `$schema`, no `$ref` / `$defs`, no nullable type arrays, and
    root `type: "object"` with `properties`); notifications return `202 Accepted`;
    batch requests return a matching JSON array; resources list and read
    cleanly; and an unsupported `MCP-Protocol-Version` header returns `400`.

## `mcp-oauth-cimd-and-dcr`: OAuth 2.1 onboarding and interactive consent for MCP clients

- **Entry points:** `POST /api/oauth/register`, `GET /api/oauth/authorize`,
  `GET /api/oidc/callback`, `POST /api/oidc/callback`, `POST /api/oauth/token`.
- **Driving it:**
  1. Register a public PKCE client via `POST /api/oauth/register` with a
     loopback `redirect_uri` and start an authorization-code + PKCE (`S256`)
     flow with an active browser session cookie (both with
     `resource=<origin>/mcp` + `scope=openid codewire.api` and with
     `scope=codewire.api` alone).
  2. Verify `GET /api/oauth/authorize` does not silently redirect to
     `redirect_uri` with a `code`, instead redirecting to
     `/api/oidc/callback?id=...` which renders the consent confirmation (`200`),
     refuses cross-site or missing-CSRF `POST /api/oidc/callback` (`403`),
     redirects `error=access_denied` on denial, and issues the PKCE code on
     authenticated approval.
  3. Start an authorization-code + PKCE flow using an HTTPS CIMD `client_id`
     URL whose document lists a matching `redirect_uri`, plus a negative test
     pointing at a private/loopback IP URL.
  4. Call `POST /mcp` (`list_organizations`) with the issued OAuth access token.
- **What must be seen:**
  - DCR creates a public PKCE-only client (`token_endpoint_auth_method: "none"`)
    and refuses non-PKCE or invalid redirect URIs.
  - DCR and CIMD clients never silently mint authorization codes on `GET`
    requests; the consent page carries `X-Frame-Options: DENY`,
    `frame-ancestors 'none'`, and a `form-action` CSP scoped to `'self'` and the
    validated `redirect_uri` origin, and requires a valid session-bound CSRF
    token on `POST /api/oidc/callback`.
  - CIMD fetches and validates HTTPS metadata documents, rejects private/SSRF
    URLs, and completes the PKCE code exchange.
  - An unknown or mismatched `resource` parameter is refused with
    `invalid_target`.
  - The resulting bearer token calls `list_organizations` on `/mcp` cleanly.

## `mcp-sandbox-lifecycle`: create, inspect, list, control, and delete

- **Entry points:** `create_sandbox`, `list_sandboxes`, `get_sandbox`,
  `control_sandbox`, `delete_sandbox`.
- **Driving it:** call `create_sandbox` (`wait_ready: true`, with `labels`),
  then `get_sandbox`, `list_sandboxes` (filtered by label), `control_sandbox`
  (`stop`, then `start`), and `delete_sandbox`.
- **What must be seen:** each tool returns structured JSON and a concise text
  summary; the Sandbox reaches `running`, appears in `list_sandboxes`, stops
  and starts cleanly, and is deleted afterwards.

## `mcp-exec-and-files`: exec, read, write, and list files

- **Entry points:** `exec_command`, `write_file`, `read_file`, `list_files`.
- **Driving it:** against a running Sandbox:
  1. Call `write_file` to write `/workspace/mcp-demo/hello.txt`.
  2. Call `list_files` on `/workspace/mcp-demo` and `read_file` on
     `/workspace/mcp-demo/hello.txt`.
  3. Call `exec_command` to inspect the file and also run a command producing
     >64 KiB of stdout.
- **What must be seen:** `write_file`, `list_files`, and `read_file` round-trip
  identically; `exec_command` returns `exit_code`, `stdout`, `stderr`, and
  truncates oversized output cleanly with `truncated: true`.

## `mcp-sessions`: durable background sessions

- **Entry points:** `launch_session`, `list_sessions`, `send_session_input`,
  `read_session_output`, `stop_session`.
- **Driving it:** launch a long-running interactive shell or background server
  with `launch_session`, verify it in `list_sessions`, send input with
  `send_session_input`, read bounded output with `read_session_output`, and
  terminate it with `stop_session`.
- **What must be seen:** the session starts, accepts stdin, returns output
  incrementally, and stops cleanly.

## `mcp-snapshots-ports-logs`: snapshots, forks, preview ports, and logs

- **Entry points:** `expose_port`, `get_sandbox_logs`, `create_snapshot`,
  `list_snapshots`, `create_sandbox` (`source_snapshot_id`).
- **Driving it:**
  1. Call `expose_port` twice for port `8080` on a running Sandbox.
  2. Call `get_sandbox_logs` with a line limit.
  3. Stop the Sandbox, call `create_snapshot`, verify it in `list_snapshots`,
     and fork a new Sandbox with `create_sandbox(source_snapshot_id=...)`.
- **What must be seen:** `expose_port` is idempotent and returns the same
  `preview_url`; `get_sandbox_logs` returns bounded log lines; the snapshot is
  listed and forks into a running Sandbox.

## `mcp-permissions-and-bounds`: RBAC, API key permissions, and safety bounds

- **Entry points:** `create_sandbox`, `delete_sandbox`, `list_sandboxes`,
  `read_file`.
- **Driving it:**
  1. With a `--no-permissions` API key, call `list_sandboxes` (succeeds) and
     `create_sandbox` / `delete_sandbox` (refused).
  2. Call `read_file` on `/etc/passwd` or a >256 KiB file without range bounds.
- **What must be seen:** permission refusals surface as MCP tool errors naming
  the missing permission; no secret or bearer token appears in any response or
  error.
