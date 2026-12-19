# Hosted MCP server

What an agent or MCP client sees when it connects to Codewire's hosted
Streamable HTTP MCP endpoint at `/mcp` (`SPEC.md`, section 11). The format is
in [README.md](README.md).

## Where it stands

Updated 2026-12-19. Live Dev walk on `1f042b5783ae` (including `#7798` `project_spec` fix) verified end-to-end discovery, Streamable HTTP protocol negotiation, all 19 Draft-07 tool schemas, resources/templates, `create_sandbox` (0.3s to `running`), file read/write/list + 256 KiB truncation, `exec_command` + 64 KiB truncation, durable sessions, idempotent `expose_port`, `get_sandbox_logs`, `control_sandbox` stop/start, `list_snapshots`, and `delete_sandbox`. `create_snapshot` remained `capturing` past 120s on Dev (cleaned up afterwards), leaving `create_sandbox(source_snapshot_id)` fork, external HTTPS CIMD happy-path, and authenticated Production smoke remaining.

| ID | Dev | Production |
| --- | --- | --- |
| `mcp-discovery-and-auth` | observed 2026-12-19 (`1f042b5783ae`; previously `a5ebe02bfc0a`, `#7408`) | partly observed 2026-12-13 (`v0.4.85`: metadata + unauth 401; authenticated calls await operator smoke session) |
| `mcp-oauth-cimd-and-dcr` | partly observed 2026-12-13 (`a5ebe02bfc0a`: DCR, interactive consent, CSRF/Sec-Fetch-Site 403, approve+PKCE+`/mcp`, non-openid `codewire.api`+deny, `invalid_target`, CIMD SSRF loopback refusal; external HTTPS CIMD happy-path not yet walked) | not yet observed |
| `mcp-sandbox-lifecycle` | observed 2026-12-19 (`1f042b5783ae`, `#7798`: `create_sandbox` reached `running` in 0.3s; `get_sandbox`, label-filtered `list_sandboxes`, `control_sandbox` stop/start, `delete_sandbox` all passed) | not yet observed |
| `mcp-exec-and-files` | observed 2026-12-19 (`1f042b5783ae`; previously `a5ebe02bfc0a`, `#7408`) | not yet observed |
| `mcp-sessions` | observed 2026-12-19 (`1f042b5783ae`; previously `a5ebe02bfc0a`, `#7408`) | not yet observed |
| `mcp-snapshots-ports-logs` | partly observed 2026-12-19 (`1f042b5783ae`: idempotent `expose_port`, `get_sandbox_logs`, `list_snapshots` passed; `create_snapshot` remained `capturing` after 120s on Dev, leaving `source_snapshot_id` fork not yet observed) | not yet observed |
| `mcp-permissions-and-bounds` | observed 2026-12-13 (`a5ebe02bfc0a`, `#7408`: `--no-permissions` API key RBAC refusals, >256 KiB `read_file` 262,144-byte cap with `truncated: true`, zero bearer leakage; `read_file` cap re-verified 2026-12-19) | not yet observed |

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
- **Observed:**
  - Dev 2026-12-13 (`https://codewire-dev.sh`, delivered source `a5ebe02bfc0a`, `#7408`): `/.well-known/oauth-protected-resource/mcp` and `/.well-known/oauth-authorization-server` returned the expected metadata (`registration_endpoint` + `client_id_metadata_document_supported: true`); unauthenticated `POST /mcp` and browser-cookie-only `POST /mcp` both returned HTTP `401` with `WWW-Authenticate: Bearer resource_metadata="https://codewire-dev.sh/.well-known/oauth-protected-resource/mcp", scope="codewire.api"` and `Cache-Control: no-store, private`; unsupported `MCP-Protocol-Version: 1999-01-01` returned `400`; `notifications/initialized` returned `202`; JSON-RPC batch returned `200` with `Cache-Control: no-store, private`; `@modelcontextprotocol/sdk` `StreamableHTTPClientTransport` validated all 19 Draft-07 tool schemas, `resources/list`, `resources/templates/list`, `resources/read` (`codewire://organizations`, `codewire://sandboxes`, `codewire://sandboxes/{id}`), and `list_organizations`.
  - Production 2026-12-13 (`https://codewire.sh`, `v0.4.85`, source `7ed7d12a68`): `/.well-known/oauth-protected-resource/mcp`, `/.well-known/oauth-authorization-server`, and unauthenticated `POST /mcp` (`401`, `WWW-Authenticate`, `Cache-Control: no-store, private`) verified; authenticated Production smoke awaits an operator OpenBao session.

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
- **Observed:**
  - Dev 2026-12-13 (`https://codewire-dev.sh`, `a5ebe02bfc0a`, synthetic personal-walk browser session, `#7408`): DCR refused non-loopback `http://` redirect URI (`400`) and created public PKCE client (`mcp_dcr_*`, `token_endpoint_auth_method: "none"`, `201`); mismatched `resource` returned `invalid_target` (`302`); loopback CIMD `https://127.0.0.1/client.json` refused (`401`); `GET /api/oauth/authorize` redirected `302` to `/api/oidc/callback?id=...` without silently minting a code; consent page returned `200` with `Cache-Control: no-store, private`, `X-Frame-Options: DENY`, `frame-ancestors 'none'`, and narrow `form-action 'self' http://127.0.0.1:49152`; `POST /api/oidc/callback` refused `Sec-Fetch-Site: cross-site` (`403`) and forged CSRF (`403`); approval issued a `303` PKCE code that exchanged at `/api/oauth/token` (`scope=openid codewire.api`) and called `list_organizations` on `/mcp` cleanly (then revoked via `/api/oauth/revoke`); non-openid `scope=codewire.api` alone rendered consent and returned `error=access_denied` on denial. External HTTPS CIMD happy-path not yet walked.

## `mcp-sandbox-lifecycle`: create, inspect, list, control, and delete

- **Entry points:** `create_sandbox`, `list_sandboxes`, `get_sandbox`,
  `control_sandbox`, `delete_sandbox`.
- **Driving it:** call `create_sandbox` (`wait_ready: true`, with `labels`),
  then `get_sandbox`, `list_sandboxes` (filtered by label), `control_sandbox`
  (`stop`, then `start`), and `delete_sandbox`.
- **What must be seen:** each tool returns structured JSON and a concise text
  summary; the Sandbox reaches `running`, appears in `list_sandboxes`, stops
  and starts cleanly, and is deleted afterwards.
- **Observed:**
  - Dev 2026-12-19 (`https://codewire-dev.sh`, `1f042b5783ae`, Dev smoke identity, after `#7798`): `create_sandbox` (`wait_ready: true`, with `labels`) succeeded and reached `running` in 0.3s; `get_sandbox`, `resources/read` (`codewire://sandboxes/{sandbox_id}`), label-filtered `list_sandboxes`, `control_sandbox` (`stop` -> `stopped`, `start` -> `running`), and `delete_sandbox` all succeeded and left 0 live scratch Sandboxes.
  - Dev 2026-12-13 (`https://codewire-dev.sh`, `a5ebe02bfc0a`, Dev smoke identity, `#7408`): `create_sandbox` failed live with `project_spec is required` because `crates/codewire-mcp/src/tools/sandbox.rs` omits `project_spec` in `CreateEnvironmentRequest`. Against a scratch Sandbox created with a default `project_spec`, MCP `get_sandbox`, label-filtered `list_sandboxes`, `control_sandbox` (`stop` -> `stopped`, `start` -> `running`), and `delete_sandbox` all succeeded and left 0 live scratch Sandboxes.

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
- **Observed:**
  - Dev 2026-12-13 (`https://codewire-dev.sh`, `a5ebe02bfc0a`, Dev smoke identity, `#7408`): `write_file`, `list_files`, and `read_file` round-tripped `/workspace/mcp-demo/hello.txt` identically; `exec_command` verified the file (`exit_code: 0`) and truncated 80,000-byte stdout cleanly to 65,536 bytes with `truncated: true`.

## `mcp-sessions`: durable background sessions

- **Entry points:** `launch_session`, `list_sessions`, `send_session_input`,
  `read_session_output`, `stop_session`.
- **Driving it:** launch a long-running interactive shell or background server
  with `launch_session`, verify it in `list_sessions`, send input with
  `send_session_input`, read bounded output with `read_session_output`, and
  terminate it with `stop_session`.
- **What must be seen:** the session starts, accepts stdin, returns output
  incrementally, and stops cleanly.
- **Observed:**
  - Dev 2026-12-13 (`https://codewire-dev.sh`, `a5ebe02bfc0a`, Dev smoke identity, `#7408`): `launch_session` (`pty: true`, `sh`), `list_sessions`, `send_session_input`, `read_session_output` (observed marker), and `stop_session` all succeeded via `@modelcontextprotocol/sdk`.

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
- **Observed:**
  - Dev 2026-12-19 (`https://codewire-dev.sh`, `1f042b5783ae`, Dev smoke identity): `expose_port(8080)` returned the same `preview_url` idempotently across two calls; `get_sandbox_logs(max_lines: 20)` returned bounded logs; `create_snapshot` returned a `snapshot_id` visible in `list_snapshots` but remained `capturing` after 120s on Dev and was deleted afterwards, so `create_sandbox(source_snapshot_id=...)` remains not yet observed.
  - Dev 2026-12-13 (`https://codewire-dev.sh`, `a5ebe02bfc0a`, Dev smoke identity, `#7408`): `expose_port(8080)` returned the same `preview_url` idempotently across two calls; `get_sandbox_logs(max_lines: 20)` returned 20 bounded lines; `create_snapshot` returned a `snapshot_id` visible in `list_snapshots` (ended `state: failed`, `failure_code: capture_failed` on Dev and was deleted); `create_sandbox(source_snapshot_id=...)` hit the same `project_spec is required` bug as plain `create_sandbox`.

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
- **Observed:**
  - Dev 2026-12-13 (`https://codewire-dev.sh`, `a5ebe02bfc0a`, `#7408`): with a freshly created `--no-permissions` API key (deleted afterwards), `list_sandboxes` succeeded while `create_sandbox` (`this API key lacks the write:environments permission`) and `delete_sandbox` (`this API key lacks the delete:environments permission`) returned MCP tool errors with zero key leakage; `read_file` on a 300,000-byte file without range bounds capped cleanly at `bytes_read: 262144` with `truncated: true`.
