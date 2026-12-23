# Codewire Artifacts

Codewire Artifacts gives agents and users a provider-independent way to publish
a file from a Sandbox or CLI, return an immutable protected version link
(`/a/<artifact-id>/<version>`), view or download it in a focused reading view,
and hand the exact version to another Sandbox (`Send to Sandbox`).

This document defines the product contract, security boundaries, storage layout,
and APIs for `#8074`.

## 1. Organization Rollout & Gate

Artifacts is **off by default** for every organization (`organizations.artifacts_enabled
BOOLEAN NOT NULL DEFAULT FALSE`, added in migration `0135_artifacts.sql`).

### Operator control

- A global administrator enables or disables Artifacts for one organization at
  a time by stable organization ID through
  `codewire.admin.v1.AdminService/SetOrganizationArtifacts` (matching
  `SetOrganizationAssistantChannels` and `SetOrganizationTailscale`).
- The toggle is exposed on `/admin/organizations/<id>` and recorded in
  `admin_audit_logs` with the actor, organization ID, previous value, and new
  value.
- `GetOrganization` and `ListOrganizations` return `artifacts_enabled` so the
  dashboard and CLI can hide entry points when disabled.

### Server-side enforcement

Every Artifacts operation checks `organizations.artifacts_enabled = TRUE` on the
server against the **owning organization** — never against a URL query
parameter, referrer, or the user's active dashboard organization switcher:

- **Publish / upload / complete:** checks `SandboxPrincipal.org_id` (for
  in-sandbox publishes) or the verified target `org_id` (for `AuthUser` CLI
  publishes).
- **List:** checks the requested `org_id` after verifying caller membership.
- **Get metadata / open version / stream bytes / download:** checks
  `artifacts.org_id` loaded from Postgres by `(artifact_id, version_number)`.
- **Update sharing / delete:** checks `artifacts.org_id`.
- **Send to Sandbox:** checks `artifacts.org_id` **and** verifies the caller is
  authorized to operate the destination Sandbox.

### Disabling and re-enabling

- Disabling `artifacts_enabled` immediately refuses all publish, list, metadata,
  viewer, download, share, and Send to Sandbox requests for that organization,
  including already-open viewer pages and direct version URLs.
- Published Postgres rows and R2 objects are preserved intact when disabled.
- Re-enabling `artifacts_enabled` restores access to existing version links and
  bytes with identical checksums.

### UI visibility

When `artifacts_enabled = FALSE` for the active organization, the dashboard
hides the organization **Artifacts** library navigation item and the originating
session's artifact entry points.

## 2. Authorization, Sharing, and Privacy Boundaries

### Visibility model

Each artifact belongs to one organization (`org_id`) and one creator
(`creator_user_id`):

- **`private` (default, "Only me"):** only `creator_user_id` (while still an
  enabled member of `org_id`) may view, download, share, or hand off the
  artifact.
- **`org_members` ("\<Org\> members"):** any enabled current member of `org_id`
  may view, download, or hand off the artifact. Only `creator_user_id` (or an
  organization owner/admin revoking access) may change visibility.

Permissions are re-checked live against Postgres on every request — never
cached in cookies, tokens, or edge proxies. Removing a user from `org_members`,
revoking sharing back to `private`, or disabling `organizations.artifacts_enabled`
takes effect on the very next request.

### Browser authentication and signed-out return

- Viewer routes live on the existing dashboard origin at
  `/a/<artifact-id>/<version>` (and `/a/<artifact-id>`, which redirects to the
  latest committed version after authorization).
- They reuse the dashboard's existing session cookie and 2FA enforcement
  (`docs/dev/AUTH-POLICY.md`), matching the Private Preview interaction model
  (`docs/dev/SANDBOX-PREVIEWS.md`).
- A signed-out visitor navigating to `/a/<artifact-id>/<version>` is redirected
  to `/login?return_to=%2Fa%2F<artifact-id>%2F<version>`. `safe_auth_continuation`
  permits canonical `/a/<uuid>/<version>` and `/a/<uuid>` paths so Codewire
  sign-in and 2FA return the user to that exact version.

### Generic unavailable response

Any authenticated visitor who is not permitted to open `/a/<artifact-id>/<version>`
— whether because the artifact does not exist, the version is not committed, the
visitor is outside the organization, the artifact is `private` to another member,
or `organizations.artifacts_enabled = FALSE` — receives the same generic `404
Not Found` **"Artifact unavailable"** page. The response never reveals whether
an artifact ID exists, which organization owns it, or whether the org gate is
off.

### Cache and response-header hygiene

Every Artifacts HTML page, JSON/Connect response, inline image response, and
download stream MUST send:

- `Cache-Control: private, no-store`
- `Pragma: no-cache`
- `Vary: Cookie, Authorization`
- `X-Content-Type-Options: nosniff`
- `Referrer-Policy: no-referrer`

Artifact bytes and HTML responses are never eligible for CDN or shared proxy
caching (`docs/journeys/edge-caching.md`).

## 3. Data Model (`0135_artifacts.sql`)

```sql
ALTER TABLE organizations
    ADD COLUMN artifacts_enabled BOOLEAN NOT NULL DEFAULT FALSE;
```

### `artifacts`

| Column | Type | Notes |
| --- | --- | --- |
| `id` | `UUID PRIMARY KEY` | Stable opaque artifact identifier used in `/a/<id>/<version>` |
| `org_id` | `UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE` | Owning organization; immutable after creation |
| `creator_user_id` | `UUID NOT NULL REFERENCES users(id)` | Publishing user; owns default `private` access |
| `title` | `TEXT NOT NULL` | Display title (defaults to filename, bounded to 255 bytes) |
| `visibility` | `TEXT NOT NULL DEFAULT 'private'` | `CHECK (visibility IN ('private', 'org_members'))` |
| `latest_version` | `INTEGER NOT NULL DEFAULT 0` | Highest committed `version_number` (`0` until first version commits) |
| `created_at` | `TIMESTAMPTZ NOT NULL DEFAULT NOW()` | |
| `updated_at` | `TIMESTAMPTZ NOT NULL DEFAULT NOW()` | |
| `deleted_at` | `TIMESTAMPTZ` | Soft-delete tombstone |

Indexes: `(org_id, updated_at DESC) WHERE deleted_at IS NULL AND latest_version > 0`,
`(org_id, creator_user_id)`.

### `artifact_versions`

| Column | Type | Notes |
| --- | --- | --- |
| `id` | `UUID PRIMARY KEY` | Unique upload / version row ID |
| `artifact_id` | `UUID NOT NULL REFERENCES artifacts(id) ON DELETE CASCADE` | |
| `org_id` | `UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE` | Denormalized for quota sums and org-scoped queries |
| `version_number` | `INTEGER NOT NULL` | Sequential `>= 1`, `UNIQUE (artifact_id, version_number)` |
| `state` | `TEXT NOT NULL` | `CHECK (state IN ('uploading', 'committed', 'aborted'))` |
| `filename` | `TEXT NOT NULL` | Sanitized basename (no path separators, `<= 255` bytes) |
| `content_type` | `TEXT NOT NULL` | Server-verified MIME type |
| `render_kind` | `TEXT NOT NULL` | `CHECK (render_kind IN ('markdown', 'image', 'download'))` |
| `size_bytes` | `BIGINT NOT NULL` | Exact committed byte length (`>= 0`) |
| `expected_size_bytes` | `BIGINT NOT NULL DEFAULT 0` | Declared byte length reserved at `BeginArtifactUpload` (`>= 0`; added in `0163_artifact_versions_expected_size_bytes.sql`) |
| `sha256` | `TEXT NOT NULL` | Lowercase hex SHA-256 computed server-side during upload |
| `object_key` | `TEXT NOT NULL UNIQUE` | `orgs/<org_id>/artifacts/<artifact_id>/v<version>/<id>` |
| `source_environment_id` | `UUID` | Provenance Sandbox ID (not FK-deleted when Sandbox is removed) |
| `source_environment_name` | `TEXT` | Snapshot of Sandbox name at publish time |
| `source_session_id` | `TEXT` | Verified agent/terminal session ID if proven to belong to `source_environment_id`; otherwise `NULL` |
| `publisher_label` | `TEXT NOT NULL DEFAULT ''` | Display label (e.g. `Claude Code`, `Codex`, `cw`) |
| `created_by_user_id` | `UUID NOT NULL REFERENCES users(id)` | |
| `created_at` | `TIMESTAMPTZ NOT NULL DEFAULT NOW()` | |
| `committed_at` | `TIMESTAMPTZ` | Non-null only when `state = 'committed'` |

Indexes: `(artifact_id, version_number DESC) WHERE state = 'committed'`,
`(org_id, state)` for quota accounting and stale upload sweeps,
`(source_environment_id, created_at DESC) WHERE state = 'committed' AND source_environment_id IS NOT NULL`
for originating-session discovery.

### Durability, versioning, and interrupted uploads

1. `BeginArtifactUpload` checks org gate, caller authorization, per-file size
   limit, and organization quota, then reserves the next `version_number` in
   `state = 'uploading'` with a unique `object_key`.
2. Bytes are uploaded in ordered chunks (`UploadArtifactChunk`, up to 4 MiB per
   chunk) and streamed/buffered to the private R2 bucket under `object_key`.
   Orchestration computes a running SHA-256 and enforces the declared and
   maximum byte sizes.
3. `CompleteArtifactUpload` verifies the caller's expected SHA-256 matches the
   server-computed SHA-256, verifies magic bytes / UTF-8 / render kind, confirms
   the R2 object is durable, and atomically transitions the version to
   `state = 'committed'` while updating `artifacts.latest_version` in one
   Postgres transaction. Only after that transaction commits does orchestration
   return the durable `/a/<artifact-id>/<version>` URL.
4. Any interrupted or failed upload leaves the row in `state = 'uploading'` (or
   `aborted`). Readers, lists, and version pickers strictly filter
   `state = 'committed'`, so partial uploads are never visible and never consume
   a visible version. Retrying `cw artifacts publish` starts a fresh upload and
   completes cleanly.
5. A periodic orchestration cleanup task aborts `uploading` rows older than 1
   hour and deletes their orphaned R2 objects.

## 4. Storage & Provisioning (Private S3-Compatible Bucket)

Hosted deployments store artifact bytes in a dedicated private S3-compatible
object bucket per deployment (for example Cloudflare R2, deletion-protected,
with no public or custom domain):

- **Credentials:** one bucket-scoped Object Read & Write credential per
  deployment, delivered to `codewire-orchestration` through the deployment's
  secret store (never committed to Git and never printed).
- **Access boundary:** only `codewire-orchestration` receives the bucket
  credential and communicates with object storage using a SigV4-signed HTTP
  client (matching `crates/codewire-cache/src/storage.rs`). Neither
  `codewire-dashboard-web`, `cw`, nor any Sandbox ever holds bucket credentials
  or presigned storage URLs.
- **Non-secret config:** `CODEWIRE_ARTIFACTS_S3_ENDPOINT`,
  `CODEWIRE_ARTIFACTS_S3_BUCKET`, and `CODEWIRE_ARTIFACTS_S3_REGION` (default
  `auto`) configured through the deployment chart values.

## 5. Upload Limits, Quotas, and Content Safety

| Limit | Default | Enforcement |
| --- | --- | --- |
| Max single artifact upload | `50 MiB` | Checked at `BeginArtifactUpload` and enforced while streaming chunks |
| Max inline Markdown render | `2 MiB` | Larger `.md` files are stored and offered as download-only |
| Max inline raster image | `10 MiB` | Larger images are stored and offered as download-only |
| Organization storage quota | `5 GiB` | Serialized per `org_id` under an advisory transaction lock across `committed` + reserved `uploading` (`GREATEST(size_bytes, expected_size_bytes)`) bytes |
| Max concurrent active uploads per org | `32` | Capped per `org_id` in `BeginArtifactUpload` across active `uploading` rows |
| Upload chunk size | `4 MiB` | Bounded per `UploadArtifactChunk` RPC; total uploaded bytes cannot exceed `expected_size_bytes` |
| Completion reassembly memory budget | `128 MiB` | Global byte-budget semaphore per orchestration replica bounding concurrent in-memory `CompleteArtifactUpload` assemblies |

### Content classification and sanitization

Server-side sniffing determines `content_type` and `render_kind`; client-supplied
MIME types are treated as hints only:

1. **Markdown (`render_kind = 'markdown'`):** `.md` or `.markdown` extension,
   valid UTF-8, `<= 2 MiB`. Rendered server-side from CommonMark/GFM and passed
   through a strict HTML sanitizer allowlist (no `<script>`, `<iframe>`,
   `<object>`, `<style>`, inline event handlers, or `javascript:` / `data:` URLs).
2. **Raster images (`render_kind = 'image'`):** magic-byte verified PNG, JPEG,
   WebP, or GIF (`<= 10 MiB`). SVG is **never** rendered inline (`render_kind =
   'download'`). Inline images are served from
   `/a/<artifact-id>/<version>/content` with `X-Content-Type-Options: nosniff`,
   `Content-Security-Policy: default-src 'none'; sandbox`, and
   `Cache-Control: private, no-store`.
3. **All other formats (`render_kind = 'download'`):** HTML, SVG, PDF, JSON,
   CSV, archives, binaries, and oversized Markdown/images are never rendered
   inline on the dashboard origin. Downloads are served from
   `/a/<artifact-id>/<version>/download` with
   `Content-Disposition: attachment; filename="<sanitized>"` and
   `X-Content-Type-Options: nosniff`. Runnable HTML belongs on a separate content
   origin if added later.

## 6. Publish Paths & API (`codewire.v1.ArtifactService`)

### Hosted Sandbox publish (zero credentials inside the VM)

Inside a hosted Sandbox, `cw artifacts publish ./report.md` connects over
`/codewire/run/cw-api.sock` (`vsock:7785` -> `cw __pod-runtime` ->
`CODEWIRE_API_ADDR`, `docs/dev/SANDBOX-API-AUTH.md`). `cw __pod-runtime` injects
the short-lived `cwsb_` `SandboxPrincipal` bearer token outside the microVM:

- Zero user login credentials and zero R2 credentials enter the guest VM.
- `SandboxMethodAllowlist` (`crates/codewire-server-core/src/connect/sandbox.rs`)
  admits only the narrow upload RPCs (`BeginArtifactUpload`,
  `UploadArtifactChunk`, `CompleteArtifactUpload`, `AbortArtifactUpload`) for a
  `SandboxPrincipal`.
- Orchestration derives `org_id`, `creator_user_id`, and
  `source_environment_id` strictly from the verified `SandboxPrincipal` (never
  from request fields) and verifies `organizations.artifacts_enabled = TRUE` and
  live `sandbox_workspace_bindings`.
- If the CLI forwards a `session_id` (from `CODEWIRE_SESSION_ID`), orchestration
  records `source_session_id` only after verifying that session belongs to
  `source_environment_id`; otherwise it stores `NULL`.

### CLI outside a Sandbox (`AuthUser`)

Outside a Sandbox, `cw artifacts` authenticates as `AuthUser` with the normal
Codewire CLI token:

- `cw artifacts publish <path> [--artifact <id>] [--title <title>] [--org <org>]`
  — publishes only the selected file (refuses directories and symlinks escaping
  intent unless resolved to a regular file), prints the durable
  `/a/<artifact-id>/<version>` URL and SHA-256 on success.
- `cw artifacts list [--org <org>] [--environment <id>]` — lists visible
  artifacts in the enabled organization.
- `cw artifacts download <artifact-id> [--version <n>] [-o <path>]` — streams
  the committed version bytes and verifies SHA-256.
- `cw artifacts share <artifact-id> --access <private|org>` — updates
  visibility.

### Connect RPC surface (`proto/codewire/v1/artifact.proto`)

| RPC | Allowed callers | Purpose |
| --- | --- | --- |
| `BeginArtifactUpload` | `SandboxPrincipal`, `AuthUser` | Reserve version row, check org gate + limits + quota |
| `UploadArtifactChunk` | `SandboxPrincipal`, `AuthUser` | Upload bounded chunk with offset verification |
| `CompleteArtifactUpload` | `SandboxPrincipal`, `AuthUser` | Verify SHA-256 + content type, commit version, return URL |
| `AbortArtifactUpload` | `SandboxPrincipal`, `AuthUser` | Mark upload aborted and remove staged object |
| `GetArtifactVersion` | `AuthUser` | Fetch artifact metadata, version list, and provenance |
| `DownloadArtifactVersion` | `AuthUser` | Stream committed version bytes (server-streaming) |
| `ListArtifacts` | `AuthUser` | List artifacts visible to caller in an enabled org |
| `UpdateArtifactVisibility` | `AuthUser` | Toggle `private` / `org_members` |
| `SendArtifactToSandbox` | `AuthUser` | Stream committed version from R2 into a target Sandbox via `FileService` |

## 7. Dashboard Viewer, Library, and Send to Sandbox

The dashboard UI lives in `crates/codewire-dashboard-web` using
`packages/codewire-design/` tokens and SSR templates:

- **Dedicated reading view (`/a/<artifact-id>/<version>`):**
  - Compact single top bar containing: artifact title, version picker (dropdown
    when multiple committed versions exist; static `v1` label when only one
    exists), access pill (`Only me` / `<Org> members`), publisher + timestamp
    byline, **Details** button (provenance drawer/modal with source Sandbox,
    verified session link if present, SHA-256, size, content type, and
    copyable version link), **Share** button (creator-only modal toggling `Only
    me` vs `<Org> members`), **Download** button, and **Send to Sandbox** button.
  - Centered, borderless reading area rendering sanitized Markdown or inline
    raster images, or a clean download prompt for other file types.
- **Discovery entry points (hidden when `org.artifacts_enabled = FALSE`):**
  - Organization library at `/artifacts` linked from the organization sidebar.
  - Originating Sandbox session view listing artifacts published from that
    Sandbox/session.
- **Send to Sandbox:**
  - Modal showing `<filename> · v<n>`, a picker of running Sandboxes the caller
    can operate, and a destination path (default `/workspace/<filename>`).
  - Orchestration streams the exact committed R2 object into the target Sandbox
    through the existing `FileService` transfer path so the file lands under the
    receiving Sandbox's normal workspace identity (`codewire`), even after the
    original source Sandbox has been deleted.
