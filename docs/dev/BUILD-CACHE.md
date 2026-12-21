# Build Cache (Codewire Cache)

Codewire Cache is an organization-isolated, trust-scoped remote build cache
shared across Codewire Cloud Sandboxes (`cw --cloud`), Local VMs (`cw --local`),
and external CI pipelines (Forgejo Actions, GitHub Actions, GitLab CI).

This document defines the Slice 1 contract (#5935): OIDC authentication,
trust-scope isolation, HTTP WebDAV and CAS endpoints, the in-sandbox daemon
loopback proxy, and storage layout.

## 1. Trust Scopes and Isolation

Every organization has an isolated cache namespace, disabled by default until
explicitly enabled for that organization (`cache_org_configs.enabled`).

Each authenticated cache session receives:

- **At most one `write_scope`** (or none for read-only sessions).
- **An ordered `read_scopes` list** (for example `["pr/42", "main"]` or
  `["sandbox/<env_id>", "main"]`).

Reads check `read_scopes` in order and return the first hit. Writes go only to
`write_scope`.

| Caller | Default `read_scopes` | Default `write_scope` |
| --- | --- | --- |
| Cloud Sandbox (`standard` / `gvisor`) | `["sandbox/<env_id>", "main"]` | `sandbox/<env_id>` (or `main` only if in an admin-assigned writer group) |
| Cloud Sandbox with opt-in `cache_scope` (`user`, `shared`, `shared/<slug>`) | `["<resolved>", "main"]` | `<resolved>` (`user/<owner_user_id>`, `shared`, or `shared/<slug>`) |
| Local VM (`cw --local`) | `["user/<owner_user_id>", "main"]` | `user/<owner_user_id>` |
| External CI (`push` on `refs/heads/main`) | `["main"]` | `main` |
| External CI (`pull_request` `#N`) | `["pr/<N>", "main"]` | `pr/<N>` |
| External CI (release workflow) | `["release"]` | `release` |

Opt-in cloud sandbox `cache_scope` values (`cw create --cache-scope <scope>`,
`CreateEnvironmentRequest.cache_scope`, or `ProjectSpec.cache_scope` in presets
and `codewire.yaml`) are strictly validated to `user`, `shared`, or
`shared/<slug>` (lowercase alphanumeric/hyphen slug, total length ≤ 64).
Protected scopes (`main`, `release`), explicit `user/<other>`, `sandbox/<id>`,
and path traversal are refused at API, database, and OIDC exchange boundaries.

### Invariants

1. **Cross-org isolation:** Objects and CAS blobs are never deduplicated across
   organizations. Every storage key is prefixed by `orgs/<org_id>/`.
2. **CAS integrity (`/v1/cas/<sha256>`):** Uploads are hashed as they stream,
   rejected with `400` on digest mismatch, never overwrite an existing blob
   (idempotent `200`), and enforce `read_scopes` on `HEAD` and `GET`.
3. **Mutable key-value isolation (`/v1/webdav/*`):** Paths are normalized and
   strictly bound to `write_scope` (or each scope in `read_scopes` on read);
   path traversal (`..`) and scope escape are refused with `400`.
4. **Network policy boundary (`locked`):** Under a `locked` egress policy,
   writable cache attachment is disabled by default so cache writes cannot
   become an exfiltration channel.

## 2. Unified OIDC Authentication

`codewire-cache` exposes `POST /v1/auth/oidc/exchange`, accepting an OIDC JWT
from either:

1. **Codewire Sandbox Identity** (`docs/dev/SANDBOX-IDENTITY.md`), for Cloud
   Sandboxes and Local VMs (`#6755`).
2. **External CI OIDC issuers** configured per organization in
   `cache_oidc_rules`.

### Preserving the Self-Domain Guard

`AudienceDenylist::for_deployment` continues to refuse user registration of any
audience under `FRONTEND_URL`, `CODEWIRE_IDENTITY_ISSUER_BASE`, or
`PREVIEW_BASE_DOMAIN`. Orchestration and IdP never accept Sandbox OIDC tokens.

Instead, `IdentityMinting::{mint, mint_local}` recognizes a single built-in
platform audience:

```text
{CODEWIRE_CACHE_ORIGIN}/orgs/{caller_org_id}
```

where `{caller_org_id}` is the caller's immutable organization UUID. Minting
checks `cache_org_configs.enabled`, exact `org_id` match, and all existing
organization/sandbox kill switches and rate limits.

### External CI OIDC Guardrails

- **Org-scoped `aud` required:** The token `aud` must equal
  `{CODEWIRE_CACHE_ORIGIN}/orgs/{org_id}`.
- **Algorithm & header hardening:** Only `RS256`, `ES256`, and `EdDSA` are
  accepted; `alg: none` and header key injection (`jku`, `x5u`, `jwk`, `x5c`)
  are rejected.
- **Deterministic rule matching:** `cache_oidc_rules` are evaluated in
  ascending `priority` order; the first matching rule wins, otherwise `403`.
- **Fail-closed rule creation:**
  - Every rule must pin at least `repository`, `repository_owner`,
    `repository_id`, or `repository_owner_id`.
  - Any rule writing to a protected scope (`main`, `release`) must pin exact
    `ref` (and `ref_type`) and `event_name` (refusing `pull_request_target`,
    and refusing `workflow_dispatch` unless `workflow_ref` is also pinned).
  - PR scopes are extracted server-side via strict regex capture on `ref`
    (`^refs/pull/([0-9]+)/(head|merge)$` -> `pr/$1`), validated against
    `^[a-z0-9][a-z0-9._-]{0,63}$`, and forbidden from resolving to a protected
    scope.
- **SSRF-safe JWKS fetch:** HTTPS only, dial-time IP validation via
  `codewire_egress_policy::classify_address` (blocking RFC1918, loopback,
  link-local, metadata, IPv6 ULA/link-local, IPv4-mapped IPv6, and CGNAT
  `100.64.0.0/10`), HTTP redirects disabled, response capped at 256 KiB,
  timeout ≤ 5 s, and rate-limited unknown-`kid` refetches. Self-hosted
  deployments may explicitly allowlist internal issuers via configuration.
- **Short-lived Cache Tokens & revocation:** On match, `codewire-cache` mints a
  short-lived, non-refreshable Cache Token (default 30 min, max 60 min) signed
  with a `kid`-identified key and carrying `(org_id, policy_version,
  write_scope, read_scopes, protocols, rule_id)`. Disabling cache, editing
  rules, stopping sandbox identity, or changing sandbox groups increments
  `org_policy_version`, checked against a ≤ 5 s in-memory cache.

## 3. Slice 1 Endpoints

| Endpoint | Methods | Purpose |
| --- | --- | --- |
| `/healthz`, `/readyz` | `GET` | Liveness and readiness probes |
| `/v1/auth/oidc/exchange` | `POST` | Exchange Sandbox or CI OIDC JWT for a Cache Token |
| `/v1/webdav/{*path}` | `HEAD`, `GET`, `PUT`, `MKCOL` | `sccache` and HTTP WebDAV cache (`MKCOL` returns `201`) |
| `/v1/cas/{sha256}` | `HEAD`, `GET`, `PUT` | Content-addressed digest-verified blob cache (default 64 MiB max per object, configurable via `CACHE_MAX_OBJECT_BYTES`) |

## 4. In-Sandbox Daemon Loopback Proxy

Because `sccache` reads `SCCACHE_WEBDAV_TOKEN` only once at server startup,
`codewire-daemon` runs a lightweight loopback HTTP proxy (`127.0.0.1:<port>`)
when cache is enabled for an environment. The proxy mints a Sandbox OIDC token
via the local identity socket, exchanges it at `codewire-cache` for a Cache
Token, refreshes it transparently before expiry, and injects
`SCCACHE_WEBDAV_ENDPOINT`, `SCCACHE_WEBDAV_DISABLE_CREATE_DIR=true`,
`RUSTC_WRAPPER=sccache`, `CARGO_INCREMENTAL=0`, and `CODEWIRE_CACHE_URL` into
sessions. No bucket credentials ever enter the sandbox.

## 5. Storage Layout (Slice 1)

Slice 1 is stateless on the data plane:

- **Control plane (`codewire-db`):** `cache_org_configs` and `cache_oidc_rules`.
- **Object storage (R2 / S3):** deterministic keys under
  `orgs/<org_id>/scopes/<scope_hash>/<protocol>/<key_hash>` where
  `<scope_hash>` and `<key_hash>` are lowercase hex SHA-256 digests.
