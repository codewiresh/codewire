# Build Cache

Codewire Cache provides an organization-isolated, trust-scoped remote build
cache shared across Cloud Sandboxes (`cw --cloud`), Local VMs (`cw --local`),
and external CI pipelines (Forgejo Actions, GitHub Actions, GitLab CI) using
short-lived OIDC-exchanged tokens and zero static secrets. The contract is in
[dev/BUILD-CACHE.md](../dev/BUILD-CACHE.md) and `SPEC.md` §2 ("Build Cache",
#5935). The format is in [README.md](README.md).

## Where it stands

Written first for Slice 1 (#5935); every step is **not yet observed**.

| ID | Slice | Dev | Production |
| --- | --- | --- | --- |
| `cache-oidc-rules` | #5935 | not yet observed | not yet observed |
| `cache-forgejo-ci-split` | #5935 | not yet observed | not yet observed |
| `cache-sandbox-cold-build` | #5935 | not yet observed | not yet observed |
| `cache-security-boundaries` | #5935 | not yet observed | not yet observed |
| `cache-turbo-v8` | #7879 | not yet observed | not yet observed |
| `cache-gha-v2` | #7879 | not yet observed | not yet observed |
| `cache-cli-helpers` | #7879 | not yet observed | not yet observed |
| `cache-org-settings-ui` | #7880 | not yet observed | not yet observed |

## 1. `cache-oidc-rules`: configure and list organization CI OIDC rules

- **Entry points:** `cw cache oidc add`, `cw cache oidc list`, `cw cache oidc rm`,
  `cw cache purge`.
- **States to exercise:** empty rule list, invalid rule refusal (missing
  repository pin, protected scope without `ref`/`event_name`, `pull_request_target`
  on protected scope), valid rule creation, listing, removal, and scope purge.
- **Driving it:**
  1. As an org admin, run `cw cache oidc list` on an enabled org and see an
     empty table.
  2. Attempt to add a rule targeting `main` without `--event-name` or with
     `--event-name pull_request_target`; confirm the server refuses with
     `InvalidArgument`.
  3. Add a `main` writer rule (`--write-scope main --read-scopes main --ref refs/heads/main --ref-type branch --event-name push --repository org/repo`)
     and a PR rule (`--write-scope 'pr/${pr}' --read-scopes main --event-name pull_request --repository org/repo`).
  4. Run `cw cache oidc list` and confirm both rules appear in priority order.
  5. Run `cw cache purge --scope pr/1` and remove a rule with `cw cache oidc rm <id>`.
- **Proof:** refusal message on unsafe rule, created rule IDs in `list`, and
  absence after `rm`.
- **Gotchas:** requires `cache_org_configs.enabled = true` for the target org
  and an org admin caller; non-admins must receive `PermissionDenied`.
- **Observed:** not yet observed.

## 2. `cache-forgejo-ci-split`: CI trust split (`main` vs PR vs `release`)

- **Entry points:** CI job calling `POST /v1/auth/oidc/exchange` with a
  provider OIDC JWT (`aud: https://cache.<domain>/orgs/<org_id>`) and running
  `sccache` against `/v1/webdav`.
- **States to exercise:** `main` push write, PR read-only hit from `main` +
  write to `pr/<n>`, PR attempt to write `main` refused (`403`), and `release`
  scope isolated from `main`.
- **Driving it:**
  1. Trigger a `push` to `main` CI job that exchanges its OIDC JWT and compiles
     with `RUSTC_WRAPPER=sccache` and `SCCACHE_WEBDAV_ENDPOINT`.
  2. Trigger a `pull_request` CI job on the same repository and verify
     `sccache --show-stats` reports >80% cache hits from `main` while writes go
     to `pr/<n>`.
  3. Attempt to request `write_scope=main` with the PR JWT and verify `403`.
  4. Exchange a `release` workflow JWT and verify its `read_scopes` and
     `write_scope` are strictly `["release"]` / `"release"`.
- **Proof:** `sccache --show-stats` hit ratio (>80% on PR), HTTP `403` on PR
  write to `main`, and distinct R2 key prefixes for `main`, `pr/<n>`, and
  `release`.
- **Gotchas:** cross-job `sccache` hits require matching `rustc -Vv`,
  `CARGO_INCREMENTAL=0`, and `--remap-path-prefix`.
- **Observed:** not yet observed.

## 3. `cache-sandbox-cold-build`: warm hits in a fresh Sandbox and Local VM

- **Entry points:** `cw create --cloud` (`standard` runtime) and `cw create --local`
  with cache enabled, daemon loopback proxy (`127.0.0.1`), and `sccache`.
- **States to exercise:** fresh Sandbox with no snapshot, warm build reading
  from `main` and writing to `sandbox/<env_id>`, local VM reading `main` and
  writing `user/<uid>`, and zero R2 credentials inside the guest.
- **Driving it:**
  1. Create a brand-new Dev `standard` Sandbox (no snapshot) with cache enabled.
  2. Inside the Sandbox, inspect `env` and confirm `SCCACHE_WEBDAV_ENDPOINT`
     points to `http://127.0.0.1:<port>/v1/webdav` and no R2 credentials or
     `SCCACHE_WEBDAV_TOKEN` static secrets are present.
  3. Run `cargo build -p codewire-cli-bin --bin cw` with aligned `rustc -Vv`,
     `CARGO_INCREMENTAL=0`, and `--remap-path-prefix`, then check
     `sccache --show-stats`.
  4. Repeat on a fresh `cw --local` VM.
  5. Record R2-only build time and p50/p95 object latency on Dev.
- **Proof:** warm `sccache` hits from `main`, clean build exit `0`, zero R2
  credentials in guest environment, and recorded latency benchmark.
- **Gotchas:** clean up scratch Sandboxes by exact name after the walk.
- **Observed:** not yet observed.

## 4. `cache-security-boundaries`: cross-org, replay, revocation, CAS, and `locked`

- **Entry points:** `POST /v1/auth/oidc/exchange`, `/v1/cas/<sha256>`,
  orchestration API, `cw identity stop`, and `locked` egress policy.
- **States to exercise:** cross-org `aud` replay, cache-audience JWT replay
  against orchestration API, sandbox identity revocation, CAS digest mismatch,
  and `locked` sandbox cache refusal.
- **Driving it:**
  1. Present Org A's OIDC JWT with `org_id=OrgB` to `/v1/auth/oidc/exchange`;
     confirm HTTP `403`.
  2. Present a Sandbox OIDC JWT minted for `https://cache.<domain>/orgs/<org_id>`
     to the orchestration API; confirm `401`/`403`.
  3. Run `cw identity stop` on a running Sandbox and verify subsequent cache
     requests fail within the ≤ 5 s `org_policy_version` cache TTL.
  4. `PUT /v1/cas/<sha256>` with mismatched body bytes; confirm HTTP `400`.
  5. Attach a Sandbox under `locked` egress policy and confirm writable cache
     is not enabled.
- **Proof:** exact HTTP/gRPC refusal status codes for all five checks.
- **Observed:** not yet observed.

## 5. `cache-org-settings-ui`: manage Build Cache in Organization Settings

- **Entry points:** `/{slug}/cache/` inside Organization Settings (Settings modal
  and direct URL), `POST /{slug}/cache/_actions/save`,
  `POST /{slug}/cache/_actions/purge`, `POST /{slug}/cache/_actions/oidc/create`,
  and `POST /{slug}/cache/_actions/oidc/delete`.
- **States to exercise:** non-admin member refusal (`403` and hidden nav link),
  disabled state with zero usage sampled, enabled state with usage vs plan
  included quota and overage rate/status, quota/retention/reserve update,
  CSRF-protected scope purge behind an explicit confirmation dialog (including
  invalid scope error handling), and external CI OIDC rule creation and removal.
- **Driving it:**
  1. Sign in as a non-admin organization member; verify `Cache` does not appear
     in Organization Settings navigation and `GET /{slug}/cache/` returns `403`.
  2. Sign in as an organization admin and open Settings -> Organization ->
     `Cache` (`/{slug}/cache/`).
  3. Inspect Storage & billing: verify active stored bytes vs plan included
     quota, configured LRU quota cap, overage rate/status (`$0` egress),
     default TTL, protected scope reserve percentage, and `policy_version`.
  4. Enable Build Cache, adjust quota cap / protected reserve / default TTL,
     and submit; confirm the updated values and incremented `policy_version`
     persist after reload.
  5. Add an external CI OIDC rule (e.g. `main` push rule) and confirm it
     appears in priority order; remove it behind the confirmation dialog and
     confirm it disappears.
  6. Open the `Purge cache scope` confirmation dialog, submit a valid scope
     (e.g. `pr/42`), and confirm the success banner and incremented
     `policy_version`; submit an invalid scope (e.g. `../bad`) and confirm an
     actionable error alert is shown without losing page context.
- **Proof:** SSR/unit tests, design fixtures, and live observation on Dev.
- **Gotchas:** all mutations require a valid `_csrf` token and org-admin role.
- **Observed:** not yet observed.

## 6. `cache-turbo-v8`: Turborepo Remote Cache v8 with `codewire-cache-db`

- **Entry points:** `GET /v1/turbo/v8/artifacts/status`,
  `POST /v1/turbo/v8/artifacts/events`, and
  `HEAD`/`GET`/`PUT /v1/turbo/v8/artifacts/{hash}` with `TURBO_API` and
  `TURBO_TEAM`.
- **States to exercise:** `enabled` vs `readOnly` status for RW vs RO scopes,
  artifact `PUT` with `x-artifact-tag` and `x-artifact-duration`, `HEAD`/`GET`
  hit preserving both headers, `?teamId`/`?slug` mismatch refusal (`403`),
  overwrite enqueuing the superseded blob in `cache_blob_deletions`, and
  no-op `POST /v8/artifacts/events` returning `200`.
- **Driving it:**
  1. Exchange a RW cache token and call `GET /v1/turbo/v8/artifacts/status`;
     confirm `{"status":"enabled"}`. Repeat with a RO token and confirm
     `{"status":"readOnly"}`.
  2. `PUT /v1/turbo/v8/artifacts/<hash>?teamId=<org_id>` with
     `x-artifact-tag` and `x-artifact-duration` headers; confirm `200` and a
     row in `codewire-cache-db` `cache_objects` pointing to an immutable
     `orgs/<org_id>/blobs/<ulid>` key.
  3. `HEAD` and `GET` the same hash; confirm `200`, matching bytes, and
     preserved `x-artifact-tag` / `x-artifact-duration`.
  4. Re-request with a mismatched `?teamId=<other_org>` and confirm `403`.
  5. Overwrite the hash and confirm the old blob key is enqueued in
     `cache_blob_deletions` and removed by the sweeper.
  6. `POST /v1/turbo/v8/artifacts/events` with a sample event payload and
     confirm `200`.
- **Proof:** HTTP status codes, preserved headers, `cache_objects` /
  `cache_blob_deletions` state on Dev, and a real `turbo` run hitting remote
  cache.
- **Gotchas:** requires `CACHE_INDEX_DATABASE_URL` connected to
  `codewire-cache-db` on Dev.
- **Observed:** not yet observed.

## 7. `cache-gha-v2`: GitHub Actions Cache API v2 (GHA v4 / BuildKit)

- **Entry points:** `ACTIONS_RESULTS_URL=<cache-origin>/v1/gha/` with
  `ACTIONS_CACHE_SERVICE_V2=true` calling Twirp
  `CreateCacheEntry`, `FinalizeCacheEntryUpload`, and
  `GetCacheEntryDownloadURL`, plus signed `/v1/gha/blobs/upload/{session_id}`
  (`comp=block`, `comp=blocklist`) and `/v1/gha/blobs/download`.
- **States to exercise:** multi-block chunked upload backed by S3/R2 multipart,
  finalize committing the `cache_objects` row, exact key hit, prefix
  `restore_keys` fallback hit across `read_scopes`, RO token refusal on
  `CreateCacheEntry`, and expired/tampered signed blob URL refusal.
- **Driving it:**
  1. Call `CreateCacheEntry` with a RW token; confirm `ok: true` and a
     server-signed upload URL.
  2. Upload two blocks with `?comp=block&blockid=...` and commit with
     `?comp=blocklist` XML; confirm `201`.
  3. Call `FinalizeCacheEntryUpload`; confirm `ok: true` and `entry_id`.
  4. Call `GetCacheEntryDownloadURL` with exact key and again with a prefix
     in `restore_keys` from a secondary scope; confirm `matched_key` and a
     working signed download URL returning the reassembled bytes.
  5. Verify a RO token receives `permission_denied` on `CreateCacheEntry`, and
     a tampered signed URL signature returns `403`.
- **Proof:** reassembled payload digest match, `restore_keys` prefix hit, and
  GitHub Actions cache v4 or BuildKit `type=gha` run on Dev.
- **Gotchas:** clean up test cache scopes with `cw cache purge` after the walk.
- **Observed:** not yet observed.

## 8. `cache-cli-helpers`: `cw cache status` and `cw cache env`

- **Entry points:** `cw cache status [-o json]` and
  `cw cache env [--shell sh|fish|powershell] [--protocol all|sccache|turbo|gha] [--read-only | --cache-scope <scope>]`.
- **States to exercise:** disabled org guidance, enabled org with sampled
  `stored_bytes` and active scopes, JSON output, workstation default RO `main`
  + RW `user/<user_id>` exports, `--read-only` omission of write scope, and
  opt-in `--cache-scope shared/<slug>` with refusal of protected scopes.
- **Driving it:**
  1. Run `cw cache status` and `cw cache status -o json` against Dev on an
     enabled org with cached objects; confirm quota, sampled stored bytes,
     OIDC rule count, and active scopes render accurately.
  2. Run `cw cache env` on a workstation signed in via `cw login`; confirm
     `CODEWIRE_CACHE_READ_SCOPES='user/<id>,main'`,
     `CODEWIRE_CACHE_WRITE_SCOPE='user/<id>'`, `SCCACHE_WEBDAV_ENDPOINT`,
     `TURBO_API`, `TURBO_TEAM`, `ACTIONS_RESULTS_URL`, and
     `ACTIONS_CACHE_SERVICE_V2`.
  3. Run `cw cache env --read-only --protocol turbo --shell fish` and confirm
     only `main` read scope and `TURBO_*` variables are emitted in fish syntax.
  4. Attempt `cw cache env --cache-scope main` and confirm the CLI refuses
     with an actionable error.
- **Proof:** CLI stdout/JSON output and exit codes on a built `cw` against Dev.
- **Gotchas:** `Stored` reports `not available` until `codewire-billing` has
  recorded its first usage sample from `codewire-cache-db`.
- **Observed:** not yet observed.
