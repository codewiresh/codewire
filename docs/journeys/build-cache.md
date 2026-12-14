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
     and a PR rule (`--write-scope-template 'pr/${pr}' --read-scopes main --event-name pull_request --repository org/repo`).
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
