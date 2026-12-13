# Sandbox identity: groups, audiences and minting

A hosted Sandbox can ask for a short-lived token that proves which
organization's Sandbox it is and which identity groups it is in, for one
verifier the organization registered: a Kubernetes cluster, an OpenBao or
Vault server, or a cloud's workload-identity federation. This page is the
contract for groups, audiences and minting (#4663, #4664). It was written
before the code. The issuer that publishes each organization's keys is in
[CONFIGURATION.md](../CONFIGURATION.md#sandbox-identity), and the journey is
[`docs/journeys/sandbox-identity.md`](../journeys/sandbox-identity.md).
Local VMs (`cw --local`) also mint tokens from the active organization's issuer
when the host user is signed in via `cw login` (#6755); host-placed Sandboxes
come separately (#4669).

**Status:** groups, audiences, kill switches, minting, the socket and
`cw identity token` are on main and run on Dev; no release has them yet. The
token files (below) are not built yet. Each part's journey step reads "not yet
observed" until it has run on Dev.

## The token

A compact JWS, ES256, signed by the environment's OpenBao transit key:

- **Header:** `alg: ES256`, `kid: sandbox-identity-<version>`, `typ: JWT`, and
  nothing else: never `jku`, `x5u`, `jwk` or `x5c`.
- **`iss`:** `{issuer base}/orgs/<org id>`, the Sandbox's own organization.
- **`sub`:** `spiffe://<trust domain>/org/<org id>/sandbox/<environment id>`.
  The trust domain is `sandboxes.<deployment domain>`.
- **`aud`:** one string, the registered audience in its canonical form.
- **`iat`, `nbf`, `exp`:** `exp` is at most the registration's lifetime, and
  never more than 10 minutes, after `iat`.
- **`jti`:** 128 random bits, base64url.
- **Groups:** `<org id>:all`, then `<org id>:<group>` for each of the
  Sandbox's active (permanent or unexpired time-bounded) groups the registration
  may see, sorted. When a token carries any time-bounded group grant, `exp` is
  clamped so it never exceeds the soonest `expires_at` among the grants included
  in the token.
- **`codewire.sh`:** `org_id`, `sandbox_id`, and `placement` (`"cloud"` for
  hosted Sandboxes, `"local"` for local VMs). Local VM tokens also carry
  `owner_user_id` (the authenticated host owner's stable user ID) and format
  `sandbox_id` as `local:<vm_uuid>` with `exp - iat` capped at 300 seconds
  and `groups` containing `<org id>:all` only. `created_by` and
  `environment_name` are included only when the registration opts in to them.
  `created_by` is the creator's stable user ID, never an email address or a
  name.

No `nonce`, `auth_time`, `acr`, `amr`, `azp`, email or name. These are
workload identity tokens, not RFC 9068 access tokens.

## Groups

- **Who sets them:** an organization admin (`can_admin`) only. Nothing in a
  create request, `codewire.yaml` or the Sandbox sets them.
- **Names:** lowercase `[a-z0-9-]`, 1 to 63 characters, at most 32 on a
  Sandbox. Stored bare; the org ID is prefixed only in a token. `all` is
  reserved.
- **What a group means.** Everyone who can run code in the Sandbox can use its
  groups: its creator, members granted `operator` or `owner`, and every
  process inside it. Setting a group delegates the admin's trust to all of
  them, and `cw identity groups set` says so.
- **Gates:**
  - Presets can't carry groups yet; a preset with groups is refused.
  - A fork, duplicate or restore keeps the source's groups only when the actor
    is an admin of the organization. Otherwise it starts with none.
  - Moving a Sandbox to another organization clears its groups.
  - Hosted Sandboxes have no duplicate, restore or move between organizations
    today; a fork is a create from a snapshot. Each of those, when it is built,
    keeps groups only under the rule above, and is not built yet.
  - Granting `operator` or `owner` on a Sandbox that has groups needs an admin.
- **Time-bounded (JIT) grants:** an organization admin (`can_admin`) may grant
  a single group to a Sandbox with an optional TTL (`--ttl`, whole seconds from
  1 minute to 24 hours; omitting `--ttl` creates a permanent grant). Active
  time-bounded grants count toward the 32-group limit and toward the admin gate
  on `operator`/`owner` access grants and organization visibility. Forks do not
  inherit time-bounded grants.
- **Effect and expiry:** a change bumps the Sandbox's groups version and applies
  to the next mint. On every mint, `IssueIdentityToken` excludes any grant with
  `expires_at <= now` and clamps `exp` so a minted token never outlives an
  included time-bounded grant. Revoking a grant early (or clearing groups) bumps
  the version immediately; tokens already issued expire within their lifetime,
  at most 10 minutes.
- **CLI:** `cw identity groups NAME` lists a Sandbox's active groups and any
  expiry times. `cw identity groups set NAME GROUP...` replaces them, and
  `--clear` removes every permanent and time-bounded group.
  `cw identity grant NAME --group GROUP [--ttl DURATION]` grants one group
  (time-bounded when `--ttl` is set, permanent otherwise).
  `cw identity revoke NAME --group GROUP` revokes one group early.
  `cw identity audit [--env NAME]` lists the organization's sandbox identity
  audit records (org owners and admins only).

## Audiences

An audience is a verifier the organization registered. A Sandbox can only get
a token for a registered audience.

- **Form:** an absolute `https` URI with no userinfo, query or fragment.
- **Canonical form:**
  - the scheme and host are lowercased, with the host as IDNA A-labels;
  - a default `:443` is dropped;
  - the path is kept exactly as written, trailing slash included.
  Registration stores it. A mint's `resource` is canonicalised the same way
  and must match exactly.
- **Refused at registration:**
  - any host equal to or under a domain the deployment serves: the hosts of
    `FRONTEND_URL` and `CODEWIRE_IDENTITY_ISSUER_BASE`, and
    `PREVIEW_BASE_DOMAIN`;
  - `kubernetes`, `kubernetes.default` and anything under
    `kubernetes.default.svc`;
  - IP literals, `localhost`, and link-local or private-address hosts.
- **Each registration carries:**
  - the groups the audience may see: all of them, or a named list;
  - a lifetime, 1 to 10 minutes, 10 by default;
  - the opt-in claims `created_by` and `environment_name`;
  - optionally a file name, for "project to file" (below).
- **Files:** at most 8 of an organization's audiences carry a file name. A
  ninth is refused at registration with `identity_file_limit`, so the files'
  renewals stay well inside a Sandbox's minting limit.
- **Uniqueness:** an audience is registered at most once per organization.
  Two organizations may register the same one, because each token's `iss`
  names its own organization.
- **CLI, for org admins:**
  - `cw identity audience add URI [--groups G,...] [--lifetime 10m]
    [--claim created_by|environment_name] [--file NAME]`
  - `cw identity audience list`
  - `cw identity audience remove URI`

## Kill switches

- **One Sandbox, or a whole organization:** an org admin, or a platform
  operator, stops minting with `cw identity stop NAME` or `cw identity stop
  --org`, and resumes it with `cw identity resume`. Orchestration checks it
  before its cache, so a stopped Sandbox gets no new or cached token from the
  RPC. Inside the Sandbox, the daemon's socket cache and its `--file` files
  keep serving a token issued before the stop until half its lifetime; at that
  renewal the stop is refused, and the file is deleted.
- **Global circuit breaker:** `CODEWIRE_IDENTITY_MINTING=off` in
  orchestration's environment stops every mint with `unavailable`. It also
  trips by itself for 60 seconds after 20 consecutive signing failures.
- Tokens already issued stay valid until they expire, at most 10 minutes.
  This is not revocation.

## Minting

`WorkspaceBindingService.IssueIdentityToken(resource)`, on the binding
listener (8087), authenticated exactly as every binding call is: a TokenReview
of the Pod-bound token, and the caller's address matching the bound Pod's. Any
process in the Sandbox can read that token and call it, so every rule below is
enforced here, never in the daemon.

- **Response:** the token and its `expires_at`. Never logged.
- **Refusals:**
  - `invalid_argument`, `invalid_target`: the resource isn't an `https` URI,
    or isn't registered for the organization. One answer covers both, so a
    Sandbox can't probe which audiences another organization registered;
  - `failed_precondition`, `not_running`: the Sandbox isn't running;
  - `permission_denied`, `identity_stopped`: the organization is suspended or
    being deleted (its deletion state is anything but active, a failed
    deletion included), or the Sandbox's access is suspended: its creator's
    account is suspended. Like the kill switches, this is checked before the
    cache;
  - `permission_denied`, `identity_stopped`: a kill switch is on for the
    Sandbox or its organization;
  - `resource_exhausted`, `resource_exhausted`: a limit below;
  - `unavailable`, `identity_unavailable`: the circuit breaker is open,
    identity is off, or OpenBao can't sign;
  - `unavailable`, `key_not_yet_published`: no key version has been published
    for 24 hours yet. A new key signs nothing for a day, and minting never falls
    back to a younger version.
- **Limits**, separate from the binding's, so minting can't starve binding
  renewals:
  - per Sandbox: 30 a minute, burst 10, keyed by the caller's address, which
    authentication requires to be the bound Pod's;
  - per replica: 500 a second, burst 500;
  - a TokenReview semaphore of 16 of its own;
  - per organization: 3,000 a minute, burst 1,000.

  The per-Sandbox and per-replica limits, and the semaphore, refuse excess
  requests before any TokenReview. The organization is known only once the
  caller is authenticated, so its limit applies after the review and before
  the cache.
- **Cache:** keyed by Sandbox, canonical audience, the Sandbox's groups
  version and the registration's version. A cached token is returned until half
  its lifetime, so a repeat costs a TokenReview but no signature. A change to
  groups or to the registration misses the cache.
- **Signing:** the request to OpenBao names `key_version` from the newest
  version created at least 24 hours ago, and `marshaling_algorithm=jws`.
  OpenBao's own policy refuses a sign without `key_version`.
- **Mint log:** every mint, but not a cache hit, appends a row to
  `identity_mints`: environment, organization, audience, `jti`, `kid`, groups
  version and time. Never the token. Rows are deleted 30 days after the mint,
  and with their organization.

## In the Sandbox

- **The socket:** the daemon serves `/codewire/run/identity.sock`, mode 0600,
  as a platform socket that SSH socket forwards refuse. `GET
  /token?resource=URI` answers the token as `text/plain`. A refusal is a status
  with the refusal's name as the body: 400 for `invalid_target`, 403 for
  `identity_stopped`, 429 for a limit, and 503 for `identity_unavailable`,
  `key_not_yet_published` or `not_running`. It caches one token per audience
  until half its lifetime.
- **`cw identity token --resource URI`** prints the token on stdout with no
  newline. A refusal goes to stderr with its name and exits non-zero. Outside a
  cloud Sandbox, it says so and exits 2.
- **Files:** for each audience registered with `--file NAME`, the daemon keeps
  `/codewire/run/identity/NAME.jwt` current: the token with no newline, 0600,
  in a directory at 0700.
  - **Which audiences:** every access grant the binding gives the daemon (at
    bind, and at each refresh, about every 5 minutes) lists the Sandbox's own
    organization's file audiences, as canonical audience and file name. A
    grant without the list keeps the files the daemon has; an empty list
    deletes them all. A removed or renamed audience's file is deleted at the
    next grant. The daemon serves at most 8, and checks each name again
    against `[a-z0-9-]{1,63}`.
  - **Renewal:** the daemon mints through the same `IssueIdentityToken` call
    and cache as the socket, at the first grant and then at half the token's
    lifetime, at most 16 mints a minute for all its files. It writes a
    temporary file in the directory and renames it into place, so a reader
    sees the old token or the new one, never part of one. At start it removes
    any file left from an earlier daemon in the same Pod, then mints.
  - **Refusals:** on `identity_unavailable`, a deadline or
    `resource_exhausted`, the file is kept while its token is valid, deleted
    10 seconds before `exp`, and retried with backoff. Every other refusal,
    including any added later, deletes the file at once; minting is retried
    within a minute, so a resumed Sandbox gets its file back. Deleting a file
    stops new reads of it. A token a process has already read stays usable
    until its `exp`.
  - **Memory only:** `/codewire/run` is an `emptyDir` with `medium: Memory`
    and a `sizeLimit` of a few MiB on every runtime profile, and admission
    pins it: the repository's workspace policy check, the warm-pool template
    policy, and the deployment's hosted template rule each refuse it as `{}`,
    without a `sizeLimit`, as a host path or a volume claim, or missing. The
    daemon opens `/codewire/run/identity` through a directory handle and
    writes nothing unless the file system is tmpfs. A Sandbox rendered before
    this keeps its disk-backed `/codewire/run` and gets no files until it is
    made again.
  - **Order:** the warm-pool template policy's pin is live on an environment
    (its Flux Kustomization Ready, and a server dry run of a template with
    `codewire-run` as `{}` refused) before any daemon there writes a token
    file.
  - **Excluded** from snapshots, VM checkpoints, environment projections, the
    files API, `cw cp`, scp and sftp, and previews, and a test holds each
    exclusion. The files API refuses the platform directory by resolved path,
    so a link from `/workspace` into `/codewire/run` is refused too. A copy
    the workload makes itself, such as rsync over `cw shell --stdio`, is the
    workload reading its own files, as the next point says.
- **The shared uid isn't a boundary.** The workload runs as the daemon's user,
  so every process can read the files and call the socket. The limits and the
  groups rules above are what hold.
- **Logs** name the audience, never the token.

## Local VMs

When a local VM (`cw --local`) runs on Linux or macOS (#6755):

- **In the guest:** the guest daemon binds `/codewire/run/identity.sock` (mode
  `0600`, owned by the workload user) on a dedicated memory-backed `tmpfs`
  bind-mounted read-only at `/codewire/run` inside the workspace container, and
  keeps registered `--file NAME` tokens current at
  `/codewire/run/identity/NAME.jwt` (directory `0700`, files `0600`, owned by
  the workload user, on `tmpfs`).
- **Host supervisor proxy:** the host supervisor opens an authenticated
  `DaemonService.IdentityBridge` stream to each running local VM's guest daemon
  and forwards mint requests to `SandboxIdentityService.MintLocalIdentityToken`
  using the host's saved `cw login` OAuth token and active organization. The
  supervisor supplies the running VM's authoritative UUID and display name; the
  guest cannot forge `vm_id`, `org_id`, or `owner_user_id`, and no signing key
  ever resides on the host.
- **Claims and limits:** local VM tokens carry `placement: "local"`,
  `sandbox_id: "local:<vm_uuid>"`, `owner_user_id`, `org_id`, `aud` (canonical
  registered audience), `groups: ["<org id>:all"]`, and TTL capped at 300
  seconds. The platform enforces `CODEWIRE_IDENTITY_ENABLED=true`, OAuth-only
  authentication (API keys refused), active organization membership, org-level
  kill switches (`cw identity stop --org`), per-VM and per-org rate limits, and
  records every signature in `identity_mints`.
- **Offline refusal:** when the host is not signed in via `cw login` (or has no
  active organization selected), `/codewire/run/identity.sock` answers `401`
  `local_login_required`, projected token files are cleared, and `cw identity
  token` exits `2` with:
  `✗ Mint sandbox identity token: local OIDC identity requires an active organization login; run 'cw login' on the host.`

## Audit

Each of these writes an `audit_logs` row in the same transaction as the
change, with the organization's ID in its metadata:

- `identity.groups.changed`: the actor, the Sandbox, the groups before and
  after, and — for per-group grants and early revocations — the operation,
  `group`, `granted_by`, and `expires_at` (with `ttl_seconds` when granted with
  a TTL);
- `identity.audience.registered` and `identity.audience.removed`;
- `identity.stopped` and `identity.resumed`;
- `environment.access.granted` on a Sandbox that has groups.

Mints are in `identity_mints`, not `audit_logs`. Organization owners and admins
can inspect their organization's identity audit records via
`SandboxIdentityService.ListIdentityAuditLogs`, `cw identity audit`, and the
dashboard's `/{slug}/identity-audit/` view.
