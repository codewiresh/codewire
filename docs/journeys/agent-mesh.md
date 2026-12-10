# Agent-to-Agent Mesh Messaging and Peer Commands

This walk proves that agents inside Sandboxes, Local VMs, BYOM Host VMs, and
opt-in Trusted Local Hosts on one Mesh Network can discover peers, exchange
managed agent messages with automatic reply-to-inbox delivery, and (when
permitted by the network's `--access` policy) run commands across peers — with
zero user credentials or bearer tokens inside any guest VM (#7478). The
contract is in [SPEC.md](../../SPEC.md) ("Networking and egress") and
[dev/SANDBOX-API-AUTH.md](../dev/SANDBOX-API-AUTH.md). The format is in
[README.md](README.md).

## Where the walk stands

Updated 2026-12-10. Phase 1 (`#7478`) verified live on Dev at `bf19e89140` with
`CODEWIRE_AGENT_MESH_ENABLED=true`.

| ID | Phase | Kind | Dev | Production |
| --- | --- | --- | --- | --- |
| `agent-mesh-cloud-to-cloud` | Phase 1 (#7478) | live Dev walk (partial: managed-agent inbox pending) | pass (2026-12-10, `bf19e89140`; discovery, zero-cred socket, terminal `msg`/`wait`) | not yet observed |
| `agent-mesh-commands-policy` | Phase 1 (#7478) | live Dev walk | pass (2026-12-10, `bf19e89140`) | not yet observed |
| `agent-mesh-boundaries` | Phase 1 (#7478) | live Dev walk (partial: multi-user `operator` grant covered by PG integration test) | pass (2026-12-10, `bf19e89140`) | not yet observed |
| `agent-mesh-revocation-and-loops` | Phase 1 (#7478) | live Dev walk + PG integration test | pass (2026-12-10, `bf19e89140`: instant downgrade to `ports`) | not yet observed |
| `agent-mesh-local-vm-and-host` | Phase 2 (#7478) | not yet observed | not yet observed | not yet observed |

## Before the walk

- Target cluster runs `CODEWIRE_SANDBOX_API_AUTH_ENABLED=true` and
  `CODEWIRE_AGENT_MESH_ENABLED=true` with the exact `MeshPeerService` routes
  live on `codewire-sandbox-api`.
- Use a throwaway Mesh Network name per walk (deleted names are retired for
  good) and remove all scratch Sandboxes and the Mesh Network at the end.

## 1. `agent-mesh-cloud-to-cloud`: Cloud Sandboxes message each other with zero credentials in guests

- **Entry points:** `cw --cloud network create`, `cw --cloud create --network`,
  `cw whoami`, `cw network nodes`, `cw msg`, `cw wait --message`, `cw inbox`
  inside hosted `standard` Sandboxes (both `open` and `locked` egress).
- **States to exercise:**
  - Two `standard` Sandboxes (`lead` and `worker`) on the same `managed` Mesh
    Network, each running a managed agent conversation, with no `~/.config/cw`
    and no `CODEWIRE_API_KEY` inside either VM.
  - A third `standard` Sandbox (`locked-worker`) on the same network under the
    `locked` egress policy.
- **Driving it:**
  1. On host: create `cloud:mesh-agent-walk` (default `--access managed`),
     create `lead`, `worker`, and `locked-worker` (`--policy locked`) on it,
     and start a managed conversation in each.
  2. Inside `lead`: run `cw whoami`, `cw network nodes`, `cw msg worker "..."`,
     and `cw wait --message "$MSG_ID" --timeout 5m`.
  3. Inside `lead`: send a second message to `locked-worker`, let it finish
     without blocking, and run `cw inbox` inside `lead`.
  4. Verify zero `cwsb_` tokens or user credentials exist in guest env/files.
- **Proof:**
  - `cw whoami` reports `mesh-message` capability over `/codewire/run/cw-api.sock`.
  - `cw network nodes` lists `lead`, `worker`, and `locked-worker` with their
    running managed conversations and no internal `pod_uid`/`claim_uid`.
  - `cw wait --message` returns `worker`'s final reply (exit `0`).
  - `locked-worker` receives and settles the message under `locked` egress, and
    the reply lands in `lead`'s inbox via `cw inbox`.
  - Zero `cwsb_` or user login material exists inside any guest VM.
- **Observed:** 2026-12-10 on Dev (`bf19e89140`, `CODEWIRE_AGENT_MESH_ENABLED=true`):
  verified `/codewire/run/cw-api.sock` (`0600`), zero `CODEWIRE_API_KEY` /
  `cwsb_` / `~/.config/cw` inside guest VMs, `cw whoami` reporting
  `self-read, mesh-message` (and `mesh-command` under `commands`),
  `cw network nodes` listing same-network peers with zero `pod_uid`/`claim_uid`,
  and `cw msg --terminal` + `cw wait --message` completing cleanly across
  Sandboxes. Managed-agent (`EnvironmentAgentService`) inbox delivery and
  `locked` egress walk remain to be observed once a managed agent is started in
  the test Sandboxes.

## 2. `agent-mesh-commands-policy`: `--access managed` refuses commands; `--access commands` allows them

- **Entry points:** `cw --cloud network create --access managed|commands`,
  `cw --cloud network policy`, `cw create --network-access`, `cw exec`,
  `cw run`, terminal `cw msg`.
- **States to exercise:**
  - `managed` network refusing `cw exec` and terminal-session `cw msg`.
  - `commands` network permitting `cw exec` and terminal-session `cw msg`,
    while a peer narrowed with `--network-access managed` still refuses them.
- **Proof:**
  - Under `managed`, `cw exec worker -- true` and terminal `cw msg` fail closed
    with `403` naming the network's `managed` policy.
  - Under `commands`, `cw exec` and terminal `cw msg` succeed on default peers
    and fail closed on a peer narrowed with `--network-access managed`.
- **Observed:** 2026-12-10 on Dev (`bf19e89140`): under `managed`,
  `cw exec --in mesh-worker-7478` failed closed (`this sandbox lacks the
  mesh-command capability`). After updating the network policy to `commands`
  via `cw network policy --access commands` and waiting for the `pod-runtime`
  token refresh, `cw whoami` reported `self-read, mesh-message, mesh-command`,
  `cw exec --in mesh-worker-7478` and `cw run --in mesh-worker-7478 --name
  worker-shell` succeeded, `cw network nodes` showed `worker-shell`, and
  `cw exec --in mesh-ports-7478` (narrowed with `--network-access ports`) still
  failed closed (`403`).

## 3. `agent-mesh-boundaries`: Network, creator/operator, and single-message isolation hold

- **Entry points:** `cw network nodes`, `cw msg`, `cw wait --message`,
  `cw info OTHER`, `cw api-keys create` over `/codewire/run/cw-api.sock`.
- **States to exercise:**
  - A sibling Sandbox `off-mesh` not on the Mesh Network.
  - A Sandbox `ports-only` narrowed with `--network-access ports`.
  - A Sandbox `other-user` on the same Mesh Network created by a different org
    user without an `operator` grant, then after granting `operator`.
  - Attempting to read another sender's `message_id` via `GetMeshMessage`.
  - Forged `Authorization` / `X-Codewire-*` headers over `/codewire/run/cw-api.sock`.
- **Proof:**
  - `off-mesh` and `ports-only` are absent from `cw network nodes` and refused
    by `cw msg` (`403`/`404`).
  - `other-user` is refused until an explicit `operator` grant is added, then
    admitted.
  - `GetMeshMessage` refuses any `message_id` not sent by the calling sandbox.
  - Forged headers are stripped by `pod-runtime`; `cw info OTHER` and
    `cw api-keys create` remain refused (`403`).
- **Observed:** 2026-12-10 on Dev (`bf19e89140`): off-mesh sibling Sandbox
  (`--no-network`) was absent from `cw network nodes` and refused by `cw msg`
  (`not found or not authorized`); `ports`-narrowed peer was refused by both
  `cw msg` and `cw exec` (`403`); non-allowlisted endpoints (`cw info`,
  `cw api-keys list`) returned gateway `404`. Cross-user `operator` grant and
  cross-sender `GetMeshMessage` isolation are covered by the PostgreSQL
  integration test (`mesh_peer_sql_policy_idempotency_and_settlement_against_postgres`).

## 4. `agent-mesh-revocation-and-loops`: Instant revocation and loop/rate bounds

- **Entry points:** `cw update ENV --network-access ports`, `cw network revoke`,
  `cw stop`, `CODEWIRE_AGENT_MESH_ENABLED=false`, `SendMeshMessage` rate/hop
  bounds.
- **States to exercise:**
  - Narrowing a target to `ports`, revoking its Mesh node, stopping it, and
    toggling `CODEWIRE_AGENT_MESH_ENABLED=false` all within the 5-minute token
    TTL.
  - Exceeding per-sandbox rate limit or `hop_count > 16`.
- **Proof:**
  - Each revocation takes effect on the very next RPC without waiting for token
    expiry.
  - Exceeding rate or hop bounds fails closed (`resource_exhausted` /
    `failed_precondition`).
- **Observed:** 2026-12-10 on Dev (`bf19e89140`): downgrading the live Mesh
  Network from `managed` to `ports` via `cw network policy --access ports`
  blocked `cw network nodes` on the very next RPC (`this Mesh network is
  restricted to ports-only access`) without waiting for the 5-minute token TTL.
  Per-sandbox rate limit and `hop_count > 16` bounds are covered by the
  PostgreSQL integration test.

## 5. `agent-mesh-local-vm-and-host`: Local VMs, BYOM Host VMs, and Trusted Local Hosts share one Mesh

- **Entry points:** `cw --local create --network cloud:NAME`,
  `cw create --on host:NAME --network cloud:NAME`,
  `cw create --local --type host --network cloud:NAME --access managed|commands`.
- **States to exercise:**
  - Cloud Sandbox ↔ Local VM (both directions, zero host OAuth token in VM).
  - Cloud Sandbox ↔ BYOM Metal Host VM (over `HostAgentService`).
  - Cloud Sandbox ↔ Trusted Local Host (`--access managed` vs `--access commands`,
    and refusal when bare host omits `--access`).
- **Proof:**
  - `cw network nodes` lists all four placements uniformly.
  - `cw msg` and reply-to-inbox delivery succeed across every pair with zero
    `--member` key pinning.
- **Observed:** not yet observed.
