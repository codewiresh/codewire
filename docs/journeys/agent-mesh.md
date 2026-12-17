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

Updated 2026-12-17. Phase 1 (`#7478`) verified live on Dev at `bf19e89140` and
`0b76365c49` (including `--policy locked` Cloud Sandbox Mesh discovery,
managed messaging, and peer commands) with `CODEWIRE_AGENT_MESH_ENABLED=true`.
Phase 2 (`#7478`, Local VM + Trusted Local Host + BYOM Metal Host VM + offline
`cw mesh up`) is observed end-to-end on Linux local (`cw mesh up` + Cloud
Hypervisor `v55.0` KVM Local VM + Trusted Local Hosts) and across all four
placements on 2-replica live Dev (`0b76365c49` for `Cloud Sandbox (open &
locked) ↔ KVM Local VM ↔ Trusted Local Host`, and `21b4c97582` after `#8065`
for `Cloud Sandbox ↔ BYOM Metal Host VM --on host:NAME`).

| ID | Phase | Kind | Dev | Production |
| --- | --- | --- | --- | --- |
| `agent-mesh-cloud-to-cloud` | Phase 1 (#7478) | live Dev walk (partial: provider-backed hosted `EnvironmentAgentService` turn not invoked) | pass (2026-12-10 `bf19e89140` & 2026-12-13 `0b76365c49`; `open` and `--policy locked` discovery, zero-cred socket, `cw exec`, terminal `msg`/`wait`) | not yet observed |
| `agent-mesh-commands-policy` | Phase 1 (#7478) | live Dev walk | pass (2026-12-10, `bf19e89140`) | not yet observed |
| `agent-mesh-boundaries` | Phase 1 (#7478) | live Dev walk (partial: multi-user `operator` grant covered by PG integration test) | pass (2026-12-10, `bf19e89140`) | not yet observed |
| `agent-mesh-revocation-and-loops` | Phase 1 (#7478) | live Dev walk + PG integration test | pass (2026-12-10, `bf19e89140`: instant downgrade to `ports`) | not yet observed |
| `agent-mesh-local-vm-and-host` | Phase 2 (#7478) | Linux local (`cw mesh up` + KVM Local VM + Trusted Local Host): pass (2026-12-13, built from `29429a34bd` + fixes) | pass for all four placements: `cloud` ↔ `local-vm` ↔ `host` (2026-12-13, `0b76365c49`) and `cloud` ↔ `host-vm` BYOM `--on host:NAME` (2026-12-17, `21b4c97582`, `#8065`) on 2-replica Dev | not yet observed |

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
- **Observed:** 2026-12-10 on Dev (`bf19e89140`) and 2026-12-13 on Dev
  (`0b76365c49`, `CODEWIRE_AGENT_MESH_ENABLED=true`): verified
  `/codewire/run/cw-api.sock` (`0600`), zero `CODEWIRE_API_KEY` / `cwsb_` /
  `~/.config/cw` inside both `open` and `--policy locked` guest VMs,
  `cw whoami` reporting `self-read, mesh-message` (and `mesh-command` under
  `commands`), `cw network nodes` listing same-network peers uniformly across
  `open` and `locked` Sandboxes with zero `pod_uid`/`claim_uid`, managed
  `cw msg` + `cw wait --message` from both `open` and `--policy locked` Cloud
  Sandboxes settling cleanly under `locked` egress, and bidirectional `cw exec`
  + `cw msg --terminal` completing across `open` and `locked` Sandboxes.
  Provider-backed hosted `EnvironmentAgentService` (`codex`/`claude`/`agy`/`pi`)
  inbox delivery remains unexercised on Dev to avoid synthetic walks invoking
  live external model credentials.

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

- **Entry points:** `cw mesh up`, `cw --local network create`,
  `cw --local network policy`, `cw --local create --network <NAME|cloud:NAME>`,
  `cw create --on host:NAME --network cloud:NAME`,
  `cw create --local --type host --network <NAME|cloud:NAME> --access ports|managed|commands`.
- **States to exercise:**
  - Offline standalone Local Mesh (`cw mesh up`): KVM Local VM ↔ Trusted Local
    Host across `ports`, `managed`, and `commands` policies with zero Cloud
    sign-in.
  - Cloud Sandbox ↔ Local VM (both directions, zero host OAuth token in VM).
  - Cloud Sandbox ↔ BYOM Metal Host VM (over `HostAgentService`).
  - Cloud Sandbox ↔ Trusted Local Host (`--access managed` vs `--access commands`,
    and refusal when bare host omits `--access`).
- **Proof:**
  - `cw network nodes` lists attached placements uniformly without internal IDs.
  - `cw msg` and reply-to-inbox delivery succeed across authorized pairs with
    zero `--member` key pinning and zero credentials inside guests.
- **Observed:**
  - **2026-12-13 on Linux local (`cw mesh up` + Cloud Hypervisor `v55.0` KVM
    Local VM `6.18.48-codewire6`, runtime `fda66f96696c` built from
    `29429a34bd`):** At base `29429a34bd`, the walk surfaced three local defects
    (`cw exec --local --in <host>` did not start `_host-daemon` or export
    `CODEWIRE_SANDBOX_API_SOCKET`; inbound `ExecMeshPeerCommand` on `--type host`
    failed with `daemon does not support required capabilities: exec.v1`; and
    Local VM `SandboxApiProxies::arm` bound `vsock.sock_7785` under the
    supervisor root instead of the `engine` hybrid-vsock directory, closing
    `/codewire/run/cw-api.sock` before completion). With those three fixes
    compiled into `cw`, all 10 offline steps passed: `cw mesh up` without any
    Cloud login; `cw --local network create --access managed`; refusal when
    `--type host` omits `--access`; `0600` `cw-api.sock` in both the KVM guest
    (`Server: local://supervisor`, zero leaked credentials in guest env/files)
    and Trusted Local Host (`Server: local://host-daemon`); uniform
    `cw network nodes` across `local-vm` and `host`; `ports`-peer `cw msg`
    refusal (`403`) and `managed`-network `cw exec` refusal; KVM Local VM →
    Trusted Local Host managed `noel` (`--model faux/echo`) `cw msg` +
    `cw wait --message` + automatic reply-to-inbox delivery (`cw inbox`); live
    15s heartbeat upgrade to `self-read, mesh-message, mesh-command` after
    `cw --local network policy --access commands`; per-host `--access managed`
    ceiling still refusing `cw exec` on a `commands` network; bidirectional
    `cw exec` (`local-vm` ↔ `host`) plus cross-peer `cw run --detach` and
    `cw msg --terminal`; and exact-name teardown leaving `[]`.
  - **2026-12-13 on Dev (`29429a34bd` initial walk, then `0b76365c49` re-observed
    on 2-replica `codewire-orchestration`):** At `29429a34bd`, 2-replica Dev
    `codewire-orchestration` surfaced `504 upstream request timeout` on
    `Cloud → Local` task dispatch and `forbidden` on multi-connection
    `Host → Cloud` calls when hitting the standby Pod. After promoting
    `0b76365c49` (standby-to-leader `MeshPeerService` forwarding via
    `orchestration_leader` and standby `:8087` `reply_delivered_at`
    preservation), re-observed the full 3-placement walk live on 2-replica Dev:
    `cw --cloud network create` and `cw --cloud network policy`; refusal when
    `--type host` joins `cloud:<name>` without `--access`; hosted `standard`
    Cloud Sandboxes (both `open` and `--policy locked`), local Cloud Hypervisor
    KVM VM (`6.18.48-codewire6`), and Trusted Local Hosts (`--access managed`,
    `--access ports`, `--access commands`) attaching to one hosted Cloud Mesh
    network; zero credentials in `open` Cloud Sandbox, `locked` Cloud Sandbox,
    and Local VM guests; `cw whoami` inside Trusted Local Host preferring local
    `cw-api.sock` (`local://host-daemon`) even when `CW_CONFIG_DIR` holds an
    active Cloud OAuth sign-in; uniform `cw network nodes` across all three
    placements (`cloud`, `local-vm`, `host`); `open` Cloud Sandbox → Trusted
    Local Host, `--policy locked` Cloud Sandbox → Trusted Local Host, and KVM
    Local VM → Trusted Local Host managed `noel` (`--model faux/echo`) `cw msg`
    + `cw wait --message` settling in under 1s across 2-replica Dev and
    recording all three completed turns in `cw inbox --local`; per-host
    `--access managed` ceiling refusing `cw exec` from Cloud Sandbox even under
    a `commands` network (`403`); bidirectional `cw exec` across every
    authorized pair (`open` & `locked` Cloud Sandbox ↔ Trusted Local Host,
    `open` & `locked` Cloud Sandbox ↔ KVM Local VM, and KVM Local VM ↔ Trusted
    Local Host over the hosted Cloud Mesh), including 4 consecutive
    multi-connection `Trusted Local Host → Cloud Sandbox` `cw exec` calls with
    zero standby `forbidden` errors; cross-placement `cw run --detach` +
    `cw msg --terminal` in both `Cloud → KVM Local VM` and `Trusted Local Host →
    Cloud Sandbox` directions; and exact-name cleanup leaving `[]` locally and
    zero scratch Cloud Sandboxes or networks on Dev.
  - **2026-12-17 on Dev (`723e9fa6da` base, then `21b4c97582` after `#8065`,
    `promote-dev.yaml #119087`):** Walked the `Cloud Sandbox ↔ BYOM Metal Host
    VM` (`--on host:NAME --network cloud:NAME`) leg on 2-replica Dev using a
    scratch Linux x86_64 KVM host (`--key-store file`, isolated scratch state
    root). At base `723e9fa6da`, `Cloud → BYOM` `cw exec` failed when the host
    attached to a standby replica (`the environment's host is unavailable; try
    again`, `trace 4313a5a35ed854b4bef55dfc47345c4f`) because
    `MeshPeerServiceImpl` unconditionally forwarded BYOM-targeted RPCs to the
    leader. After `#8065` delivered on `21b4c97582`, re-observed the full
    10-step walk end-to-end (`cw-mesh-7478-20261217-111028z-107412`, Cloud
    Sandbox `mesh-cloud-7478-107412` / `d89ee454-f4d0-4fd5-a356-ef6e74d1d24b`,
    BYOM Host VM `mesh-byom-7478-107412` /
    `2c299d66-26c5-4752-a12f-43fa0acf6314`, throwaway network
    `mesh-byom-7478-107412`): `/codewire/run/cw-api.sock` (`0600`) and zero
    guest credentials in both VMs; `cw whoami` (`self-read, mesh-message`) and
    uniform `cw network nodes` (`host-vm` + `cloud`) from both VMs; `--access
    managed` refusing `cw exec` in both directions; live upgrade to `--access
    commands` refreshing `mesh-command` on both peers; bidirectional `cw exec`
    (`Cloud ↔ BYOM`, with retries on 2-replica Dev's in-memory `OpenHostTunnel`
    routing, `#4511`); bidirectional `cw run --detach` + `cw msg --terminal` +
    `cw wait --message` (`BYOM → Cloud`: `session-93013ae4-f870-42c3-8048-4b20b1d8e04f`,
    `aedd42a9-ecc9-4205-a0d5-f71dd6da23f9` `completed`; `Cloud → BYOM`:
    `session-8a6b1978-1037-4f1b-a91e-ca311ff7cc9d`,
    `8f69c66a-0389-4d5f-b8a0-b5c223cb290a` `completed`); instant revocation on
    `cw network policy --access ports` blocking `cw network nodes` immediately
    in both VMs; and exact-name cleanup of both environments, the throwaway Mesh
    network, and the scratch BYOM host.
