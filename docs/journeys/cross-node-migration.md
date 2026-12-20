# Cross-node Sandbox migration

A running `standard` (Cloud Hypervisor) hosted Sandbox can move between bare-metal
runtime nodes in the same region via Phase 1 DRBD background replica sync and
`hibernate_migrate` (#8020, #8021, #8022), keeping guest processes, durable
`cw run` sessions, preview URLs, tailnet identity, and parked HTTPS interception
CA trust (#7009) intact across a ~3–15 s pause with `placementCount: 1` at rest.
Planned node maintenance (`AdminService.PrepareNodeMaintenance`) evacuates
running `standard` Sandboxes to healthy peer runtime nodes when same-region peer
headroom exists, falling back to same-node `hibernate_maintenance` only when no
peer node has capacity. The format is in [README.md](README.md).

## Where it stands

Updated 2026-12-16.

| ID | What it proves | Dev | Production |
| --- | --- | --- | --- |
| `migrate-standard-running` | Running `standard` Sandbox migrates across nodes keeping processes, durable sessions, preview URL, tailnet identity, and parked interception CA with ~3–15 s pause and 0 leftovers | not yet observed | not yet observed |
| `migrate-refusals-and-rollback` | Non-`standard`/`confidential`, bad target node, and mid-migration failure refuse or roll back fail-closed with source replica intact | not yet observed | not yet observed |
| `migrate-node-maintenance-evacuation` | `PrepareNodeMaintenance` evacuates `standard` Sandboxes to healthy peer runtime nodes when headroom exists and `CompleteNodeMaintenance` leaves them running there | not yet observed | not yet observed |
| `migrate-node-maintenance-fallback` | `PrepareNodeMaintenance` falls back to same-node `hibernate_maintenance` when no peer node has headroom and `CompleteNodeMaintenance` auto-resumes them | not yet observed | not yet observed |
| `migrate-metal-v2-live` | Running `metal-v2` Sandbox live-migrates between two `cw-metal-worker` nodes via `AdminService.MigrateEnvironment` -> `LiveMigrateEnvironmentWorkflow` -> `MetalDriver::live_migrate_vm` over `cwmig://` AES-256-GCM tunnel with Ed25519 epoch fencing, stable VIP, and `sandbox.migrated` audit event | not yet observed | not yet observed |

## Before any of these

- Requires at least two `Ready`, schedulable bare-metal `standard` runtime nodes
  in the same `node.codewire.sh/runtime-region` (for example `runtime-worker-1`
  and `runtime-worker-2`), with the Phase 1A scoped LINSTOR replica-sync
  boundary deployed and verified (infra#3452).
- Never use a real customer Sandbox. On Dev use a disposable `standard` Sandbox;
  on Production run as the Production smoke identity
  (`scripts/runtime/prod/with-prod-smoke-auth.sh`) and remove the disposable
  Sandbox by exact name afterwards.
- Admin RPCs (`AdminService.MigrateEnvironment`, `PrepareNodeMaintenance`,
  `GetNodeMaintenanceStatus`, `CompleteNodeMaintenance`) require a global
  administrator credential (or the scoped `CODEWIRE_NODE_MAINTENANCE_SA` token
  for the three maintenance RPCs).

## `migrate-standard-running`: live cross-node move of a running `standard` Sandbox

- **Entry points:** `AdminService.MigrateEnvironment`, `cw info`, `cw run`,
  `cw attach`, `cw ports`, `cw audit` / `AdminService.ListAuditLogs`.
- **States to exercise:**
  - running `standard` Sandbox with an active background process, a durable
    `cw run` session, an active preview port, a joined tailnet address, and an
    application secret using intercepted HTTPS (#7009);
  - background DRBD sync (Sandbox continues serving with zero pause while
    replicating);
  - cutover pause (`hibernate_migrate` -> target restore -> `rebind_after_restore`);
  - post-migration state on target node with source Pod and source DRBD replica
    cleaned up.
- **Driving it:**
  1. Create a disposable `standard` Sandbox with a bound host-bound secret and
     start a background process, a durable `cw run` session, and an HTTP server
     on a published preview port:

     ```sh
     cw --cloud create --no-file --name cw-8022-walk --image workspace --ttl 1h --yes
     cw --cloud run --in cw-8022-walk --detach --name ticker -- sh -c 'i=0; while true; do echo "tick-$i $(date -u +%s)"; i=$((i+1)); sleep 1; done'
     cw --cloud run --in cw-8022-walk --detach --name web -- python3 -m http.server 8080
     cw --cloud ports expose cw-8022-walk 8080
     ```

  2. Record the source Pod name, Pod UID, source runtime node, guest boot ID,
     `ticker` PID, tailnet IP/hostname, and preview URL.
  3. Trigger migration to a healthy peer node in the same region:

     ```sh
     curl -fsS -H "Authorization: Bearer $ADMIN_TOKEN" \
       -H 'Content-Type: application/json' \
       -d '{"environment_id":"<ENV_ID>","target_node":"<TARGET_NODE>"}' \
       "$CODEWIRE_SERVER/codewire.admin.v1.AdminService/MigrateEnvironment"
     ```

  4. Wait for the migration workflow to complete, then inspect the Pod, guest
     processes, durable session output, preview URL, tailnet identity,
     intercepted HTTPS call, and `sandbox.migrated` audit event.
  5. Remove the disposable Sandbox: `cw --cloud rm cw-8022-walk --yes`.
- **Proof:**
  - The Sandbox's Pod now runs on `<TARGET_NODE>` with a new Pod UID and
    `pod.spec.nodeName` was never set at create time (admitted via VAP
    `nodeAffinity`).
  - Guest boot ID and `ticker` PID are unchanged; `cw --cloud attach` to
    `ticker` shows monotonic ticks across the ~3–15 s pause with no process
    restart.
  - The preview URL returns `200 OK`, tailnet IP/name is unchanged, and a
    post-migration HTTPS request using the bound secret succeeds through the
    parked interception CA without restarting the client process.
  - `sandbox.migrated` audit event records `outcome: "succeeded"`,
    `source_node`, `target_node`, and `pause_duration_ms`.
  - 0 Pods remain on `<SOURCE_NODE>` for `<ENV_ID>` and LINSTOR shows
    `placementCount: 1` (source replica removed, only target replica `UpToDate`).
- **Gotchas:**
  - Active external TCP connections through `cw-egress` reset once at Pod IP
    cutover (`cw-egress` redials from the target Pod); new requests succeed
    immediately after restore.
  - Never inspect or log secret values during the intercepted HTTPS check;
    verify only the upstream status code or redacted echo.
- **Observed:**
  - Dev: not yet observed.
  - Production: not yet observed.

## `migrate-refusals-and-rollback`: fail-closed refusals and target-failure rollback

- **Entry points:** `AdminService.MigrateEnvironment`, `AdminService.ListAuditLogs`.
- **States to exercise:**
  - non-`standard` (`gvisor`) and `confidential` Sandboxes refused before any
    replica sync;
  - same source/target node, cordoned/unhealthy target node, or cross-region
    target node refused;
  - target replica sync timeout or target restore failure rolls back onto the
    untouched `UpToDate` source replica and removes the target replica.
- **Driving it:**
  1. Call `AdminService.MigrateEnvironment` against a `confidential` or `gvisor`
     Sandbox, against the Sandbox's current node, and against an unschedulable
     target node.
  2. For rollback verification (on Dev or staging), trigger a migration with an
     unhealthy/unreachable target or bounded short `sync_timeout_seconds` so
     sync aborts cleanly.
- **Proof:**
  - Unsupported runtimes and invalid targets return a conflict/validation error
    without creating a DRBD replica or touching the running Pod.
  - On aborted sync or failed target restore, the source Sandbox remains
    `running` on `<SOURCE_NODE>`, the temporary target replica is deleted,
    source replica stays `UpToDate`, and `sandbox.migrated` records
    `outcome: "aborted"` or `"rolled_back"` with a stable `fallback_reason`.
- **Gotchas:**
  - The scoped LINSTOR boundary refuses deleting the last `UpToDate` replica, so
    source replica removal never runs before target restore proves healthy.
- **Observed:**
  - Dev: not yet observed.
  - Production: not yet observed.

## `migrate-node-maintenance-evacuation`: node maintenance evacuates to peer nodes

- **Entry points:** `AdminService.PrepareNodeMaintenance`,
  `AdminService.GetNodeMaintenanceStatus`,
  `AdminService.CompleteNodeMaintenance`.
- **States to exercise:**
  - draining node with one or more running `standard` Sandboxes when at least
    one healthy, schedulable peer runtime node in the same region has CPU and
    memory headroom;
  - serial per-node execution (`migrating` -> `migrated`), run transition to
    `ready` with `remaining_node_pods == 0`;
  - post-reboot `CompleteNodeMaintenance` transitioning directly to `completed`
    without restarting or moving the already-migrated Sandboxes.
- **Driving it:**
  1. Cordon `<SOURCE_NODE>` and call `PrepareNodeMaintenance` with
     `{"node_name": "<SOURCE_NODE>", "estimated_minutes": 5}`.
  2. Poll `GetNodeMaintenanceStatus` with `{"run_id": "<RUN_ID>"}` until
     `run.state == "ready"` and `run.remaining_node_pods == 0`.
  3. Uncordon `<SOURCE_NODE>` and call `CompleteNodeMaintenance` with
     `{"run_id": "<RUN_ID>"}`.
- **Proof:**
  - `PrepareNodeMaintenance` assigns `action: "migrate"` and a healthy
    same-region `target_node` to each `standard` Sandbox that fits on a peer.
  - At most one Sandbox per draining node is in `phase: "migrating"` at a time;
    each transitions to `phase: "migrated"` once its `sandbox.migrated` audit
    event records `succeeded` and its Pod is gone from `<SOURCE_NODE>`.
  - `run.state` becomes `"ready"` with `remaining_node_pods == 0`; Sandboxes
    keep running on `<TARGET_NODE>` throughout the maintenance window.
  - `CompleteNodeMaintenance` marks the run `"completed"` immediately without
    touching the migrated Sandboxes.
- **Gotchas:**
  - If a migration fails or rolls back during maintenance, the Sandbox enters
    `phase: "failed"` and `GetNodeMaintenanceStatus` reports `state: "failed"`
    rather than `"ready"` (fail-closed).
- **Observed:**
  - Dev: not yet observed.
  - Production: not yet observed.

## `migrate-node-maintenance-fallback`: no-peer fallback to same-node hibernate

- **Entry points:** `AdminService.PrepareNodeMaintenance`,
  `AdminService.GetNodeMaintenanceStatus`,
  `AdminService.CompleteNodeMaintenance`.
- **States to exercise:**
  - draining node with running `standard` Sandboxes when no peer runtime node
    in the same region is healthy/schedulable with sufficient CPU and memory
    headroom (single-node cluster, or peers full/cordoned);
  - mixed batch where peer headroom fits only a subset of Sandboxes (the
    fitting subset gets `action: "migrate"` and the remainder gets
    `action: "hibernate"`).
- **Driving it:**
  1. Ensure no peer node in the region has headroom for the Sandbox (e.g.
     single-node Dev or peer cordoned), then call `PrepareNodeMaintenance`.
  2. Poll `GetNodeMaintenanceStatus` until `state == "ready"` and
     `remaining_node_pods == 0`.
  3. Uncordon and call `CompleteNodeMaintenance`, then poll until
     `state == "completed"`.
- **Proof:**
  - Sandboxes without peer headroom receive `action: "hibernate"`,
    `target_node: ""`, pre-maintenance `starting` email queued, and hibernate
    serially (`hibernating` -> `hibernated`, `hibernate_reason = 'maintenance'`).
  - `CompleteNodeMaintenance` resumes only the `action: "hibernate"` Sandboxes
    and queues `resumed` (or `fallback`) emails while leaving any migrated or
    pre-existing user/idle-hibernated Sandboxes untouched.
- **Gotchas:**
  - Non-`standard` or `confidential` Sandboxes continue to be reported as
    `action: "unsupported"` and block `ready` until stopped explicitly.
- **Observed:**
  - Dev: not yet observed.
  - Production: not yet observed.

## `migrate-metal-v2-live`: zero-drop two-node live migration of a `metal-v2` Sandbox (#8109 M2)

- **Entry points:** `AdminService.MigrateEnvironment`,
  `LiveMigrateEnvironmentWorkflow`, `MetalDriver::live_migrate_vm`,
  `AdminService.ListAuditLogs`.
- **States to exercise:**
  - two dedicated, tainted Talos `cw-metal-worker` nodes configured in
    `CW_METAL_WORKER_ENDPOINTS` with matching `CW_METAL_EPOCH_VERIFIER_PUBKEY`
    and persistent `CW_METAL_EPOCH_AUTHORITY_SEED_FILE` on orchestration;
  - running `metal-v2` Sandbox in an org allowlisted by
    `CW_METAL_V2_ALLOWED_ORGS`;
  - fail-closed refusals when `MetalDriver` is absent, org is not opted in,
    Sandbox is suspended, or `target_node` is unknown.
- **Driving it:**
  1. Create a disposable `metal-v2` Sandbox in the opted-in Dev org and record
     its `environment_id`, source node, and stable virtual IP (`pod_ip`).
  2. Trigger live migration to the second `cw-metal-worker` node:

     ```sh
     curl -fsS -H "Authorization: Bearer $ADMIN_TOKEN" \
       -H 'Content-Type: application/json' \
       -d '{"environment_id":"<ENV_ID>","target_node":"<TARGET_METAL_NODE>"}' \
       "$CODEWIRE_SERVER/codewire.admin.v1.AdminService/MigrateEnvironment"
     ```

  3. Wait for `LiveMigrateEnvironmentWorkflow` (`migrate/environment/<ENV_ID>`)
     to complete and inspect the target `cw-metal-worker` capacity/VM record,
     source `cw-metal-worker` fenced state, `sandbox_environment_backend`, and
     `sandbox.migrated` audit log.
  4. Delete the disposable Sandbox and confirm 0 residuals on both workers.
- **Proof:**
  - Target `cw-metal-worker` hosts the running VM at `migration_epoch = 2` with
    the identical stable `(tenant_vni, virtual_ip)`, having transferred state
    over an ephemeral per-migration `cwmig://` AES-256-GCM tunnel and verified
    the Ed25519 `EpochCertificate` + `SourceFenceReceipt` before unpausing.
  - Source `cw-metal-worker` has 0 active VMs for `<ENV_ID>` and permanently
    fences epoch 1.
  - `sandbox_environment_backend.pod_ip` retains the stable virtual IP, and
    `sandbox.migrated` records `outcome: "succeeded"`, `source_node`,
    `target_node`, and `pause_duration_ms`.
- **Observed:**
  - Dev: not yet observed (requires two Dev `cw-metal-worker` nodes running
    with shared `CW_METAL_EPOCH_AUTHORITY_SEED_FILE` /
    `CW_METAL_EPOCH_VERIFIER_PUBKEY`).
  - Production: not yet observed.
