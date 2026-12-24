//! Single-CTE plain direct-warm create insert (`TX1`, #7140).
//!
//! Combines generated-name availability verification (under the fresh MVCC
//! snapshot after `pg_try_advisory_xact_lock`), `warm_pool_slots` atomic slot
//! leasing (`FOR UPDATE SKIP LOCKED`), direct `environments` insertion
//! (`creating`/gen 1 on slot hit, `pending`/gen 0 on slot miss),
//! `environment_access`, environment-scoped `organization_mutation_leases`,
//! generation-1 claim, `sandbox_environment_backend`, initial logs/journal,
//! and `pg_notify` into one Postgres round-trip.

use std::time::Instant;

use codewire_server_core::error::{AppError, AppResult};
use codewire_server_core::org_deletion::OrganizationMutationLeaseHandle;
use sqlx::{Postgres, Row, Transaction};

use super::inline_warm::{DirectWarmInsertPlan, InlineWarmPrefetch};
use super::{InsertEnvironmentParams, build_plain_inserted_environment, insert_refused};
use crate::api::environments::Environment;
use crate::sandbox::direct_pool::store::WarmPoolSlotRow;
use crate::sandbox::template::RUNTIME_PROFILE_METAL_V2;
use crate::worker::activity_authority::inline_create_active_run_id;
use crate::worker::create::direct_warm::DirectWarmPreleasePlan;
use crate::worker::env_data::EnvironmentRow;

pub(super) enum CombinedPlainDirectInsert {
    Inserted {
        environment: Box<Environment>,
        prefetch: Option<Box<InlineWarmPrefetch>>,
    },
    NameTaken,
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn try_combined_plain_direct_warm_insert(
    transaction: &mut Transaction<'_, Postgres>,
    p: &InsertEnvironmentParams<'_>,
    project_spec: &serde_json::Value,
    preset_id: Option<&str>,
    name: String,
    idle_stop_seconds: i32,
    idle_suspend_seconds: i32,
    idle_hibernate_seconds: i32,
    plan: &DirectWarmInsertPlan<'_>,
    prelease: DirectWarmPreleasePlan,
    org_mutation_lease: Option<&OrganizationMutationLeaseHandle>,
) -> AppResult<CombinedPlainDirectInsert> {
    let started = Instant::now();
    let backend = p.backend();
    let transition_meta = serde_json::json!({
        "kind": "state_transition",
        "from": "pending",
        "to": "creating",
    });
    let claim_meta = serde_json::json!({ "elapsed_ms": 0 });
    let lease_id = org_mutation_lease.map(OrganizationMutationLeaseHandle::lease_id);
    let lease_deadline = org_mutation_lease
        .map(OrganizationMutationLeaseHandle::deadline_seconds)
        .unwrap_or(60);
    let lease_incarnation =
        org_mutation_lease.and_then(OrganizationMutationLeaseHandle::owner_incarnation);
    let predecide_plain_interception = plan.wctx.sandbox_cfg.hosted_egress.enabled
        && prelease
            .initial_bootstrap
            .projection_selection_sha256
            .is_none()
        && codewire_access::WorkspaceBindingClients::decode(
            &prelease.initial_bootstrap.managed_credential_clients,
        )
        .is_ok_and(|clients| {
            clients.intercepted == codewire_access::ManagedCredentialClients::default()
        });
    let bind_log_meta = serde_json::json!({ "duration_ms": 0, "since_accepted_ms": 0 });

    const SQL: &str = r#"WITH name_free AS MATERIALIZED (
               SELECT 1 AS ok
                WHERE NOT EXISTS (
                    SELECT 1
                      FROM environments
                     WHERE org_id = $2
                       AND name = $6
                       AND state NOT IN ('destroyed', 'destroying')
                )
           ),
           org_load AS (
               SELECT b.node_name, COUNT(*)::bigint AS active_count
                 FROM sandbox_environment_backend b
                 JOIN environments e ON e.id = b.environment_id
                WHERE e.org_id = $2
                  AND e.state IN ('creating', 'starting', 'running')
                  AND b.node_name IS NOT NULL
                  AND length(btrim(b.node_name)) > 0
                GROUP BY b.node_name
           ),
           slot_candidate AS (
               SELECT w.pod_uid
                 FROM warm_pool_slots w
                 LEFT JOIN org_load o ON o.node_name = w.node_name
                WHERE w.shape = $30
                  AND w.runtime_profile = $31
                  AND (
                      (w.pool_name = $32 AND w.pool_revision = $33)
                      OR ($50 <> '' AND w.rollout_family = $50)
                      OR ($53 <> '' AND w.rollout_family = $53)
                  )
                  AND w.state = 'ready'
                  AND EXISTS (SELECT 1 FROM name_free)
                  AND (
                      w.daemon_parked_at > now() - interval '45 seconds'
                      OR (w.runtime_profile = 'standard' AND w.daemon_parked_at IS NOT NULL)
                  )
                ORDER BY (w.pool_name = $32 AND w.pool_revision = $33) DESC,
                         ($50 <> '' AND w.rollout_family = $50) DESC,
                         COALESCE(o.active_count, 0) ASC,
                         w.daemon_parked_at DESC
                LIMIT 1
                FOR UPDATE OF w SKIP LOCKED
           ),
           leased_slot AS (
               UPDATE warm_pool_slots AS s
                  SET state = 'leased',
                      leased_environment_id = $1,
                      updated_at = now()
                 FROM slot_candidate
                WHERE s.pod_uid = slot_candidate.pod_uid
               RETURNING s.pod_uid, s.namespace, s.pod_name, s.pod_ip, s.node_name, s.pool_name,
                         s.pool_revision, s.rollout_family, s.shape, s.runtime_profile,
                         s.workspace_pvc_name, s.workspace_pvc_uid, s.storage_layout,
                         s.state, s.daemon_parked_at, s.leased_environment_id
           ),
           env_ins AS (
               INSERT INTO environments
                   (id, org_id, created_by, preset_id, type, name,
                    cpu_millicores, memory_mb, disk_gb, isolation_tier, ttl_seconds,
                    shutdown_at, project_spec, source_snapshot_id,
                    runtime_backend, host_id, create_request_id, idle_stop_seconds,
                    systemd_workspace, runtime_profile, idle_suspend_seconds, idle_hibernate_seconds,
                    labels, visibility,
                    parent_environment_id, root_environment_id,
                    spawn_depth, spawn_max_depth, spawn_max_children,
                    region, cell_id, dedicated_cpu, storage_layout, desktop_wallpaper, cache_scope,
                    state, environment_operation_generation)
               SELECT $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11,
                      CASE WHEN $12::int IS NOT NULL THEN NOW() + make_interval(secs => $12::int) END,
                      $13, $14, $15, $16, $17, $18, $19, $20, $21, $22, $23, $24,
                      $25, $26, $27, $28, $29, $48, $49, $51,
                      COALESCE((SELECT storage_layout FROM leased_slot), $52), $59, $60,
                      CASE WHEN EXISTS (SELECT 1 FROM leased_slot) THEN 'creating' ELSE 'pending' END,
                      CASE WHEN EXISTS (SELECT 1 FROM leased_slot) THEN 1 ELSE 0 END
                 FROM name_free
               RETURNING id, state, desired_state, recoverable, state_changed_at,
                         retry_count, environment_operation_generation, shutdown_at,
                         total_running_seconds, created_at, protected
           ),
           access_ins AS (
               INSERT INTO environment_access (environment_id, user_id, permission, granted_by)
               SELECT id, $3, 'owner', $3 FROM env_ins
           ),
           lease_ins AS (
               INSERT INTO organization_mutation_leases
                   (id, organization_id, mutation_class, deadline_at, environment_id, owner_incarnation)
               SELECT $34, $2, 'environment_runtime_dispatch',
                      NOW() + ($35 * INTERVAL '1 second'), e.id, $36
                 FROM env_ins e
                WHERE $34::text IS NOT NULL
           ),
           claim_ins AS (
               INSERT INTO environment_operation_generation_claims
                   (environment_id, workflow_run_id, generation, scheduled_at_unix_nanos)
               SELECT e.id, $37, 1, 1
                 FROM env_ins e
                 JOIN leased_slot s ON true
           ),
           predecided AS (
               SELECT s.pod_uid, t.ca_given AS interception
                 FROM leased_slot s
                 JOIN sandbox_pod_interception_trust t
                   ON t.pod_uid = s.pod_uid
                WHERE $54::bool
                  AND (
                      NOT t.ca_given
                      OR EXISTS (
                          SELECT 1 FROM sandbox_pod_front_door_hosts f
                           WHERE f.pod_uid = s.pod_uid
                      )
                  )
           ),
           binding_ins AS (
               INSERT INTO sandbox_workspace_bindings
                   (pod_uid, environment_id, namespace, pod_name, claim_uid, sandbox_uid,
                    workspace_pvc_uid, operation_generation, projection_selection_sha256,
                    managed_credential_clients, credential_scope,
                    interception, bound_secrets)
               SELECT s.pod_uid, e.id, s.namespace, s.pod_name, s.pod_uid, s.pod_uid,
                      s.workspace_pvc_uid, 1, $55, $56, 'pod',
                      p.interception,
                      CASE WHEN p.pod_uid IS NOT NULL THEN '[]'::jsonb ELSE NULL END
                 FROM env_ins e
                 JOIN leased_slot s ON true
                 LEFT JOIN predecided p ON p.pod_uid = s.pod_uid
               ON CONFLICT (pod_uid) DO NOTHING
               RETURNING pod_uid
           ),
           backend_ins AS (
               INSERT INTO sandbox_environment_backend (
                   environment_id, namespace, sandbox_claim_name, sandbox_claim_uid,
                   pod_name, pod_ip, pod_uid, bound_at,
                   workspace_pvc_name, workspace_pvc_uid, node_name
               )
               SELECT e.id, s.namespace, $38, s.pod_uid, s.pod_name, s.pod_ip,
                      CASE WHEN EXISTS (SELECT 1 FROM binding_ins) THEN s.pod_uid ELSE NULL END,
                      CASE WHEN EXISTS (SELECT 1 FROM binding_ins) THEN now() ELSE NULL END,
                      s.workspace_pvc_name, s.workspace_pvc_uid, NULLIF(s.node_name, '')
                 FROM env_ins e
                 JOIN leased_slot s ON true
               ON CONFLICT (environment_id) DO UPDATE
                  SET namespace = EXCLUDED.namespace,
                      sandbox_claim_name = EXCLUDED.sandbox_claim_name,
                      sandbox_claim_uid = EXCLUDED.sandbox_claim_uid,
                      pod_name = EXCLUDED.pod_name,
                      pod_ip = EXCLUDED.pod_ip,
                      pod_uid = COALESCE(EXCLUDED.pod_uid, sandbox_environment_backend.pod_uid),
                      bound_at = COALESCE(EXCLUDED.bound_at, sandbox_environment_backend.bound_at),
                      workspace_pvc_name = EXCLUDED.workspace_pvc_name,
                      workspace_pvc_uid = EXCLUDED.workspace_pvc_uid,
                      node_name = EXCLUDED.node_name
           ),
           egress_ins AS (
               INSERT INTO sandbox_egress_enforcement (pod_uid, environment_id, node, state)
               SELECT b.pod_uid, e.id, '', 'disconnected'
                 FROM binding_ins b
                 JOIN env_ins e ON true
               ON CONFLICT (pod_uid) DO UPDATE
                  SET environment_id = EXCLUDED.environment_id,
                      lockdown_refusal = CASE
                          WHEN sandbox_egress_enforcement.environment_id IS DISTINCT FROM EXCLUDED.environment_id
                          THEN NULL ELSE sandbox_egress_enforcement.lockdown_refusal END
           ),
           log_ins AS (
               INSERT INTO environment_logs
                   (id, environment_id, phase, status, message, metadata)
               SELECT l.id, e.id, l.phase, l.status, l.message, l.metadata
                 FROM env_ins e
                 JOIN leased_slot s ON true
                 CROSS JOIN (VALUES
                     ($39, 'ensure_namespace', 'completed', 'Namespace ready', NULL::jsonb, true),
                     ($40, 'create_claim', 'started', 'Requesting sandbox', NULL::jsonb, true),
                     ($41, 'lifecycle_transition', 'completed',
                      'state transition pending -> creating', $42::jsonb, true),
                     ($43, 'create_claim', 'completed', '', $44::jsonb, true),
                     ($45, 'access_ready', 'started', $46, NULL::jsonb, true),
                     ($57, 'workspace_bind', 'completed', '', $58::jsonb,
                      EXISTS (SELECT 1 FROM binding_ins))
                 ) AS l(id, phase, status, message, metadata, include_row)
                WHERE l.include_row
           ),
           journal_ins AS (
               INSERT INTO environment_lifecycle_journal
                   (id, environment_id, kind, actor, phase, status,
                    from_state, to_state, checkpoint, reason, metadata)
               SELECT $47, e.id, 'transition', 'lifecycle_service', 'lifecycle_transition',
                      'completed', 'pending', 'creating', NULL,
                      'state transition pending -> creating', $42::jsonb
                 FROM env_ins e
                 JOIN leased_slot s ON true
           )
           SELECT e.id, e.state, e.desired_state, e.recoverable, e.state_changed_at,
                  e.retry_count, e.environment_operation_generation, e.shutdown_at,
                  e.total_running_seconds, e.created_at, e.protected,
                  s.pod_uid AS slot_pod_uid,
                  s.namespace AS slot_namespace,
                  s.pod_name AS slot_pod_name,
                  s.pod_ip AS slot_pod_ip,
                  s.node_name AS slot_node_name,
                  s.pool_name AS slot_pool_name,
                  s.pool_revision AS slot_pool_revision,
                  s.rollout_family AS slot_rollout_family,
                  s.shape AS slot_shape,
                  s.runtime_profile AS slot_runtime_profile,
                  s.workspace_pvc_name AS slot_workspace_pvc_name,
                  s.workspace_pvc_uid AS slot_workspace_pvc_uid,
                  s.storage_layout AS slot_storage_layout,
                  s.state AS slot_state,
                  s.daemon_parked_at AS slot_daemon_parked_at,
                  s.leased_environment_id AS slot_leased_environment_id,
                  EXISTS (SELECT 1 FROM binding_ins) AS binding_precommitted,
                  CASE WHEN s.pod_uid IS NOT NULL
                       THEN (SELECT 1 FROM (SELECT pg_notify('environment_logs', e.id)) AS _n)
                       ELSE 0
                  END AS _notified
             FROM env_ins e
             LEFT JOIN leased_slot s ON true"#;

    let row = sqlx::query(SQL)
        .bind(&prelease.row.id)
        .bind(p.org_id)
        .bind(&p.user.user_id)
        .bind(preset_id)
        .bind(p.env_type)
        .bind(&name)
        .bind(p.cpu_millicores)
        .bind(p.memory_mb)
        .bind(p.disk_gb)
        .bind(p.isolation_tier)
        .bind(p.ttl_seconds)
        .bind(p.ttl_seconds)
        .bind(project_spec)
        .bind(Option::<&str>::None)
        .bind(backend.as_str())
        .bind(Option::<&str>::None)
        .bind(p.body.request_id.as_deref())
        .bind(idle_stop_seconds)
        .bind(p.runtime.systemd_workspace)
        .bind(&p.runtime.profile)
        .bind(idle_suspend_seconds)
        .bind(idle_hibernate_seconds)
        .bind(sqlx::types::Json(&p.body.labels))
        .bind(p.body.visibility.as_str())
        .bind(p.body.spawn.parent_environment_id.as_deref())
        .bind(p.body.spawn.root_environment_id.as_deref())
        .bind(p.body.spawn.spawn_depth)
        .bind(p.body.spawn.spawn_max_depth)
        .bind(p.body.spawn.spawn_max_children)
        .bind(&prelease.target.shape)
        .bind(&prelease.target.runtime_profile)
        .bind(&prelease.target.pool_name)
        .bind(&prelease.target.pool_revision)
        .bind(lease_id)
        .bind(lease_deadline)
        .bind(lease_incarnation)
        .bind(&prelease.run_id)
        .bind(&prelease.claim_name)
        .bind(uuid::Uuid::new_v4().simple().to_string())
        .bind(uuid::Uuid::new_v4().simple().to_string())
        .bind(uuid::Uuid::new_v4().to_string())
        .bind(&transition_meta)
        .bind(uuid::Uuid::new_v4().simple().to_string())
        .bind(&claim_meta)
        .bind(uuid::Uuid::new_v4().simple().to_string())
        .bind(prelease.access_ready_started_message)
        .bind(uuid::Uuid::new_v4().to_string())
        .bind(p.region)
        .bind(p.cell_id)
        .bind(&prelease.target.rollout_family)
        .bind(p.body.dedicated_cpu)
        .bind(p.runtime.storage_layout.as_str())
        .bind(&prelease.target.previous_rollout_family)
        .bind(predecide_plain_interception)
        .bind(&prelease.initial_bootstrap.projection_selection_sha256)
        .bind(&prelease.initial_bootstrap.managed_credential_clients)
        .bind(uuid::Uuid::new_v4().simple().to_string())
        .bind(&bind_log_meta)
        .bind(p.body.desktop_wallpaper.as_str())
        .bind(p.body.cache_scope.as_deref())
        .fetch_optional(&mut **transaction)
        .await
        .map_err(insert_refused)?;

    let Some(row) = row else {
        return Ok(CombinedPlainDirectInsert::NameTaken);
    };

    let environment = build_plain_inserted_environment(
        &row,
        p,
        preset_id,
        name,
        idle_stop_seconds,
        idle_suspend_seconds,
        idle_hibernate_seconds,
        prelease.row.dedicated_cpu || p.isolation_tier == "confidential",
    )?;

    let slot_pod_uid: Option<String> = row.try_get("slot_pod_uid")?;
    let prefetch = if let Some(pod_uid) = slot_pod_uid {
        let slot = WarmPoolSlotRow {
            pod_uid,
            namespace: row.try_get("slot_namespace")?,
            pod_name: row.try_get("slot_pod_name")?,
            pod_ip: row.try_get("slot_pod_ip")?,
            node_name: row.try_get("slot_node_name")?,
            pool_name: row.try_get("slot_pool_name")?,
            pool_revision: row.try_get("slot_pool_revision")?,
            rollout_family: row.try_get("slot_rollout_family")?,
            shape: row.try_get("slot_shape")?,
            runtime_profile: row.try_get("slot_runtime_profile")?,
            workspace_pvc_name: row.try_get("slot_workspace_pvc_name")?,
            workspace_pvc_uid: row.try_get("slot_workspace_pvc_uid")?,
            storage_layout: row.try_get("slot_storage_layout")?,
            state: row.try_get("slot_state")?,
            daemon_parked_at: row.try_get("slot_daemon_parked_at")?,
            leased_environment_id: row.try_get("slot_leased_environment_id")?,
        };
        let binding_precommitted: bool = row.try_get("binding_precommitted")?;
        let preleased = prelease
            .into_preleased(&plan.wctx.pool, slot, started, binding_precommitted)
            .map_err(AppError::Internal)?;
        Some(Box::new(InlineWarmPrefetch::PreLeasedDirect(Box::new(
            preleased,
        ))))
    } else {
        Some(Box::new(InlineWarmPrefetch::DirectWarmMissed))
    };

    Ok(CombinedPlainDirectInsert::Inserted {
        environment: Box::new(environment),
        prefetch,
    })
}

/// Single-CTE plain `metal-v2` create insert (`#8613`).
///
/// Combines generated-name availability verification, direct `environments`
/// insertion (`creating`/gen 1), `environment_access`, environment-scoped
/// `organization_mutation_leases`, generation-1 `environment_operation_generation_claims`,
/// `sandbox_environment_backend` (`namespace = 'metal-v2'`), initial
/// logs/journal, and `pg_notify` into the same transaction that runs sharded
/// quota admission — eliminating the separate `ActivityAuthority::claim_inline_creating`
/// round-trip and commit.
#[allow(clippy::too_many_arguments)]
pub(super) async fn try_combined_plain_metal_v2_insert(
    transaction: &mut Transaction<'_, Postgres>,
    p: &InsertEnvironmentParams<'_>,
    project_spec: &serde_json::Value,
    preset_id: Option<&str>,
    env_id: &str,
    name: String,
    idle_stop_seconds: i32,
    idle_suspend_seconds: i32,
    idle_hibernate_seconds: i32,
    mut inline_row: Box<EnvironmentRow>,
    org_mutation_lease: Option<&OrganizationMutationLeaseHandle>,
) -> AppResult<CombinedPlainDirectInsert> {
    let backend = p.backend();
    let run_id = inline_create_active_run_id(env_id);
    let transition_meta = serde_json::json!({
        "kind": "state_transition",
        "from": "pending",
        "to": "creating",
    });
    let lease_id = org_mutation_lease.map(OrganizationMutationLeaseHandle::lease_id);
    let lease_deadline = org_mutation_lease
        .map(OrganizationMutationLeaseHandle::deadline_seconds)
        .unwrap_or(60);
    let lease_incarnation =
        org_mutation_lease.and_then(OrganizationMutationLeaseHandle::owner_incarnation);

    const SQL: &str = r#"WITH name_free AS MATERIALIZED (
               SELECT 1 AS ok
                WHERE NOT EXISTS (
                    SELECT 1
                      FROM environments
                     WHERE org_id = $2
                       AND name = $6
                       AND state NOT IN ('destroyed', 'destroying')
                )
           ),
           env_ins AS (
               INSERT INTO environments
                   (id, org_id, created_by, preset_id, type, name,
                    cpu_millicores, memory_mb, disk_gb, isolation_tier, ttl_seconds,
                    shutdown_at, project_spec, source_snapshot_id,
                    runtime_backend, host_id, create_request_id, idle_stop_seconds,
                    systemd_workspace, runtime_profile, idle_suspend_seconds, idle_hibernate_seconds,
                    labels, visibility,
                    parent_environment_id, root_environment_id,
                    spawn_depth, spawn_max_depth, spawn_max_children,
                    region, cell_id, dedicated_cpu, storage_layout, desktop_wallpaper, cache_scope,
                    state, environment_operation_generation)
               SELECT $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11,
                      CASE WHEN $12::int IS NOT NULL THEN NOW() + make_interval(secs => $12::int) END,
                      $13, $14, $15, $16, $17, $18, $19, $20, $21, $22, $23, $24,
                      $25, $26, $27, $28, $29, $30, $31, $32, $33, $34, $35,
                      'creating', 1
                 FROM name_free
               RETURNING id, state, desired_state, recoverable, state_changed_at,
                         retry_count, environment_operation_generation, shutdown_at,
                         total_running_seconds, created_at, protected
           ),
           access_ins AS (
               INSERT INTO environment_access (environment_id, user_id, permission, granted_by)
               SELECT id, $3, 'owner', $3 FROM env_ins
           ),
           lease_ins AS (
               INSERT INTO organization_mutation_leases
                   (id, organization_id, mutation_class, deadline_at, environment_id, owner_incarnation)
               SELECT $36, $2, 'environment_runtime_dispatch',
                      NOW() + ($37 * INTERVAL '1 second'), e.id, $38
                 FROM env_ins e
                WHERE $36::text IS NOT NULL
           ),
           claim_ins AS (
               INSERT INTO environment_operation_generation_claims
                   (environment_id, workflow_run_id, generation, scheduled_at_unix_nanos)
               SELECT e.id, $39, 1, 1
                 FROM env_ins e
           ),
           backend_ins AS (
               INSERT INTO sandbox_environment_backend (environment_id, namespace)
               SELECT e.id, $40
                 FROM env_ins e
               ON CONFLICT (environment_id) DO UPDATE SET namespace = EXCLUDED.namespace
           ),
           log_ins AS (
               INSERT INTO environment_logs
                   (id, environment_id, phase, status, message, metadata)
               SELECT l.id, e.id, l.phase, l.status, l.message, l.metadata
                 FROM env_ins e
                 CROSS JOIN (VALUES
                     ($41, 'ensure_namespace', 'completed', 'Namespace ready', NULL::jsonb),
                     ($42, 'create_claim', 'started', 'Requesting sandbox', NULL::jsonb),
                     ($43, 'lifecycle_transition', 'completed',
                      'state transition pending -> creating', $44::jsonb)
                 ) AS l(id, phase, status, message, metadata)
           ),
           journal_ins AS (
               INSERT INTO environment_lifecycle_journal
                   (id, environment_id, kind, actor, phase, status,
                    from_state, to_state, checkpoint, reason, metadata)
               SELECT $45, e.id, 'transition', 'lifecycle_service', 'lifecycle_transition',
                      'completed', 'pending', 'creating', NULL,
                      'state transition pending -> creating', $44::jsonb
                 FROM env_ins e
           )
           SELECT e.id, e.state, e.desired_state, e.recoverable, e.state_changed_at,
                  e.retry_count, e.environment_operation_generation, e.shutdown_at,
                  e.total_running_seconds, e.created_at, e.protected,
                  (SELECT 1 FROM (SELECT pg_notify('environment_logs', e.id)) AS _n) AS _notified
             FROM env_ins e"#;

    let row = sqlx::query(SQL)
        .bind(env_id)
        .bind(p.org_id)
        .bind(&p.user.user_id)
        .bind(preset_id)
        .bind(p.env_type)
        .bind(&name)
        .bind(p.cpu_millicores)
        .bind(p.memory_mb)
        .bind(p.disk_gb)
        .bind(p.isolation_tier)
        .bind(p.ttl_seconds)
        .bind(p.ttl_seconds)
        .bind(project_spec)
        .bind(Option::<&str>::None)
        .bind(backend.as_str())
        .bind(Option::<&str>::None)
        .bind(p.body.request_id.as_deref())
        .bind(idle_stop_seconds)
        .bind(p.runtime.systemd_workspace)
        .bind(&p.runtime.profile)
        .bind(idle_suspend_seconds)
        .bind(idle_hibernate_seconds)
        .bind(sqlx::types::Json(&p.body.labels))
        .bind(p.body.visibility.as_str())
        .bind(p.body.spawn.parent_environment_id.as_deref())
        .bind(p.body.spawn.root_environment_id.as_deref())
        .bind(p.body.spawn.spawn_depth)
        .bind(p.body.spawn.spawn_max_depth)
        .bind(p.body.spawn.spawn_max_children)
        .bind(p.region)
        .bind(p.cell_id)
        .bind(p.body.dedicated_cpu)
        .bind(p.runtime.storage_layout.as_str())
        .bind(p.body.desktop_wallpaper.as_str())
        .bind(p.body.cache_scope.as_deref())
        .bind(lease_id)
        .bind(lease_deadline)
        .bind(lease_incarnation)
        .bind(&run_id)
        .bind(RUNTIME_PROFILE_METAL_V2)
        .bind(uuid::Uuid::new_v4().simple().to_string())
        .bind(uuid::Uuid::new_v4().simple().to_string())
        .bind(uuid::Uuid::new_v4().to_string())
        .bind(&transition_meta)
        .bind(uuid::Uuid::new_v4().to_string())
        .fetch_optional(&mut **transaction)
        .await
        .map_err(insert_refused)?;

    let Some(row) = row else {
        return Ok(CombinedPlainDirectInsert::NameTaken);
    };

    let environment = build_plain_inserted_environment(
        &row,
        p,
        preset_id,
        name,
        idle_stop_seconds,
        idle_suspend_seconds,
        idle_hibernate_seconds,
        inline_row.dedicated_cpu || p.isolation_tier == "confidential",
    )?;
    inline_row.state = "creating".to_owned();
    inline_row.operation_generation = 1;

    Ok(CombinedPlainDirectInsert::Inserted {
        environment: Box::new(environment),
        prefetch: Some(Box::new(InlineWarmPrefetch::PreClaimedMetal {
            row: inline_row,
            run_id,
            preset_template_config: None,
        })),
    })
}
