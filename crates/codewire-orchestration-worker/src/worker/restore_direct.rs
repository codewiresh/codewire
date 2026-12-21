//! Direct Pod + PVC staging for in-place VM checkpoint restore (#7414).
//!
//! When `CODEWIRE_DIRECT_COLD_CREATE=true` and the environment is eligible for
//! direct cold creation, in-place checkpoint restore stages a fresh direct slot
//! (`cw-dpool-<shape>-<rev>-<rand>`) + PVC (`<slot>-workspace` with
//! `spec.dataSource = VolumeSnapshot/cw-ckpt-<id>`) directly without creating
//! a `SandboxTemplate`, shadow `SandboxWarmPool`, or `SandboxClaim`.
//!
//! Rollback safety: `staged_claim_name = slot_name` and `staged_pvc_name =
//! <slot>-workspace` are persisted before any Kubernetes create, so any
//! pre-commit failure deletes ONLY the staged Pod + PVC via
//! `delete_incarnation_resources` and leaves the untouched prior incarnation
//! intact.

use k8s_openapi::api::core::v1::{PersistentVolumeClaim, Pod};
use kube::api::{Api, PostParams};
use tokio::sync::watch;

use super::WorkerContext;
use super::activity_authority::{ActivityAuthority, await_external_mutation};
use super::create::{front_door_hosts, ready_timeout_for_environment};
use super::env_data::EnvironmentRow;
use super::lifecycle::direct::{
    DirectSlotAnchor, PreparedDirectSlot, attest_and_bind_recreated_pod, wait_direct_pod_ready,
};
use super::restore::{
    ActiveRestoreOperation, RESTORE_MUTATION_STATES, StagedRestoreIncarnation, set_restore_state,
};
use crate::runtime::kubernetes::rendering::KubernetesRenderConfig;
use crate::runtime::{BoundPodHint, Placement, RenderingIntent, RuntimeDriver};
use crate::sandbox::client::SandboxClient;
use crate::sandbox::direct_pool::attest::{
    attest_bound_direct_pvc, expected_runtime_facts_from_template,
};
use crate::sandbox::direct_pool::blank_pvc::SELECTED_NODE_ANNOTATION;
use crate::sandbox::direct_pool::snapshot_prebind::{
    annotate_pvc_selected_node, pick_storage_node_for_snapshot_pvc, pvc_has_snapshot_data_source,
    set_pod_storage_node_affinity, wait_for_snapshot_pvc_bound,
};
use crate::sandbox::direct_pool::{
    DIRECT_SLOT_PREFIX, StartIdentity, cold_pool_name, direct_claim_name, generate_slot_name,
    pool_name_from_slot_name, render_direct_cold_slot_objects,
};
use crate::sandbox::host_keys::RecordedHostKeys;
use crate::sandbox::template::{RUNTIME_PROFILE_STANDARD, render_sandbox_template};
use crate::sandbox::warm_pool::pool_revision;

/// Stage a fresh direct Pod + PVC backed by `cw-ckpt-<checkpoint_id>`, attest
/// and bind it, and prove front-door SSH access before `restore.rs` verifies
/// `vm-snapshot-record` and commits the swap.
#[allow(clippy::too_many_arguments)]
pub(super) async fn stage_and_wait_restored_direct_slot(
    ctx: &WorkerContext,
    kube: &kube::Client,
    runtime: &dyn RuntimeDriver,
    placement: &Placement,
    env: &EnvironmentRow,
    op: &ActiveRestoreOperation,
    intent: &RenderingIntent,
    preferred_storage_node: Option<&str>,
    authority: &ActivityAuthority,
) -> anyhow::Result<StagedRestoreIncarnation> {
    let env_id = env.id.as_str();
    let ns = placement.namespace.as_str();
    if let Err(reason) = runtime.check_runtime_profile(intent) {
        anyhow::bail!(reason);
    }

    let render_cfg = KubernetesRenderConfig::from(&ctx.sandbox_cfg);
    let mut opts = render_cfg.environment(intent)?;
    if opts.workspace_source_snapshot.is_some() {
        let mut sandbox_client = SandboxClient::new(kube.clone(), ns);
        if let Some(standard) = ctx.sandbox_cfg.standard_runtime.as_ref() {
            sandbox_client = sandbox_client.with_standard_runtime_image(standard.runtime_image());
        }
        sandbox_client
            .resolve_source_snapshot_restore_floor(&mut opts)
            .await?;
    }
    let template = render_sandbox_template(ns, &opts);
    let revision = pool_revision(&template["spec"]);
    let expected_runtime = expected_runtime_facts_from_template(&template);

    let (pool_name, slot_name, pvc_name) = resolve_staged_direct_slot(
        op.staged_claim_name.as_deref(),
        op.staged_pvc_name.as_deref(),
        intent,
        &revision,
    )?;
    if op.staged_claim_name.as_deref() != Some(slot_name.as_str())
        || op.staged_pvc_name.as_deref() != Some(pvc_name.as_str())
    {
        record_planned_direct_staged_slot(authority, &op.id, &slot_name, &pvc_name).await?;
    }

    let mut objects = render_direct_cold_slot_objects(
        ns,
        &pool_name,
        &revision,
        &slot_name,
        &template,
        StartIdentity {
            environment_id: env_id,
            organization_id: &env.org_id,
            operation_generation: authority.operation_generation(),
        },
    )?;

    let pinned_snapshot_node = preferred_storage_node
        .map(str::trim)
        .filter(|node| !node.is_empty() && pvc_has_snapshot_data_source(&objects.pvc));
    if let Some(node) = pinned_snapshot_node {
        set_pod_storage_node_affinity(&mut objects.pod, node);
    }

    let pods_api: Api<Pod> = Api::namespaced(kube.clone(), ns);
    let pvcs_api: Api<PersistentVolumeClaim> = Api::namespaced(kube.clone(), ns);
    let ready_timeout = ready_timeout_for_environment(&ctx.sandbox_cfg, env);
    let require_kvm = ctx.sandbox_cfg.runtime_profile == RUNTIME_PROFILE_STANDARD
        || ctx.sandbox_cfg.standard_runtime.is_some();
    let ((pvc_uid, prebind), ()) = await_external_mutation(async {
        let pvc_fut = ensure_staged_direct_pvc(
            kube,
            &pvcs_api,
            &pvc_name,
            &objects.pvc,
            pinned_snapshot_node,
            require_kvm,
        );
        let access_fut = async {
            runtime.ensure_direct_access(placement, intent).await?;
            Ok::<_, anyhow::Error>(())
        };
        tokio::try_join!(pvc_fut, access_fut)
    })
    .await?;

    if prebind {
        authority
            .run_while_authoritative_for_states(
                RESTORE_MUTATION_STATES,
                wait_for_snapshot_pvc_bound(&pvcs_api, &pvc_name, &pvc_uid, ready_timeout),
            )
            .await?;
    }

    let pod_uid = await_external_mutation(ensure_staged_direct_pod(
        &pods_api,
        &slot_name,
        &objects.pod,
    ))
    .await?;

    let claim_name = direct_claim_name(env_id);
    record_staged_direct_backend(
        authority,
        &op.id,
        env_id,
        &claim_name,
        &pod_uid,
        &slot_name,
        &pvc_name,
        &pvc_uid,
    )
    .await?;
    set_restore_state(authority, &op.id, "restoring").await?;

    let live_pod = authority
        .run_while_authoritative_for_states(
            RESTORE_MUTATION_STATES,
            wait_direct_pod_ready(&pods_api, &slot_name, &pod_uid, ready_timeout),
        )
        .await?;

    let live_pvc = pvcs_api
        .get_opt(&pvc_name)
        .await?
        .ok_or_else(|| anyhow::anyhow!("staged direct restore PVC {pvc_name} is missing"))?;
    if let Err(reason) = attest_bound_direct_pvc(&live_pvc, &pvc_name, &pvc_uid) {
        anyhow::bail!("staged direct restore PVC {pvc_name} failed verification: {reason}");
    }

    let slot = DirectSlotAnchor {
        ns,
        slot_name: &slot_name,
        pvc_name: &pvc_name,
        pvc_uid: &pvc_uid,
        target_node: None,
    };
    let prepared = PreparedDirectSlot {
        pool_name,
        revision,
        opts,
        expected_runtime,
        objects,
        intent: intent.clone(),
    };
    let (bound_pod_uid, pod_ip) = attest_and_bind_recreated_pod(
        ctx,
        runtime,
        env,
        &slot,
        &pod_uid,
        &live_pod,
        &prepared,
        authority,
        RESTORE_MUTATION_STATES,
    )
    .await?;

    let (_bound_tx, bound_rx) = watch::channel(Some(BoundPodHint {
        pod_name: slot_name.clone(),
        pod_uid: bound_pod_uid.clone(),
        pod_ip: pod_ip.clone(),
    }));
    if let Some(notifications) = &ctx.binding_notifications {
        notifications.notify(&bound_pod_uid);
    }

    authority
        .run_while_authoritative_for_states(
            RESTORE_MUTATION_STATES,
            front_door_hosts::prove_access_fast(
                ctx,
                placement,
                env_id,
                ready_timeout,
                &RecordedHostKeys(&ctx.pool),
                Some(bound_rx),
            ),
        )
        .await?;

    Ok(StagedRestoreIncarnation {
        claim_name,
        pod_name: slot_name,
        pod_ip: Some(pod_ip),
        pvc_name: Some(pvc_name),
        is_direct: true,
    })
}

async fn ensure_staged_direct_pvc(
    kube: &kube::Client,
    pvcs_api: &Api<PersistentVolumeClaim>,
    pvc_name: &str,
    pvc_template: &PersistentVolumeClaim,
    pinned_snapshot_node: Option<&str>,
    require_kvm: bool,
) -> anyhow::Result<(String, bool)> {
    match pvcs_api.get_opt(pvc_name).await? {
        Some(existing) => {
            let has_selected_node = existing
                .metadata
                .annotations
                .as_ref()
                .and_then(|a| a.get(SELECTED_NODE_ANNOTATION))
                .is_some_and(|v| !v.trim().is_empty());
            let should_wait = pinned_snapshot_node.is_none()
                && has_selected_node
                && pvc_has_snapshot_data_source(&existing);
            let uid = existing
                .metadata
                .uid
                .filter(|u| !u.is_empty())
                .ok_or_else(|| {
                    anyhow::anyhow!("existing staged direct restore PVC {pvc_name} missing UID")
                })?;
            Ok((uid, should_wait))
        }
        None => {
            let mut pvc_to_create = pvc_template.clone();
            let should_wait = if let Some(node) = pinned_snapshot_node {
                // Pin PVC + Pod to the checkpoint's recorded local LINSTOR
                // storage node and let kube-scheduler + CSI bind concurrently.
                annotate_pvc_selected_node(&mut pvc_to_create, node);
                false
            } else if pvc_has_snapshot_data_source(&pvc_to_create)
                && let Some(node) = pick_storage_node_for_snapshot_pvc(kube, require_kvm).await
            {
                annotate_pvc_selected_node(&mut pvc_to_create, &node);
                true
            } else {
                false
            };
            let uid = pvcs_api
                .create(&PostParams::default(), &pvc_to_create)
                .await
                .map_err(|err| {
                    anyhow::anyhow!("create staged direct restore PVC {pvc_name}: {err}")
                })?
                .metadata
                .uid
                .filter(|u| !u.is_empty())
                .ok_or_else(|| {
                    anyhow::anyhow!("created staged direct restore PVC {pvc_name} missing UID")
                })?;
            Ok((uid, should_wait))
        }
    }
}

async fn ensure_staged_direct_pod(
    pods_api: &Api<Pod>,
    slot_name: &str,
    pod_template: &Pod,
) -> anyhow::Result<String> {
    match pods_api.get_opt(slot_name).await? {
        Some(existing) => {
            if existing.metadata.deletion_timestamp.is_some() {
                anyhow::bail!("staged direct restore Pod {slot_name} is terminating");
            }
            existing
                .metadata
                .uid
                .filter(|u| !u.is_empty())
                .ok_or_else(|| {
                    anyhow::anyhow!("existing staged direct restore Pod {slot_name} missing UID")
                })
        }
        None => pods_api
            .create(&PostParams::default(), pod_template)
            .await
            .map_err(|err| anyhow::anyhow!("create staged direct restore Pod {slot_name}: {err}"))?
            .metadata
            .uid
            .filter(|u| !u.is_empty())
            .ok_or_else(|| {
                anyhow::anyhow!("created staged direct restore Pod {slot_name} missing UID")
            }),
    }
}

fn resolve_staged_direct_slot(
    staged_claim_name: Option<&str>,
    staged_pvc_name: Option<&str>,
    intent: &RenderingIntent,
    revision: &str,
) -> anyhow::Result<(String, String, String)> {
    if let Some(existing_slot) =
        staged_claim_name.filter(|name| name.starts_with(DIRECT_SLOT_PREFIX))
    {
        let pool_name = match pool_name_from_slot_name(existing_slot) {
            Some(pool) => pool,
            None => cold_pool_name(intent.shape, revision)?,
        };
        let pvc_name = staged_pvc_name
            .filter(|name| !name.trim().is_empty())
            .map(str::to_owned)
            .unwrap_or_else(|| format!("{existing_slot}-workspace"));
        return Ok((pool_name, existing_slot.to_owned(), pvc_name));
    }
    let pool_name = cold_pool_name(intent.shape, revision)?;
    let slot_name = generate_slot_name(&pool_name)?;
    let pvc_name = format!("{slot_name}-workspace");
    Ok((pool_name, slot_name, pvc_name))
}

async fn record_planned_direct_staged_slot(
    authority: &ActivityAuthority,
    operation_id: &str,
    slot_name: &str,
    pvc_name: &str,
) -> anyhow::Result<()> {
    let mut guard = authority
        .begin_external_mutation(RESTORE_MUTATION_STATES)
        .await?;
    sqlx::query(
        "UPDATE environment_restore_operations
            SET staged_claim_name = $2,
                staged_pvc_name = $3,
                updated_at = now()
          WHERE id = $1",
    )
    .bind(operation_id)
    .bind(slot_name)
    .bind(pvc_name)
    .execute(&mut **guard.transaction())
    .await?;
    guard.commit().await?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn record_staged_direct_backend(
    authority: &ActivityAuthority,
    operation_id: &str,
    environment_id: &str,
    claim_name: &str,
    pod_uid: &str,
    slot_name: &str,
    pvc_name: &str,
    pvc_uid: &str,
) -> anyhow::Result<()> {
    let mut guard = authority
        .begin_external_mutation(RESTORE_MUTATION_STATES)
        .await?;
    sqlx::query(
        "UPDATE environment_restore_operations
            SET staged_claim_name = $2,
                staged_pvc_name = $3,
                updated_at = now()
          WHERE id = $1",
    )
    .bind(operation_id)
    .bind(slot_name)
    .bind(pvc_name)
    .execute(&mut **guard.transaction())
    .await?;
    // Point `sandbox_environment_backend` at the staged direct slot so
    // `BindWorkspace` and `prove_access_fast` accept it. `previous_backend`
    // retains the untouched prior pointers for rollback.
    sqlx::query(
        "UPDATE sandbox_environment_backend
            SET sandbox_claim_name = $2,
                sandbox_claim_uid = $3,
                pod_name = $4,
                pod_uid = NULL,
                pod_ip = NULL,
                bound_at = NULL,
                workspace_pvc_name = $5,
                workspace_pvc_uid = $6
          WHERE environment_id = $1",
    )
    .bind(environment_id)
    .bind(claim_name)
    .bind(pod_uid)
    .bind(slot_name)
    .bind(pvc_name)
    .bind(pvc_uid)
    .execute(&mut **guard.transaction())
    .await?;
    guard.commit().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::{Isolation, RenderingIdentity, WorkspaceShape};

    fn test_intent() -> RenderingIntent {
        RenderingIntent {
            image: format!(
                "registry.example.test/codewire/workspace:latest@sha256:{}",
                "a".repeat(64)
            ),
            template_base: "default".into(),
            isolation: Isolation::Standard,
            dedicated_cpu: false,
            systemd_workspace: false,
            runtime_profile: "standard".into(),
            standard_storage_layout: Default::default(),
            systemd_opted_in: false,
            prewarm_browser: false,
            shape: WorkspaceShape {
                cpu_millicores: 2000,
                memory_mib: 8192,
                disk_gib: 120,
            },
            identity: RenderingIdentity {
                environment_id: "11111111-1111-1111-1111-111111111111".into(),
                organization_id: "22222222-2222-2222-2222-222222222222".into(),
                operation_generation: 3,
                projection_selection_sha256: None,
                earlier_projection_selection_sha256: Vec::new(),
                managed_credential_clients: Default::default(),
                source_snapshot_id: Some("33333333-3333-3333-3333-333333333333".into()),
                source_capture_kind: Some(crate::runtime::CaptureKind::Checkpoint),
                vm_restore_generation: Some(2),
                confidential_storage_manifest_uri: String::new(),
            },
        }
    }

    #[test]
    fn resolve_staged_direct_slot_generates_fresh_slot_and_reuses_on_retry() {
        let intent = test_intent();
        let revision = "a".repeat(64);

        let (pool, slot, pvc) = resolve_staged_direct_slot(None, None, &intent, &revision).unwrap();
        assert!(pool.starts_with("cw-pool-2000m-8192mi-120gi-"));
        assert!(slot.starts_with(DIRECT_SLOT_PREFIX));
        assert_eq!(pvc, format!("{slot}-workspace"));

        // Retry with persisted direct slot reuses exact slot and PVC names.
        let (pool2, slot2, pvc2) =
            resolve_staged_direct_slot(Some(&slot), Some(&pvc), &intent, &revision).unwrap();
        assert_eq!(pool2, pool);
        assert_eq!(slot2, slot);
        assert_eq!(pvc2, pvc);

        // Retry when only staged_claim_name was recorded derives the matching PVC name.
        let (_, slot3, pvc3) =
            resolve_staged_direct_slot(Some(&slot), None, &intent, &revision).unwrap();
        assert_eq!(slot3, slot);
        assert_eq!(pvc3, format!("{slot}-workspace"));
    }
}
