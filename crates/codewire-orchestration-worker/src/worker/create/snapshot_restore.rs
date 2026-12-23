//! Cloud Hypervisor `--restore` planning and post-bind cleanup for newly
//! created `standard` Sandboxes forked from a live hosted snapshot (#7242,
//! `docs/journeys/snapshots-and-forks.md` `snap-fork`).

use sqlx::PgPool;

use super::super::activity_authority::ActivityAuthority;
use super::SandboxWorkerCfg;
use crate::env_data::{BackendRow, EnvironmentRow};
use crate::runtime::{CaptureKind, Placement, RenderingIntent, RuntimeDriver};
use crate::sandbox::template::{
    RUNTIME_PROFILE_METAL_V2, RUNTIME_PROFILE_STANDARD, StandardRuntime,
    standard_vcpus_for_millicores,
};
use crate::sandbox::warm_pool::WorkspaceShape;
use crate::snapshot_records::{
    self, CUSTOM_IMAGE_DISK_ID_SENTINEL, LiveCheckpointMetadata, SnapshotRecord,
};

/// Decides whether a newly created `standard` fork should inject
/// `CODEWIRE_VM_RESTORE_GENERATION` on its initial Pod spec to attempt a fast
/// Cloud Hypervisor `--restore` from the snapshot's live checkpoint.
///
/// Returns `Some(restore_generation)` ONLY when:
/// - the target environment is non-confidential `standard`;
/// - `hosted_snapshots.live_checkpoint_record` parses strictly as valid
///   [`LiveCheckpointMetadata`];
/// - the target cluster's `pod-runtime` digest equals the recorded
///   `runtime_image_digest`;
/// - the requested VM shape (vCPU count and memory MiB) matches exactly; and
/// - the target environment has no credential/application-secret projection
///   (`!has_credential_projection`), because a live-restored daemon reuses its
///   boot-time credential-bridge ingress, hotsync, and launch directory rather
///   than initializing a newly attached profile from scratch; and
/// - the target image disk (`image_disk_id` + `build_id`) matches (or both use
///   `oci-pull`, where `pod-runtime` still verifies exact `image_disk_id`,
///   `workspace_image`, and `vmm_sha256` at boot and falls back cleanly).
pub(in crate::worker) fn plan_snapshot_live_restore(
    runtime_profile: &str,
    isolation_tier: &str,
    standard_runtime: Option<&StandardRuntime>,
    target_image: &str,
    shape: WorkspaceShape,
    has_credential_projection: bool,
    live_checkpoint_record: Option<&serde_json::Value>,
) -> Option<u64> {
    if isolation_tier != "standard" || has_credential_projection {
        return None;
    }
    if runtime_profile == RUNTIME_PROFILE_METAL_V2 {
        let meta = LiveCheckpointMetadata::from_metadata_json(live_checkpoint_record?)?;
        if standard_vcpus_for_millicores(shape.cpu_millicores) != i64::from(meta.vcpu_count)
            || shape.memory_mib != i64::from(meta.memory_mib)
            || shape.disk_gib != i64::from(meta.disk_gib)
        {
            return None;
        }
        return Some(meta.restore_generation);
    }
    if runtime_profile != RUNTIME_PROFILE_STANDARD {
        return None;
    }
    let runtime = standard_runtime?;
    let current_runtime_digest = runtime.runtime_image_digest()?;
    let meta = LiveCheckpointMetadata::from_metadata_json(live_checkpoint_record?)?;
    if meta.runtime_image_digest != current_runtime_digest {
        return None;
    }
    if standard_vcpus_for_millicores(shape.cpu_millicores) != i64::from(meta.vcpu_count)
        || shape.memory_mib != i64::from(meta.memory_mib)
        || shape.disk_gib != i64::from(meta.disk_gib)
    {
        return None;
    }
    if runtime.uses_oci_pull(target_image) {
        // An `oci-pull` target may ONLY restore a checkpoint captured from a
        // custom `oci-pull` disk (`CUSTOM_IMAGE_DISK_ID_SENTINEL`), rejecting
        // both currently configured and retired published dm-verity disks.
        if meta.image_disk_id != CUSTOM_IMAGE_DISK_ID_SENTINEL {
            return None;
        }
    } else {
        let disk = runtime.disk_for_or_primary(target_image);
        if disk.verity_root_hash() != meta.image_disk_id || disk.verity_salt() != meta.build_id {
            return None;
        }
    }
    Some(meta.restore_generation)
}

/// Resolves the initial `CODEWIRE_VM_RESTORE_GENERATION` for a newly created
/// `standard` fork from `hosted_snapshots.live_checkpoint_record`, returning
/// `None` (cold boot) on any missing, incompatible, or unreadable metadata.
pub(super) async fn resolve_snapshot_restore_generation(
    pool: &PgPool,
    cfg: &SandboxWorkerCfg,
    env: &EnvironmentRow,
    intent: &RenderingIntent,
) -> Option<u64> {
    if !env.never_ran
        || !matches!(
            env.runtime_profile.as_str(),
            RUNTIME_PROFILE_STANDARD | RUNTIME_PROFILE_METAL_V2
        )
        || env.isolation_tier != "standard"
    {
        return None;
    }
    let snapshot_id = env.source_snapshot_id.as_deref()?;
    let record: Option<serde_json::Value> = match sqlx::query_scalar(
        "SELECT live_checkpoint_record FROM hosted_snapshots
          WHERE id = $1 AND org_id = $2 AND state = 'ready'",
    )
    .bind(snapshot_id)
    .bind(&env.org_id)
    .fetch_optional(pool)
    .await
    {
        Ok(row) => row.flatten(),
        Err(error) => {
            tracing::warn!(
                environment_id = %env.id,
                snapshot_id,
                error = %error,
                "environment.create: failed to load snapshot live checkpoint metadata; cold-booting fork"
            );
            return None;
        }
    };
    let has_credential_projection = intent.identity.projection_selection_sha256.is_some();
    if has_credential_projection {
        tracing::info!(
            environment_id = %env.id,
            snapshot_id,
            "environment.create: cold-booting snapshot fork because a credential or secret projection is attached"
        );
        return None;
    }
    let generation = plan_snapshot_live_restore(
        &env.runtime_profile,
        &env.isolation_tier,
        cfg.standard_runtime.as_ref(),
        &intent.image,
        intent.shape,
        has_credential_projection,
        record.as_ref(),
    );
    if let Some(restore_generation) = generation {
        tracing::info!(
            environment_id = %env.id,
            snapshot_id,
            restore_generation,
            "environment.create: enabling Cloud Hypervisor --restore for compatible live snapshot fork"
        );
    }
    generation
}

#[derive(Debug, sqlx::FromRow)]
struct TargetForkCaptureRow {
    id: String,
    state: String,
    live_checkpoint_record: Option<serde_json::Value>,
}

/// If `env` is the target of an ephemeral live fork (`environment_fork_captures`),
/// attaches its `cw-fork-<id>` restore source and `vm_restore_generation` to
/// `intent`. Fails closed if the fork capture is still capturing, failed, or
/// deleting so `EnvironmentWorkflow("create")` never creates a blank Sandbox.
pub(in crate::worker) async fn apply_fork_capture_to_intent(
    pool: &PgPool,
    cfg: &SandboxWorkerCfg,
    env: &EnvironmentRow,
    intent: &mut RenderingIntent,
) -> anyhow::Result<bool> {
    if !env.never_ran || env.source_snapshot_id.is_some() {
        return Ok(false);
    }
    let row: Option<TargetForkCaptureRow> = sqlx::query_as(
        "SELECT id, state, live_checkpoint_record
           FROM environment_fork_captures
          WHERE target_environment_id = $1 AND org_id = $2
          ORDER BY created_at DESC
          LIMIT 1",
    )
    .bind(&env.id)
    .bind(&env.org_id)
    .fetch_optional(pool)
    .await?;
    let Some(row) = row else {
        return Ok(false);
    };
    anyhow::ensure!(
        row.state == "ready",
        "ephemeral fork capture {} for environment {} is {}, not ready",
        row.id,
        env.id,
        row.state
    );
    intent.identity.source_snapshot_id = Some(row.id.clone());
    intent.identity.source_capture_kind = Some(CaptureKind::EphemeralFork);
    let generation = plan_snapshot_live_restore(
        &env.runtime_profile,
        &env.isolation_tier,
        cfg.standard_runtime.as_ref(),
        &intent.image,
        intent.shape,
        intent.identity.projection_selection_sha256.is_some(),
        row.live_checkpoint_record.as_ref(),
    );
    if let Some(restore_generation) = generation {
        tracing::info!(
            environment_id = %env.id,
            fork_capture_id = %row.id,
            restore_generation,
            "environment.create: enabling Cloud Hypervisor --restore for direct ephemeral live fork"
        );
    }
    intent.identity.vm_restore_generation = generation;
    Ok(true)
}

/// Clears `CODEWIRE_VM_RESTORE_GENERATION` from a newly started `standard`
/// snapshot-fork or ephemeral-live-fork Sandbox under `authority` fencing once
/// `entered_running` is true so any later Pod restart or stop/start never
/// re-attempts snapshot restore and a stale create activity can never clobber
/// a newer operation's restore generation (#7242, #6819). Also logs the
/// host-observed `vm-snapshot-record` restore/fallback outcome when present
/// and marks any ephemeral fork capture `'deleting'` so its `cw-fork-<id>`
/// VolumeSnapshot is deleted immediately.
pub(super) async fn finalize_snapshot_restore(
    pool: &PgPool,
    runtime: Option<&std::sync::Arc<dyn RuntimeDriver>>,
    authority: &ActivityAuthority,
    backend: Option<&BackendRow>,
    env: &EnvironmentRow,
    pod_name: &str,
) -> Option<String> {
    let ephemeral_fork_id =
        match crate::worker::forks::mark_target_fork_deleting(pool, &env.id).await {
            Ok(id) => id,
            Err(error) => {
                tracing::warn!(
                    environment_id = %env.id,
                    error = %error,
                    "environment.create: failed to mark ephemeral fork capture for deletion"
                );
                None
            }
        };
    let (Some(runtime), Some(backend)) = (runtime, backend) else {
        return ephemeral_fork_id;
    };
    if !matches!(
        env.runtime_profile.as_str(),
        RUNTIME_PROFILE_STANDARD | RUNTIME_PROFILE_METAL_V2
    ) || (env.source_snapshot_id.is_none() && ephemeral_fork_id.is_none())
    {
        return ephemeral_fork_id;
    }
    let placement = Placement::new(&backend.namespace);
    if !pod_name.trim().is_empty() {
        // Fetching kubelet Pod logs to emit the observational restore/fallback
        // log line adds ~700ms synchronously to `mark_running`; run it in the
        // background so the environment transitions to `running` immediately.
        let runtime = std::sync::Arc::clone(runtime);
        let placement = placement.clone();
        let pod_name = pod_name.to_owned();
        let env_id = env.id.clone();
        tokio::spawn(async move {
            if let Ok(log) = runtime
                .runtime_log_since(
                    &placement,
                    &pod_name,
                    snapshot_records::READ_WINDOW,
                    snapshot_records::READ_LIMIT_BYTES,
                )
                .await
            {
                let parsed = snapshot_records::read(&log);
                match parsed.last_any_restore_outcome() {
                    Some(SnapshotRecord::Restored(record)) => {
                        tracing::info!(
                            environment_id = %env_id,
                            restore_generation = record.restore_generation,
                            "environment.create: observed host-side vm-snapshot-record restored"
                        );
                    }
                    Some(SnapshotRecord::Fallback(record)) => {
                        tracing::warn!(
                            environment_id = %env_id,
                            restore_generation = record.restore_generation,
                            reason = %record.reason,
                            "environment.create: live snapshot fork fell back to cold boot"
                        );
                    }
                    _ => {}
                }
            }
        });
    }
    if !crate::sandbox::direct_pool::is_direct_claim_name(&backend.claim_name)
        && let Err(error) = authority
            .run_external_mutation(
                &["running"],
                runtime.set_vm_restore_generation(&placement, &env.id, None),
            )
            .await
    {
        tracing::warn!(
            environment_id = %env.id,
            error = %error,
            "environment.create: failed to clear CODEWIRE_VM_RESTORE_GENERATION after snapshot fork start"
        );
    }
    ephemeral_fork_id
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sandbox::runtime_config::WorkspaceDiskConfig;

    const RUNTIME_DIGEST_A: &str =
        "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const RUNTIME_DIGEST_B: &str =
        "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const WORKSPACE_IMAGE: &str = "registry.example/workspace@sha256:1111111111111111111111111111111111111111111111111111111111111111";
    const DISK_IMAGE: &str = "registry.example/disk@sha256:2222222222222222222222222222222222222222222222222222222222222222";
    const ROOT_HASH_A: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
    const ROOT_HASH_B: &str = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";
    const SALT_A: &str = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
    const SALT_B: &str = "ffffffffffffffffffffffffffffffff";

    fn standard_runtime(runtime_digest: &str, root_hash: &str, salt: &str) -> StandardRuntime {
        StandardRuntime::from_config(
            &format!("registry.example/pod-runtime@{runtime_digest}"),
            &[WorkspaceDiskConfig {
                workspace_image: WORKSPACE_IMAGE.to_owned(),
                disk_image: DISK_IMAGE.to_owned(),
                verity_root_hash: root_hash.to_owned(),
                verity_salt: salt.to_owned(),
                dm_verity_root_hash: None,
                dm_verity_data_blocks: None,
            }],
        )
        .unwrap()
    }

    fn sample_meta() -> serde_json::Value {
        LiveCheckpointMetadata {
            restore_generation: 7,
            vmm_sha256: "1".repeat(64),
            runtime_image_digest: RUNTIME_DIGEST_A.to_owned(),
            image_disk_id: ROOT_HASH_A.to_owned(),
            build_id: SALT_A.to_owned(),
            config_sha256: "2".repeat(64),
            state_sha256: "3".repeat(64),
            memory_bytes: 4_294_967_296,
            vcpu_count: 2,
            memory_mib: 4096,
            disk_gib: 20,
            at_unix_ms: 1_764_249_000_000,
            ca_cert_sha256: None,
        }
        .to_metadata_json()
    }

    fn shape(cpu_millicores: i64, memory_mib: i64, disk_gib: i64) -> WorkspaceShape {
        WorkspaceShape {
            cpu_millicores,
            memory_mib,
            disk_gib,
        }
    }

    #[test]
    fn plan_snapshot_live_restore_requires_exact_runtime_disk_and_shape_match() {
        let rt = standard_runtime(RUNTIME_DIGEST_A, ROOT_HASH_A, SALT_A);
        let meta = sample_meta();

        // Exact match without credential projection injects generation 7.
        assert_eq!(
            plan_snapshot_live_restore(
                RUNTIME_PROFILE_STANDARD,
                "standard",
                Some(&rt),
                WORKSPACE_IMAGE,
                shape(2000, 4096, 20),
                false,
                Some(&meta),
            ),
            Some(7)
        );

        // Exact-size snapshot fork WITH a credential/secret projection must
        // cold-boot so the daemon initializes its profile ingress, hotsync,
        // and launch process directory cleanly (both standard and metal-v2).
        assert_eq!(
            plan_snapshot_live_restore(
                RUNTIME_PROFILE_STANDARD,
                "standard",
                Some(&rt),
                WORKSPACE_IMAGE,
                shape(2000, 4096, 20),
                true,
                Some(&meta),
            ),
            None
        );
        assert_eq!(
            plan_snapshot_live_restore(
                RUNTIME_PROFILE_METAL_V2,
                "standard",
                None,
                WORKSPACE_IMAGE,
                shape(2000, 4096, 20),
                true,
                Some(&meta),
            ),
            None
        );
        assert_eq!(
            plan_snapshot_live_restore(
                RUNTIME_PROFILE_METAL_V2,
                "standard",
                None,
                WORKSPACE_IMAGE,
                shape(2000, 4096, 20),
                false,
                Some(&meta),
            ),
            Some(7)
        );

        // Resized snapshot fork WITH a credential/secret projection also cold-boots.
        assert_eq!(
            plan_snapshot_live_restore(
                RUNTIME_PROFILE_STANDARD,
                "standard",
                Some(&rt),
                WORKSPACE_IMAGE,
                shape(2000, 4096, 21),
                true,
                Some(&meta),
            ),
            None
        );

        // Missing or corrupt metadata falls back to cold boot (None).
        assert_eq!(
            plan_snapshot_live_restore(
                RUNTIME_PROFILE_STANDARD,
                "standard",
                Some(&rt),
                WORKSPACE_IMAGE,
                shape(2000, 4096, 20),
                false,
                None,
            ),
            None
        );
        assert_eq!(
            plan_snapshot_live_restore(
                RUNTIME_PROFILE_STANDARD,
                "standard",
                Some(&rt),
                WORKSPACE_IMAGE,
                shape(2000, 4096, 20),
                false,
                Some(&serde_json::json!({"bad": true})),
            ),
            None
        );

        // Non-standard profile or confidential tier never restores.
        assert_eq!(
            plan_snapshot_live_restore(
                "commodity",
                "standard",
                Some(&rt),
                WORKSPACE_IMAGE,
                shape(2000, 4096, 20),
                false,
                Some(&meta),
            ),
            None
        );
        assert_eq!(
            plan_snapshot_live_restore(
                RUNTIME_PROFILE_STANDARD,
                "confidential",
                Some(&rt),
                WORKSPACE_IMAGE,
                shape(2000, 4096, 20),
                false,
                Some(&meta),
            ),
            None
        );

        // metal-v2 accepts exact shape match without requiring a K8s StandardRuntime,
        // and still rejects confidential isolation or shape mismatch.
        assert_eq!(
            plan_snapshot_live_restore(
                RUNTIME_PROFILE_METAL_V2,
                "standard",
                None,
                WORKSPACE_IMAGE,
                shape(2000, 4096, 20),
                false,
                Some(&meta),
            ),
            Some(7)
        );
        assert_eq!(
            plan_snapshot_live_restore(
                RUNTIME_PROFILE_METAL_V2,
                "standard",
                None,
                WORKSPACE_IMAGE,
                shape(4000, 4096, 20),
                false,
                Some(&meta),
            ),
            None
        );
        assert_eq!(
            plan_snapshot_live_restore(
                RUNTIME_PROFILE_METAL_V2,
                "confidential",
                None,
                WORKSPACE_IMAGE,
                shape(2000, 4096, 20),
                false,
                Some(&meta),
            ),
            None
        );

        // Runtime digest mismatch -> None.
        let newer_rt = standard_runtime(RUNTIME_DIGEST_B, ROOT_HASH_A, SALT_A);
        assert_eq!(
            plan_snapshot_live_restore(
                RUNTIME_PROFILE_STANDARD,
                "standard",
                Some(&newer_rt),
                WORKSPACE_IMAGE,
                shape(2000, 4096, 20),
                false,
                Some(&meta),
            ),
            None
        );

        // Image disk root hash or salt mismatch -> None.
        let other_disk = standard_runtime(RUNTIME_DIGEST_A, ROOT_HASH_B, SALT_A);
        assert_eq!(
            plan_snapshot_live_restore(
                RUNTIME_PROFILE_STANDARD,
                "standard",
                Some(&other_disk),
                WORKSPACE_IMAGE,
                shape(2000, 4096, 20),
                false,
                Some(&meta),
            ),
            None
        );
        let other_salt = standard_runtime(RUNTIME_DIGEST_A, ROOT_HASH_A, SALT_B);
        assert_eq!(
            plan_snapshot_live_restore(
                RUNTIME_PROFILE_STANDARD,
                "standard",
                Some(&other_salt),
                WORKSPACE_IMAGE,
                shape(2000, 4096, 20),
                false,
                Some(&meta),
            ),
            None
        );

        // vCPU, memory, or disk_gib shape mismatch -> None.
        assert_eq!(
            plan_snapshot_live_restore(
                RUNTIME_PROFILE_STANDARD,
                "standard",
                Some(&rt),
                WORKSPACE_IMAGE,
                shape(4000, 4096, 20),
                false,
                Some(&meta),
            ),
            None
        );
        assert_eq!(
            plan_snapshot_live_restore(
                RUNTIME_PROFILE_STANDARD,
                "standard",
                Some(&rt),
                WORKSPACE_IMAGE,
                shape(2000, 8192, 20),
                false,
                Some(&meta),
            ),
            None
        );
        assert_eq!(
            plan_snapshot_live_restore(
                RUNTIME_PROFILE_STANDARD,
                "standard",
                Some(&rt),
                WORKSPACE_IMAGE,
                shape(2000, 4096, 60),
                false,
                Some(&meta),
            ),
            None
        );

        // oci-pull rejects BOTH current and retired published ImageDisk hashes,
        // accepting only the explicit CUSTOM_IMAGE_DISK_ID_SENTINEL.
        let oci_rt = rt.with_arbitrary_images(true);
        assert_eq!(
            plan_snapshot_live_restore(
                RUNTIME_PROFILE_STANDARD,
                "standard",
                Some(&oci_rt),
                "ghcr.io/example/custom:latest",
                shape(2000, 4096, 20),
                false,
                Some(&meta),
            ),
            None
        );
        let retired_disk_meta = LiveCheckpointMetadata {
            restore_generation: 7,
            vmm_sha256: "1".repeat(64),
            runtime_image_digest: RUNTIME_DIGEST_A.to_owned(),
            image_disk_id: "9".repeat(64),
            build_id: SALT_A.to_owned(),
            config_sha256: "2".repeat(64),
            state_sha256: "3".repeat(64),
            memory_bytes: 4_294_967_296,
            vcpu_count: 2,
            memory_mib: 4096,
            disk_gib: 20,
            at_unix_ms: 1_764_249_000_000,
            ca_cert_sha256: None,
        }
        .to_metadata_json();
        assert_eq!(
            plan_snapshot_live_restore(
                RUNTIME_PROFILE_STANDARD,
                "standard",
                Some(&oci_rt),
                "ghcr.io/example/custom:latest",
                shape(2000, 4096, 20),
                false,
                Some(&retired_disk_meta),
            ),
            None
        );
        let custom_disk_meta = LiveCheckpointMetadata {
            restore_generation: 7,
            vmm_sha256: "1".repeat(64),
            runtime_image_digest: RUNTIME_DIGEST_A.to_owned(),
            image_disk_id: CUSTOM_IMAGE_DISK_ID_SENTINEL.to_owned(),
            build_id: SALT_A.to_owned(),
            config_sha256: "2".repeat(64),
            state_sha256: "3".repeat(64),
            memory_bytes: 4_294_967_296,
            vcpu_count: 2,
            memory_mib: 4096,
            disk_gib: 20,
            at_unix_ms: 1_764_249_000_000,
            ca_cert_sha256: None,
        }
        .to_metadata_json();
        assert_eq!(
            plan_snapshot_live_restore(
                RUNTIME_PROFILE_STANDARD,
                "standard",
                Some(&oci_rt),
                "ghcr.io/example/custom:latest",
                shape(2000, 4096, 20),
                false,
                Some(&custom_disk_meta),
            ),
            Some(7)
        );
    }
}
