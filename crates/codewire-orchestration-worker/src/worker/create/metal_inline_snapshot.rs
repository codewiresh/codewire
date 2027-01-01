//! Single-pass inline `metal-v2` local CoW snapshot restore & live-fork target
//! start fast path (D3A, #8839).
//!
//! Eliminates Temporal workflow scheduling, the 5-pass `run_environment_create`
//! loop, and `wait_with_early_bind` polling on same-node `metal-v2` snapshot
//! restores (`POST /environments` with `source_snapshot_id`) and direct
//! ephemeral live forks (`ForkEnvironment`):
//!
//! 1. Pre-commits `sandbox_environment_backend` + `sandbox_workspace_bindings`
//!    for the deterministic `(vm_id, pre_claim_uid)` BEFORE calling
//!    `POST /v1/vms?sync_live_restore=true`, so the restored guest's
//!    `BindWorkspace` RPC succeeds on attempt #1 with zero backoff.
//! 2. Launches `LaunchMode::CaptureRestore` synchronously on the owning
//!    `cw-metal-worker` node (falling back seamlessly if an older worker returns
//!    `VmPhase::Creating`).
//! 3. Reads `cw-daemon` readiness, commits `TX3` (`creating -> running`, folded
//!    no-op setup completion, inline claim done, org mutation lease release) in
//!    one Postgres transaction, and runs `finalize_snapshot_restore`.
//!
//! Security & fail-closed invariants:
//! - Confidential SEV-SNP sandboxes are never eligible.
//! - Sandboxes with application secrets fall back to the full durable path.
//! - Credentialed snapshot forks keep `plan_snapshot_live_restore == None`
//!   (cold boot) and verify `verify_inline_interception_and_front_door`.
//! - Any error or timeout releases pre-committed bindings, marks the inline
//!   claim done, and hands off cleanly to Temporal on the same generation.

use std::time::Instant;

use codewire_server_core::org_deletion::OrganizationMutationLeaseHandle;

use super::super::activity_authority::{ActivityAuthority, await_external_mutation};
use super::super::env_data::{EnvironmentRow, load_backend_row, load_environment};
use super::super::start_timing::{
    duration_ms, record_create_milestone, start_profile, with_since_accepted,
};
use super::super::workspace_binding::pod_scope_capture;
use super::direct_warm::{InlineCreatedAudit, SinglePassCreateTarget, SinglePassCreateTx3Input};
use super::metal_inline::{
    build_metal_inline_binding_spec, commit_credentialed_inline_tx1,
    commit_metal_inline_tx3_with_interception_fallback, inline_daemon_readiness_from_claim,
    needed_inline_front_door_hosts, read_metal_daemon_readiness,
    release_precommitted_credentialed_inline_tx1, resolve_creator_git_identity,
};
use super::{
    CREATE_MUTATION_STATES, CreateHandover, create_command_cancelled, environment_claim_opts,
    environment_rendering_intent, load_environment_template_config_for_runtime,
    observe_create_stage, populate_claim_opts_volumes, ready_timeout_for_environment,
    resolve_environment_template_config_in_memory, snapshot_restore,
};
use crate::runtime::Placement;
use crate::sandbox::host_keys::RecordedHostKeys;
use crate::sandbox::template::RUNTIME_PROFILE_METAL_V2;
use crate::start_metrics::{CreateMilestone, StartPath, StartStage};
use crate::worker::{JobPayload, WorkerContext};

/// Pure eligibility gate for the single-pass `metal-v2` inline snapshot or
/// live-fork restore fast path.
pub(crate) fn can_single_pass_metal_snapshot_restore(env: &EnvironmentRow) -> bool {
    env.runtime_profile == RUNTIME_PROFILE_METAL_V2
        && env.env_type == "sandbox"
        && env.isolation_tier != "confidential"
        && env.project_spec.secrets.is_empty()
        && !create_command_cancelled(&env.state, &env.desired_state)
}

/// Optional in-memory context passed from `POST /environments` or
/// `fork_local_metal_core` into [`try_metal_v2_inline_snapshot_restore`].
pub struct MetalInlineSnapshotRestoreContext<'a> {
    pub prefetched_row: Option<EnvironmentRow>,
    pub prefetched_template_config: Option<(String, String)>,
    pub org_mutation_lease: Option<&'a OrganizationMutationLeaseHandle>,
    pub created_audit: Option<InlineCreatedAudit>,
    pub accepted_at: Instant,
}

/// Executes a single-pass `metal-v2` inline restore from a local kept CoW
/// snapshot (`hosted_snapshots`) or ready ephemeral fork capture
/// (`environment_fork_captures`) after `ActivityAuthority::claim_inline_creating`
/// has claimed generation 1.
#[tracing::instrument(level = "debug", skip_all, fields(environment_id = %payload.environment_id))]
pub async fn try_metal_v2_inline_snapshot_restore(
    ctx: &WorkerContext,
    payload: &JobPayload,
    authority: &ActivityAuthority,
    inline: MetalInlineSnapshotRestoreContext<'_>,
) -> anyhow::Result<Option<CreateHandover>> {
    let env_id = payload.environment_id.as_str();
    let runtime = ctx.require_runtime()?;

    let mut row = match inline.prefetched_row {
        Some(mut row) => {
            if row.state == "pending" {
                row.state = "creating".to_owned();
            }
            row.operation_generation = authority.operation_generation();
            row
        }
        None => load_environment(&ctx.pool, env_id).await?,
    };
    let Some(pre_captured) = pod_scope_capture(&row) else {
        return Ok(None);
    };
    if !can_single_pass_metal_snapshot_restore(&row) {
        return Ok(None);
    }

    let resolve_started = Instant::now();
    let (image_ref, template_base) = match resolve_environment_template_config_in_memory(
        ctx.sandbox_cfg.standard_runtime.as_ref(),
        &row,
        inline.prefetched_template_config.as_ref(),
    ) {
        Some(cfg) => cfg,
        None => {
            load_environment_template_config_for_runtime(
                &ctx.pool,
                ctx.sandbox_cfg.standard_runtime.as_ref(),
                &row,
            )
            .await?
        }
    };
    let mut intent = environment_rendering_intent(
        &image_ref,
        &template_base,
        &row,
        authority.operation_generation(),
    )?;
    let mut claim_opts = environment_claim_opts(
        &image_ref,
        &template_base,
        &row,
        authority.operation_generation(),
    );

    if row.source_snapshot_id.is_some() {
        let (restore_gen, volumes_res) = tokio::join!(
            snapshot_restore::resolve_snapshot_restore_generation(
                &ctx.pool,
                &ctx.sandbox_cfg,
                &row,
                &intent,
            ),
            populate_claim_opts_volumes(&ctx.pool, env_id, &mut claim_opts),
        );
        volumes_res?;
        intent.identity.vm_restore_generation = restore_gen;
    } else {
        let (fork_res, volumes_res) = tokio::join!(
            snapshot_restore::apply_fork_capture_to_intent(
                &ctx.pool,
                &ctx.sandbox_cfg,
                &row,
                &mut intent,
            ),
            populate_claim_opts_volumes(&ctx.pool, env_id, &mut claim_opts),
        );
        volumes_res?;
        if !fork_res? {
            return Ok(None);
        }
    }

    runtime.check_rendering(&intent)?;
    if let Err(err) = runtime.check_runtime_profile(&intent) {
        anyhow::bail!("runtime profile: {err}");
    }

    let (r2_res, creator_git_identity) = tokio::join!(
        super::super::snapshots::prepare_metal_snapshot_r2_download_for_claim(
            ctx,
            &row,
            &mut claim_opts,
            super::super::snapshots::FRESH_SNAPSHOT_R2_WAIT_TIMEOUT,
        ),
        resolve_creator_git_identity(&ctx.pool, env_id),
    );
    r2_res?;
    let resolve_elapsed = resolve_started.elapsed();

    let placement = Placement::new(RUNTIME_PROFILE_METAL_V2);
    let profile = start_profile(&ctx.sandbox_cfg, &row);
    let expected_vm_id = claim_opts
        .claim_name_override
        .clone()
        .unwrap_or_else(|| crate::sandbox::claim_name(env_id));
    let pre_claim_uid = uuid::Uuid::new_v4().to_string();
    claim_opts.claim_uid_override = Some(pre_claim_uid.clone());
    // When `vm_restore_generation` is set, pre-committing the binding below
    // lets `cw-metal-worker` run `CaptureRestore` synchronously and return
    // `VmPhase::Running` as soon as `rebind-ok\n` arrives. For non-credentialed
    // live restores, also attach `SignedInlineBinding` so the restored guest
    // rebinds locally over vsock instead of blocking on `BindWorkspace` +
    // `EgressService.Admit` network round-trips.
    claim_opts.sync_live_restore = intent.identity.vm_restore_generation.is_some();
    let has_credentials = row.project_spec.credentials.is_some();
    let wants_interception = has_credentials && ctx.front_doors.is_some();
    if claim_opts.sync_live_restore && !has_credentials {
        claim_opts.inline_binding = build_metal_inline_binding_spec(
            &ctx.sandbox_cfg.session_secret,
            env_id,
            &row,
            &pre_captured,
            false,
            creator_git_identity,
            Some(pre_claim_uid.as_str()),
        );
    }

    runtime
        .prepare_cold_claim(&placement, &intent, &claim_opts, None)
        .await?;

    let host_key_notify = ctx
        .host_key_notifications
        .as_ref()
        .map(|hub| hub.subscribe(env_id));

    // Pre-commit `sandbox_environment_backend` + `sandbox_workspace_bindings`
    // BEFORE `POST /v1/vms` so the restored guest's `BindWorkspace` RPC hits a
    // committed row on attempt #1 with zero early-bind poll lag.
    let bind_started = Instant::now();
    let (locked_env, active_managed_clients_encoded) = commit_credentialed_inline_tx1(
        authority,
        env_id,
        &expected_vm_id,
        &pre_claim_uid,
        wants_interception,
        None,
        bind_started,
    )
    .await?;
    row = locked_env;
    if let Some(notifications) = &ctx.binding_notifications {
        notifications.notify(&pre_claim_uid);
    }
    let tx1_bind_elapsed = bind_started.elapsed();
    observe_create_stage(
        StartStage::WorkspaceBind,
        StartPath::Cold,
        profile,
        tx1_bind_elapsed,
    );

    let ca_prewarm = if wants_interception && let Some(cas) = ctx.interception_cas.clone() {
        let pod_uid = pre_claim_uid.clone();
        let pod_name = expected_vm_id.clone();
        let env_id_owned = env_id.to_owned();
        Some(tokio::spawn(async move {
            if let Err(error) = cas.ensure(&pod_uid, &pod_name).await {
                tracing::debug!(
                    environment_id = %env_id_owned,
                    pod_uid = %pod_uid,
                    %error,
                    "metal-v2 snapshot restore interception CA pre-warm did not complete"
                );
            }
        }))
    } else {
        None
    };

    let claim_started = Instant::now();
    let created = match await_external_mutation(runtime.claim_with_details(&placement, &claim_opts))
        .await
    {
        Ok(created) => created,
        Err(err) => {
            if let Some(handle) = ca_prewarm {
                handle.abort();
            }
            if !claim_opts.volumes.is_empty() {
                let _ = codewire_orchestration_core::volumes::release_environment_volumes(
                    &ctx.pool, env_id,
                )
                .await;
            }
            if let Err(cleanup_err) =
                release_precommitted_credentialed_inline_tx1(&ctx.pool, env_id, &pre_claim_uid)
                    .await
            {
                tracing::warn!(
                    environment_id = env_id,
                    pod_uid = %pre_claim_uid,
                    error = %cleanup_err,
                    "failed to release pre-committed metal-v2 snapshot binding after claim error"
                );
            }
            return Err(err);
        }
    };
    if !claim_opts.volumes.is_empty()
        && let Some(node_name) = created.node_name.as_deref()
    {
        codewire_orchestration_core::volumes::record_attached_volumes_node(
            &ctx.pool, env_id, node_name,
        )
        .await?;
    }
    let claim_elapsed = claim_started.elapsed();
    observe_create_stage(
        StartStage::CreateClaim,
        StartPath::Cold,
        profile,
        claim_elapsed,
    );

    let inline_daemon_readiness = inline_daemon_readiness_from_claim(&created);
    let folded_readiness = inline_daemon_readiness.is_some();
    let inline_bound = created.inline_bound;
    let inline_daemon_ready = created.daemon_ready;
    let inline_host_key = created
        .host_public_key_openssh
        .filter(|key| crate::workspace_binding::valid_host_key(key));
    let vm_id = created.claim.name;
    let claim_uid = created.claim.uid;
    let claimed_member_ip = created.member_ip.filter(|ip| !ip.is_empty());
    let claimed_node_name = created.node_name.filter(|n| !n.trim().is_empty());
    if inline_host_key.is_some()
        && let Some(hub) = &ctx.host_key_notifications
    {
        hub.notify(env_id);
    }

    // If a 409 Conflict adopted an already-existing VM with a different UID,
    // swap the pre-committed binding over to the adopted `(vm_id, claim_uid)`.
    if claim_uid != pre_claim_uid || vm_id != expected_vm_id {
        if let Some(handle) = ca_prewarm {
            handle.abort();
        }
        release_precommitted_credentialed_inline_tx1(&ctx.pool, env_id, &pre_claim_uid).await?;
        let (locked_env, _) = commit_credentialed_inline_tx1(
            authority,
            env_id,
            &vm_id,
            &claim_uid,
            wants_interception,
            None,
            bind_started,
        )
        .await?;
        row = locked_env;
        if let Some(notifications) = &ctx.binding_notifications {
            notifications.notify(&claim_uid);
        }
    }

    let gateway_started = Instant::now();
    let ready_timeout = ready_timeout_for_environment(&ctx.sandbox_cfg, &row);
    let host_keys = RecordedHostKeys(&ctx.pool);
    let ((proven_pod_uid, pod_ip), daemon) = authority
        .run_while_authoritative_for_states_after_commit(CREATE_MUTATION_STATES, async {
            let prove_ip_fut = async {
                // When the synchronous live restore already acked inline
                // binding and daemon readiness and returned the VM's virtual
                // IP, skip the redundant `GET /v1/vms/{vm_id}` RTT.
                if inline_bound
                    && inline_daemon_ready
                    && let Some(ip) = claimed_member_ip.as_ref()
                {
                    return Ok::<_, anyhow::Error>((claim_uid.clone(), ip.clone()));
                }
                let member = runtime.observe_member(&placement, &vm_id).await?;
                if let Some(member) = member
                    && member.phase.as_deref() == Some("Running")
                    && member.uid.as_deref() == Some(claim_uid.as_str())
                    && !member.ip.is_empty()
                {
                    return Ok::<_, anyhow::Error>((claim_uid.clone(), member.ip));
                }
                let proven = runtime
                    .prove_access_fast(
                        &placement,
                        env_id,
                        ready_timeout,
                        &host_keys,
                        ctx.host_key_notifications.clone(),
                        None,
                    )
                    .await?;
                let ip = match claimed_member_ip {
                    Some(ip) => ip,
                    None => runtime
                        .observe_member(&placement, &vm_id)
                        .await?
                        .map(|m| m.ip)
                        .unwrap_or_default(),
                };
                anyhow::ensure!(!ip.is_empty(), "metal VM {vm_id} reported empty virtual IP");
                Ok((proven, ip))
            };
            // For synchronous live restores (`sync_live_restore = true`),
            // reuse the inline-acked readiness when present; otherwise overlap
            // `prove_ip_fut` with `read_metal_daemon_readiness` (passing
            // `inline_bound` so inline-bound restores never sleep waiting for
            // `host_key_notify`).
            let daemon_fut = async {
                if let Some(folded) = inline_daemon_readiness {
                    return Some(folded);
                }
                read_metal_daemon_readiness(ctx, env_id, &claim_uid, inline_bound, host_key_notify)
                    .await
            };
            let (prove_res, daemon) = tokio::join!(prove_ip_fut, daemon_fut);
            Ok((prove_res?, daemon))
        })
        .await?;

    let gateway_elapsed = gateway_started.elapsed();
    let accepted = Some(inline.accepted_at.elapsed());
    observe_create_stage(
        StartStage::AccessReady,
        StartPath::Cold,
        profile,
        gateway_elapsed,
    );
    if let Some(since) = accepted {
        record_create_milestone(
            env_id,
            CreateMilestone::AccessReady,
            StartPath::Cold,
            profile,
            since,
        );
    }

    let gateway_meta = with_since_accepted(
        Some(serde_json::json!({
            "duration_ms": duration_ms(gateway_elapsed),
            "namespace": RUNTIME_PROFILE_METAL_V2,
        })),
        accepted,
    );
    let (daemon_ready, defaults_generation, daemon_msg_meta) = match daemon {
        Some(d) => (
            d.state == "ready",
            d.defaults_generation,
            Some(super::super::setup::daemon_ready_log(&d)),
        ),
        None => (false, None, None),
    };
    let require_interception_hosts = if wants_interception {
        anyhow::ensure!(
            daemon_ready,
            "metal-v2 credentialed snapshot restore: daemon did not become ready"
        );
        Some(needed_inline_front_door_hosts(
            &active_managed_clients_encoded,
        )?)
    } else {
        None
    };

    let (created_audit_event, created_audit_done) = inline
        .created_audit
        .map(InlineCreatedAudit::into_parts)
        .unzip();

    let tx3_started = Instant::now();
    let committed = commit_metal_inline_tx3_with_interception_fallback(
        &ctx.pool,
        authority,
        env_id,
        &active_managed_clients_encoded,
        SinglePassCreateTx3Input {
            target: SinglePassCreateTarget {
                namespace: RUNTIME_PROFILE_METAL_V2.to_owned(),
                claim_name: vm_id.clone(),
                claim_uid: claim_uid.clone(),
                pod_name: vm_id.clone(),
                pod_uid: claim_uid,
                pod_ip,
                node_name: claimed_node_name,
            },
            prefetched_env: Some(row.clone()),
            proven_pod_uid,
            create_claim_meta: None,
            gateway_meta,
            daemon_ready,
            defaults_generation,
            daemon_msg_meta,
            accepted,
            org_mutation_lease_id: inline
                .org_mutation_lease
                .map(|handle| handle.lease_id().to_owned()),
            created_audit_event,
            deferred_metal_binding: None,
            inline_host_key,
            require_interception_hosts,
        },
    )
    .await?;
    let tx3_elapsed = tx3_started.elapsed();

    if committed.org_mutation_lease_released
        && let Some(lease_handle) = inline.org_mutation_lease
    {
        lease_handle.mark_released_atomically();
    }
    if committed.created_audit_recorded
        && let Some(done) = created_audit_done
    {
        done.store(true, std::sync::atomic::Ordering::Release);
    }

    // Finalize snapshot/fork restore metadata (clear `restore_generation` and
    // mark any ephemeral `environment_fork_captures` row for immediate cleanup).
    let finalize_started = Instant::now();
    let backend = load_backend_row(&ctx.pool, env_id).await.ok();
    if let Some(fork_id) = snapshot_restore::finalize_snapshot_restore(
        &ctx.pool,
        ctx.runtime.as_ref(),
        authority,
        backend.as_ref(),
        &row,
        &vm_id,
    )
    .await
    {
        // Delete ephemeral fork capture in the background; fall back to
        // Postgres `orchestration_jobs` (`fork_delete`) if immediate cleanup fails.
        let pool_bg = ctx.pool.clone();
        let runtime_bg = ctx.runtime.clone();
        tokio::spawn(async move {
            let deleted = match runtime_bg.as_deref() {
                Some(rt) => {
                    let placement = Placement::new(RUNTIME_PROFILE_METAL_V2);
                    crate::worker::forks::delete_fork_capture_with(
                        &pool_bg, rt, &placement, &fork_id,
                    )
                    .await
                    .is_ok()
                }
                None => false,
            };
            if !deleted {
                let job_req = crate::worker::jobs::EnqueueJobRequest::new(
                    crate::worker::jobs::JobKind::ForkDelete,
                    &fork_id,
                );
                if let Err(err) = crate::worker::jobs::store::enqueue_job(&pool_bg, &job_req).await
                {
                    tracing::warn!(
                        fork_id = %fork_id,
                        error = %err,
                        "inline fork restore: failed to enqueue fallback fork_delete job"
                    );
                }
            }
        });
    }
    let finalize_elapsed = finalize_started.elapsed();

    let handover = committed.handover;
    if handover.setup_completed() {
        if let Some(since) = accepted {
            record_create_milestone(
                env_id,
                CreateMilestone::SetupComplete,
                StartPath::Cold,
                profile,
                since,
            );
        }
        tracing::info!(
            environment_id = env_id,
            restore_live = intent.identity.vm_restore_generation.is_some(),
            inline_bound,
            folded_readiness,
            resolve_ms = duration_ms(resolve_elapsed),
            tx1_bind_ms = duration_ms(tx1_bind_elapsed),
            claim_ms = duration_ms(claim_elapsed),
            gateway_ms = duration_ms(gateway_elapsed),
            tx3_commit_ms = duration_ms(tx3_elapsed),
            finalize_ms = duration_ms(finalize_elapsed),
            elapsed_ms = duration_ms(inline.accepted_at.elapsed()),
            "metal-v2 snapshot/fork restore completed inline"
        );
    }
    Ok(Some(handover))
}
