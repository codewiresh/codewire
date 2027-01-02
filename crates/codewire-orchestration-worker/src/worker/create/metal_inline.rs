//! Single-pass inline `metal-v2` create fast path (#8109).
//!
//! Plain non-confidential `metal-v2` creates (both default `systemd` workspace
//! images and arbitrary OCI images) skip the 5-iteration `run_environment_create`
//! state machine, its ~25 sequential Postgres queries, its 5 redundant worker
//! `GET /v1/vms/{vm_id}` probes, `start_inline_setup`, and the post-create
//! 11-table `Environment` reload:
//!
//! 1. Pre-claim in-memory resolution from the prefetched `EnvironmentRow` +
//!    preset template config (0 Postgres RTTs on the common path).
//! 2. `runtime.claim_with_details` (`POST /v1/vms`) outside any DB transaction.
//! 3. TX1: re-fence authority, record `(sandbox_claim_name, sandbox_claim_uid)`,
//!    insert the Pod-scoped `sandbox_workspace_bindings` row + `pg_notify`, and
//!    wake any parked in-process `BindWorkspace` RPC immediately.
//! 4. In parallel: fetch the VM's virtual IP (`observe_member`) and read
//!    `cw-daemon` readiness + `defaults_generation` over the metal daemon tunnel.
//! 5. TX3 (`commit_single_pass_create_tx3`): atomically update backend
//!    `pod_ip`/`pod_name`, transition `creating -> running`, fold no-op setup
//!    completion (`setup_phase = 2`, `setup_complete = true`), mark the inline
//!    claim done, release the org mutation lease, record the `Created` audit
//!    event, and return `DirectCreateApiSnapshot`.

use std::time::{Duration, Instant};

use codewire_server_core::org_deletion::OrganizationMutationLeaseHandle;

use super::super::activity_authority::{ActivityAuthority, await_external_mutation};
use super::super::env_data::{EnvironmentRow, load_environment};
use super::super::environment_auth::{WorkspaceCredentialScope, daemon_credential_for};
use super::super::setup::DaemonReadiness;
use super::super::start_timing::{
    duration_ms, record_create_milestone, start_profile, with_since_accepted,
};
use super::super::workspace_binding::{
    BindingRecord, fast_bind::FoldedBindLog, pod_scope_capture,
    write_binding_with_plain_interception_and_log,
};
use super::direct_warm::{
    DeferredMetalInlineBinding, InlineCreatedAudit, InlineInterceptionNotReady,
    SinglePassCreateTarget, SinglePassCreateTx3Input, commit_single_pass_create_tx3,
};
use super::{
    CREATE_MUTATION_STATES, CreateHandover, create_command_cancelled, environment_claim_opts,
    environment_rendering_intent, handle_environment_create_before_setup,
    load_environment_template_config_for_runtime, observe_create_stage,
    ready_timeout_for_environment, resolve_environment_template_config_in_memory,
};
use crate::runtime::Placement;
use crate::sandbox::host_keys::RecordedHostKeys;
use crate::sandbox::template::RUNTIME_PROFILE_METAL_V2;
use crate::start_metrics::{CreateMilestone, StartPath, StartStage};
use crate::worker::{JobPayload, WorkerContext};

/// Total budget for the post-bind `cw-daemon` readiness probe on `metal-v2`.
/// Sized to cover cold/golden-restore boots under sustained churn when the
/// warm pool is refilling (fast warm hits still return in ~100ms).
const METAL_DAEMON_STATUS_TIMEOUT: Duration = Duration::from_millis(8_000);
/// Retry window while `cw-daemon` finishes `BindWorkspace` and flips
/// `Starting -> Ready` with `WORKSPACE_DEFAULTS_DIAGNOSTIC`.
const METAL_DAEMON_RETRY_WINDOW: Duration = Duration::from_millis(7_500);
/// Tight poll cadence once `host_key_notifications` signals the guest bound.
const METAL_DAEMON_RETRY_POLL: Duration = Duration::from_millis(3);
/// Fallback wait before first tunnel probe when `host_key_notifications` is
/// unavailable or the host key was recorded on another replica.
const METAL_DAEMON_INITIAL_NOTIFY_WAIT: Duration = Duration::from_millis(25);
/// Retry window for `verify_inline_interception_and_front_door` when
/// `EgressService::Admit` is still committing `ca_given` / `front_door_hosts`
/// right after `TokensAck` returns `daemon_ready = true` (e.g. during 4c/16G
/// `virtio-mem` hot-resize or burst load).
const INLINE_INTERCEPTION_VERIFY_TIMEOUT: Duration = Duration::from_secs(2);
const INLINE_INTERCEPTION_VERIFY_POLL: Duration = Duration::from_millis(25);

/// Returns `true` only when `POST /v1/vms` already returned both the VM's
/// virtual IP and its SSH host public key (so TX3 will commit the host key
/// atomically). When `inline_host_key` is absent (cold boot, golden restore, or
/// `BindWorkspace` fallback), `prove_access_fast` must wait for the guest's
/// recorded host key before marking the environment `running`.
pub(super) fn can_short_circuit_metal_prove_access(
    claimed_member_ip: Option<&str>,
    inline_host_key: Option<&str>,
) -> bool {
    claimed_member_ip.is_some_and(|ip| !ip.is_empty()) && inline_host_key.is_some()
}

/// Credentialed `metal-v2` workspace binding already committed inside
/// `insert_environment`'s single durable Postgres transaction (#8613).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrecommittedMetalBinding {
    pub vm_id: String,
    pub claim_uid: String,
    pub wants_interception: bool,
    pub managed_credential_clients: String,
}

/// In-memory context carried from `POST /environments` into the single-pass
/// `metal-v2` inline create fast path.
pub struct MetalInlineCreateContext<'a> {
    pub prefetched_row: Option<EnvironmentRow>,
    pub prefetched_template_config: Option<(String, String)>,
    /// Creator's `(email, name)` prefetched inside `fast_insert`'s `env_ins`
    /// CTE (`Some(identity)` skips the extra `users` join RTT before boot).
    pub prefetched_creator_git_identity: Option<Option<(String, String)>>,
    /// Whether the create request attached any persistent volumes; when
    /// `false`, skips the `environment_volumes` query before `POST /v1/vms`.
    pub has_volumes: bool,
    pub precommitted_binding: Option<PrecommittedMetalBinding>,
    pub org_mutation_lease: Option<&'a OrganizationMutationLeaseHandle>,
    pub created_audit: Option<InlineCreatedAudit>,
    pub accepted_at: Instant,
    /// Control-plane admission/insert time elapsed before inline VM creation
    /// started, included in `create_claim` log metadata so CLI and log viewers
    /// can separate orchestration overhead from host VM creation.
    pub pre_inline_control_plane_ms: u64,
}

/// Pure eligibility gate for the single-pass `metal-v2` inline create path.
///
/// Both plain and credentialed (`project_spec.credentials.is_some()`)
/// non-confidential `metal-v2` sandboxes take the single-pass path (#8109):
/// credentialed sandboxes carry `SignedInlineBinding` with `interception` and
/// workspace defaults/git-identity, keep the guest's `EgressService::Admit`
/// per-Pod CA handshake gate intact, and verify `ca_given` + front-door host
/// coverage before TX3 transitions the environment to `running`.
///
/// Snapshot restores, forks, confidential sandboxes, and sandboxes carrying
/// application secrets (including host-bound secrets) fall back cleanly to
/// [`handle_environment_create_before_setup`].
pub(crate) fn can_single_pass_metal_inline_create(env: &EnvironmentRow) -> bool {
    env.runtime_profile == RUNTIME_PROFILE_METAL_V2
        && env.env_type == "sandbox"
        && env.isolation_tier != "confidential"
        && env.source_snapshot_id.is_none()
        && env.project_spec.secrets.is_empty()
        && !create_command_cancelled(&env.state, &env.desired_state)
}

/// Executes a single-pass `metal-v2` inline create after
/// `ActivityAuthority::claim_inline_creating` has already claimed generation 1,
/// transitioned `pending -> creating`, and inserted the `metal-v2` backend row.
#[tracing::instrument(level = "debug", skip_all, fields(environment_id = %payload.environment_id))]
pub async fn try_metal_v2_inline_create(
    ctx: &WorkerContext,
    payload: &JobPayload,
    authority: &ActivityAuthority,
    inline: MetalInlineCreateContext<'_>,
) -> anyhow::Result<Option<CreateHandover>> {
    let env_id = payload.environment_id.as_str();
    let runtime = ctx.require_runtime()?;

    let mut unused_precommitted = inline.precommitted_binding;

    let mut row = match inline.prefetched_row {
        Some(mut row) => {
            if row.state == "pending" {
                row.state = "creating".to_owned();
            }
            row.operation_generation = authority.operation_generation();
            row
        }
        None => match load_environment(&ctx.pool, env_id).await {
            Ok(row) => row,
            Err(err) => {
                release_unused_precommitted(&ctx.pool, env_id, unused_precommitted.take()).await;
                return Err(err);
            }
        },
    };
    if !can_single_pass_metal_inline_create(&row) || pod_scope_capture(&row).is_none() {
        release_unused_precommitted(&ctx.pool, env_id, unused_precommitted.take()).await;
        return handle_environment_create_before_setup(ctx, payload, authority).await;
    }

    let has_credentials = row.project_spec.credentials.is_some();
    let wants_interception = has_credentials && ctx.front_doors.is_some();
    let prefetched_git_identity = inline.prefetched_creator_git_identity;
    let (template_cfg_res, creator_git_identity) = tokio::join!(
        async {
            match resolve_environment_template_config_in_memory(
                ctx.sandbox_cfg.standard_runtime.as_ref(),
                &row,
                inline.prefetched_template_config.as_ref(),
            ) {
                Some(cfg) => Ok(cfg),
                None => {
                    load_environment_template_config_for_runtime(
                        &ctx.pool,
                        ctx.sandbox_cfg.standard_runtime.as_ref(),
                        &row,
                    )
                    .await
                }
            }
        },
        async {
            match prefetched_git_identity {
                Some(identity) => identity,
                None => resolve_creator_git_identity(&ctx.pool, env_id).await,
            }
        },
    );
    let (image_ref, template_base) = match template_cfg_res {
        Ok(cfg) => cfg,
        Err(err) => {
            release_unused_precommitted(&ctx.pool, env_id, unused_precommitted.take()).await;
            return Err(err);
        }
    };
    let intent = match environment_rendering_intent(
        &image_ref,
        &template_base,
        &row,
        authority.operation_generation(),
    ) {
        Ok(intent) => intent,
        Err(err) => {
            release_unused_precommitted(&ctx.pool, env_id, unused_precommitted.take()).await;
            return Err(err);
        }
    };
    if let Err(err) = runtime.check_rendering(&intent) {
        release_unused_precommitted(&ctx.pool, env_id, unused_precommitted.take()).await;
        return Err(err);
    }
    if let Err(err) = runtime.check_runtime_profile(&intent) {
        release_unused_precommitted(&ctx.pool, env_id, unused_precommitted.take()).await;
        anyhow::bail!("runtime profile: {err}");
    }
    let mut claim_opts = environment_claim_opts(
        &image_ref,
        &template_base,
        &row,
        authority.operation_generation(),
    );
    if inline.has_volumes {
        super::populate_claim_opts_volumes(&ctx.pool, env_id, &mut claim_opts).await?;
    }
    // Build unsigned inline binding inputs so `MetalDriver` can sign a
    // `SignedInlineBinding` (bound to the per-VM `daemon_token`) and deliver
    // it over `HostedMessage::Tokens` on warm claims (#8109).
    let Some(pre_captured) = pod_scope_capture(&row) else {
        release_unused_precommitted(&ctx.pool, env_id, unused_precommitted.take()).await;
        return handle_environment_create_before_setup(ctx, payload, authority).await;
    };
    let expected_vm_id = claim_opts
        .claim_name_override
        .clone()
        .unwrap_or_else(|| crate::sandbox::claim_name(env_id));
    let matched_precommitted = match unused_precommitted.take() {
        Some(pre) if pre.matches(&expected_vm_id, has_credentials, wants_interception) => Some(pre),
        Some(mismatched) => {
            release_unused_precommitted(&ctx.pool, env_id, Some(mismatched)).await;
            None
        }
        None => None,
    };
    claim_opts.inline_binding = build_metal_inline_binding_spec(
        &ctx.sandbox_cfg.session_secret,
        env_id,
        &row,
        &pre_captured,
        wants_interception,
        creator_git_identity,
        matched_precommitted.as_ref().map(|p| p.claim_uid.as_str()),
    );

    let placement = Placement::new(RUNTIME_PROFILE_METAL_V2);
    let profile = start_profile(&ctx.sandbox_cfg, &row);

    // Subscribe to host-key notifications BEFORE TX1 commits so we never miss
    // a fast `BindWorkspace` / `RecordHostKey` notification on this replica.
    let host_key_notify = ctx
        .host_key_notifications
        .as_ref()
        .map(|hub| hub.subscribe(env_id));

    // For credentialed inline-bound creates, use the binding already
    // pre-committed inside `insert_environment` (#8613) when present, or
    // pre-commit TX1 BEFORE `POST /v1/vms` using the deterministic
    // `(vm_id, pre_claim_uid)` carried in `SignedInlineBinding`. Because
    // `cw-metal-worker` delivers the binding over vsock during `POST /v1/vms`,
    // the guest immediately dials `cw-egress` -> `EgressService::Admit` ->
    // `EnsureInterceptionCa`; having the live `metal-v2` binding row already
    // committed ensures attempt #1 mints the per-Pod CA without a 503 + 500ms
    // guest backoff, and wakes `credential_relay_loop` in parallel with
    // `POST /v1/vms`.
    let bind_started = Instant::now();
    let mut active_managed_clients_encoded = pre_captured.managed_credential_clients.clone();
    let precommitted_credentialed_binding =
        if has_credentials && let Some(spec) = claim_opts.inline_binding.as_ref() {
            if let Some(pre) = matched_precommitted {
                active_managed_clients_encoded = pre.managed_credential_clients;
                observe_create_stage(
                    StartStage::WorkspaceBind,
                    StartPath::Cold,
                    profile,
                    bind_started.elapsed(),
                );
                Some((pre.vm_id, pre.claim_uid))
            } else {
                let pre_claim_uid = spec.pod_uid.clone();
                let (locked_env, captured_clients) = commit_credentialed_inline_tx1(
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
                active_managed_clients_encoded = captured_clients;
                observe_create_stage(
                    StartStage::WorkspaceBind,
                    StartPath::Cold,
                    profile,
                    bind_started.elapsed(),
                );
                Some((expected_vm_id, pre_claim_uid))
            }
        } else {
            release_unused_precommitted(&ctx.pool, env_id, matched_precommitted).await;
            None
        };

    let claim_started = Instant::now();

    // Overlap per-Pod interception CA minting (OpenBao Transit DEK generate +
    // P-256 CA keygen + `platform_interception_cas` INSERT) with `POST /v1/vms`
    // so the CA is already persisted and cached in `codewire-credential-service`
    // before the guest's `EgressService::Admit` arrives. Best-effort only:
    // `EgressService::Admit` and `verify_inline_interception_and_front_door`
    // remain fail-closed.
    let ca_prewarm = if wants_interception
        && let Some((expected_vm_id, pre_claim_uid)) = precommitted_credentialed_binding.as_ref()
        && let Some(cas) = ctx.interception_cas.clone()
    {
        let pod_uid = pre_claim_uid.clone();
        let pod_name = expected_vm_id.clone();
        let env_id_owned = env_id.to_owned();
        Some(tokio::spawn(async move {
            if let Err(error) = cas.ensure(&pod_uid, &pod_name).await {
                tracing::debug!(
                    environment_id = %env_id_owned,
                    pod_uid = %pod_uid,
                    %error,
                    "metal-v2 interception CA pre-warm did not complete; EgressService::Admit will retry"
                );
            }
        }))
    } else {
        None
    };

    // Launch the VM on `cw-metal-worker` outside any Postgres transaction so
    // DB connections are never held across VM boot/restore latency.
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
            if let Some((_, pre_claim_uid)) = precommitted_credentialed_binding.as_ref()
                && let Err(cleanup_err) =
                    release_precommitted_credentialed_inline_tx1(&ctx.pool, env_id, pre_claim_uid)
                        .await
            {
                tracing::warn!(
                    environment_id = env_id,
                    pod_uid = %pre_claim_uid,
                    error = %cleanup_err,
                    "failed to release pre-committed credentialed metal-v2 binding after claim error"
                );
            }
            return Err(err);
        }
    };
    if let Some(handle) = ca_prewarm
        && !precommitted_credentialed_binding.as_ref().is_some_and(
            |(expected_vm_id, pre_claim_uid)| {
                created.inline_bound
                    && created.claim.name == *expected_vm_id
                    && created.claim.uid == *pre_claim_uid
            },
        )
    {
        handle.abort();
    }
    if !claim_opts.volumes.is_empty()
        && let Some(node_name) = created.node_name.as_deref()
    {
        codewire_orchestration_core::volumes::record_attached_volumes_node(
            &ctx.pool, env_id, node_name,
        )
        .await?;
    }
    let claim_elapsed = claim_started.elapsed();
    let claim_total_ms = u64::try_from(claim_elapsed.as_millis()).unwrap_or(u64::MAX);
    let (scheduling_ms, vm_create_ms, overlay_ms) = match created.claim_timing {
        Some(timing) => (timing.scheduling_ms, timing.vm_create_ms, timing.overlay_ms),
        None => (0, claim_total_ms, 0),
    };
    let claim_since_accepted = Some(inline.accepted_at.elapsed());
    let claimed_node_name = created.node_name.clone().filter(|n| !n.trim().is_empty());
    let inline_daemon_readiness = inline_daemon_readiness_from_claim(&created);
    let vm_id = created.claim.name;
    let claim_uid = created.claim.uid;
    let claimed_member_ip = created.member_ip.filter(|ip| !ip.is_empty());
    let inline_bound = created.inline_bound;
    let inline_host_key = created
        .host_public_key_openssh
        .filter(|key| crate::workspace_binding::valid_host_key(key));
    observe_create_stage(
        StartStage::CreateClaim,
        StartPath::Cold,
        profile,
        Duration::from_millis(vm_create_ms),
    );
    let post_claim_bind_started = Instant::now();

    let precommit_matched = match precommitted_credentialed_binding.as_ref() {
        Some((expected_vm_id, pre_claim_uid))
            if inline_bound && vm_id == *expected_vm_id && claim_uid == *pre_claim_uid =>
        {
            true
        }
        Some((_, pre_claim_uid)) => {
            release_precommitted_credentialed_inline_tx1(&ctx.pool, env_id, pre_claim_uid).await?;
            false
        }
        None => false,
    };

    // When `inline_bound = true` and plain (`!has_credentials`), `MetalDriver`
    // already delivered `SignedInlineBinding` over vsock and no `EgressService::Admit`
    // binding lookup is required before readiness: skip TX1 and fold the
    // workspace-binding, trust, egress, host-key, and claim rows into TX3 (#8613).
    //
    // When `inline_bound = true` and `has_credentials`, TX1 was normally
    // pre-committed above; only commit here if the worker returned a different
    // `(vm_id, claim_uid)` (for example, a 409 conflict adopting an existing VM).
    let mut tx3_inline_host_key: Option<String> = None;
    let deferred_metal_binding = if precommit_matched {
        if let Some(host_key) = inline_host_key.as_deref() {
            if claimed_member_ip.is_none() {
                record_inline_host_key(
                    &ctx.pool,
                    env_id,
                    row.operation_generation,
                    &claim_uid,
                    host_key,
                )
                .await?;
            } else {
                tx3_inline_host_key = Some(host_key.to_owned());
            }
            if let Some(hub) = &ctx.host_key_notifications {
                hub.notify(env_id);
            }
        }
        None
    } else if inline_bound && !has_credentials {
        let Some(captured) = pod_scope_capture(&row) else {
            anyhow::bail!("metal-v2 inline create: workspace bootstrap capture missing");
        };
        if inline_host_key.is_some()
            && let Some(hub) = &ctx.host_key_notifications
        {
            hub.notify(env_id);
        }
        observe_create_stage(
            StartStage::WorkspaceBind,
            StartPath::Cold,
            profile,
            bind_started.elapsed(),
        );
        Some(DeferredMetalInlineBinding {
            operation_generation: captured.operation_generation,
            projection_selection_sha256: captured.projection_selection_sha256,
            managed_credential_clients: captured.managed_credential_clients,
            host_public_key_openssh: inline_host_key.clone(),
            bind_duration_ms: duration_ms(bind_started.elapsed()),
        })
    } else if inline_bound && has_credentials {
        let (locked_env, captured_clients) = commit_credentialed_inline_tx1(
            authority,
            env_id,
            &vm_id,
            &claim_uid,
            wants_interception,
            inline_host_key.as_deref(),
            bind_started,
        )
        .await?;
        row = locked_env;
        active_managed_clients_encoded = captured_clients;
        if inline_host_key.is_some()
            && let Some(hub) = &ctx.host_key_notifications
        {
            hub.notify(env_id);
        }
        observe_create_stage(
            StartStage::WorkspaceBind,
            StartPath::Cold,
            profile,
            bind_started.elapsed(),
        );
        None
    } else {
        // TX1 fallback when the worker did not inline-bind over vsock:
        // re-fence authority, store `(sandbox_claim_name, sandbox_claim_uid)`,
        // and commit the Pod-scoped workspace binding + `pg_notify` in one commit.
        let mut tx = authority.pool().begin().await?;
        let locked_env = authority
            .lock_transaction_for_states_with_env(&mut tx, CREATE_MUTATION_STATES)
            .await?;
        row = locked_env;
        let Some(captured) = pod_scope_capture(&row) else {
            tx.rollback().await?;
            anyhow::bail!("metal-v2 inline create: workspace bootstrap capture missing");
        };
        let updated = sqlx::query(
            "UPDATE sandbox_environment_backend
                SET sandbox_claim_name = $1,
                    sandbox_claim_uid = $2,
                    node_name = COALESCE(NULLIF($5, ''), node_name)
              WHERE environment_id = $3
                AND namespace = $4",
        )
        .bind(&vm_id)
        .bind(&claim_uid)
        .bind(env_id)
        .bind(RUNTIME_PROFILE_METAL_V2)
        .bind(claimed_node_name.as_deref())
        .execute(&mut *tx)
        .await?;
        anyhow::ensure!(
            updated.rows_affected() == 1,
            "sandbox backend row missing during metal-v2 claim bookkeeping"
        );

        let bind_record = BindingRecord {
            environment_id: env_id.to_owned(),
            organization_id: row.org_id.clone(),
            pod_uid: claim_uid.clone(),
            namespace: RUNTIME_PROFILE_METAL_V2.to_owned(),
            pod_name: vm_id.clone(),
            claim_uid: claim_uid.clone(),
            sandbox_uid: claim_uid.clone(),
            workspace_pvc_uid: None,
            operation_generation: captured.operation_generation,
            projection_selection_sha256: captured.projection_selection_sha256,
            managed_credential_clients: captured.managed_credential_clients,
            credential_scope: WorkspaceCredentialScope::Pod,
        };
        let folded_bind_log = FoldedBindLog {
            log_id: uuid::Uuid::new_v4().simple().to_string(),
            base_meta: serde_json::json!({
                "duration_ms": duration_ms(bind_started.elapsed()),
                "namespace": RUNTIME_PROFILE_METAL_V2,
                "pod_uid": claim_uid,
            }),
            record_since_accepted: true,
        };
        write_binding_with_plain_interception_and_log(
            &mut tx,
            &bind_record,
            false,
            Some(&folded_bind_log),
        )
        .await?;
        tx.commit().await?;

        // Wake any `BindWorkspace` long-poll parked on this replica immediately.
        if let Some(notifications) = &ctx.binding_notifications {
            notifications.notify(&claim_uid);
        }
        observe_create_stage(
            StartStage::WorkspaceBind,
            StartPath::Cold,
            profile,
            bind_started.elapsed(),
        );
        None
    };

    let workspace_bind_ms =
        u64::try_from(post_claim_bind_started.elapsed().as_millis()).unwrap_or(u64::MAX);
    // Overlap member IP observation / readiness proof with the `cw-daemon`
    // readiness read over the metal daemon tunnel.
    let gateway_started = Instant::now();
    let ready_timeout = ready_timeout_for_environment(&ctx.sandbox_cfg, &row);
    let host_keys = RecordedHostKeys(&ctx.pool);
    let ((proven_pod_uid, pod_ip), daemon) = authority
        .run_while_authoritative_for_states_after_commit(CREATE_MUTATION_STATES, async {
            let prove_ip_fut = async {
                if can_short_circuit_metal_prove_access(
                    claimed_member_ip.as_deref(),
                    inline_host_key.as_deref(),
                ) {
                    return Ok::<_, anyhow::Error>((
                        claim_uid.clone(),
                        claimed_member_ip.expect("checked is_some"),
                    ));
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

    let pre_vm_control_plane_ms = inline
        .pre_inline_control_plane_ms
        .saturating_add(scheduling_ms)
        .saturating_add(overlay_ms)
        .saturating_add(workspace_bind_ms);
    let create_claim_meta = with_since_accepted(
        Some(serde_json::json!({
            "duration_ms": vm_create_ms,
            "vm_create_ms": vm_create_ms,
            "scheduling_ms": scheduling_ms,
            "overlay_ms": overlay_ms,
            "control_plane_ms": pre_vm_control_plane_ms,
            "claim_total_ms": claim_total_ms,
            "namespace": RUNTIME_PROFILE_METAL_V2,
        })),
        claim_since_accepted,
    );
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
    // Fail closed before transitioning a credentialed intercepted sandbox to
    // `running`: require `daemon_ready`, then fold the `ca_given = true` and
    // front-door host coverage check into single-statement TX3 so the common
    // path saves a full Postgres RTT (#8613). If `EgressService::Admit` has not
    // yet committed or `bound_routes = false`, single-statement TX3 mutates
    // zero rows and returns `InlineInterceptionNotReady`, falling back to
    // `verify_inline_interception_and_front_door` before retrying TX3.
    let require_interception_hosts = if inline_bound && wants_interception {
        anyhow::ensure!(
            daemon_ready,
            "metal-v2 credentialed inline create: daemon did not become ready after interception CA handshake"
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

    // TX3: Atomically store `pod_ip`/`pod_name`, transition `creating -> running`,
    // fold no-op setup completion, mark inline claim done, release org mutation
    // lease, record the `Created` audit event, and return `DirectCreateApiSnapshot`.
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
                pod_name: vm_id,
                pod_uid: claim_uid,
                pod_ip,
                node_name: claimed_node_name,
            },
            prefetched_env: Some(row),
            proven_pod_uid,
            create_claim_meta,
            gateway_meta,
            daemon_ready,
            defaults_generation,
            daemon_msg_meta,
            accepted,
            org_mutation_lease_id: inline
                .org_mutation_lease
                .map(|handle| handle.lease_id().to_owned()),
            created_audit_event,
            deferred_metal_binding,
            inline_host_key: tx3_inline_host_key,
            require_interception_hosts,
        },
    )
    .await?;
    let post_create_db_ms = u64::try_from(tx3_started.elapsed().as_millis()).unwrap_or(u64::MAX);
    let connect_ms = u64::try_from(gateway_elapsed.as_millis()).unwrap_or(u64::MAX);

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

    let handover = committed
        .handover
        .with_inline_timing(super::InlineCreateTiming {
            scheduling_ms,
            vm_create_ms,
            overlay_ms,
            workspace_bind_ms,
            connect_ms,
            post_create_db_ms,
        });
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
            scheduling_ms,
            vm_create_ms,
            overlay_ms,
            workspace_bind_ms,
            connect_ms,
            post_create_db_ms,
            "environment.setup completed inline in single-pass metal-v2 create"
        );
    }
    Ok(Some(handover))
}

#[derive(sqlx::FromRow)]
struct CreatorGitIdentityRow {
    git_name: Option<String>,
    git_email: Option<String>,
    name: Option<String>,
    email: String,
}

/// Resolves the creator's non-secret Git author `(email, name)` from user row
/// fields, shared between `fast_insert` (zero extra RTTs) and the DB fallback.
pub fn resolve_creator_git_identity_from_fields(
    git_name: Option<&str>,
    git_email: Option<&str>,
    name: Option<&str>,
    email: Option<&str>,
) -> Option<(String, String)> {
    let email = email?;
    let resolved_name = crate::workspace_binding::store::resolve_git_field(git_name, name, email);
    let resolved_email = match git_email {
        Some(git_email) if !git_email.is_empty() => git_email.to_owned(),
        _ => email.to_owned(),
    };
    if resolved_email.is_empty() || resolved_name.is_empty() {
        return None;
    }
    Some((resolved_email, resolved_name))
}

/// Resolves the creator's non-secret Git author `(email, name)` in one indexed
/// join query so `SignedInlineBinding` can apply Git identity in-guest at bind
/// time without a 131ms post-create workspace exec (#8109).
pub(super) async fn resolve_creator_git_identity(
    pool: &sqlx::PgPool,
    env_id: &str,
) -> Option<(String, String)> {
    let row: CreatorGitIdentityRow = sqlx::query_as(
        "SELECT u.git_name, u.git_email, u.name, u.email
           FROM environments e
           JOIN users u ON u.id = e.created_by
          WHERE e.id = $1",
    )
    .bind(env_id)
    .fetch_optional(pool)
    .await
    .ok()??;
    resolve_creator_git_identity_from_fields(
        row.git_name.as_deref(),
        row.git_email.as_deref(),
        row.name.as_deref(),
        Some(row.email.as_str()),
    )
}

impl PrecommittedMetalBinding {
    pub(crate) fn matches(
        &self,
        expected_vm_id: &str,
        has_credentials: bool,
        wants_interception: bool,
    ) -> bool {
        has_credentials
            && self.vm_id == expected_vm_id
            && self.wants_interception == wants_interception
            && !self.claim_uid.is_empty()
    }
}

async fn release_unused_precommitted(
    pool: &sqlx::PgPool,
    env_id: &str,
    precommitted: Option<PrecommittedMetalBinding>,
) {
    if let Some(pre) = precommitted
        && let Err(error) =
            release_precommitted_credentialed_inline_tx1(pool, env_id, &pre.claim_uid).await
    {
        tracing::warn!(
            environment_id = env_id,
            pod_uid = %pre.claim_uid,
            %error,
            "failed to release unused pre-committed metal-v2 binding"
        );
    }
}

/// Builds unsigned inline binding inputs for `MetalDriver::claim_with_details`.
/// Decodes `WorkspaceBindingClients` to its active-client wire encoding (exact
/// parity with `WorkspaceBindingService::respond`) and strips `CODEWIRE_HOME_ROOT`
/// from project defaults so a project can never redirect defaults writes.
pub(super) fn build_metal_inline_binding_spec(
    session_secret: &str,
    env_id: &str,
    row: &EnvironmentRow,
    pre_captured: &super::super::workspace_binding::CapturedBootstrap,
    wants_interception: bool,
    creator_git_identity: Option<(String, String)>,
    precommitted_claim_uid: Option<&str>,
) -> Option<crate::sandbox::InlineBindingSpec> {
    let active_managed_clients = if pre_captured.managed_credential_clients.is_empty() {
        String::new()
    } else {
        codewire_access::WorkspaceBindingClients::decode(&pre_captured.managed_credential_clients)
            .ok()?
            .active
            .encode()
            .to_owned()
    };
    let pre_claim_uid = precommitted_claim_uid
        .map(str::to_owned)
        .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
    let daemon_credential = daemon_credential_for(
        session_secret,
        env_id,
        &pre_claim_uid,
        WorkspaceCredentialScope::Pod,
    )
    .ok()?;
    let server_url = std::env::var("CODEWIRE_FRONTEND_URL")
        .ok()
        .and_then(|raw| codewire_daemon_proto::sandbox_server_origin(&raw).map(str::to_owned))
        .unwrap_or_default();
    let mut defaults_environment = row.project_spec.environment.clone();
    defaults_environment.remove(codewire_daemon::HOME_ROOT_ENV);
    let (git_email, git_name) = match creator_git_identity {
        Some((email, name)) => (Some(email), Some(name)),
        None => (None, None),
    };
    Some(crate::sandbox::InlineBindingSpec {
        pod_uid: pre_claim_uid,
        daemon_credential,
        projection_selection_sha256: pre_captured
            .projection_selection_sha256
            .clone()
            .unwrap_or_default(),
        managed_credential_clients: active_managed_clients,
        working_directory: row.project_spec.working_directory.clone(),
        server_url,
        interception: wants_interception,
        has_defaults: true,
        defaults_environment,
        git_email,
        git_name,
    })
}

/// Commits the Pod-scoped workspace binding for an inline-bound credentialed
/// `metal-v2` VM in one Postgres transaction right after `POST /v1/vms` so
/// `EgressService::Admit` sees the bound `interception` decision on attempt #1
/// and `credential_relay_loop` prepares the relay immediately (#8109).
pub(super) async fn commit_credentialed_inline_tx1(
    authority: &ActivityAuthority,
    env_id: &str,
    vm_id: &str,
    claim_uid: &str,
    wants_interception: bool,
    inline_host_key: Option<&str>,
    bind_started: Instant,
) -> anyhow::Result<(EnvironmentRow, String)> {
    let mut tx = authority.pool().begin().await?;
    let locked_env = authority
        .lock_transaction_for_states_with_env(&mut tx, CREATE_MUTATION_STATES)
        .await?;
    let Some(captured) = pod_scope_capture(&locked_env) else {
        tx.rollback().await?;
        anyhow::bail!("metal-v2 credentialed inline create: workspace bootstrap capture missing");
    };
    let bind_log_id = uuid::Uuid::new_v4().simple().to_string();
    let bind_meta = serde_json::json!({
        "duration_ms": duration_ms(bind_started.elapsed()),
        "namespace": RUNTIME_PROFILE_METAL_V2,
        "pod_uid": claim_uid,
        "inline_bound": true,
        "interception": wants_interception,
    });
    let rows_affected = sqlx::query(
        r#"WITH trust_ins AS (
               INSERT INTO sandbox_pod_interception_trust (pod_uid, ca_given)
               SELECT $1, false
                WHERE NOT $10::bool
               ON CONFLICT (pod_uid) DO NOTHING
           ),
           binding_ins AS (
               INSERT INTO sandbox_workspace_bindings
                   (pod_uid, environment_id, namespace, pod_name, claim_uid, sandbox_uid,
                    workspace_pvc_uid, operation_generation, projection_selection_sha256,
                    managed_credential_clients, credential_scope,
                    interception, bound_secrets)
               VALUES ($1, $2, $3, $4, $5, $5, NULL, $6, $7, $8, 'pod', $10, '[]'::jsonb)
               ON CONFLICT (pod_uid) DO NOTHING
           ),
           egress_ins AS (
               INSERT INTO sandbox_egress_enforcement (pod_uid, environment_id, node, state)
               VALUES ($1, $2, '', 'disconnected')
               ON CONFLICT (pod_uid) DO UPDATE
                  SET environment_id = EXCLUDED.environment_id,
                      lockdown_refusal = CASE
                          WHEN sandbox_egress_enforcement.environment_id IS DISTINCT FROM EXCLUDED.environment_id
                          THEN NULL ELSE sandbox_egress_enforcement.lockdown_refusal END
           ),
           pruned_keys AS (
               DELETE FROM sandbox_ssh_host_keys k
                WHERE $9::text IS NOT NULL
                  AND k.environment_id = $2
                  AND k.pod_uid <> $1
                  AND NOT EXISTS (
                      SELECT 1 FROM sandbox_workspace_bindings w
                       WHERE w.environment_id = k.environment_id
                         AND w.pod_uid = k.pod_uid
                         AND w.released_at IS NULL
                  )
           ),
           host_key_ins AS (
               INSERT INTO sandbox_ssh_host_keys
                   (environment_id, operation_generation, pod_uid, public_key)
               SELECT $2, $6, $1, $9
                WHERE $9::text IS NOT NULL
               ON CONFLICT (pod_uid) DO NOTHING
           ),
           log_ins AS (
               INSERT INTO environment_logs (id, environment_id, phase, status, message, metadata)
               VALUES ($11, $2, 'workspace_bind', 'completed', '', $12)
           ),
           relay_notify AS (
               SELECT pg_notify($13, $2)
           )
           UPDATE sandbox_environment_backend
              SET sandbox_claim_name = $4,
                  sandbox_claim_uid = $5,
                  pod_uid = $1,
                  bound_at = now()
            WHERE environment_id = $2
              AND namespace = $3"#,
    )
    .bind(claim_uid)
    .bind(env_id)
    .bind(RUNTIME_PROFILE_METAL_V2)
    .bind(vm_id)
    .bind(claim_uid)
    .bind(captured.operation_generation)
    .bind(&captured.projection_selection_sha256)
    .bind(&captured.managed_credential_clients)
    .bind(inline_host_key)
    .bind(wants_interception)
    .bind(&bind_log_id)
    .bind(&bind_meta)
    .bind(super::super::credential_relay::CREDENTIAL_RELAY_BINDINGS_CHANNEL)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    anyhow::ensure!(
        rows_affected == 1,
        "sandbox backend row missing during credentialed metal-v2 TX1 binding"
    );
    tx.commit().await?;
    Ok((locked_env, captured.managed_credential_clients))
}

/// Releases an unused pre-committed credentialed `metal-v2` TX1 binding when
/// `POST /v1/vms` fails, falls back to non-inline bind, or adopts an existing
/// VM under a different `claim_uid`.
pub(super) async fn release_precommitted_credentialed_inline_tx1(
    pool: &sqlx::PgPool,
    env_id: &str,
    pre_claim_uid: &str,
) -> anyhow::Result<()> {
    sqlx::query(
        r#"WITH rel AS (
               UPDATE sandbox_workspace_bindings
                  SET released_at = now()
                WHERE pod_uid = $1
                  AND environment_id = $2
                  AND released_at IS NULL
           )
           UPDATE sandbox_environment_backend
              SET sandbox_claim_name = CASE
                      WHEN sandbox_claim_uid = $1 THEN NULL
                      ELSE sandbox_claim_name
                  END,
                  sandbox_claim_uid = CASE
                      WHEN sandbox_claim_uid = $1 THEN NULL
                      ELSE sandbox_claim_uid
                  END,
                  pod_uid = NULL,
                  bound_at = NULL
            WHERE environment_id = $2
              AND namespace = $3
              AND (pod_uid = $1 OR sandbox_claim_uid = $1)"#,
    )
    .bind(pre_claim_uid)
    .bind(env_id)
    .bind(RUNTIME_PROFILE_METAL_V2)
    .execute(pool)
    .await?;
    Ok(())
}

/// Records an inline-bound VM's SSH host public key immediately when
/// `claimed_member_ip` was absent and `prove_access_fast` must run before TX3.
async fn record_inline_host_key(
    pool: &sqlx::PgPool,
    env_id: &str,
    operation_generation: i64,
    pod_uid: &str,
    host_public_key_openssh: &str,
) -> anyhow::Result<()> {
    sqlx::query(
        r#"WITH pruned_keys AS (
               DELETE FROM sandbox_ssh_host_keys k
                WHERE k.environment_id = $1
                  AND k.pod_uid <> $2
                  AND NOT EXISTS (
                      SELECT 1 FROM sandbox_workspace_bindings w
                       WHERE w.environment_id = k.environment_id
                         AND w.pod_uid = k.pod_uid
                         AND w.released_at IS NULL
                  )
           )
           INSERT INTO sandbox_ssh_host_keys
               (environment_id, operation_generation, pod_uid, public_key)
           VALUES ($1, $3, $2, $4)
           ON CONFLICT (pod_uid) DO NOTHING"#,
    )
    .bind(env_id)
    .bind(pod_uid)
    .bind(operation_generation)
    .bind(host_public_key_openssh)
    .execute(pool)
    .await?;
    Ok(())
}

#[derive(sqlx::FromRow)]
struct InlineInterceptionCheckRow {
    ca_given: Option<bool>,
    hosts: Option<Vec<String>>,
    bound_routes: Option<bool>,
}

/// Fail-closed check before TX3 on credentialed inline-bound `metal-v2` VMs:
/// verifies `EgressService::Admit` recorded `ca_given = true` and reported
/// front-door hosts covering every provider, registry, and host-bound
/// credential selected by the profile (#8109, #6290).
///
/// Combines the `sandbox_pod_interception_trust` and
/// `sandbox_pod_front_door_hosts` reads into one query per poll and only
/// queries `load_profile_bound_hosts` when `!report.bound_routes`.
pub(super) async fn verify_inline_interception_and_front_door(
    pool: &sqlx::PgPool,
    env_id: &str,
    pod_uid: &str,
    managed_credential_clients: &str,
) -> anyhow::Result<()> {
    let deadline = tokio::time::Instant::now() + INLINE_INTERCEPTION_VERIFY_TIMEOUT;
    loop {
        let check: InlineInterceptionCheckRow = sqlx::query_as(
            r#"SELECT t.ca_given,
                      f.hosts,
                      f.bound_routes
                 FROM (SELECT $1::text AS pod_uid) q
                 LEFT JOIN sandbox_pod_interception_trust t ON t.pod_uid = q.pod_uid
                 LEFT JOIN sandbox_pod_front_door_hosts f ON f.pod_uid = q.pod_uid"#,
        )
        .bind(pod_uid)
        .fetch_one(pool)
        .await?;
        let ca_given = check.ca_given;
        let report = check
            .hosts
            .zip(check.bound_routes)
            .map(
                |(hosts, bound_routes)| crate::egress::front_door_hosts::FrontDoorReport {
                    hosts: hosts.into_iter().collect(),
                    bound_routes,
                },
            );
        if ca_given == Some(true)
            && let Some(report) = report
        {
            let extra_hosts = if report.bound_routes {
                Vec::new()
            } else {
                load_profile_bound_hosts(pool, env_id).await?
            };
            let missing =
                missing_inline_front_door_hosts(managed_credential_clients, &report, &extra_hosts)?;
            if !missing.is_empty() {
                let _ =
                    crate::egress::front_door_hosts::record_unserved(pool, pod_uid, &missing).await;
                return Err(
                    super::front_door_hosts::FrontDoorHostsUnserved { hosts: missing }.into(),
                );
            }
            return Ok(());
        }
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            if ca_given != Some(true) {
                anyhow::bail!(
                    "metal-v2 credentialed inline create: interception CA trust not recorded for pod {pod_uid}"
                );
            }
            anyhow::bail!(
                "metal-v2 credentialed inline create: front-door host report missing for pod {pod_uid}"
            );
        }
        tokio::time::sleep(INLINE_INTERCEPTION_VERIFY_POLL.min(remaining)).await;
    }
}

/// Loads any canonical bound registry or generic host-bound credential hosts
/// attached to `env_id`'s pinned profile revision.
async fn load_profile_bound_hosts(
    pool: &sqlx::PgPool,
    env_id: &str,
) -> anyhow::Result<Vec<String>> {
    let Ok(parsed_env_id) = codewire_access::EnvironmentId::parse(env_id) else {
        return Ok(Vec::new());
    };
    let profiles = codewire_platform_credentials::PlatformAccessProfileStore::new(
        pool.clone(),
        codewire_access::builtin_provider_catalog(),
    );
    let (reg_res, cred_res) = tokio::join!(
        profiles.bound_registry_bindings(&parsed_env_id),
        profiles.bound_credential_bindings(&parsed_env_id),
    );
    let reserved = codewire_access::ReservedHosts::default();
    let mut hosts = std::collections::BTreeSet::new();
    for (_id, stored) in reg_res? {
        if let Ok(parsed) = stored.parse(&reserved) {
            for host in parsed.all_bound_hosts() {
                hosts.insert(host.as_str().to_owned());
            }
        }
    }
    for (_id, stored) in cred_res? {
        if let Ok(parsed) = stored.parse(&reserved) {
            for host in parsed.hosts() {
                hosts.insert(host.as_str().to_owned());
            }
        }
    }
    Ok(hosts.into_iter().collect())
}

/// Commits single-statement TX3 with the folded interception/front-door check
/// when `input.require_interception_hosts` is `Some`. If `EgressService::Admit`
/// has not yet committed `ca_given = true` or front-door hosts, TX3 mutates
/// zero rows and returns `InlineInterceptionNotReady`; this helper then runs
/// the polling verifier and retries TX3 once verified.
pub(super) async fn commit_metal_inline_tx3_with_interception_fallback(
    pool: &sqlx::PgPool,
    authority: &ActivityAuthority,
    env_id: &str,
    managed_credential_clients: &str,
    input: SinglePassCreateTx3Input,
) -> anyhow::Result<super::direct_warm::DirectCreateTx3Outcome> {
    if input.require_interception_hosts.is_none() {
        return commit_single_pass_create_tx3(authority, input).await;
    }
    let retry_target = SinglePassCreateTarget {
        namespace: input.target.namespace.clone(),
        claim_name: input.target.claim_name.clone(),
        claim_uid: input.target.claim_uid.clone(),
        pod_name: input.target.pod_name.clone(),
        pod_uid: input.target.pod_uid.clone(),
        pod_ip: input.target.pod_ip.clone(),
        node_name: input.target.node_name.clone(),
    };
    let retry_pod_uid = input.target.pod_uid.clone();
    let retry_prefetched_env = input.prefetched_env.clone();
    let retry_proven_pod_uid = input.proven_pod_uid.clone();
    let retry_create_claim_meta = input.create_claim_meta.clone();
    let retry_gateway_meta = input.gateway_meta.clone();
    let retry_daemon_ready = input.daemon_ready;
    let retry_defaults_generation = input.defaults_generation;
    let retry_daemon_msg_meta = input.daemon_msg_meta.clone();
    let retry_accepted = input.accepted;
    let retry_org_mutation_lease_id = input.org_mutation_lease_id.clone();
    let retry_created_audit_event = input.created_audit_event.clone();
    let retry_inline_host_key = input.inline_host_key.clone();

    match commit_single_pass_create_tx3(authority, input).await {
        Ok(committed) => Ok(committed),
        Err(err) if err.is::<InlineInterceptionNotReady>() => {
            verify_inline_interception_and_front_door(
                pool,
                env_id,
                &retry_pod_uid,
                managed_credential_clients,
            )
            .await?;
            commit_single_pass_create_tx3(
                authority,
                SinglePassCreateTx3Input {
                    target: retry_target,
                    prefetched_env: retry_prefetched_env,
                    proven_pod_uid: retry_proven_pod_uid,
                    create_claim_meta: retry_create_claim_meta,
                    gateway_meta: retry_gateway_meta,
                    daemon_ready: retry_daemon_ready,
                    defaults_generation: retry_defaults_generation,
                    daemon_msg_meta: retry_daemon_msg_meta,
                    accepted: retry_accepted,
                    org_mutation_lease_id: retry_org_mutation_lease_id,
                    created_audit_event: retry_created_audit_event,
                    deferred_metal_binding: None,
                    inline_host_key: retry_inline_host_key,
                    require_interception_hosts: None,
                },
            )
            .await
        }
        Err(err) => Err(err),
    }
}

/// Computes the sorted set of built-in front-door host entries (`host:port` or
/// `*.host:port`) required by `managed_credential_clients` when interception is
/// enabled, used by both single-statement TX3 and `missing_inline_front_door_hosts`.
pub(super) fn needed_inline_front_door_hosts(
    managed_credential_clients: &str,
) -> anyhow::Result<Vec<String>> {
    let clients = if managed_credential_clients.is_empty() {
        codewire_access::ManagedCredentialClients::default()
    } else {
        codewire_access::WorkspaceBindingClients::decode(managed_credential_clients)
            .map_err(|_| anyhow::anyhow!("invalid managed_credential_clients encoding"))?
            .intercepted
    };
    let intercepts = crate::egress::assignment::interception_bindings(true, clients)
        .map_err(|_| anyhow::anyhow!("failed to compute interception bindings"))?;
    Ok(crate::egress::front_door_hosts::needed(&intercepts)
        .into_iter()
        .collect())
}

/// Pure front-door host coverage check matching `WorkspaceBindingService::front_door_serves_reported`.
fn missing_inline_front_door_hosts(
    managed_credential_clients: &str,
    report: &crate::egress::front_door_hosts::FrontDoorReport,
    extra_bound_hosts: &[String],
) -> anyhow::Result<Vec<String>> {
    let needed: std::collections::BTreeSet<String> =
        needed_inline_front_door_hosts(managed_credential_clients)?
            .into_iter()
            .collect();
    let mut missing = crate::egress::front_door_hosts::missing(&needed, &report.hosts);
    if !report.bound_routes {
        missing.extend(extra_bound_hosts.iter().cloned());
    }
    Ok(missing)
}

/// Returns folded daemon readiness directly from `POST /v1/vms` when the guest
/// completed inline binding, reported `daemon_ready`, and reported a positive
/// `defaults_generation` matching this claim's `operation_generation` (#8109).
/// Fails closed (`None`) so older workers/guests fall back to the daemon tunnel.
pub(super) fn inline_daemon_readiness_from_claim(
    created: &crate::runtime::ClaimCreated,
) -> Option<DaemonReadiness> {
    if !created.inline_bound || !created.daemon_ready {
        return None;
    }
    let defaults_generation = created
        .defaults_generation
        .filter(|&generation| generation > 0 && generation == created.claim.operation_generation)?;
    Some(DaemonReadiness {
        state: "ready",
        defaults_generation: Some(defaults_generation),
        message: String::new(),
    })
}

/// Queries `cw-daemon` over the `metal-v2` tunnel using its in-memory
/// Pod-scoped credential, waking immediately when `host_key_notifications`
/// signals that `BindWorkspace` / `RecordHostKey` succeeded so we avoid both
/// per-retry Postgres queries and pre-bind tunnel churn (#8109).
pub(super) async fn read_metal_daemon_readiness(
    ctx: &WorkerContext,
    env_id: &str,
    claim_uid: &str,
    inline_bound: bool,
    mut host_key_notify: Option<crate::workspace_binding::store::BindingSubscription>,
) -> Option<DaemonReadiness> {
    let runtime = ctx.runtime.as_deref()?;
    let token = daemon_credential_for(
        &ctx.sandbox_cfg.session_secret,
        env_id,
        claim_uid,
        WorkspaceCredentialScope::Pod,
    )
    .ok()?;
    let deadline = tokio::time::Instant::now() + METAL_DAEMON_STATUS_TIMEOUT;
    let retry_deadline = tokio::time::Instant::now() + METAL_DAEMON_RETRY_WINDOW;
    if !inline_bound && let Some(sub) = host_key_notify.as_mut() {
        // Wait briefly for the guest's host-key / binding notification before
        // dialing the first metal tunnel, avoiding doomed pre-bind dials while
        // still falling back quickly if the bind hit another replica.
        let _ = tokio::time::timeout(METAL_DAEMON_INITIAL_NOTIFY_WAIT, sub.notified()).await;
    }
    let mut last_readiness: Option<DaemonReadiness> = None;
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return last_readiness;
        }
        let status = tokio::time::timeout(
            remaining,
            crate::daemon_rpc::environment_daemon_status_for_metal_with_token(
                runtime,
                RUNTIME_PROFILE_METAL_V2,
                env_id,
                Some(claim_uid),
                crate::daemon_rpc::DaemonPoolPolicy::Pooled,
                token.clone(),
            ),
        )
        .await;
        match status {
            Ok(Ok(status)) => {
                let state = crate::daemon_rpc::daemon_state_token(status.state);
                let defaults_generation = status
                    .diagnostics
                    .iter()
                    .find(|d| {
                        d.healthy && d.name == codewire_daemon_proto::WORKSPACE_DEFAULTS_DIAGNOSTIC
                    })
                    .and_then(|d| codewire_daemon_proto::workspace_defaults_generation(&d.message));
                let readiness = DaemonReadiness {
                    state,
                    defaults_generation,
                    message: status.message,
                };
                let ready_with_defaults =
                    readiness.state == "ready" && readiness.defaults_generation.is_some();
                let terminal_non_ready = matches!(
                    readiness.state,
                    "unhealthy" | "upgrade_required" | "unsupported"
                );
                if ready_with_defaults
                    || terminal_non_ready
                    || tokio::time::Instant::now() >= retry_deadline
                {
                    return Some(readiness);
                }
                last_readiness = Some(readiness);
                wait_for_daemon_retry(&mut host_key_notify, METAL_DAEMON_RETRY_POLL).await;
            }
            Ok(Err(codewire_server_core::AppError::Upstream(_)))
                if tokio::time::Instant::now() < retry_deadline =>
            {
                wait_for_daemon_retry(&mut host_key_notify, METAL_DAEMON_RETRY_POLL).await;
            }
            _ => return last_readiness,
        }
    }
}

async fn wait_for_daemon_retry(
    host_key_notify: &mut Option<crate::workspace_binding::store::BindingSubscription>,
    poll: Duration,
) {
    match host_key_notify.as_mut() {
        Some(sub) => {
            tokio::select! {
                _ = tokio::time::sleep(poll) => {}
                _ = sub.notified() => {}
            }
        }
        None => tokio::time::sleep(poll).await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sandbox::template::StandardStorageLayout;
    use codewire_project::ProjectSpec;

    fn sample_metal_row() -> EnvironmentRow {
        EnvironmentRow {
            id: "env-metal-1".to_owned(),
            org_id: "org-metal-1".to_owned(),
            preset_id: None,
            env_type: "sandbox".to_owned(),
            state: "creating".to_owned(),
            desired_state: "started".to_owned(),
            external_cleanup_completed_at: None,
            cpu_millicores: 1000,
            memory_mb: 1024,
            disk_gb: 120,
            source_snapshot_id: None,
            isolation_tier: "standard".to_owned(),
            dedicated_cpu: false,
            systemd_workspace: true,
            runtime_profile: RUNTIME_PROFILE_METAL_V2.to_owned(),
            storage_layout: StandardStorageLayout::Filesystem,
            systemd_environments_enabled: true,
            nested_kvm_enabled: false,
            never_ran: true,
            ttl_seconds: Some(3600),
            project_spec: ProjectSpec::default(),
            operation_generation: 1,
            projection_selection: Ok(None),
            managed_credential_clients: Ok(Default::default()),
        }
    }

    #[test]
    fn single_pass_metal_inline_eligibility_gates_profile_snapshot_credentials_and_cancel() {
        let row = sample_metal_row();
        assert!(can_single_pass_metal_inline_create(&row));

        let mut oci = sample_metal_row();
        oci.project_spec.image = "ubuntu:24.04".to_owned();
        assert!(can_single_pass_metal_inline_create(&oci));

        let mut non_metal = sample_metal_row();
        non_metal.runtime_profile = "standard".to_owned();
        assert!(!can_single_pass_metal_inline_create(&non_metal));

        let mut confidential = sample_metal_row();
        confidential.isolation_tier = "confidential".to_owned();
        assert!(!can_single_pass_metal_inline_create(&confidential));

        let mut from_snapshot = sample_metal_row();
        from_snapshot.source_snapshot_id = Some("snap-1".to_owned());
        assert!(!can_single_pass_metal_inline_create(&from_snapshot));

        let mut with_credentials = sample_metal_row();
        with_credentials.project_spec.credentials = Some(codewire_project::CredentialBinding {
            profile: "default".to_owned(),
        });
        assert!(can_single_pass_metal_inline_create(&with_credentials));

        let mut confidential_with_credentials = with_credentials.clone();
        confidential_with_credentials.isolation_tier = "confidential".to_owned();
        assert!(!can_single_pass_metal_inline_create(
            &confidential_with_credentials
        ));

        let mut snapshot_with_credentials = with_credentials;
        snapshot_with_credentials.source_snapshot_id = Some("snap-1".to_owned());
        assert!(!can_single_pass_metal_inline_create(
            &snapshot_with_credentials
        ));

        let mut with_secrets = sample_metal_row();
        with_secrets.project_spec.secrets.project = "proj-1".to_owned();
        assert!(!can_single_pass_metal_inline_create(&with_secrets));

        let mut cancelled = sample_metal_row();
        cancelled.desired_state = "destroyed".to_owned();
        assert!(!can_single_pass_metal_inline_create(&cancelled));
    }

    #[test]
    fn build_metal_inline_binding_spec_decodes_active_clients_strips_home_root_and_sets_interception()
     {
        let mut row = sample_metal_row();
        row.project_spec
            .environment
            .insert("FOO".to_owned(), "bar".to_owned());
        row.project_spec.environment.insert(
            codewire_daemon::HOME_ROOT_ENV.to_owned(),
            "/tmp/spoof".to_owned(),
        );
        let anthropic =
            codewire_access::ManagedCredentialClients::from_profile_slots(["anthropic"]).unwrap();
        let clients = codewire_access::WorkspaceBindingClients {
            active: anthropic,
            intercepted: anthropic,
        };
        let captured = super::super::super::workspace_binding::CapturedBootstrap {
            operation_generation: 1,
            projection_selection_sha256: Some("a".repeat(64)),
            managed_credential_clients: clients.encode().to_owned(),
        };

        let spec = build_metal_inline_binding_spec(
            "synthetic-session-secret-for-test-only",
            "5f0c6a1e-0000-4000-8000-000000000010",
            &row,
            &captured,
            true,
            Some(("dev@codewire.test".to_owned(), "Dev User".to_owned())),
            None,
        )
        .expect("inline binding spec");
        assert!(spec.interception);
        assert!(spec.has_defaults);
        assert_eq!(
            spec.managed_credential_clients,
            clients.active.encode(),
            "guest inline binding must receive active clients encoding"
        );
        assert_eq!(
            spec.defaults_environment.get("FOO").map(String::as_str),
            Some("bar")
        );
        assert!(
            !spec
                .defaults_environment
                .contains_key(codewire_daemon::HOME_ROOT_ENV)
        );
        assert_eq!(spec.git_email.as_deref(), Some("dev@codewire.test"));
        assert_eq!(spec.git_name.as_deref(), Some("Dev User"));

        // Debug redacts daemon_credential and personal git identity.
        let dbg = format!("{spec:?}");
        assert!(!dbg.contains("dev@codewire.test"));
        assert!(!dbg.contains("Dev User"));
        assert!(dbg.contains("[REDACTED]"));
    }

    #[test]
    fn missing_inline_front_door_hosts_fails_closed_on_missing_provider_or_bound_routes() {
        let anthropic =
            codewire_access::ManagedCredentialClients::from_profile_slots(["anthropic"]).unwrap();
        let clients = codewire_access::WorkspaceBindingClients {
            active: anthropic,
            intercepted: anthropic,
        };
        let encoded = clients.encode();
        let intercepts =
            crate::egress::assignment::interception_bindings(true, clients.intercepted).unwrap();
        let needed = crate::egress::front_door_hosts::needed(&intercepts);
        assert!(!needed.is_empty());

        // Complete report passes.
        let complete = crate::egress::front_door_hosts::FrontDoorReport {
            hosts: needed.clone(),
            bound_routes: true,
        };
        assert!(
            missing_inline_front_door_hosts(&encoded, &complete, &["registry.example".to_owned()])
                .unwrap()
                .is_empty()
        );

        // Missing provider host fails closed.
        let empty_report = crate::egress::front_door_hosts::FrontDoorReport {
            hosts: std::collections::BTreeSet::new(),
            bound_routes: true,
        };
        let missing_provider =
            missing_inline_front_door_hosts(&encoded, &empty_report, &[]).unwrap();
        assert_eq!(missing_provider, vec!["api.anthropic.com".to_owned()]);

        // Extra bound host without bound_routes fails closed.
        let no_bound_routes = crate::egress::front_door_hosts::FrontDoorReport {
            hosts: needed,
            bound_routes: false,
        };
        let missing_bound = missing_inline_front_door_hosts(
            &encoded,
            &no_bound_routes,
            &["api.internal.example".to_owned()],
        )
        .unwrap();
        assert_eq!(missing_bound, vec!["api.internal.example".to_owned()]);

        // Malformed clients encoding fails closed with Err.
        assert!(missing_inline_front_door_hosts("not-valid-clients", &complete, &[]).is_err());
    }

    #[test]
    fn inline_daemon_readiness_folds_verified_metadata_and_fails_closed_otherwise() {
        let base = crate::runtime::ClaimCreated {
            claim: crate::runtime::ClaimRef {
                placement: Placement::new(RUNTIME_PROFILE_METAL_V2),
                environment_id: "env-1".to_owned(),
                organization_id: "org-1".to_owned(),
                operation_generation: 2,
                name: "sandbox-env-1".to_owned(),
                uid: "uid-1".to_owned(),
            },
            resource_version: None,
            freshly_created: true,
            member_ip: Some("100.96.0.10".to_owned()),
            inline_bound: true,
            host_public_key_openssh: None,
            defaults_generation: Some(2),
            daemon_ready: true,
            node_name: None,
            claim_timing: None,
        };

        // Matching inline_bound + daemon_ready + defaults_generation folds readiness.
        let folded = inline_daemon_readiness_from_claim(&base).expect("folded readiness");
        assert_eq!(folded.state, "ready");
        assert_eq!(folded.defaults_generation, Some(2));

        // Missing inline_bound fails closed.
        let mut not_inline = base.clone();
        not_inline.inline_bound = false;
        assert!(inline_daemon_readiness_from_claim(&not_inline).is_none());

        // Missing daemon_ready fails closed.
        let mut not_ready = base.clone();
        not_ready.daemon_ready = false;
        assert!(inline_daemon_readiness_from_claim(&not_ready).is_none());

        // Missing defaults_generation fails closed.
        let mut no_defaults = base.clone();
        no_defaults.defaults_generation = None;
        assert!(inline_daemon_readiness_from_claim(&no_defaults).is_none());

        // Mismatched defaults_generation fails closed.
        let mut wrong_gen = base.clone();
        wrong_gen.defaults_generation = Some(1);
        assert!(inline_daemon_readiness_from_claim(&wrong_gen).is_none());

        // Non-positive defaults_generation fails closed.
        let mut zero_gen = base;
        zero_gen.claim.operation_generation = 0;
        zero_gen.defaults_generation = Some(0);
        assert!(inline_daemon_readiness_from_claim(&zero_gen).is_none());
    }

    #[test]
    fn build_metal_inline_binding_spec_reuses_precommitted_claim_uid_and_matches_guards() {
        let row = sample_metal_row();
        let captured = super::super::super::workspace_binding::CapturedBootstrap {
            operation_generation: 1,
            projection_selection_sha256: Some("b".repeat(64)),
            managed_credential_clients: String::new(),
        };
        const SECRET: &str = "synthetic-session-secret-for-test-only";
        const ENV_ID: &str = "5f0c6a1e-0000-4000-8000-000000000011";
        const PRE_UID: &str = "7e7b20f6-0bd2-4f11-8b16-9c239851eb77";

        let spec = build_metal_inline_binding_spec(
            SECRET,
            ENV_ID,
            &row,
            &captured,
            true,
            None,
            Some(PRE_UID),
        )
        .expect("inline binding spec");
        assert_eq!(spec.pod_uid, PRE_UID);
        let expected_token =
            daemon_credential_for(SECRET, ENV_ID, PRE_UID, WorkspaceCredentialScope::Pod).unwrap();
        assert_eq!(spec.daemon_credential, expected_token);

        let pre = PrecommittedMetalBinding {
            vm_id: "sandbox-env-1".to_owned(),
            claim_uid: PRE_UID.to_owned(),
            wants_interception: true,
            managed_credential_clients: String::new(),
        };
        assert!(pre.matches("sandbox-env-1", true, true));
        assert!(!pre.matches("sandbox-env-2", true, true));
        assert!(!pre.matches("sandbox-env-1", false, true));
        assert!(!pre.matches("sandbox-env-1", true, false));
        let mut empty_uid = pre;
        empty_uid.claim_uid.clear();
        assert!(!empty_uid.matches("sandbox-env-1", true, true));
    }

    #[test]
    fn short_circuit_metal_prove_access_requires_both_member_ip_and_inline_host_key() {
        assert!(can_short_circuit_metal_prove_access(
            Some("100.64.1.2"),
            Some("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKey"),
        ));
        assert!(!can_short_circuit_metal_prove_access(
            Some("100.64.1.2"),
            None,
        ));
        assert!(!can_short_circuit_metal_prove_access(
            Some(""),
            Some("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKey"),
        ));
        assert!(!can_short_circuit_metal_prove_access(
            None,
            Some("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKey"),
        ));
    }

    #[test]
    fn resolve_creator_git_identity_from_fields_prefers_git_overrides_and_falls_back() {
        assert_eq!(
            resolve_creator_git_identity_from_fields(
                Some("Git Name"),
                Some("git@example.com"),
                Some("Display Name"),
                Some("user@example.com"),
            ),
            Some(("git@example.com".to_owned(), "Git Name".to_owned()))
        );
        assert_eq!(
            resolve_creator_git_identity_from_fields(
                None,
                Some(""),
                Some("Display Name"),
                Some("user@example.com"),
            ),
            Some(("user@example.com".to_owned(), "Display Name".to_owned()))
        );
        assert_eq!(
            resolve_creator_git_identity_from_fields(None, None, None, None),
            None
        );
    }
}
