//! Shared `CreateEnvironment` core wiring and additive `CreateAndExec` RPC
//! (#8838).
//!
//! `CreateAndExec` collapses `CreateEnvironment` + initial non-interactive
//! `ExecService.Exec` into a single round trip for `standard` cloud Sandboxes.
//! On inline-settled creates (such as Metal V2 warm/golden claims), it
//! executes the command immediately over the pooled `orchestration ->
//! cw-metal-worker -> /tunnel/exec -> vsock -> cw-daemon` channel with zero
//! second DB lookup and zero `runtime.probe()` round-trip.
//!
//! Security boundary: strictly refused fail-closed on confidential SEV-SNP
//! (`#8399`) Sandboxes before provisioning or billing anything.

use std::borrow::Cow;
use std::time::{Duration, Instant};

use codewire_daemon_bridge::exec::validate_initial_exec_command;
use codewire_daemon_bridge::session::FieldViolation;
use codewire_proto::codewire::v1 as proto;
use codewire_server_core::auth::AuthUser;
use codewire_server_core::connect::{auth_caller, auth_context, is_synthetic};
use codewire_server_core::{AppError, AppResult};
use connectrpc::{RequestContext, ServiceRequest, ServiceResult};

use super::{
    EnvironmentConnectService, create_body, create_environment_rpc_error, create_organization,
    environment_rpc_error, proto_environment,
};
use crate::api::ApiState;
use crate::api::create::{CreateEnvironmentOutcome, create_environment_with_withheld_core};
use crate::api::environment_daemon::resolve_environment_daemon_target;
use crate::api::environment_sources::{confirmed_with, refuse_disallowed_personal_confirmations};
use crate::api::environments::{Environment, get_environment_core};
use crate::connect::exec::{render_exec_validation_error, run_initial_exec_on_target};
use crate::connect::sandbox_self::{resolve_descendant_caller, sandbox_acting_user};
use crate::daemon_rpc::CONFIDENTIAL_EXEC_REFUSAL;

const CREATE_AND_EXEC_WAIT_POLL: Duration = Duration::from_millis(50);
/// Upper bound on `CreateAndExecCommand.timeout` (1 hour) so callers cannot
/// request unbounded waits or overflow `Instant` arithmetic.
const MAX_CREATE_AND_EXEC_TIMEOUT: Duration = Duration::from_secs(3_600);

pub(super) struct ExecutedCreate {
    pub(super) user: AuthUser,
    pub(super) org_id: String,
    pub(super) outcome: CreateEnvironmentOutcome,
}

/// Validates and executes a `CreateEnvironmentRequest` for both
/// `EnvironmentService.CreateEnvironment` and `EnvironmentService.CreateAndExec`,
/// ensuring identical User/Sandbox authorization, personal-confirmation checks,
/// `sandbox:spawn` non-escalation, and `Created` audit emission.
pub(super) async fn execute_create_environment_request(
    state: &ApiState,
    ctx: &RequestContext,
    request: proto::CreateEnvironmentRequest,
) -> Result<ExecutedCreate, connectrpc::ConnectError> {
    let rpc_started = Instant::now();
    let span = tracing::Span::current();
    span.record("codewire.synthetic", is_synthetic(ctx));
    let caller = auth_caller(ctx)?;
    let (user, org_id, mut body, credential, org_resolve_ms) = match caller {
        codewire_server_core::connect::AuthenticatedCaller::User(user) => {
            let user = user.clone();
            span.record("user_id", user.user_id.as_str());
            let requested_org = (!request.org_id.is_empty()).then_some(request.org_id.as_str());
            if let Some(org) = requested_org {
                span.record("org_id", org);
            }
            let credential = auth_context(ctx)?;
            refuse_disallowed_personal_confirmations(
                credential,
                request.confirm_personal_secrets,
                request.confirm_personal_credentials,
            )
            .map_err(|error| {
                create_environment_rpc_error(&error, ctx, requested_org, Some(&user.user_id))
            })?;
            let org_resolve_started = Instant::now();
            let org_id = create_organization(&state.pool, &user, &request)
                .await
                .map_err(|error| {
                    create_environment_rpc_error(&error, ctx, requested_org, Some(&user.user_id))
                })?;
            let org_resolve_ms = crate::api::create::timing::elapsed_ms(org_resolve_started);
            span.record("org_id", org_id.as_str());
            let mut body = create_body(request).map_err(|error| {
                create_environment_rpc_error(&error, ctx, Some(&org_id), Some(&user.user_id))
            })?;
            body.confirmed_with = confirmed_with(credential);
            body.mesh_credential =
                crate::api::create::mesh_admission::extract_presented_credential(ctx.headers());
            (user, org_id, body, Some(credential), org_resolve_ms)
        }
        codewire_server_core::connect::AuthenticatedCaller::Sandbox(sandbox) => {
            let acting_user = sandbox_acting_user(sandbox);
            span.record("org_id", sandbox.org_id.as_str());
            span.record("user_id", acting_user.user_id.as_str());
            if !request.org_id.is_empty() && request.org_id != sandbox.org_id {
                return Err(create_environment_rpc_error(
                    &codewire_server_core::connect::sandbox_permission_denied(
                        "a sandbox token cannot create environments in another organization",
                    ),
                    ctx,
                    Some(&sandbox.org_id),
                    Some(&acting_user.user_id),
                ));
            }
            if request
                .organization
                .as_deref()
                .is_some_and(|org| !org.is_empty() && org != sandbox.org_id)
            {
                return Err(create_environment_rpc_error(
                    &codewire_server_core::connect::sandbox_permission_denied(
                        "a sandbox token cannot create environments in another organization",
                    ),
                    ctx,
                    Some(&sandbox.org_id),
                    Some(&acting_user.user_id),
                ));
            }
            let mut body = create_body(request).map_err(|error| {
                create_environment_rpc_error(
                    &error,
                    ctx,
                    Some(&sandbox.org_id),
                    Some(&acting_user.user_id),
                )
            })?;
            let spawn_started = Instant::now();
            crate::api::spawn::prepare_sandbox_spawn_create(&state.pool, sandbox, &mut body)
                .await
                .map_err(|error| {
                    create_environment_rpc_error(
                        &error,
                        ctx,
                        Some(&sandbox.org_id),
                        Some(&acting_user.user_id),
                    )
                })?;
            let spawn_ms = crate::api::create::timing::elapsed_ms(spawn_started);
            (acting_user, sandbox.org_id.clone(), body, None, spawn_ms)
        }
    };
    let (pending_audit, audit_done) =
        crate::connect::audit::pending_created_audit(credential).unzip();
    body.inline_created_audit = pending_audit;
    let mut outcome = Box::pin(create_environment_with_withheld_core(
        state, &user, &org_id, body,
    ))
    .await
    .map_err(|error| {
        create_environment_rpc_error(&error, ctx, Some(&org_id), Some(&user.user_id))
    })?;
    outcome.timings.org_resolve_ms = outcome
        .timings
        .org_resolve_ms
        .saturating_add(org_resolve_ms);
    outcome.timings.total_ms = crate::api::create::timing::elapsed_ms(rpc_started);
    outcome
        .timings
        .emit_log(&org_id, &user.user_id, &outcome.environment.id);
    crate::connect::audit::spawn_created_if_needed(
        state.pool.clone(),
        credential.cloned(),
        user.clone(),
        org_id.clone(),
        outcome.environment.id.clone(),
        outcome.environment.preset_id.clone(),
        audit_done.as_deref(),
    );
    Ok(ExecutedCreate {
        user,
        org_id,
        outcome,
    })
}

pub(super) fn build_create_environment_response(
    state: &ApiState,
    ctx: &RequestContext,
    org_id: &str,
    user_id: &str,
    outcome: CreateEnvironmentOutcome,
) -> Result<proto::CreateEnvironmentResponse, connectrpc::ConnectError> {
    let CreateEnvironmentOutcome {
        environment,
        withheld_credentials,
        withheld_credentials_checked,
        operation_id,
        ..
    } = outcome;
    let withheld_credentials = withheld_credentials
        .into_iter()
        .map(|entry| proto::WithheldCredential {
            profile_name: entry.profile_name,
            capability_slot: entry.capability_slot,
            credential: Some(crate::connect::credentials::proto_credential(
                entry.credential,
            ))
            .into(),
            ..Default::default()
        })
        .collect();
    Ok(proto::CreateEnvironmentResponse {
        environment: Some(
            proto_environment(environment, state.network_policy_flags, state.idle_stop).map_err(
                |error| create_environment_rpc_error(&error, ctx, Some(org_id), Some(user_id)),
            )?,
        )
        .into(),
        withheld_credentials,
        withheld_credentials_checked,
        operation_id: operation_id.unwrap_or_default(),
        ..Default::default()
    })
}

/// Validates a `CreateAndExecRequest` strictly before provisioning or billing
/// any Sandbox, enforcing the confidential SEV-SNP refusal fail-closed.
pub(super) fn validate_create_and_exec_request(
    request: proto::CreateAndExecRequest,
    ctx: &RequestContext,
) -> Result<
    (
        proto::CreateEnvironmentRequest,
        proto::CreateAndExecCommand,
        Duration,
    ),
    connectrpc::ConnectError,
> {
    let Some(create) = request.create.into_option() else {
        return Err(render_exec_validation_error(
            vec![FieldViolation {
                path: Cow::Borrowed("/create"),
                message: "is required",
            }],
            ctx,
        ));
    };
    let Some(initial_command) = request.initial_command.into_option() else {
        return Err(render_exec_validation_error(
            vec![FieldViolation {
                path: Cow::Borrowed("/initial_command"),
                message: "is required",
            }],
            ctx,
        ));
    };
    if create.isolation_tier.as_known() == Some(proto::IsolationTier::Confidential) {
        return Err(environment_rpc_error(
            &AppError::Precondition(CONFIDENTIAL_EXEC_REFUSAL.into()),
            ctx,
        ));
    }
    if create
        .placement
        .as_option()
        .is_some_and(|placement| !placement.host.trim().is_empty())
    {
        return Err(environment_rpc_error(
            &AppError::BadRequest("create_and_exec is only supported for cloud sandboxes".into()),
            ctx,
        ));
    }
    if create.import_spec.as_option().is_some() {
        return Err(environment_rpc_error(
            &AppError::Precondition(
                "create_and_exec is not supported for archive-imported sandboxes".into(),
            ),
            ctx,
        ));
    }
    let timeout = validate_initial_exec_command(
        &initial_command.command,
        &initial_command.user,
        initial_command.timeout.clone().into_option(),
        "/initial_command/command",
        "/initial_command/user",
        "/initial_command/timeout",
    )
    .map_err(|violations| render_exec_validation_error(violations, ctx))?;
    if timeout > MAX_CREATE_AND_EXEC_TIMEOUT || Instant::now().checked_add(timeout).is_none() {
        return Err(render_exec_validation_error(
            vec![FieldViolation {
                path: Cow::Borrowed("/initial_command/timeout"),
                message: "must be at most 3600 seconds",
            }],
            ctx,
        ));
    }
    Ok((create, initial_command, timeout))
}

/// Enforces caller authorization on the returned environment before
/// `CreateAndExec` waits for or executes any command in it.
///
/// For `SandboxPrincipal` callers, this fails closed on any non-descendant
/// target (including an idempotent `request_id` replay pointing at a sibling,
/// parent, self, or cross-organization sandbox) via both immediate ancestry
/// checks and the canonical DB-backed `resolve_descendant_caller` guard.
async fn authorize_create_and_exec_target(
    pool: &sqlx::PgPool,
    ctx: &RequestContext,
    org_id: &str,
    environment_id: &str,
    environment_org_id: &str,
    parent_environment_id: Option<&str>,
) -> Result<(), connectrpc::ConnectError> {
    let caller = auth_caller(ctx)?;
    match caller {
        codewire_server_core::connect::AuthenticatedCaller::User(_) => Ok(()),
        codewire_server_core::connect::AuthenticatedCaller::Sandbox(sandbox) => {
            if environment_org_id != sandbox.org_id
                || environment_id == sandbox.environment_id
                || parent_environment_id != Some(sandbox.environment_id.as_str())
                || !sandbox
                    .capabilities
                    .allows(codewire_server_core::sandbox_api_token::SandboxCapability::Spawn)
            {
                return Err(environment_rpc_error(
                    &codewire_server_core::connect::sandbox_permission_denied(
                        "a sandbox token can only act on its own descendants",
                    ),
                    ctx,
                ));
            }
            resolve_descendant_caller(pool, ctx, org_id, environment_id)
                .await
                .map(|_| ())
                .map_err(|error| environment_rpc_error(&error, ctx))
        }
    }
}

/// RAII cleanup guard that triggers best-effort rollback of a brand-new
/// `CreateAndExec` sandbox if the request future is cancelled (dropped) before
/// completing or before an awaited error rollback finishes. Strictly disarmed
/// for idempotent `request_id` replays so pre-existing sandboxes are never
/// torn down.
struct OrphanCleanupGuard<F: FnOnce()> {
    on_drop: Option<F>,
}

impl<F: FnOnce()> OrphanCleanupGuard<F> {
    fn armed(on_drop: F) -> Self {
        Self {
            on_drop: Some(on_drop),
        }
    }

    fn disarmed() -> Self {
        Self { on_drop: None }
    }

    fn disarm(&mut self) {
        self.on_drop = None;
    }
}

impl<F: FnOnce()> Drop for OrphanCleanupGuard<F> {
    fn drop(&mut self) {
        if let Some(cleanup) = self.on_drop.take() {
            cleanup();
        }
    }
}

/// Executes `work` with awaited error rollback and cancellation-safe drop
/// fallback for brand-new sandboxes:
/// - When `arm_rollback` is `false` (idempotent `request_id` replay), neither
///   `rollback` nor `on_cancel` runs.
/// - When `arm_rollback` is `true` and `work` returns `Err`, `rollback` is
///   awaited to completion before returning `Err`, keeping the drop guard armed
///   during that await so a mid-rollback cancellation still invokes `on_cancel`.
/// - When `arm_rollback` is `true` and the future is dropped mid-`work`,
///   `OrphanCleanupGuard::drop` invokes `on_cancel` once.
async fn run_with_orphan_rollback<T, E, WorkFut, RollbackFut, RollbackFn, CancelFn>(
    arm_rollback: bool,
    work: WorkFut,
    rollback: RollbackFn,
    on_cancel: CancelFn,
) -> Result<T, E>
where
    WorkFut: std::future::Future<Output = Result<T, E>>,
    RollbackFut: std::future::Future<Output = ()>,
    RollbackFn: FnOnce() -> RollbackFut,
    CancelFn: FnOnce(),
{
    let mut guard = if arm_rollback {
        OrphanCleanupGuard::armed(on_cancel)
    } else {
        OrphanCleanupGuard::disarmed()
    };

    let result = work.await;
    if result.is_err() && arm_rollback {
        rollback().await;
    }
    guard.disarm();
    result
}

/// Clears `create_request_id` and destroys a newly provisioned sandbox whose
/// `CreateAndExec` wait, authorization, target resolution, or initial command
/// failed. Clearing `create_request_id` before teardown prevents an immediate
/// retry with the same `request_id` from deduplicating onto the doomed row or
/// getting permanently poisoned on the destroyed row.
async fn rollback_failed_create_and_exec(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    environment_id: &str,
) {
    if let Err(error) =
        sqlx::query("UPDATE environments SET create_request_id = NULL WHERE id = $1")
            .bind(environment_id)
            .execute(&state.pool)
            .await
    {
        tracing::warn!(
            environment_id = %environment_id,
            org_id = %org_id,
            %error,
            "failed to clear create_request_id during create_and_exec rollback"
        );
    }
    if let Err(error) =
        crate::api::environments::delete_environment_core(state, user, org_id, environment_id).await
    {
        tracing::warn!(
            environment_id = %environment_id,
            org_id = %org_id,
            error = ?error,
            "create_and_exec orphan sandbox teardown failed"
        );
    }
}

fn spawn_orphan_sandbox_rollback(
    state: ApiState,
    user: AuthUser,
    org_id: String,
    environment_id: String,
) {
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        handle.spawn(async move {
            tracing::warn!(
                environment_id = %environment_id,
                org_id = %org_id,
                "rolling back cancelled create_and_exec sandbox"
            );
            rollback_failed_create_and_exec(&state, &user, &org_id, &environment_id).await;
        });
    }
}

#[tracing::instrument(
    level = "debug",
    name = "create_and_exec_rpc",
    skip_all,
    fields(
        otel.status_code = tracing::field::Empty,
        rpc.connect.error_code = tracing::field::Empty,
        codewire.error.reason = tracing::field::Empty,
        codewire.synthetic = tracing::field::Empty,
        org_id = tracing::field::Empty,
        user_id = tracing::field::Empty,
    )
)]
pub(super) async fn handle_create_and_exec(
    service: &EnvironmentConnectService,
    ctx: RequestContext,
    request: ServiceRequest<'_, proto::CreateAndExecRequest>,
) -> ServiceResult<proto::CreateAndExecResponse> {
    let _ = auth_caller(&ctx)?;
    let (create_req, initial_command, timeout) =
        validate_create_and_exec_request(request.to_owned_message(), &ctx)?;

    let executed = execute_create_environment_request(&service.state, &ctx, create_req).await?;
    let user = executed.user;
    let org_id = executed.org_id;
    let outcome = executed.outcome;
    let deduplicated = outcome.deduplicated;
    let environment_id = outcome.environment.id.clone();

    let cancel_state = service.state.clone();
    let cancel_user = user.clone();
    let cancel_org_id = org_id.clone();
    let cancel_env_id = environment_id.clone();

    // For brand-new sandboxes only (never for idempotent `request_id` replays),
    // await `create_request_id` clearing + teardown on any post-create error so
    // an immediate retry cannot race the teardown or poison on the destroyed
    // row, while keeping a drop guard armed for client cancellation.
    run_with_orphan_rollback(
        !deduplicated,
        finish_create_and_exec(
            &service.state,
            &ctx,
            &user,
            &org_id,
            outcome,
            initial_command,
            timeout,
        ),
        || rollback_failed_create_and_exec(&service.state, &user, &org_id, &environment_id),
        move || {
            spawn_orphan_sandbox_rollback(cancel_state, cancel_user, cancel_org_id, cancel_env_id);
        },
    )
    .await
}

async fn finish_create_and_exec(
    state: &ApiState,
    ctx: &RequestContext,
    user: &AuthUser,
    org_id: &str,
    outcome: CreateEnvironmentOutcome,
    initial_command: proto::CreateAndExecCommand,
    timeout: Duration,
) -> ServiceResult<proto::CreateAndExecResponse> {
    let CreateEnvironmentOutcome {
        mut environment,
        withheld_credentials,
        withheld_credentials_checked,
        operation_id,
        inline_exec_target,
        deduplicated,
        timings,
    } = outcome;

    // Always enforce descendant/caller authorization on the resolved
    // environment before waiting or executing any command in it (prevents a
    // sandbox caller from exec'ing into a non-descendant via `request_id`).
    authorize_create_and_exec_target(
        &state.pool,
        ctx,
        org_id,
        &environment.id,
        &environment.org_id,
        environment.parent_environment_id.as_deref(),
    )
    .await?;

    // Defense in depth: never run control-plane exec on a confidential sandbox.
    if environment.isolation_tier == crate::sandbox::template::RUNTIME_PROFILE_CONFIDENTIAL {
        return Err(environment_rpc_error(
            &AppError::Precondition(CONFIDENTIAL_EXEC_REFUSAL.into()),
            ctx,
        ));
    }

    let deadline = Instant::now().checked_add(timeout).ok_or_else(|| {
        render_exec_validation_error(
            vec![FieldViolation {
                path: Cow::Borrowed("/initial_command/timeout"),
                message: "must be at most 3600 seconds",
            }],
            ctx,
        )
    })?;
    let target = if environment.state == "running"
        && let Some(inline_target) = inline_exec_target
    {
        *inline_target
    } else {
        if environment.state != "running" {
            environment =
                wait_for_running_environment(state, user, org_id, &environment.id, deadline)
                    .await
                    .map_err(|error| environment_rpc_error(&error, ctx))?;
        }
        resolve_environment_daemon_target(state, user, org_id, &environment.id)
            .await
            .map_err(|error| environment_rpc_error(&error, ctx))?
    };

    let remaining = deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or_else(|| {
            environment_rpc_error(
                &AppError::Coded {
                    status: axum::http::StatusCode::GATEWAY_TIMEOUT,
                    code: "exec_timeout",
                    detail: "environment command timed out".into(),
                },
                ctx,
            )
        })?;

    let exec_response = run_initial_exec_on_target(
        state,
        ctx,
        org_id,
        &target,
        initial_command.command,
        initial_command.working_dir,
        initial_command.env,
        initial_command.user,
        remaining,
    )
    .await?;

    let create_response = build_create_environment_response(
        state,
        ctx,
        org_id,
        &user.user_id,
        CreateEnvironmentOutcome {
            environment,
            withheld_credentials,
            withheld_credentials_checked,
            operation_id,
            inline_exec_target: None,
            deduplicated,
            timings,
        },
    )?;

    connectrpc::Response::ok(proto::CreateAndExecResponse {
        create: Some(create_response).into(),
        exec: Some(exec_response).into(),
        ..Default::default()
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WaitPollDisposition {
    Running,
    KeepWaiting,
    Terminal,
}

fn classify_wait_state(state: &str) -> WaitPollDisposition {
    match state {
        "running" => WaitPollDisposition::Running,
        "error" | "build_failed" | "stopping" | "stopped" | "archiving" | "archived"
        | "destroying" | "destroyed" => WaitPollDisposition::Terminal,
        _ => WaitPollDisposition::KeepWaiting,
    }
}

async fn wait_for_running_environment(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    environment_id: &str,
    deadline: Instant,
) -> AppResult<Environment> {
    loop {
        let env = get_environment_core(state, user, org_id, environment_id).await?;
        match classify_wait_state(env.state.as_str()) {
            WaitPollDisposition::Running => return Ok(env),
            WaitPollDisposition::Terminal => {
                return Err(AppError::Precondition(
                    "environment did not reach running state for initial command".into(),
                ));
            }
            WaitPollDisposition::KeepWaiting => {}
        }
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            return Err(AppError::Coded {
                status: axum::http::StatusCode::GATEWAY_TIMEOUT,
                code: "exec_timeout",
                detail: "environment command timed out".into(),
            });
        };
        tokio::time::sleep(CREATE_AND_EXEC_WAIT_POLL.min(remaining)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_command() -> proto::CreateAndExecCommand {
        proto::CreateAndExecCommand {
            command: vec!["/bin/sh".into(), "-c".into(), "echo ok".into()],
            ..Default::default()
        }
    }

    fn standard_create() -> proto::CreateEnvironmentRequest {
        proto::CreateEnvironmentRequest {
            org_id: "org-test".into(),
            isolation_tier: proto::IsolationTier::Standard.into(),
            ..Default::default()
        }
    }

    #[test]
    fn validate_create_and_exec_enforces_required_fields_and_confidential_boundary() {
        let ctx = RequestContext::default();

        // Missing create payload.
        let err = validate_create_and_exec_request(
            proto::CreateAndExecRequest {
                create: None.into(),
                initial_command: Some(valid_command()).into(),
                ..Default::default()
            },
            &ctx,
        )
        .expect_err("missing create must fail");
        assert_eq!(err.code, connectrpc::ErrorCode::InvalidArgument);

        // Missing initial_command payload.
        let err = validate_create_and_exec_request(
            proto::CreateAndExecRequest {
                create: Some(standard_create()).into(),
                initial_command: None.into(),
                ..Default::default()
            },
            &ctx,
        )
        .expect_err("missing initial_command must fail");
        assert_eq!(err.code, connectrpc::ErrorCode::InvalidArgument);

        // Empty command vector.
        let err = validate_create_and_exec_request(
            proto::CreateAndExecRequest {
                create: Some(standard_create()).into(),
                initial_command: Some(proto::CreateAndExecCommand::default()).into(),
                ..Default::default()
            },
            &ctx,
        )
        .expect_err("empty command must fail");
        assert_eq!(err.code, connectrpc::ErrorCode::InvalidArgument);

        // Unsupported OS user.
        let err = validate_create_and_exec_request(
            proto::CreateAndExecRequest {
                create: Some(standard_create()).into(),
                initial_command: Some(proto::CreateAndExecCommand {
                    user: "nobody".into(),
                    ..valid_command()
                })
                .into(),
                ..Default::default()
            },
            &ctx,
        )
        .expect_err("unsupported user must fail");
        assert_eq!(err.code, connectrpc::ErrorCode::InvalidArgument);

        // Confidential SEV-SNP (#8399, #8838) must be refused fail-closed before create.
        let err = validate_create_and_exec_request(
            proto::CreateAndExecRequest {
                create: Some(proto::CreateEnvironmentRequest {
                    isolation_tier: proto::IsolationTier::Confidential.into(),
                    ..standard_create()
                })
                .into(),
                initial_command: Some(valid_command()).into(),
                ..Default::default()
            },
            &ctx,
        )
        .expect_err("confidential CreateAndExec must fail closed");
        assert_eq!(err.code, connectrpc::ErrorCode::FailedPrecondition);
        assert!(
            err.message
                .as_deref()
                .unwrap_or_default()
                .contains("confidential"),
            "expected confidential refusal message, got {:?}",
            err.message
        );

        // Enrolled host placement is refused.
        let err = validate_create_and_exec_request(
            proto::CreateAndExecRequest {
                create: Some(proto::CreateEnvironmentRequest {
                    placement: Some(proto::EnvironmentPlacement {
                        host: "host-1".into(),
                        ..Default::default()
                    })
                    .into(),
                    ..standard_create()
                })
                .into(),
                initial_command: Some(valid_command()).into(),
                ..Default::default()
            },
            &ctx,
        )
        .expect_err("host placement must fail");
        assert_eq!(err.code, connectrpc::ErrorCode::InvalidArgument);

        // Archive import is refused.
        let err = validate_create_and_exec_request(
            proto::CreateAndExecRequest {
                create: Some(proto::CreateEnvironmentRequest {
                    import_spec: Some(proto::EnvironmentImportSpec::default()).into(),
                    ..standard_create()
                })
                .into(),
                initial_command: Some(valid_command()).into(),
                ..Default::default()
            },
            &ctx,
        )
        .expect_err("import_spec must fail");
        assert_eq!(err.code, connectrpc::ErrorCode::FailedPrecondition);

        // Valid standard request with root user and explicit timeout succeeds.
        let (_, cmd, timeout) = validate_create_and_exec_request(
            proto::CreateAndExecRequest {
                create: Some(standard_create()).into(),
                initial_command: Some(proto::CreateAndExecCommand {
                    user: "root".into(),
                    timeout: Some(buffa_types::Duration::from_secs(45)).into(),
                    ..valid_command()
                })
                .into(),
                ..Default::default()
            },
            &ctx,
        )
        .expect("valid standard CreateAndExec must pass validation");
        assert_eq!(cmd.user, "root");
        assert_eq!(timeout, Duration::from_secs(45));
    }

    #[test]
    fn validate_create_and_exec_rejects_oversized_timeout_without_panicking() {
        let ctx = RequestContext::default();

        let max_secs = i64::try_from(MAX_CREATE_AND_EXEC_TIMEOUT.as_secs())
            .expect("MAX_CREATE_AND_EXEC_TIMEOUT fits in i64");
        for oversized in [
            buffa_types::Duration {
                seconds: i64::MAX,
                nanos: 0,
                ..Default::default()
            },
            buffa_types::Duration {
                seconds: 315_576_000_000,
                nanos: 0,
                ..Default::default()
            },
            buffa_types::Duration::from_secs(max_secs + 1),
        ] {
            let err = validate_create_and_exec_request(
                proto::CreateAndExecRequest {
                    create: Some(standard_create()).into(),
                    initial_command: Some(proto::CreateAndExecCommand {
                        timeout: Some(oversized).into(),
                        ..valid_command()
                    })
                    .into(),
                    ..Default::default()
                },
                &ctx,
            )
            .expect_err("oversized timeout must be rejected before creating an environment");
            assert_eq!(err.code, connectrpc::ErrorCode::InvalidArgument);
        }

        // Exact max bound (3600s) is admitted and safe for Instant::checked_add.
        let (_, _, timeout) = validate_create_and_exec_request(
            proto::CreateAndExecRequest {
                create: Some(standard_create()).into(),
                initial_command: Some(proto::CreateAndExecCommand {
                    timeout: Some(buffa_types::Duration::from_secs(max_secs)).into(),
                    ..valid_command()
                })
                .into(),
                ..Default::default()
            },
            &ctx,
        )
        .expect("max bound timeout must be accepted");
        assert_eq!(timeout, MAX_CREATE_AND_EXEC_TIMEOUT);
        assert!(Instant::now().checked_add(timeout).is_some());
    }

    #[tokio::test]
    async fn sandbox_caller_non_descendant_request_id_target_is_rejected_with_permission_denied() {
        use codewire_server_core::sandbox_api_token::{SandboxCapabilities, SandboxPrincipal};

        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://127.0.0.1:1/unused")
            .expect("lazy pool");

        let attacker = SandboxPrincipal {
            environment_id: "env-sandbox-attacker".into(),
            pod_uid: "pod-attacker".into(),
            environment_name: Some("attacker".into()),
            org_id: "org-1".into(),
            creator_user_id: "user-shared".into(),
            generation: 1,
            capabilities: SandboxCapabilities::self_read().with_spawn(true),
        };
        let mut ctx = RequestContext::default();
        ctx.extensions_mut().insert(attacker);

        // 1. Sibling environment created by the same user (no parent_environment_id),
        //    e.g. returned via create.request_id deduplication.
        let err = authorize_create_and_exec_target(
            &pool,
            &ctx,
            "org-1",
            "env-human-sibling",
            "org-1",
            None,
        )
        .await
        .expect_err("sandbox caller must not exec into human sibling via request_id");
        assert_eq!(err.code, connectrpc::ErrorCode::PermissionDenied);

        // 2. Another sandbox's child (different parent_environment_id).
        let err = authorize_create_and_exec_target(
            &pool,
            &ctx,
            "org-1",
            "env-other-child",
            "org-1",
            Some("env-other-parent"),
        )
        .await
        .expect_err("sandbox caller must not exec into another sandbox's child");
        assert_eq!(err.code, connectrpc::ErrorCode::PermissionDenied);

        // 3. Self-targeting via own request_id.
        let err = authorize_create_and_exec_target(
            &pool,
            &ctx,
            "org-1",
            "env-sandbox-attacker",
            "org-1",
            None,
        )
        .await
        .expect_err("sandbox caller must not exec into itself via request_id");
        assert_eq!(err.code, connectrpc::ErrorCode::PermissionDenied);

        // 4. Cross-organization target.
        let err = authorize_create_and_exec_target(
            &pool,
            &ctx,
            "org-2",
            "env-other-org",
            "org-2",
            Some("env-sandbox-attacker"),
        )
        .await
        .expect_err("sandbox caller must not exec across orgs");
        assert_eq!(err.code, connectrpc::ErrorCode::PermissionDenied);

        // 5. Same check at the `created_by_request` deduplication gate itself:
        //    non-descendant existing row fails closed with Forbidden (PermissionDenied),
        //    while the sandbox's own direct child is permitted.
        let dedup_sibling = crate::api::create::check_created_by_request_owner(
            "user-shared",
            None,
            "user-shared",
            Some("env-sandbox-attacker"),
        )
        .expect_err("request_id lookup must reject human sibling for sandbox caller");
        assert!(matches!(
            dedup_sibling,
            AppError::Coded {
                status: axum::http::StatusCode::FORBIDDEN,
                ..
            }
        ));
        let dedup_other_parent = crate::api::create::check_created_by_request_owner(
            "user-shared",
            Some("env-other-parent"),
            "user-shared",
            Some("env-sandbox-attacker"),
        )
        .expect_err("request_id lookup must reject another sandbox's child");
        assert!(matches!(
            dedup_other_parent,
            AppError::Coded {
                status: axum::http::StatusCode::FORBIDDEN,
                ..
            }
        ));
        crate::api::create::check_created_by_request_owner(
            "user-shared",
            Some("env-sandbox-attacker"),
            "user-shared",
            Some("env-sandbox-attacker"),
        )
        .expect("sandbox's own child request_id retry is permitted");
    }

    #[tokio::test]
    async fn orphan_cleanup_guard_awaits_rollback_on_error_and_handles_cancel_and_dedup() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use std::sync::{Arc, Mutex};

        // 1. Brand-new env + wait/exec error -> awaits rollback (clearing
        //    create_request_id + teardown) to completion BEFORE returning Err,
        //    and does not double-fire the drop cancellation fallback.
        let events = Arc::new(Mutex::new(Vec::<&'static str>::new()));
        let create_request_id = Arc::new(Mutex::new(Some("req-retry-1")));
        let rollback_started = Arc::new(tokio::sync::Notify::new());
        let allow_rollback_finish = Arc::new(tokio::sync::Notify::new());
        let cancel_cleanups = Arc::new(AtomicUsize::new(0));

        let events_rb = Arc::clone(&events);
        let req_id_rb = Arc::clone(&create_request_id);
        let started_rb = Arc::clone(&rollback_started);
        let allow_rb = Arc::clone(&allow_rollback_finish);
        let cancel_rb = Arc::clone(&cancel_cleanups);

        let mut err_fut = std::pin::pin!(run_with_orphan_rollback(
            true,
            async { Err::<(), &'static str>("exec failed") },
            move || async move {
                started_rb.notify_one();
                allow_rb.notified().await;
                *req_id_rb
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
                events_rb
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .push("cleared_request_id");
                events_rb
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .push("destroyed");
            },
            move || {
                cancel_rb.fetch_add(1, Ordering::SeqCst);
            },
        ));

        // While rollback is blocked, the Err path must NOT return early.
        let early = tokio::time::timeout(Duration::from_millis(25), &mut err_fut).await;
        assert!(
            early.is_err(),
            "CreateAndExec error path must await rollback before returning to caller"
        );
        rollback_started.notified().await;
        // Release rollback and confirm it completes before Err is returned.
        allow_rollback_finish.notify_one();
        let res = err_fut.await;
        assert_eq!(res, Err("exec failed"));
        assert_eq!(
            *events
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            vec!["cleared_request_id", "destroyed"]
        );
        assert!(
            create_request_id
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .is_none(),
            "create_request_id must be cleared before returning Err so retries do not race or poison"
        );
        assert_eq!(
            cancel_cleanups.load(Ordering::SeqCst),
            0,
            "disarmed guard must not double-fire drop rollback after awaited rollback finishes"
        );

        // 2. Brand-new env + client cancellation mid-work -> drop fallback fires once.
        let cancel_mid_work = Arc::new(AtomicUsize::new(0));
        let awaited_mid_work = Arc::new(AtomicUsize::new(0));
        let c = Arc::clone(&cancel_mid_work);
        let a = Arc::clone(&awaited_mid_work);
        let started = Arc::new(tokio::sync::Notify::new());
        let started_task = Arc::clone(&started);
        let handle = tokio::spawn(async move {
            let _ = run_with_orphan_rollback(
                true,
                async move {
                    started_task.notify_one();
                    std::future::pending::<Result<(), &'static str>>().await
                },
                move || async move {
                    a.fetch_add(1, Ordering::SeqCst);
                },
                move || {
                    c.fetch_add(1, Ordering::SeqCst);
                },
            )
            .await;
        });
        started.notified().await;
        handle.abort();
        let _ = handle.await;
        assert_eq!(cancel_mid_work.load(Ordering::SeqCst), 1);
        assert_eq!(awaited_mid_work.load(Ordering::SeqCst), 0);

        // 3. Brand-new env + client cancellation mid-awaited-rollback -> drop
        //    fallback still fires so background rollback completes teardown.
        let cancel_mid_rollback = Arc::new(AtomicUsize::new(0));
        let c = Arc::clone(&cancel_mid_rollback);
        let rb_entered = Arc::new(tokio::sync::Notify::new());
        let rb_entered_task = Arc::clone(&rb_entered);
        let handle = tokio::spawn(async move {
            let _ = run_with_orphan_rollback(
                true,
                async { Err::<(), &'static str>("exec failed") },
                move || async move {
                    rb_entered_task.notify_one();
                    std::future::pending::<()>().await;
                },
                move || {
                    c.fetch_add(1, Ordering::SeqCst);
                },
            )
            .await;
        });
        rb_entered.notified().await;
        handle.abort();
        let _ = handle.await;
        assert_eq!(
            cancel_mid_rollback.load(Ordering::SeqCst),
            1,
            "drop fallback must remain armed until awaited rollback finishes"
        );

        // 4. Idempotent deduplicated existing env + error -> never tears down
        //    or clears create_request_id.
        let dedup_awaited = Arc::new(AtomicBool::new(false));
        let dedup_cancel = Arc::new(AtomicBool::new(false));
        let da = Arc::clone(&dedup_awaited);
        let dc = Arc::clone(&dedup_cancel);
        let dedup_res = run_with_orphan_rollback(
            false,
            async { Err::<(), &'static str>("exec failed on existing env") },
            move || async move {
                da.store(true, Ordering::SeqCst);
            },
            move || {
                dc.store(true, Ordering::SeqCst);
            },
        )
        .await;
        assert!(dedup_res.is_err());
        assert!(!dedup_awaited.load(Ordering::SeqCst));
        assert!(!dedup_cancel.load(Ordering::SeqCst));

        // 5. Brand-new env + success -> never tears down.
        let ok_awaited = Arc::new(AtomicBool::new(false));
        let ok_cancel = Arc::new(AtomicBool::new(false));
        let oa = Arc::clone(&ok_awaited);
        let oc = Arc::clone(&ok_cancel);
        let ok_res = run_with_orphan_rollback(
            true,
            async { Ok::<_, &'static str>("ok") },
            move || async move {
                oa.store(true, Ordering::SeqCst);
            },
            move || {
                oc.store(true, Ordering::SeqCst);
            },
        )
        .await;
        assert_eq!(ok_res, Ok("ok"));
        assert!(!ok_awaited.load(Ordering::SeqCst));
        assert!(!ok_cancel.load(Ordering::SeqCst));
    }

    #[test]
    fn wait_for_running_environment_treats_destroying_as_terminal() {
        assert_eq!(classify_wait_state("running"), WaitPollDisposition::Running);
        for terminal in [
            "destroying",
            "destroyed",
            "error",
            "build_failed",
            "stopping",
            "stopped",
            "archiving",
            "archived",
        ] {
            assert_eq!(
                classify_wait_state(terminal),
                WaitPollDisposition::Terminal,
                "state {terminal:?} must abort wait_for_running_environment immediately"
            );
        }
        for progressing in [
            "pending",
            "pending_build",
            "building",
            "pulling_snapshot",
            "creating",
            "starting",
            "restoring",
            "resizing",
        ] {
            assert_eq!(
                classify_wait_state(progressing),
                WaitPollDisposition::KeepWaiting,
                "state {progressing:?} must keep waiting for running"
            );
        }
    }
}
