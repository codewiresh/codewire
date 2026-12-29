//! Execution runner for admitted Sandbox automation runs (#6750).
//!
//! Each admitted `automation_runs` row is claimed atomically (`pending` ->
//! `starting`), re-checked against the organization gate and owner Sandbox
//! authority, launched as a Sandbox under the owner identity with
//! `ConfirmedWith::UserToken` (proxy-only credentials, no direct-delivery
//! exceptions), executed via the environment daemon (`command` or
//! `agent_prompt`), recorded with its `environment_id`, bounded output,
//! status (`succeeded`/`failed`), error details, and `finished_at`, and
//! cleaned up via `delete_environment_core` so compute and org quotas are
//! released while preserving the `environments` row for audit proof.

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use axum::http::StatusCode;
use codewire_daemon_bridge::client::{
    DaemonClientError, DaemonRunInput, DaemonRunOutput, DaemonRunStart,
};
use codewire_daemon_proto::DAEMON_CAPABILITY_EXEC;
use codewire_platform_credentials::ConfirmedWith;
use codewire_server_core::auth::AuthUser;
use codewire_server_core::org_deletion::{
    OrganizationRuntimeMutationError, run_environment_runtime_mutation,
};
use codewire_server_core::{AppError, AppResult};
use sqlx::{PgPool, Postgres, Transaction};
use time::OffsetDateTime;

use super::validation::{load_visible_preset_spec_in, validate_sandbox_references_in};
use super::{
    AutomationActionKind, AutomationRecord, AutomationRunRecord, AutomationRunStatus,
    scan_automation_row, scan_run_row,
};
use crate::api::ApiState;
use crate::api::create::{CreateEnvironmentBody, create_environment_core};
use crate::api::environment_daemon::environment_daemon_bridge_client_core;
use crate::api::environments::{coded, trigger_environment};

/// Maximum captured stdout+stderr bytes persisted in `automation_runs.output`.
pub(crate) const MAX_RUN_OUTPUT_BYTES: usize = 256 * 1024;
const OUTPUT_TRUNCATION_SUFFIX: &str = "\n[output truncated]";
const MAX_ERROR_MESSAGE_CHARS: usize = 1024;
const DEFAULT_AUTOMATION_SANDBOX_TTL_SECS: i32 = 3_600;
const DEFAULT_SANDBOX_START_TIMEOUT: Duration = Duration::from_secs(300);
const DEFAULT_ACTION_TIMEOUT: Duration = Duration::from_secs(900);
const READY_POLL_INTERVAL: Duration = Duration::from_secs(1);
const DEFAULT_WORKING_DIR: &str = "/workspace";

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{code}: {message}")]
pub(crate) struct AutomationRunFailure {
    pub(crate) code: &'static str,
    pub(crate) message: String,
    pub(crate) output: String,
}

impl AutomationRunFailure {
    pub(crate) fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: sanitize_error_message(&message.into()),
            output: String::new(),
        }
    }

    pub(crate) fn with_output(
        code: &'static str,
        message: impl Into<String>,
        output: String,
    ) -> Self {
        Self {
            code,
            message: sanitize_error_message(&message.into()),
            output,
        }
    }
}

impl From<AppError> for AutomationRunFailure {
    fn from(error: AppError) -> Self {
        match error {
            AppError::Coded { code, detail, .. }
            | AppError::CodedWithMetadata { code, detail, .. } => Self::new(code, detail),
            AppError::Forbidden => Self::new("forbidden", "action is forbidden"),
            AppError::NotFound(detail) => Self::new("not_found", detail),
            AppError::Precondition(detail) => Self::new("precondition_failed", detail),
            AppError::Conflict(detail) => Self::new("conflict", detail),
            AppError::BadRequest(detail) => Self::new("bad_request", detail),
            AppError::Unauthorized => Self::new("unauthorized", "authentication required"),
            AppError::ServiceUnavailable(detail) => Self::new("service_unavailable", detail),
            AppError::Upstream(detail) => Self::new("upstream_error", detail),
            AppError::Validation { errors } => {
                let summary = errors
                    .first()
                    .map(|issue| format!("{}: {}", issue.path, issue.message))
                    .unwrap_or_else(|| "validation failed".to_owned());
                Self::new("validation_failed", summary)
            }
            AppError::Internal(err) => {
                tracing::error!(error = %err, "automation runner internal error");
                Self::new("internal_error", "internal error during automation run")
            }
            AppError::InternalMsg(detail) => Self::new("internal_error", detail),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ActionOutcome {
    pub(crate) exit_code: i32,
    pub(crate) output: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SandboxPollState {
    Booting,
    Ready,
    TerminalError,
    TerminalStopped,
}

impl SandboxPollState {
    pub(super) fn parse(state: &str, setup_complete: bool, setup_error: &str) -> Self {
        if !setup_error.trim().is_empty() {
            return Self::TerminalError;
        }
        match state {
            "running" if setup_complete => Self::Ready,
            "pending" | "creating" | "starting" | "running" => Self::Booting,
            "error" => Self::TerminalError,
            _ => Self::TerminalStopped,
        }
    }
}

#[derive(Debug, sqlx::FromRow)]
struct OrgGateRow {
    automations_enabled: bool,
    deletion_state: String,
    suspended_at: Option<OffsetDateTime>,
}

#[derive(Debug, sqlx::FromRow)]
struct OwnerAuthorityRow {
    enabled: bool,
    suspended_at: Option<OffsetDateTime>,
}

#[derive(Debug, sqlx::FromRow)]
struct SandboxTeardownRow {
    state: String,
    protected: bool,
}

#[derive(Debug, sqlx::FromRow)]
struct SandboxReadinessRow {
    state: String,
    error_reason: Option<String>,
    setup_complete: bool,
    setup_error: String,
}

/// Bounded UTF-8 output buffer that strips NUL bytes (rejected by PostgreSQL
/// `TEXT`) and marks truncation without dropping earlier output.
#[derive(Debug, Default)]
pub(crate) struct OutputBuffer {
    bytes: Vec<u8>,
    truncated: bool,
    limit: usize,
}

impl OutputBuffer {
    pub(crate) fn new(limit: usize) -> Self {
        Self {
            bytes: Vec::new(),
            truncated: false,
            limit,
        }
    }

    pub(crate) fn push_bytes(&mut self, chunk: &[u8]) {
        if self.truncated {
            return;
        }
        for &byte in chunk {
            if byte == 0 {
                continue;
            }
            if self.bytes.len() >= self.limit {
                self.truncated = true;
                return;
            }
            self.bytes.push(byte);
        }
    }

    pub(crate) fn finish(self) -> String {
        let mut text = String::from_utf8_lossy(&self.bytes).into_owned();
        if self.truncated {
            text.push_str(OUTPUT_TRUNCATION_SUFFIX);
        }
        text
    }
}

pub(crate) fn sanitize_error_message(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|&ch| ch != '\0')
        .take(MAX_ERROR_MESSAGE_CHARS)
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        "automation run failed".to_owned()
    } else {
        trimmed.to_owned()
    }
}

/// Builds the argv executed inside the automation Sandbox for a `command` or
/// `agent_prompt` action.
pub(crate) fn build_action_command(
    kind: AutomationActionKind,
    agent: Option<&str>,
    input: &str,
) -> Result<Vec<String>, AutomationRunFailure> {
    if input.trim().is_empty() {
        return Err(AutomationRunFailure::new(
            "action_input_required",
            "command or prompt is required",
        ));
    }
    match kind {
        AutomationActionKind::Command => Ok(vec!["bash".into(), "-lc".into(), input.to_owned()]),
        AutomationActionKind::AgentPrompt => {
            let normalized = agent
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(str::to_ascii_lowercase);
            match normalized.as_deref() {
                Some("codex") => Ok(vec![
                    "codex".into(),
                    "exec".into(),
                    "--skip-git-repo-check".into(),
                    "--dangerously-bypass-approvals-and-sandbox".into(),
                    "--".into(),
                    input.to_owned(),
                ]),
                Some("claude" | "claude code" | "claude-code" | "claude_code") => Ok(vec![
                    "claude".into(),
                    "-p".into(),
                    input.to_owned(),
                    "--permission-mode".into(),
                    "bypassPermissions".into(),
                ]),
                Some("agy" | "antigravity" | "antigravity cli" | "antigravity-cli") => Ok(vec![
                    "agy".into(),
                    "-p".into(),
                    input.to_owned(),
                    "--dangerously-skip-permissions".into(),
                ]),
                Some(_) => Err(AutomationRunFailure::new(
                    "unsupported_agent",
                    "automation agent must be Codex, Claude Code, or Antigravity",
                )),
                None => Err(AutomationRunFailure::new(
                    "action_agent_required",
                    "agent is required for agent prompt automations",
                )),
            }
        }
    }
}

/// Deterministic, DNS-safe Sandbox name derived from `run_id`.
pub(crate) fn automation_sandbox_name(run_id: &str) -> String {
    let suffix: String = run_id
        .chars()
        .filter(|ch| ch.is_ascii_alphanumeric())
        .map(|ch| ch.to_ascii_lowercase())
        .take(16)
        .collect();
    if suffix.is_empty() {
        "auto-run".to_owned()
    } else {
        format!("auto-{suffix}")
    }
}

/// Idempotent `create_environment_core` request ID (16..=64 safe chars) so a
/// retried run never creates a second Sandbox.
pub(crate) fn automation_create_request_id(run_id: &str) -> String {
    let cleaned: String = run_id
        .chars()
        .filter(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_'))
        .take(55)
        .collect();
    let mut candidate = format!("auto-run-{cleaned}");
    while candidate.len() < 16 {
        candidate.push('0');
    }
    candidate
}

fn working_directory_for(automation: &AutomationRecord) -> String {
    let trimmed = automation.project_spec.working_directory.trim();
    if trimmed.is_empty() {
        DEFAULT_WORKING_DIR.to_owned()
    } else {
        trimmed.to_owned()
    }
}

#[async_trait]
pub(crate) trait AutomationSandboxBackend: Send + Sync {
    async fn launch_sandbox(
        &self,
        owner: &AuthUser,
        automation: &AutomationRecord,
        run_id: &str,
    ) -> Result<String, AutomationRunFailure>;

    async fn wait_for_ready(
        &self,
        owner: &AuthUser,
        org_id: &str,
        environment_id: &str,
    ) -> Result<(), AutomationRunFailure>;

    async fn run_action(
        &self,
        owner: &AuthUser,
        org_id: &str,
        environment_id: &str,
        command: Vec<String>,
        working_dir: String,
    ) -> Result<ActionOutcome, AutomationRunFailure>;

    async fn cleanup_sandbox(&self, owner: &AuthUser, org_id: &str, environment_id: &str);
}

#[derive(Clone)]
pub(crate) struct PlatformSandboxBackend {
    state: ApiState,
    start_timeout: Duration,
    action_timeout: Duration,
}

impl PlatformSandboxBackend {
    pub(crate) fn new(state: ApiState) -> Self {
        Self {
            state,
            start_timeout: DEFAULT_SANDBOX_START_TIMEOUT,
            action_timeout: DEFAULT_ACTION_TIMEOUT,
        }
    }
}

/// Builds the `create_environment_core` request from an automation's
/// snapshotted `project_spec` without re-merging any live preset or repository
/// config row:
/// - `preset_id` is always `None` and `project_spec.preset` is cleared so
///   non-owner preset edits cannot inject `startup_script`/`install_command`
///   into an owner's credentialed automation Sandbox (preset visibility is
///   still checked in `verify_launch_authority`).
/// - An empty `project_spec.image` defaults to the canonical workspace image
///   so "Default Sandbox" automations launch cleanly and never fall back to
///   live `repo_configs`.
/// - `network_policy` is always forwarded from `project_spec.network` so
///   `create_environment_core` fails closed when network policies are disabled.
pub(crate) fn build_sandbox_create_body(
    automation: &AutomationRecord,
    run_id: &str,
) -> CreateEnvironmentBody {
    let mut project_spec = automation.project_spec.clone();
    project_spec.preset.clear();
    if project_spec.image.trim().is_empty() {
        project_spec.image = crate::sandbox::PUBLIC_CANONICAL_WORKSPACE_RUNTIME_IMAGE.to_owned();
    }
    let network_policy = project_spec.network.as_ref().map(|net| net.policy.clone());
    let has_credentials = project_spec.credentials.is_some();
    CreateEnvironmentBody {
        preset_id: None,
        name: Some(automation_sandbox_name(run_id)),
        ttl_seconds: Some(DEFAULT_AUTOMATION_SANDBOX_TTL_SECS),
        isolation_tier: "standard".to_owned(),
        project_spec,
        confirm_personal_credentials: has_credentials,
        // Programmatic owner-delegated runs always use UserToken
        // confirmation: credentials stay behind the proxy with zero
        // direct-delivery exceptions (SECRETS-AND-CREDENTIALS.md).
        confirmed_with: ConfirmedWith::UserToken,
        request_id: Some(automation_create_request_id(run_id)),
        network_policy,
        ..CreateEnvironmentBody::default()
    }
}

/// Prepares database teardown state for an automation-created Sandbox scoped
/// strictly to `(org_id, environment_id)`, independent of whether the owner is
/// still an organization member. Returns `Ok(true)` when the environment was
/// transitioned to `destroying` and needs a lifecycle `"destroy"` trigger.
pub(crate) async fn prepare_automation_sandbox_teardown(
    pool: &PgPool,
    org_id: &str,
    environment_id: &str,
) -> AppResult<bool> {
    let row: Option<SandboxTeardownRow> = sqlx::query_as(
        r#"SELECT state, protected
           FROM environments
           WHERE id = $1 AND org_id = $2"#,
    )
    .bind(environment_id)
    .bind(org_id)
    .fetch_optional(pool)
    .await
    .map_err(AppError::from)?;
    let Some(env) = row else {
        return Ok(false);
    };
    if env.state == "destroyed" || env.state == "destroying" {
        return Ok(false);
    }
    if env.protected {
        return Err(coded(
            StatusCode::BAD_REQUEST,
            "environment_protected",
            "environment is protected from deletion",
        ));
    }
    let lifecycle = crate::lifecycle::Service::for_pool(pool.clone());
    if let Err(error) = lifecycle.clear_deletion_grace(environment_id).await {
        tracing::error!(
            environment_id,
            %error,
            "failed to clear pending deletion metadata"
        );
        return Err(coded(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            "failed to clear pending deletion metadata",
        ));
    }
    let snap = crate::lifecycle::Snapshot {
        id: environment_id.to_owned(),
        state: env.state,
        ..Default::default()
    };
    if let Err(error) = lifecycle.prepare_destroy(&snap).await {
        tracing::error!(
            environment_id,
            %error,
            "failed to mark environment for deletion"
        );
        return Err(coded(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            "failed to mark environment for deletion",
        ));
    }
    if let Err(error) = lifecycle
        .set_desired_state(environment_id, "destroyed")
        .await
    {
        tracing::error!(
            environment_id,
            %error,
            "failed to set desired state to destroyed"
        );
        return Err(coded(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            "failed to destroy environment",
        ));
    }
    Ok(true)
}

/// Tears down an automation-launched Sandbox scoped to `(org_id, environment_id)`
/// under the organization runtime mutation lease, even if the automation owner
/// was removed from the organization mid-boot.
async fn teardown_automation_sandbox(
    state: &ApiState,
    org_id: &str,
    environment_id: &str,
) -> AppResult<()> {
    let dispatch_ambiguous = AtomicBool::new(false);
    let owned_state = state.clone();
    let owned_org_id = org_id.to_owned();
    let owned_env_id = environment_id.to_owned();
    run_environment_runtime_mutation(&state.pool, org_id, environment_id, async move {
        let result: AppResult<()> = async {
            if !prepare_automation_sandbox_teardown(&owned_state.pool, &owned_org_id, &owned_env_id)
                .await?
            {
                return Ok(());
            }
            if trigger_environment(&owned_state, &owned_env_id, "destroy")
                .await
                .is_err()
            {
                dispatch_ambiguous.store(true, Ordering::Release);
                return Err(coded(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal_error",
                    "failed to request environment destroy",
                ));
            }
            Ok(())
        }
        .await;
        match result {
            Ok(()) => Ok(()),
            Err(error) if dispatch_ambiguous.load(Ordering::Acquire) => {
                Err(OrganizationRuntimeMutationError::ambiguous(error))
            }
            Err(error) => Err(error.into()),
        }
    })
    .await
}

#[async_trait]
impl AutomationSandboxBackend for PlatformSandboxBackend {
    async fn launch_sandbox(
        &self,
        owner: &AuthUser,
        automation: &AutomationRecord,
        run_id: &str,
    ) -> Result<String, AutomationRunFailure> {
        let body = build_sandbox_create_body(automation, run_id);
        let env = create_environment_core(&self.state, owner, &automation.org_id, body).await?;
        Ok(env.id)
    }

    async fn wait_for_ready(
        &self,
        owner: &AuthUser,
        org_id: &str,
        environment_id: &str,
    ) -> Result<(), AutomationRunFailure> {
        let deadline = tokio::time::Instant::now() + self.start_timeout;
        loop {
            if tokio::time::Instant::now() >= deadline {
                return Err(AutomationRunFailure::new(
                    "sandbox_start_timeout",
                    "automation Sandbox did not become ready before timeout",
                ));
            }
            let row: Option<SandboxReadinessRow> = sqlx::query_as(
                r#"SELECT e.state,
                          e.error_reason,
                          COALESCE(b.setup_complete, FALSE) AS setup_complete,
                          COALESCE(b.setup_error, '') AS setup_error
                   FROM environments e
                   LEFT JOIN sandbox_environment_backend b ON b.environment_id = e.id
                   WHERE e.id = $1 AND e.org_id = $2"#,
            )
            .bind(environment_id)
            .bind(org_id)
            .fetch_optional(&self.state.pool)
            .await
            .map_err(AppError::from)?;
            let Some(row) = row else {
                return Err(AutomationRunFailure::new(
                    "sandbox_not_found",
                    "automation Sandbox disappeared before becoming ready",
                ));
            };
            match SandboxPollState::parse(&row.state, row.setup_complete, &row.setup_error) {
                SandboxPollState::TerminalError => {
                    let detail = if !row.setup_error.trim().is_empty() {
                        row.setup_error
                    } else {
                        row.error_reason
                            .unwrap_or_else(|| "automation Sandbox entered error state".to_owned())
                    };
                    return Err(AutomationRunFailure::new("sandbox_start_failed", detail));
                }
                SandboxPollState::TerminalStopped => {
                    return Err(AutomationRunFailure::new(
                        "sandbox_start_failed",
                        format!("automation Sandbox stopped in state {}", row.state),
                    ));
                }
                SandboxPollState::Ready => {
                    match environment_daemon_bridge_client_core(
                        &self.state,
                        owner,
                        org_id,
                        environment_id,
                    )
                    .await
                    {
                        Ok(client) => match client.require_ready(&[DAEMON_CAPABILITY_EXEC]).await {
                            Ok(_) => return Ok(()),
                            Err(
                                DaemonClientError::NotReady { .. }
                                | DaemonClientError::Connect
                                | DaemonClientError::Status(_),
                            ) => {}
                            Err(error) => {
                                return Err(AutomationRunFailure::new(
                                    "daemon_unavailable",
                                    error.to_string(),
                                ));
                            }
                        },
                        Err(AppError::ServiceUnavailable(_) | AppError::Upstream(_)) => {}
                        Err(error) => return Err(error.into()),
                    }
                }
                SandboxPollState::Booting => {}
            }
            tokio::time::sleep(READY_POLL_INTERVAL).await;
        }
    }

    async fn run_action(
        &self,
        owner: &AuthUser,
        org_id: &str,
        environment_id: &str,
        command: Vec<String>,
        working_dir: String,
    ) -> Result<ActionOutcome, AutomationRunFailure> {
        let daemon =
            environment_daemon_bridge_client_core(&self.state, owner, org_id, environment_id)
                .await?;
        let start = DaemonRunStart {
            command,
            working_dir,
            env: Vec::new(),
            user: String::new(),
            allocate_tty: false,
            term: String::new(),
            columns: 0,
            rows: 0,
        };
        let mut session = daemon
            .start_run(start)
            .await
            .map_err(|error| AutomationRunFailure::new("daemon_exec_failed", error.to_string()))?;
        session
            .send_input(DaemonRunInput::CloseStdin)
            .await
            .map_err(|error| AutomationRunFailure::new("daemon_exec_failed", error.to_string()))?;

        let mut output = OutputBuffer::new(MAX_RUN_OUTPUT_BYTES);
        let outcome = tokio::time::timeout(self.action_timeout, async {
            loop {
                match session.next_output().await {
                    Ok(Some(DaemonRunOutput::Stdout(bytes)))
                    | Ok(Some(DaemonRunOutput::Stderr(bytes))) => {
                        output.push_bytes(&bytes);
                    }
                    Ok(Some(DaemonRunOutput::Exit(exit_code))) => {
                        return Ok(exit_code);
                    }
                    Ok(None) => {
                        return Err((
                            "daemon_stream_closed",
                            "environment command ended without an exit status".to_owned(),
                        ));
                    }
                    Err(error) => {
                        return Err(("daemon_exec_failed", error.to_string()));
                    }
                }
            }
        })
        .await;

        let captured = output.finish();
        match outcome {
            Ok(Ok(exit_code)) => Ok(ActionOutcome {
                exit_code,
                output: captured,
            }),
            Ok(Err((code, message))) => {
                Err(AutomationRunFailure::with_output(code, message, captured))
            }
            Err(_) => Err(AutomationRunFailure::with_output(
                "action_timeout",
                "automation action timed out",
                captured,
            )),
        }
    }

    async fn cleanup_sandbox(&self, _owner: &AuthUser, org_id: &str, environment_id: &str) {
        if let Err(error) = teardown_automation_sandbox(&self.state, org_id, environment_id).await {
            tracing::warn!(
                org_id,
                environment_id,
                error = %error,
                "automation runner: best-effort Sandbox teardown failed"
            );
        }
    }
}

/// Spawns detached execution for an admitted manual or scheduled run on this
/// replica. Duplicate invocations are safely deduplicated by the atomic
/// `pending -> starting` claim in [`execute_admitted_run`].
pub(crate) fn spawn_run(state: ApiState, org_id: String, run_id: String) {
    tokio::spawn(async move {
        let pool = state.pool.clone();
        let backend = PlatformSandboxBackend::new(state);
        if let Err(error) = execute_admitted_run(&pool, &backend, &org_id, &run_id).await {
            tracing::error!(
                org_id,
                run_id,
                error = %error,
                "automation runner: failed to execute admitted run"
            );
        }
    });
}

/// Claims a `pending` run atomically, re-verifies the organization gate and
/// owner Sandbox authority, runs the action in a Sandbox owned by the
/// automation owner, records the final status/output/error, and tears down
/// the Sandbox. Returns `Ok(None)` if another worker already claimed the run.
pub(crate) async fn execute_admitted_run<B: AutomationSandboxBackend>(
    pool: &PgPool,
    backend: &B,
    org_id: &str,
    run_id: &str,
) -> Result<Option<AutomationRunRecord>, AppError> {
    let Some(claimed) = claim_pending_run(pool, org_id, run_id).await? else {
        return Ok(None);
    };

    let (automation, owner) =
        match verify_launch_authority(pool, org_id, &claimed.automation_id).await {
            Ok(verified) => verified,
            Err(failure) => {
                return mark_run_failed(pool, org_id, run_id, &failure)
                    .await
                    .map(Some);
            }
        };

    let command = match build_action_command(
        automation.action_kind,
        automation.action_agent.as_deref(),
        &automation.action_input,
    ) {
        Ok(cmd) => cmd,
        Err(failure) => {
            return mark_run_failed(pool, org_id, run_id, &failure)
                .await
                .map(Some);
        }
    };
    let working_dir = working_directory_for(&automation);

    let environment_id = match backend.launch_sandbox(&owner, &automation, run_id).await {
        Ok(env_id) => env_id,
        Err(failure) => {
            return mark_run_failed(pool, org_id, run_id, &failure)
                .await
                .map(Some);
        }
    };
    record_run_environment(pool, org_id, run_id, &environment_id).await?;

    let execution_result = run_in_launched_sandbox(
        pool,
        backend,
        &owner,
        &automation,
        run_id,
        &environment_id,
        command,
        working_dir,
    )
    .await;

    backend
        .cleanup_sandbox(&owner, org_id, &environment_id)
        .await;

    let final_record = match execution_result {
        Ok(outcome) if outcome.exit_code == 0 => {
            mark_run_succeeded(pool, org_id, run_id, &outcome.output).await?
        }
        Ok(outcome) => {
            let failure = AutomationRunFailure::with_output(
                "action_nonzero_exit",
                format!("automation action exited with status {}", outcome.exit_code),
                outcome.output,
            );
            mark_run_failed(pool, org_id, run_id, &failure).await?
        }
        Err(failure) => mark_run_failed(pool, org_id, run_id, &failure).await?,
    };
    Ok(Some(final_record))
}

#[allow(clippy::too_many_arguments)]
async fn run_in_launched_sandbox<B: AutomationSandboxBackend>(
    pool: &PgPool,
    backend: &B,
    owner: &AuthUser,
    automation: &AutomationRecord,
    run_id: &str,
    environment_id: &str,
    command: Vec<String>,
    working_dir: String,
) -> Result<ActionOutcome, AutomationRunFailure> {
    backend
        .wait_for_ready(owner, &automation.org_id, environment_id)
        .await?;

    // Re-check organization enablement and owner authority after Sandbox boot
    // so disabling the org mid-boot blocks action execution.
    verify_launch_authority(pool, &automation.org_id, &automation.id).await?;

    mark_run_running(pool, &automation.org_id, run_id)
        .await
        .map_err(AutomationRunFailure::from)?;

    backend
        .run_action(
            owner,
            &automation.org_id,
            environment_id,
            command,
            working_dir,
        )
        .await
}

async fn claim_pending_run(
    pool: &PgPool,
    org_id: &str,
    run_id: &str,
) -> Result<Option<AutomationRunRecord>, AppError> {
    let row = sqlx::query(
        r#"UPDATE automation_runs
           SET status = $3, started_at = NOW()
           WHERE id = $1 AND org_id = $2 AND status = $4
           RETURNING id, org_id, automation_id, owner_user_id, trigger_kind, occurrence_key,
                     status, environment_id, output, error_code, error_message,
                     started_at, finished_at, created_at"#,
    )
    .bind(run_id)
    .bind(org_id)
    .bind(AutomationRunStatus::Starting.as_str())
    .bind(AutomationRunStatus::Pending.as_str())
    .fetch_optional(pool)
    .await
    .map_err(AppError::from)?;
    row.as_ref().map(scan_run_row).transpose()
}

async fn verify_launch_authority(
    pool: &PgPool,
    org_id: &str,
    automation_id: &str,
) -> Result<(AutomationRecord, AuthUser), AutomationRunFailure> {
    let mut tx: Transaction<'_, Postgres> = pool.begin().await.map_err(AppError::from)?;

    let org: Option<OrgGateRow> = sqlx::query_as(
        r#"SELECT automations_enabled, deletion_state, suspended_at
           FROM organizations
           WHERE id = $1
           FOR SHARE"#,
    )
    .bind(org_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(AppError::from)?;
    let Some(org) = org else {
        return Err(AutomationRunFailure::new(
            "org_not_found",
            "organization not found",
        ));
    };
    if !org.automations_enabled {
        return Err(AutomationRunFailure::new(
            "automations_disabled",
            "automations are disabled for this organization",
        ));
    }
    if org.deletion_state != "active" {
        return Err(AutomationRunFailure::new(
            "organization_deleting",
            "organization is being deleted",
        ));
    }
    if org.suspended_at.is_some() {
        return Err(AutomationRunFailure::new(
            "organization_suspended",
            "organization is suspended",
        ));
    }

    let auto_row = sqlx::query(
        r#"SELECT id, org_id, owner_user_id, name, action_kind, action_agent, action_input,
                  preset_id, project_spec, cadence, weekday, local_time, timezone,
                  paused, next_run_at, created_at, updated_at
           FROM automations
           WHERE id = $1 AND org_id = $2
           FOR SHARE"#,
    )
    .bind(automation_id)
    .bind(org_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(AppError::from)?
    .ok_or_else(|| AutomationRunFailure::new("automation_not_found", "automation not found"))?;
    let automation = scan_automation_row(&auto_row, None)?;

    let Some(owner_user_id) = automation.owner_user_id.as_deref() else {
        return Err(AutomationRunFailure::new(
            "owner_not_authorized",
            "automation owner is no longer authorized to create Sandboxes in this organization",
        ));
    };
    let owner_row: Option<OwnerAuthorityRow> = sqlx::query_as(
        r#"SELECT u.enabled, u.suspended_at
           FROM users u
           JOIN org_members m ON m.user_id = u.id AND m.org_id = $2
           WHERE u.id = $1"#,
    )
    .bind(owner_user_id)
    .bind(org_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(AppError::from)?;
    let Some(owner_row) = owner_row else {
        return Err(AutomationRunFailure::new(
            "owner_not_authorized",
            "automation owner is no longer authorized to create Sandboxes in this organization",
        ));
    };
    if !owner_row.enabled || owner_row.suspended_at.is_some() {
        return Err(AutomationRunFailure::new(
            "owner_not_authorized",
            "automation owner is no longer authorized to create Sandboxes in this organization",
        ));
    }

    if let Some(preset_id) = automation.preset_id.as_deref() {
        load_visible_preset_spec_in(&mut tx, org_id, preset_id).await?;
    }
    validate_sandbox_references_in(&mut tx, org_id, owner_user_id, &automation.project_spec)
        .await?;

    tx.commit().await.map_err(AppError::from)?;
    let owner = AuthUser {
        user_id: owner_user_id.to_owned(),
        org_id: None,
        is_admin: false,
        via_api_key: false,
    };
    Ok((automation, owner))
}

async fn record_run_environment(
    pool: &PgPool,
    org_id: &str,
    run_id: &str,
    environment_id: &str,
) -> Result<(), AppError> {
    sqlx::query(
        r#"UPDATE automation_runs
           SET environment_id = $3
           WHERE id = $1 AND org_id = $2"#,
    )
    .bind(run_id)
    .bind(org_id)
    .bind(environment_id)
    .execute(pool)
    .await
    .map_err(AppError::from)?;
    Ok(())
}

async fn mark_run_running(pool: &PgPool, org_id: &str, run_id: &str) -> Result<(), AppError> {
    sqlx::query(
        r#"UPDATE automation_runs
           SET status = $3
           WHERE id = $1 AND org_id = $2 AND status = $4"#,
    )
    .bind(run_id)
    .bind(org_id)
    .bind(AutomationRunStatus::Running.as_str())
    .bind(AutomationRunStatus::Starting.as_str())
    .execute(pool)
    .await
    .map_err(AppError::from)?;
    Ok(())
}

async fn mark_run_succeeded(
    pool: &PgPool,
    org_id: &str,
    run_id: &str,
    output: &str,
) -> Result<AutomationRunRecord, AppError> {
    let row = sqlx::query(
        r#"UPDATE automation_runs
           SET status = $3,
               output = $4,
               error_code = NULL,
               error_message = NULL,
               finished_at = NOW()
           WHERE id = $1 AND org_id = $2
           RETURNING id, org_id, automation_id, owner_user_id, trigger_kind, occurrence_key,
                     status, environment_id, output, error_code, error_message,
                     started_at, finished_at, created_at"#,
    )
    .bind(run_id)
    .bind(org_id)
    .bind(AutomationRunStatus::Succeeded.as_str())
    .bind(output)
    .fetch_one(pool)
    .await
    .map_err(AppError::from)?;
    scan_run_row(&row)
}

async fn mark_run_failed(
    pool: &PgPool,
    org_id: &str,
    run_id: &str,
    failure: &AutomationRunFailure,
) -> Result<AutomationRunRecord, AppError> {
    let row = sqlx::query(
        r#"UPDATE automation_runs
           SET status = $3,
               output = $4,
               error_code = $5,
               error_message = $6,
               finished_at = NOW()
           WHERE id = $1 AND org_id = $2
           RETURNING id, org_id, automation_id, owner_user_id, trigger_kind, occurrence_key,
                     status, environment_id, output, error_code, error_message,
                     started_at, finished_at, created_at"#,
    )
    .bind(run_id)
    .bind(org_id)
    .bind(AutomationRunStatus::Failed.as_str())
    .bind(&failure.output)
    .bind(failure.code)
    .bind(&failure.message)
    .fetch_one(pool)
    .await
    .map_err(AppError::from)?;
    scan_run_row(&row)
}
