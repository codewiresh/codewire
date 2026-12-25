//! Asking a `standard` Sandbox's daemon to suspend (#5529,
//! `docs/dev/IDLE-STOP.md`, "Suspend"), for the worker's idle suspend.

use codewire_daemon_proto::daemon::v1;
use codewire_server_core::{AppError, AppResult};
use sqlx::PgPool;

use super::{authorize, daemon_channel_for_runtime, invalidate_daemon_channels_for_environment};
use crate::runtime::RuntimeDriver;
use crate::sandbox::template::RUNTIME_PROFILE_METAL_V2;

pub(super) fn is_retryable_daemon_transport_status(status: &tonic::Status) -> bool {
    std::error::Error::source(status).is_some()
        || status.code() == tonic::Code::Unavailable
        || status
            .message()
            .contains("metal-v2 daemon tunnel already consumed")
}

/// What the daemon answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DaemonSuspend {
    /// It holds its platform connections and asks for the pause.
    Accepted,
    /// A suspend is already under way.
    NotAccepted,
    /// It can't suspend: a daemon or runtime from before suspend, or one
    /// outside the workload a pause freezes.
    CantSuspend,
}

/// Worker-only: asks the daemon to suspend, under the daemon credential the
/// activity check uses.
pub async fn environment_daemon_suspend_for_worker(
    pool: &PgPool,
    runtime: Option<&dyn RuntimeDriver>,
    session_secret: &str,
    namespace: &str,
    environment_id: &str,
) -> AppResult<DaemonSuspend> {
    environment_daemon_suspend_with_options_for_worker(
        pool,
        runtime,
        session_secret,
        namespace,
        environment_id,
        false,
    )
    .await
}

/// Worker-only: asks the daemon to suspend, optionally requesting a live Cloud
/// Hypervisor `vm.snapshot` capture while paused (`capture_memory = true`,
/// #7242). Only intercepted live `standard` snapshot captures pass
/// `capture_memory = true`.
pub async fn environment_daemon_suspend_with_options_for_worker(
    pool: &PgPool,
    runtime: Option<&dyn RuntimeDriver>,
    session_secret: &str,
    namespace: &str,
    environment_id: &str,
    capture_memory: bool,
) -> AppResult<DaemonSuspend> {
    for attempt in 0..2 {
        let (channel, token) =
            daemon_channel_for_runtime(pool, runtime, session_secret, namespace, environment_id)
                .await?;
        let mut client = v1::daemon_service_client::DaemonServiceClient::new(channel);
        match client
            .suspend(authorize(v1::SuspendRequest { capture_memory }, &token)?)
            .await
        {
            Ok(response) if response.get_ref().accepted => {
                // Pausing drops or invalidates any pooled daemon tunnel (especially
                // single-use metal-v2 tunnels); evict now so the next wake or
                // repark never reuses the dead channel.
                invalidate_daemon_channels_for_environment(environment_id);
                return Ok(DaemonSuspend::Accepted);
            }
            Ok(_) => return Ok(DaemonSuspend::NotAccepted),
            Err(status)
                if matches!(
                    status.code(),
                    tonic::Code::Unimplemented | tonic::Code::FailedPrecondition
                ) =>
            {
                // Which of the daemon's fixed reasons: one from before suspend,
                // or one outside the workload a pause freezes.
                tracing::info!(
                    environment_id,
                    code = ?status.code(),
                    reason = status.message(),
                    "daemon can't suspend"
                );
                return Ok(DaemonSuspend::CantSuspend);
            }
            Err(status) if is_retryable_daemon_transport_status(&status) => {
                invalidate_daemon_channels_for_environment(environment_id);
                if attempt == 0 {
                    continue;
                }
                return Err(AppError::InternalMsg(
                    format!("daemon suspend: {}", status.message()).into(),
                ));
            }
            Err(status) => {
                return Err(AppError::InternalMsg(
                    format!("daemon suspend: {}", status.message()).into(),
                ));
            }
        }
    }
    unreachable!("suspend attempt loop always returns")
}

/// Wakes a suspended `standard` Sandbox on port 7777 and verifies its daemon
/// is thawed and serving authenticated RPCs (`GetHealth`).
///
/// Reaching an authenticated RPC also cancels an in-flight `ANSWER_LEAD` or
/// breaks out of `wait_for_wake` on updated daemons so `ReportWake` runs at
/// once instead of sitting for `QUIET_TICKS` (#7075).
pub async fn environment_daemon_wake_for_worker(
    pool: &PgPool,
    runtime: Option<&dyn RuntimeDriver>,
    session_secret: &str,
    namespace: &str,
    environment_id: &str,
) -> AppResult<()> {
    // On metal-v2, waking a directly paused VM requires opening a fresh
    // `/tunnel/daemon` stream so `cw-metal-worker` triggers `wake_vm_if_paused`;
    // a cached channel from before suspend (possibly suspended on another
    // replica) would bypass the tunnel endpoint and fail as consumed/dead.
    if namespace == RUNTIME_PROFILE_METAL_V2 {
        invalidate_daemon_channels_for_environment(environment_id);
    }
    for attempt in 0..2 {
        let (channel, token) =
            daemon_channel_for_runtime(pool, runtime, session_secret, namespace, environment_id)
                .await?;
        let mut client = v1::daemon_service_client::DaemonServiceClient::new(channel);
        match client
            .get_health(authorize(v1::GetHealthRequest {}, &token)?)
            .await
        {
            Ok(_) => return Ok(()),
            Err(status) if is_retryable_daemon_transport_status(&status) => {
                invalidate_daemon_channels_for_environment(environment_id);
                if attempt == 0 {
                    continue;
                }
                return Err(AppError::InternalMsg(
                    format!("daemon wake: {}", status.message()).into(),
                ));
            }
            Err(status) => {
                return Err(AppError::InternalMsg(
                    format!("daemon wake: {}", status.message()).into(),
                ));
            }
        }
    }
    unreachable!("wake attempt loop always returns")
}
