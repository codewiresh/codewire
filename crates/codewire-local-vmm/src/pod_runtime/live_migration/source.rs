//! Source `pod-runtime` live-migration sender and split-brain prevention
//! invariant (#8023, Slice 2B).
//!
//! Invariant: once stop-and-copy begins (after mTLS connection is established
//! and `PUT /api/v1/vm.send-migration` is dispatched), the source `pod-runtime`
//! **never** resumes the VM. If transfer fails after stop-and-copy starts, the
//! source VMM is terminated discarding guest state, an `send-aborted` record is
//! emitted, and the source Pod exits cleanly; the target is authoritative only
//! if it emits `vm-migrate-record {"event":"received"}`.

use std::future::Future;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use super::mtls::{MigrationTlsBundle, MigrationTlsClient, MigrationTunnelStats};
use super::{
    LiveMigrationError, format_send_aborted_line, format_send_failed_line, format_sent_line,
};

/// Minimal VM control surface required by [`SourceMigrationDriver`].
///
/// Intentionally omits any `resume()` operation so the source live-migration
/// driver cannot violate the split-brain prevention invariant.
pub trait LiveMigratableVm: Send {
    fn migration_send_socket_path(&self) -> PathBuf;

    fn send_migration_via_unix_socket(
        &mut self,
        unix_socket: &Path,
        timeout: Duration,
    ) -> impl Future<Output = Result<(), LiveMigrationError>> + Send;

    fn stop_discarding_guest_state(
        &mut self,
    ) -> impl Future<Output = Result<(), LiveMigrationError>> + Send;
}

impl LiveMigratableVm for crate::runner::RunningVm {
    fn migration_send_socket_path(&self) -> PathBuf {
        Self::migration_send_socket_path(self)
    }

    async fn send_migration_via_unix_socket(
        &mut self,
        unix_socket: &Path,
        timeout: Duration,
    ) -> Result<(), LiveMigrationError> {
        Self::send_migration_via_unix_socket(self, unix_socket, timeout)
            .await
            .map_err(|error| LiveMigrationError::Vmm(error.to_string()))
    }

    async fn stop_discarding_guest_state(&mut self) -> Result<(), LiveMigrationError> {
        Self::stop_discarding_guest_state(self)
            .await
            .map(|_| ())
            .map_err(|error| LiveMigrationError::Vmm(error.to_string()))
    }
}

/// Parameters for one source-side live-migration send operation.
#[derive(Debug, Clone)]
pub struct SourceMigrationRequest {
    pub operation_generation: u64,
    pub target_addr: SocketAddr,
    pub tls_bundle: MigrationTlsBundle,
    pub expected_target_cert_sha256: Option<String>,
    pub has_block_workspace_device: bool,
    pub confidential_mode: bool,
    pub connect_timeout: Duration,
    pub transfer_timeout: Duration,
}

/// Outcome of a source-side live-migration attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SourceMigrationOutcome {
    /// Preflight or mTLS handshake failed before stop-and-copy began. The
    /// source VM was never paused or stopped and continues running normally.
    PreflightFailed { reason: &'static str },
    /// Live migration transferred cleanly to the target Pod. The source VMM
    /// was terminated discarding guest state (never resumed) and the source
    /// Pod should exit cleanly.
    Sent { stats: MigrationTunnelStats },
    /// Transfer failed after stop-and-copy committed (point of no return). To
    /// prevent split-brain, the source VMM was terminated discarding guest
    /// state and **never** resumed; the source Pod exits cleanly and the
    /// target is authoritative only if it emits `vm-migrate-record {"event":"received"}`.
    AbortedPostCommit { reason: &'static str },
}

impl SourceMigrationOutcome {
    /// True when the source VM has been stopped and the source Pod must exit
    /// cleanly (never resuming the VM).
    pub const fn source_must_exit_cleanly(&self) -> bool {
        matches!(self, Self::Sent { .. } | Self::AbortedPostCommit { .. })
    }
}

/// Executes one source-side live migration with strict split-brain prevention.
///
/// `on_commit` runs immediately before dispatching `vm.send-migration` (after
/// the mTLS connection to the target is already authenticated) so the caller
/// can clear `daemon/ready` and close published Pod ports `7777`/`2222`.
pub async fn run_source_migration<V: LiveMigratableVm>(
    vm: &mut V,
    request: &SourceMigrationRequest,
    on_commit: impl FnOnce(),
    emit_line: impl Fn(&str),
) -> SourceMigrationOutcome {
    if request.confidential_mode {
        let reason = "confidential-mode-forbidden";
        emit_line(&format_send_failed_line(
            request.operation_generation,
            "preflight",
            reason,
        ));
        return SourceMigrationOutcome::PreflightFailed { reason };
    }
    if !request.has_block_workspace_device {
        let reason = "block-workspace-required";
        emit_line(&format_send_failed_line(
            request.operation_generation,
            "preflight",
            reason,
        ));
        return SourceMigrationOutcome::PreflightFailed { reason };
    }
    if request.operation_generation == 0 {
        let reason = "invalid-operation-generation";
        emit_line(&format_send_failed_line(
            request.operation_generation,
            "preflight",
            reason,
        ));
        return SourceMigrationOutcome::PreflightFailed { reason };
    }
    if request.target_addr.port() == 0 {
        let reason = "invalid-target-port";
        emit_line(&format_send_failed_line(
            request.operation_generation,
            "preflight",
            reason,
        ));
        return SourceMigrationOutcome::PreflightFailed { reason };
    }

    let local_socket = vm.migration_send_socket_path();
    let client = match MigrationTlsClient::connect(
        request.target_addr,
        &local_socket,
        &request.tls_bundle,
        request.operation_generation,
        request.expected_target_cert_sha256.as_deref(),
        request.connect_timeout,
    )
    .await
    {
        Ok(client) => client,
        Err(error) => {
            let reason = error.reason_code();
            emit_line(&format_send_failed_line(
                request.operation_generation,
                "preflight",
                reason,
            ));
            return SourceMigrationOutcome::PreflightFailed { reason };
        }
    };

    // Point of no return: mTLS to target is authenticated; close published
    // ports and dispatch `vm.send-migration`. Once dispatched, source NEVER
    // resumes the VM.
    on_commit();
    let transfer_started = Arc::new(AtomicBool::new(false));
    let bridge_flag = Arc::clone(&transfer_started);
    let transfer_timeout = request.transfer_timeout;

    let (send_result, bridge_result) = tokio::join!(
        vm.send_migration_via_unix_socket(&local_socket, transfer_timeout),
        client.bridge_from_ch(bridge_flag, transfer_timeout),
    );

    // Always terminate the source VMM discarding guest state after commit,
    // whether transfer succeeded or failed—never resume.
    // Best effort: VMM may have already exited when send completed or aborted.
    let _ = vm.stop_discarding_guest_state().await;

    match (send_result, bridge_result) {
        (Ok(()), Ok(stats)) => {
            emit_line(&format_sent_line(request.operation_generation, stats));
            SourceMigrationOutcome::Sent { stats }
        }
        (Err(error), _) => {
            let reason = error.reason_code();
            let phase = if transfer_started.load(Ordering::Acquire) {
                "stop-and-copy"
            } else {
                "post-commit"
            };
            emit_line(&format_send_aborted_line(
                request.operation_generation,
                phase,
                reason,
            ));
            SourceMigrationOutcome::AbortedPostCommit { reason }
        }
        (Ok(()), Err(error)) => {
            let reason = error.reason_code();
            emit_line(&format_send_aborted_line(
                request.operation_generation,
                "stop-and-copy",
                reason,
            ));
            SourceMigrationOutcome::AbortedPostCommit { reason }
        }
    }
}
