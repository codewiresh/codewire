//! Cloud Hypervisor live migration for `standard` raw Block PVCs (#8023,
//! Slice 2B).
//!
//! Combines:
//! - In-process one-shot mTLS tunnel pinned to `operation_generation`
//!   ([`mtls`]), wrapping local Unix sockets so Cloud Hypervisor never opens a
//!   plaintext TCP migration listener on the Pod IP (Guardrail #3).
//! - Target `CODEWIRE_VM_STATE=receive-migration` startup mode
//!   ([`receive_and_wait`]), running `rebind_after_restore` + `#7009` parked
//!   CA handoff before opening Pod TCP ports `7777`/`2222` and emitting
//!   `vm-migrate-record {"event":"received"}`.
//! - Source split-brain prevention driver ([`source`]): once stop-and-copy
//!   begins, source never resumes the VM.

pub mod mtls;
pub mod source;
pub mod staging;
#[cfg(test)]
mod tests;

use std::fs;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use super::{
    AdmittedImage, BOOT_TIMEOUT, BootTimings, PodPaths, PodRuntimeError, PodSettings,
    RebindWaitOutcome, VmState, boot_request, hibernate, hosted, mark_ready, run_until_stop,
    snapshot_capture_context, suspend, tailnet, wait_for_rebind_signal,
};
use crate::CloudHypervisorRunner;

pub use mtls::{
    EphemeralMigrationPki, MigrationPeerRole, MigrationTlsBundle, MigrationTlsClient,
    MigrationTlsServer, MigrationTunnelStats,
};
pub use source::{
    LiveMigratableVm, SourceMigrationOutcome, SourceMigrationRequest, run_source_migration,
};
pub use staging::{
    LIVE_MIGRATION_RECEIVE_FILE_ENV, LIVE_MIGRATION_RECEIVE_FILE_NAME,
    LIVE_MIGRATION_SEND_FILE_ENV, LIVE_MIGRATION_SEND_FILE_NAME, StagedLiveMigrationReceive,
    StagedLiveMigrationSend, stage_receive_from_reader, stage_send_from_reader,
};

/// Host-observed Pod log marker for live-migration lifecycle events.
/// Guest output reaches the Pod log only escaped and prefixed with
/// [`super::guest_log::PREFIX`], so a line starting with this was written here
/// and nowhere else.
pub const MIGRATE_RECORD_MARKER: &str = "standard runtime: vm-migrate-record ";

/// Base timeout plus per-GiB transfer budget for a live-migration stream.
const MIGRATION_BASE_TIMEOUT: Duration = Duration::from_secs(60);
const MIGRATION_SECONDS_PER_GIB: u64 = 10;

/// Bounded transfer timeout scaled to the VM's RAM size.
pub fn migration_transfer_timeout(memory_mib: u32) -> Duration {
    let gib = u64::from(memory_mib).div_ceil(1024);
    MIGRATION_BASE_TIMEOUT + Duration::from_secs(gib.saturating_mul(MIGRATION_SECONDS_PER_GIB))
}

#[derive(Debug, thiserror::Error)]
pub enum LiveMigrationError {
    #[error("live migration operation_generation must be >= 1")]
    InvalidGeneration,
    #[error("invalid live migration TLS material: {0}")]
    InvalidTlsMaterial(&'static str),
    #[error("live migration peer authentication failed: {0}")]
    PeerAuthentication(&'static str),
    #[error("live migration timed out")]
    Timeout,
    #[error("live migration VMM operation failed: {0}")]
    Vmm(String),
    #[error("live migration post-receive rebind failed: {0}")]
    Rebind(&'static str),
    #[error(transparent)]
    Io(#[from] io::Error),
}

impl LiveMigrationError {
    pub const fn reason_code(&self) -> &'static str {
        match self {
            Self::InvalidGeneration => "invalid-operation-generation",
            Self::InvalidTlsMaterial(_) => "invalid-tls-material",
            Self::PeerAuthentication(_) => "peer-auth-failed",
            Self::Timeout => "migration-timeout",
            Self::Vmm(_) => "vmm-migration-failed",
            Self::Rebind(_) => "rebind-failed",
            Self::Io(_) => "tunnel-io-failed",
        }
    }
}

pub fn format_listening_line(operation_generation: u64, port: u16) -> String {
    let payload = serde_json::json!({
        "event": "listening",
        "operation_generation": operation_generation,
        "port": port,
        "at_unix_ms": now_unix_ms(),
    });
    format!("{MIGRATE_RECORD_MARKER}{payload}")
}

pub fn format_received_line(operation_generation: u64, stats: MigrationTunnelStats) -> String {
    let payload = serde_json::json!({
        "event": "received",
        "operation_generation": operation_generation,
        "bytes_received": stats.bytes_to_ch,
        "bytes_sent": stats.bytes_from_ch,
        "at_unix_ms": now_unix_ms(),
    });
    format!("{MIGRATE_RECORD_MARKER}{payload}")
}

pub fn format_receive_failed_line(operation_generation: u64, reason: &str) -> String {
    let payload = serde_json::json!({
        "event": "receive-failed",
        "operation_generation": operation_generation,
        "reason": reason,
        "at_unix_ms": now_unix_ms(),
    });
    format!("{MIGRATE_RECORD_MARKER}{payload}")
}

pub fn format_sent_line(operation_generation: u64, stats: MigrationTunnelStats) -> String {
    let payload = serde_json::json!({
        "event": "sent",
        "operation_generation": operation_generation,
        "bytes_sent": stats.bytes_from_ch,
        "bytes_received": stats.bytes_to_ch,
        "at_unix_ms": now_unix_ms(),
    });
    format!("{MIGRATE_RECORD_MARKER}{payload}")
}

pub fn format_send_failed_line(operation_generation: u64, phase: &str, reason: &str) -> String {
    let payload = serde_json::json!({
        "event": "send-failed",
        "operation_generation": operation_generation,
        "phase": phase,
        "reason": reason,
        "at_unix_ms": now_unix_ms(),
    });
    format!("{MIGRATE_RECORD_MARKER}{payload}")
}

pub fn format_send_aborted_line(operation_generation: u64, phase: &str, reason: &str) -> String {
    let payload = serde_json::json!({
        "event": "send-aborted",
        "operation_generation": operation_generation,
        "phase": phase,
        "reason": reason,
        "at_unix_ms": now_unix_ms(),
    });
    format!("{MIGRATE_RECORD_MARKER}{payload}")
}

fn now_unix_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_millis())
}

/// Loads the target's ephemeral mTLS bundle from `paths.migration_tls_dir` if
/// pre-populated, or waits for orchestration to stage it into
/// `/codewire/run/live-migration-receive.json` via `pods/exec`.
async fn load_or_wait_receive_tls_bundle(
    paths: &PodPaths,
    expected_generation: u64,
    mut stop: std::pin::Pin<&mut (impl std::future::Future<Output = ()> + ?Sized)>,
) -> Result<Option<MigrationTlsBundle>, LiveMigrationError> {
    match MigrationTlsBundle::load_from_dir(&paths.migration_tls_dir) {
        Ok(bundle) => return Ok(Some(bundle)),
        Err(LiveMigrationError::Io(err)) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(err),
    }

    let staged_path = std::env::var_os(LIVE_MIGRATION_RECEIVE_FILE_ENV)
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| paths.run_directory.join(LIVE_MIGRATION_RECEIVE_FILE_NAME));
    let deadline = tokio::time::Instant::now() + staging::RECEIVE_TLS_WAIT_TIMEOUT;
    loop {
        if let Some(staged) = StagedLiveMigrationReceive::try_consume_from_file(&staged_path)? {
            if staged.operation_generation != expected_generation {
                return Err(LiveMigrationError::InvalidTlsMaterial(
                    "staged receive operation_generation mismatch",
                ));
            }
            return Ok(Some(staged.tls_bundle));
        }
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return Err(LiveMigrationError::Timeout);
        }
        let wait = staging::RECEIVE_TLS_POLL_INTERVAL.min(deadline.saturating_duration_since(now));
        tokio::select! {
            () = stop.as_mut() => return Ok(None),
            () = tokio::time::sleep(wait) => {}
        }
    }
}

/// Target Pod startup mode for `CODEWIRE_VM_STATE=receive-migration` (#8023):
/// 1. Validates raw Block PVC + `operation_generation` + ephemeral mTLS bundle.
/// 2. Launches Cloud Hypervisor in bare `--api-socket` receiver mode and binds
///    the ephemeral one-shot mTLS listener on Pod IP port
///    `settings.migration_listen_port` (never plaintext).
/// 3. Emits `vm-migrate-record {"event":"listening"}` and concurrently drives
///    `PUT /api/v1/vm.receive-migration` + the one-shot mTLS-to-Unix tunnel.
/// 4. Upon `receive-ok`, runs `CheckpointAction::Resume` -> `RestoreSettings`
///    -> `Tokens` -> `CheckpointAction::Thaw`, keeps Pod TCP ports `7777` &
///    `2222` closed and `daemon/ready` absent until `rebind-ok\n` arrives
///    (`rebind_after_restore` + `#7009` parked CA handoff).
/// 5. Opens `7777`/`2222`, marks Ready, emits
///    `vm-migrate-record {"event":"received"}`, and enters steady-state
///    [`run_until_stop`].
#[allow(clippy::too_many_arguments)]
pub(super) async fn receive_and_wait(
    runner: &CloudHypervisorRunner,
    engine_root: &Path,
    settings: &PodSettings,
    image: &AdmittedImage,
    catalog: String,
    paths: &PodPaths,
    timings: BootTimings,
    host_tailnet: Option<&tailnet::HostTailnetRuntime<'_>>,
    mut stop: std::pin::Pin<&mut (impl std::future::Future<Output = ()> + ?Sized)>,
) -> Result<(), PodRuntimeError> {
    if settings.vm_state != VmState::ReceiveMigration {
        return Err(PodRuntimeError::Setting(
            codewire_daemon_proto::POD_RUNTIME_VM_STATE_ENV,
        ));
    }
    let Some(operation_generation) = settings.migration_generation else {
        return Err(PodRuntimeError::Setting(
            codewire_daemon_proto::POD_RUNTIME_MIGRATION_GENERATION_ENV,
        ));
    };
    if settings.workspace_block_device.is_none() {
        return Err(PodRuntimeError::Setting(
            codewire_daemon_proto::POD_RUNTIME_WORKSPACE_BLOCK_DEVICE_ENV,
        ));
    }

    let tls_bundle =
        match load_or_wait_receive_tls_bundle(paths, operation_generation, stop.as_mut()).await {
            Ok(Some(bundle)) => bundle,
            Ok(None) => {
                eprintln!(
                    "{}",
                    format_receive_failed_line(operation_generation, "stopped-before-tls")
                );
                return Ok(());
            }
            Err(error) => {
                eprintln!(
                    "{}",
                    format_receive_failed_line(operation_generation, error.reason_code())
                );
                return Err(error.into());
            }
        };
    let hosted_settings = hosted::read_settings(
        |name| std::env::var(name).ok(),
        &paths.hosted,
        host_tailnet.is_some(),
    )?;
    let tokens = hosted::read_tokens(&paths.hosted, settings.egress_mode)?;

    let mut request = boot_request(
        settings,
        paths,
        engine_root,
        image,
        catalog,
        None,
        host_tailnet.is_some(),
    )?;
    // Ensure the target seed carries a generation >= operation_generation so
    // guest PID 1's `resume_transition_allowed` always admits the new identity,
    // and persist the floor to `pod-generation` so later restarts advance past it.
    request.generation =
        super::ensure_generation_at_least(engine_root, request.generation, operation_generation)?;

    let prepared = runner
        .prepare_hosted(
            request,
            settings.egress_mode.hosted(),
            settings.workspace_init,
        )
        .await?;
    let receiving = runner.launch_receive_migration(prepared).await?;

    let bind_addr = SocketAddr::new(
        IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        settings.migration_listen_port,
    );
    let server = match MigrationTlsServer::bind(
        bind_addr,
        &tls_bundle,
        operation_generation,
        settings.migration_peer_cert_sha256.clone(),
    )
    .await
    {
        Ok(server) => server,
        Err(error) => {
            receiving.abort().await;
            eprintln!(
                "{}",
                format_receive_failed_line(operation_generation, error.reason_code())
            );
            return Err(error.into());
        }
    };
    let bound_port = server
        .local_addr()
        .map(|addr| addr.port())
        .unwrap_or(settings.migration_listen_port);
    eprintln!(
        "{}",
        format_listening_line(operation_generation, bound_port)
    );

    let transfer_timeout = migration_transfer_timeout(settings.memory_mib);
    let ch_socket = receiving.migration_socket_path().to_path_buf();
    let receive_outcome = tokio::select! {
        () = stop.as_mut() => {
            receiving.abort().await;
            eprintln!(
                "{}",
                format_receive_failed_line(operation_generation, "stopped-before-receive")
            );
            return Ok(());
        }
        outcome = async {
            tokio::join!(
                receiving.receive_migration(transfer_timeout),
                server.accept_and_bridge_to_unix(&ch_socket, transfer_timeout),
            )
        } => outcome,
    };

    let stats = match receive_outcome {
        (Ok(()), Ok(stats)) => stats,
        (Err(error), _) => {
            receiving.abort().await;
            eprintln!(
                "{}",
                format_receive_failed_line(operation_generation, "vmm-receive-failed")
            );
            return Err(error.into());
        }
        (Ok(()), Err(error)) => {
            receiving.abort().await;
            eprintln!(
                "{}",
                format_receive_failed_line(operation_generation, error.reason_code())
            );
            return Err(error.into());
        }
    };

    let guest_abi = runner.guest_checkpoint_request_abi()?;
    let mut running = match receiving
        .finalize_hosted_rebind(hosted_settings, tokens.clone(), guest_abi)
        .await
    {
        Ok(running) => running,
        Err(error) => {
            eprintln!(
                "{}",
                format_receive_failed_line(operation_generation, "post-receive-handoff-failed")
            );
            return Err(error.into());
        }
    };

    let vmm_sha = runner.vmm_identity().1;
    let suspender = Arc::new(
        suspend::Suspender::new(
            running.suspend_control(vmm_sha.clone()),
            running.generation(),
            tokens,
            {
                let hosted = paths.hosted.clone();
                let mode = settings.egress_mode;
                Box::new(move || hosted::read_tokens(&hosted, mode))
            },
            Box::new(|record| eprintln!("{}", record.line())),
        )
        .with_snapshot_capture(snapshot_capture_context(
            engine_root,
            &paths.run_directory,
            settings,
            image,
            vmm_sha,
        )),
    );
    let hibernate_control = Arc::new(hibernate::HibernateControl::awaiting_rebind());
    let executable = match std::env::current_exe().and_then(fs::canonicalize) {
        Ok(path) => path,
        Err(error) => {
            // Best effort: terminate target VMM on startup error.
            let _ = running.stop_discarding_guest_state().await;
            return Err(error.into());
        }
    };
    let bound_notify = host_tailnet.map(|_| Arc::new(tokio::sync::Notify::new()));
    let suspend_preface = match running
        .vsock_relay_preface(codewire_vmm_guest_probe::hosted_control::HOSTED_SUSPEND_VSOCK_PORT)
    {
        Ok(preface) => preface,
        Err(error) => {
            // Best effort: terminate target VMM when preface derivation fails.
            let _ = running.stop_discarding_guest_state().await;
            eprintln!(
                "{}",
                format_receive_failed_line(operation_generation, "control-channels-failed")
            );
            return Err(error.into());
        }
    };
    let control_tasks = match hosted::open_control_channels(
        &running.paths().vsock_socket,
        Arc::clone(&suspender),
        Arc::clone(&hibernate_control),
        bound_notify.clone(),
        suspend_preface,
    ) {
        Ok(tasks) => tasks,
        Err(error) => {
            // Best effort: terminate target VMM when control channels fail.
            let _ = running.stop_discarding_guest_state().await;
            eprintln!(
                "{}",
                format_receive_failed_line(operation_generation, "control-channels-failed")
            );
            return Err(error);
        }
    };
    if let Err(error) = running
        .start_network_worker(&executable, BOOT_TIMEOUT)
        .await
    {
        for task in control_tasks {
            task.abort();
        }
        // Best effort: terminate target VMM when network worker fails.
        let _ = running.stop_discarding_guest_state().await;
        eprintln!(
            "{}",
            format_receive_failed_line(operation_generation, "network-worker-failed")
        );
        return Err(error.into());
    }

    // Keep Pod TCP ports 7777 & 2222 closed and `daemon/ready` absent until
    // the migrated daemon completes `rebind_after_restore` + `#7009` parked
    // CA handoff and signals `rebind-ok\n` over vsock 7784.
    match wait_for_rebind_signal(&hibernate_control, &mut running, &mut stop).await {
        RebindWaitOutcome::Rebound => {}
        RebindWaitOutcome::Stopped => {
            for task in control_tasks {
                task.abort();
            }
            // Best effort: Pod is stopping before rebind finished.
            let _ = running.stop_discarding_guest_state().await;
            eprintln!(
                "{}",
                format_receive_failed_line(operation_generation, "stopped-before-rebind")
            );
            return Ok(());
        }
        RebindWaitOutcome::Failed(reason) => {
            for task in control_tasks {
                task.abort();
            }
            // Best effort: terminate target VMM when rebind fails or times out.
            let _ = running.stop_discarding_guest_state().await;
            eprintln!(
                "{}",
                format_receive_failed_line(operation_generation, "rebind-failed")
            );
            return Err(LiveMigrationError::Rebind(reason).into());
        }
    }

    let published_tasks = match hosted::open_published_ports(
        &running.paths().vsock_socket,
        Arc::clone(&suspender),
        bound_notify.clone(),
    )
    .await
    {
        Ok(tasks) => tasks,
        Err(error) => {
            for task in control_tasks {
                task.abort();
            }
            // Best effort: terminate target VMM if opening published ports fails.
            let _ = running.stop().await;
            eprintln!(
                "{}",
                format_receive_failed_line(operation_generation, "open-published-ports-failed")
            );
            return Err(error);
        }
    };
    if let Err(error) = mark_ready(&paths.run_directory) {
        for task in control_tasks.into_iter().chain(published_tasks) {
            task.abort();
        }
        // Best effort: terminate target VMM if marking Ready fails.
        let _ = running.stop().await;
        eprintln!(
            "{}",
            format_receive_failed_line(operation_generation, "mark-ready-failed")
        );
        return Err(error.into());
    }
    let api_proxy_preface = running.vsock_relay_preface(
        codewire_vmm_guest_probe::hosted_control::HOSTED_API_PROXY_VSOCK_PORT,
    )?;
    let host_tailnet_guard = host_tailnet.zip(bound_notify).map(|(runtime, notify)| {
        notify.notify_one();
        tailnet::HostTailnetGuard::spawn(
            runtime,
            &running.paths().vsock_socket,
            &paths.hosted,
            Arc::clone(&suspender),
            notify,
            api_proxy_preface,
        )
    });
    eprintln!("{}", format_received_line(operation_generation, stats));
    eprintln!(
        "standard runtime: live-migrated VM is serving (operation_generation={operation_generation}, total_ms={})",
        timings.started.elapsed().as_millis(),
    );

    run_until_stop(
        runner,
        engine_root,
        running,
        suspender,
        hibernate_control,
        control_tasks,
        published_tasks,
        host_tailnet_guard,
        settings,
        image,
        paths,
        stop,
    )
    .await
}
