//! A standard Pod's hosted control exchange (#5602): the host's side of
//! `codewire_vmm_guest_probe::hosted_control`. The boot's daemon token keys
//! it and never leaves this process.

use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use codewire_vmm_guest_probe::hosted_control::{
    HOSTED_CONTROL_VSOCK_PORT, HOSTED_HELLO_LEN, HOSTED_REPLY_ACK_HEADER_LEN, HOSTED_REPLY_LEN,
    HostedControlError, HostedControlKey, HostedMessage, HostedResumeAndBind, HostedSettings,
    ResumeAndBindReply, TokensAck, decode_hello, decode_reply, decode_reply_with_ack,
    decode_resume_and_bind_reply, reply_ack_payload_len, reply_resume_payload_len,
};
use codewire_vmm_guest_probe::vsock_auth::VsockRelayPreface;
use codewire_vmm_guest_probe::{
    CHECKPOINT_HOST_ENTROPY_LEN, CheckpointAction, CheckpointRequest, CheckpointStatus,
    GUEST_CHECKPOINT_ABI,
};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use uuid::Uuid;
use zeroize::Zeroizing;

use super::{CreateVmRequest, RestoreBoot, RunnerError, RunningVm};
use crate::ch_api::ChApiClient;
use crate::host::path::PrivateRoot;
use crate::hybrid_vsock::{HybridVsockError, HybridVsockTarget, connect_hybrid_vsock};
use crate::state::{
    CHECKPOINT_OUT_PREFIX, CHECKPOINT_SNAPSHOT, checkpoint_tree_names, remove_checkpoint_tree,
};

/// One exchange: the guest's hello, the message and its reply.
const EXCHANGE_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, thiserror::Error)]
pub enum HostedSendError {
    #[error("connect to the guest's hosted control port: {0}")]
    Connect(#[from] HybridVsockError),
    #[error("the hosted control exchange failed: {0}")]
    Io(#[from] std::io::Error),
    #[error("the hosted control exchange did not finish in time")]
    Timeout,
    #[error(transparent)]
    Protocol(#[from] HostedControlError),
    #[error("the guest did not apply the hosted message")]
    NotApplied,
}

impl HostedSendError {
    /// Whether this error indicates the guest rejected or closed the exchange
    /// after receiving an unsupported settings field or environment variable
    /// (for example, an older initramfs with `deny_unknown_fields` or an older
    /// `HOSTED_ENVIRONMENT_NAMES` allowlist closing the vsock stream before
    /// replying, which surfaces as `UnexpectedEof` / `"early eof"`).
    pub(crate) fn is_settings_rejected(&self) -> bool {
        matches!(self, Self::Io(_) | Self::Protocol(_) | Self::NotApplied)
    }
}

/// Cloneable handle to a booted VM's authenticated hosted-control vsock
/// channel, allowing callers to overlap settings/tokens handover with
/// `&mut RunningVm` operations such as `start_network_worker`.
#[derive(Clone)]
pub(crate) struct HostedControlHandle {
    hybrid: HybridVsockTarget,
    token: Zeroizing<String>,
    vm_id: Uuid,
    generation: u64,
}

impl HostedControlHandle {
    pub(crate) async fn send_hosted(&self, message: &HostedMessage) -> Result<(), HostedSendError> {
        send_hosted_target(
            &self.hybrid,
            &self.token,
            self.vm_id,
            self.generation,
            message,
        )
        .await
    }

    pub(crate) async fn send_hosted_with_ack(
        &self,
        message: &HostedMessage,
    ) -> Result<TokensAck, HostedSendError> {
        send_hosted_target_with_ack(
            &self.hybrid,
            &self.token,
            self.vm_id,
            self.generation,
            message,
        )
        .await
    }
}

impl RunningVm {
    /// Returns a cloneable handle to this boot's hosted-control vsock channel
    /// so cold-boot handover can run concurrently with `start_network_worker`.
    pub(crate) fn hosted_control_handle(&self) -> HostedControlHandle {
        HostedControlHandle {
            hybrid: self.hybrid.clone(),
            token: self.token.clone(),
            vm_id: self.vm_id(),
            generation: self.generation(),
        }
    }

    /// Sends one message to this boot's guest and returns once the guest
    /// has answered that it applied it.
    pub async fn send_hosted(&self, message: &HostedMessage) -> Result<(), HostedSendError> {
        send_hosted_target(
            &self.hybrid,
            &self.token,
            self.vm_id(),
            self.generation(),
            message,
        )
        .await
    }

    /// Sends one message to this boot's guest and returns its [`TokensAck`]
    /// from either a v2 (`CWHCR2`) or legacy v1 (`CWHCR1`) reply (#8109).
    pub async fn send_hosted_with_ack(
        &self,
        message: &HostedMessage,
    ) -> Result<TokensAck, HostedSendError> {
        send_hosted_target_with_ack(
            &self.hybrid,
            &self.token,
            self.vm_id(),
            self.generation(),
            message,
        )
        .await
    }

    /// Derives the per-boot capability preface required on host-facing
    /// `AF_VSOCK` port `port` (e.g., `7784` sleep control or `7785` sandbox
    /// API proxy) (#8584).
    pub fn vsock_relay_preface(&self, port: u32) -> Result<VsockRelayPreface, HostedSendError> {
        VsockRelayPreface::derive(&self.token, self.vm_id(), self.generation(), port)
            .map_err(HostedSendError::from)
    }

    /// Updates the recorded live vCPU and memory shape after in-place
    /// `PUT /api/v1/vm.resize` hotplug so subsequent checkpoint/hibernate
    /// timeouts and records match the VM's active topology (#9041).
    pub fn update_live_resources(&mut self, vcpus: u8, memory_mib: u32) {
        self.request.vcpus = vcpus;
        self.request.memory_mib = memory_mib;
    }

    /// What a standard Pod's runtime needs to suspend, capture a live snapshot
    /// checkpoint while paused, and wake this boot from tasks that don't own
    /// it (#5529, #7242): the VMM's API, the guest's checkpoint hook and hosted
    /// control, and this boot's identity.
    pub fn suspend_control(&self, vmm_sha256: String) -> SuspendControl {
        let setup_disk_bytes = self
            .setup_disk
            .as_ref()
            .map(|setup| setup.file.size)
            .or_else(|| {
                self.request
                    .checkpoint
                    .as_ref()
                    .and_then(|checkpoint| checkpoint.setup_disk_bytes)
            });
        SuspendControl {
            target: std::sync::Arc::new(std::sync::RwLock::new(SuspendVmmTarget {
                api: self.api.clone(),
                hybrid: self.hybrid.clone(),
                vmm_sha256,
            })),
            token: self.token.clone(),
            vm_id: self.vm_id(),
            generation: self.generation(),
            checkpoints_dir: self.paths().checkpoints_dir.clone(),
            live_memory_mib: std::sync::Arc::new(std::sync::atomic::AtomicU32::new(
                self.request.memory_mib,
            )),
            request: Box::new(self.request.clone()),
            setup_disk_bytes,
            docker: self.request.docker_disk_bytes.is_some(),
        }
    }
}

#[derive(Clone)]
struct SuspendVmmTarget {
    api: ChApiClient,
    hybrid: HybridVsockTarget,
    vmm_sha256: String,
}

/// A boot's suspend, live snapshot checkpoint capture, and wake (#5529, #7242),
/// held apart from its [`RunningVm`] so the Pod runtime's listeners can pause,
/// snapshot, and wake it. Every call is the host's: the guest can ask for a
/// pause or snapshot-pause, never for a resume.
#[derive(Clone)]
pub struct SuspendControl {
    target: std::sync::Arc<std::sync::RwLock<SuspendVmmTarget>>,
    token: Zeroizing<String>,
    vm_id: Uuid,
    generation: u64,
    checkpoints_dir: PathBuf,
    live_memory_mib: std::sync::Arc<std::sync::atomic::AtomicU32>,
    request: Box<CreateVmRequest>,
    setup_disk_bytes: Option<u64>,
    docker: bool,
}

/// Per-phase timings for [`SuspendControl::freeze_and_pause_timed`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FreezePauseTimings {
    pub guest_freeze_ms: u64,
    pub vm_pause_ms: u64,
}

/// Sealed snapshot output and per-phase timings from
/// [`SuspendControl::capture_snapshot_while_paused_with_timings`].
#[derive(Debug, Clone)]
pub struct SnapshotCaptureOutcome {
    pub restore: RestoreBoot,
    pub ch_snapshot_ms: u64,
    pub seal_hash_ms: u64,
    pub move_ms: u64,
}

impl SuspendControl {
    /// Updates the live memory size used for snapshot timeout and sealing after
    /// in-place `PUT /api/v1/vm.resize` hotplug (#9041).
    pub fn update_live_memory_mib(&self, memory_mib: u32) {
        self.live_memory_mib
            .store(memory_mib, std::sync::atomic::Ordering::Release);
    }

    /// Rebinds this [`SuspendControl`] to the replacement Cloud Hypervisor
    /// process after an in-place same-node VMM upgrade (#8109) so future
    /// suspend, wake, and snapshot operations target CH v2.
    pub fn update_vmm_endpoints(
        &self,
        api: ChApiClient,
        hybrid: HybridVsockTarget,
        vmm_sha256: Option<String>,
    ) {
        let mut guard = self
            .target
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.api = api;
        guard.hybrid = hybrid;
        if let Some(sha) = vmm_sha256 {
            guard.vmm_sha256 = sha;
        }
    }

    fn current_api(&self) -> ChApiClient {
        self.target
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .api
            .clone()
    }

    fn current_hybrid(&self) -> HybridVsockTarget {
        self.target
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .hybrid
            .clone()
    }

    fn current_vmm_sha256(&self) -> String {
        self.target
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .vmm_sha256
            .clone()
    }

    /// Freezes the workload through PID 1's checkpoint hook, then pauses
    /// every vCPU. A refused freeze leaves the VM running and thawed; a
    /// failed pause thaws it again.
    pub async fn freeze_and_pause(&self, operation: Uuid) -> Result<(), RunnerError> {
        self.freeze_and_pause_timed(operation).await.map(|_| ())
    }

    /// Like [`Self::freeze_and_pause`], returning per-phase `guest_freeze_ms`
    /// and `vm_pause_ms` timings.
    pub async fn freeze_and_pause_timed(
        &self,
        operation: Uuid,
    ) -> Result<FreezePauseTimings, RunnerError> {
        let t_freeze = Instant::now();
        let freeze = self.hook(CheckpointAction::Freeze, operation).await?;
        let guest_freeze_ms = u64::try_from(t_freeze.elapsed().as_millis()).unwrap_or(u64::MAX);
        if freeze.status != CheckpointStatus::Done {
            return Err(RunnerError::Checkpoint(
                "the guest could not freeze its workload for a suspend",
            ));
        }
        let t_pause = Instant::now();
        let api = self.current_api();
        if let Err(error) = api.pause().await {
            let _ = self.hook(CheckpointAction::Thaw, operation).await;
            return Err(error.into());
        }
        let vm_pause_ms = u64::try_from(t_pause.elapsed().as_millis()).unwrap_or(u64::MAX);
        Ok(FreezePauseTimings {
            guest_freeze_ms,
            vm_pause_ms,
        })
    }

    /// Captures a sealed Cloud Hypervisor `vm.snapshot` into
    /// `checkpoints/snapshot` while the VM is already frozen and paused
    /// (#7242), without stopping or resuming the VMM. Preserves the
    /// `checkpoints/` directory inode so Landlock rules remain intact.
    pub async fn capture_snapshot_while_paused(
        &self,
        operation: Uuid,
    ) -> Result<RestoreBoot, RunnerError> {
        self.capture_snapshot_while_paused_with_sync(operation, true)
            .await
    }

    /// Like [`Self::capture_snapshot_while_paused`], but allows callers whose
    /// staging tree lives on a local host VFS (and is immediately reflinked
    /// and unlinked on wake) to skip redundant per-file `fsync()` barriers.
    pub async fn capture_snapshot_while_paused_with_sync(
        &self,
        operation: Uuid,
        sync_files: bool,
    ) -> Result<RestoreBoot, RunnerError> {
        self.capture_snapshot_while_paused_with_timings(operation, sync_files)
            .await
            .map(|outcome| outcome.restore)
    }

    /// Like [`Self::capture_snapshot_while_paused_with_sync`], sealing and
    /// SHA-256 hashing `config.json` and `state.json` in a single blocking pass
    /// and returning per-phase timings (`ch_snapshot_ms`, `seal_hash_ms`,
    /// `move_ms`).
    pub async fn capture_snapshot_while_paused_with_timings(
        &self,
        operation: Uuid,
        sync_files: bool,
    ) -> Result<SnapshotCaptureOutcome, RunnerError> {
        let checkpoints = PrivateRoot::open(&self.checkpoints_dir)?;
        for name in checkpoint_tree_names(&checkpoints)? {
            if name == CHECKPOINT_SNAPSHOT || name.starts_with(CHECKPOINT_OUT_PREFIX) {
                remove_checkpoint_tree(&checkpoints, &name)?;
            }
        }
        let out_name = format!("{CHECKPOINT_OUT_PREFIX}{operation}");
        let out = checkpoints.create_dir(Path::new(&out_name), 0o700)?;
        let vmm = PrivateRoot::open(&out)?.create_dir(Path::new("vmm"), 0o700)?;
        let memory_mib = self
            .live_memory_mib
            .load(std::sync::atomic::Ordering::Acquire);
        let timeout = super::checkpoint::snapshot_timeout(memory_mib);
        let snapshot_started = Instant::now();
        let api = self.current_api();
        if let Err(error) = api.snapshot(&vmm, timeout).await {
            // Best effort cleanup; the VM stays paused for disk-only capture.
            let _ = remove_checkpoint_tree(&checkpoints, &out_name);
            return Err(error.into());
        }
        let ch_snapshot_ms =
            u64::try_from(snapshot_started.elapsed().as_millis()).unwrap_or(u64::MAX);
        let seal_started = Instant::now();
        let vmm_for_seal = vmm.clone();
        // Offload sealing, SHA-256 hashing of `config.json`/`state.json`, and
        // optional `fsync` into one blocking pass so it never starves async
        // tasks or opens/hashes `state.json` twice.
        let sealed = match tokio::task::spawn_blocking(move || {
            super::checkpoint::seal_and_digest_vmm_files_with_sync(
                &vmm_for_seal,
                memory_mib,
                sync_files,
            )
        })
        .await
        {
            Ok(Ok(sealed)) => sealed,
            Ok(Err(error)) => {
                // Best effort cleanup of incomplete snapshot staging files.
                let _ = remove_checkpoint_tree(&checkpoints, &out_name);
                return Err(error);
            }
            Err(_) => {
                // Best effort cleanup if sealing panicked or was cancelled.
                let _ = remove_checkpoint_tree(&checkpoints, &out_name);
                return Err(RunnerError::Checkpoint(
                    "sealing live snapshot checkpoint files did not finish",
                ));
            }
        };
        let seal_hash_ms = u64::try_from(seal_started.elapsed().as_millis()).unwrap_or(u64::MAX);
        let memory_bytes = sealed.memory_bytes;
        let allocated_bytes = std::fs::metadata(vmm.join("memory-ranges"))
            .map(|meta| meta.blocks().saturating_mul(512))
            .unwrap_or(memory_bytes);
        eprintln!(
            "standard runtime: captured vm.snapshot in {ch_snapshot_ms} ms (seal_hash {seal_hash_ms} ms, sync {sync_files}, logical {memory_bytes} bytes, allocated {allocated_bytes} bytes)"
        );
        let move_started = Instant::now();
        if let Err(error) = PrivateRoot::open(&out).and_then(|out_root| {
            out_root.move_private_directory_to(
                Path::new("vmm"),
                &checkpoints,
                Path::new(CHECKPOINT_SNAPSHOT),
            )
        }) {
            // Best effort cleanup of staging and partial destination trees.
            let _ = remove_checkpoint_tree(&checkpoints, &out_name);
            let _ = remove_checkpoint_tree(&checkpoints, CHECKPOINT_SNAPSHOT);
            return Err(error.into());
        }
        if let Err(error) = remove_checkpoint_tree(&checkpoints, &out_name) {
            // Best effort cleanup of already-moved snapshot destination tree.
            let _ = remove_checkpoint_tree(&checkpoints, CHECKPOINT_SNAPSHOT);
            return Err(error.into());
        }
        let move_ms = u64::try_from(move_started.elapsed().as_millis()).unwrap_or(u64::MAX);
        let restore = super::checkpoint::build_hibernate_restore_from_sealed(
            sealed,
            &self.request,
            operation,
            self.setup_disk_bytes,
            self.docker,
            self.current_vmm_sha256(),
        );
        Ok(SnapshotCaptureOutcome {
            restore,
            ch_snapshot_ms,
            seal_hash_ms,
            move_ms,
        })
    }

    /// Removes `checkpoints/snapshot` and any staging `checkpoints/out-*`
    /// directories while keeping `checkpoints/` itself in place for Landlock.
    pub fn clear_snapshot_files(&self) {
        let Ok(checkpoints) = PrivateRoot::open(&self.checkpoints_dir) else {
            return;
        };
        let Ok(names) = checkpoint_tree_names(&checkpoints) else {
            return;
        };
        for name in names {
            if name == CHECKPOINT_SNAPSHOT || name.starts_with(CHECKPOINT_OUT_PREFIX) {
                // Best effort: cleanup runs on wake or after failure.
                let _ = remove_checkpoint_tree(&checkpoints, &name);
            }
        }
    }

    /// Resumes every vCPU. The workload stays frozen until [`Self::thaw`].
    pub async fn resume(&self) -> Result<(), RunnerError> {
        let api = self.current_api();
        Ok(api.resume().await?)
    }

    /// Thaws the workload. A Linux guest's clock runs on through a pause
    /// (kvm-clock), so the thaw is the checkpoints' ABI 1, which carries no
    /// clock to step.
    pub async fn thaw(&self, operation: Uuid) -> Result<(), RunnerError> {
        self.hook(CheckpointAction::Thaw, operation).await.map(drop)
    }

    /// [`RunningVm::send_hosted`], for this boot.
    pub async fn send_hosted(&self, message: &HostedMessage) -> Result<(), HostedSendError> {
        let hybrid = self.current_hybrid();
        send_hosted_target(&hybrid, &self.token, self.vm_id, self.generation, message).await
    }

    async fn hook(
        &self,
        action: CheckpointAction,
        operation_id: Uuid,
    ) -> Result<codewire_vmm_guest_probe::CheckpointReply, RunnerError> {
        let hybrid = self.current_hybrid();
        super::checkpoint::hook_exchange_target(
            &hybrid,
            &self.token,
            CheckpointRequest {
                abi: GUEST_CHECKPOINT_ABI,
                action,
                operation_id,
                vm_id: self.vm_id,
                generation: self.generation,
                host_entropy: [0; CHECKPOINT_HOST_ENTROPY_LEN],
                host_time_ns: 0,
            },
        )
        .await
    }
}

/// One hosted control exchange that decodes either a legacy v1 (`CWHCR1`)
/// reply (returning [`TokensAck::default()`]) or a v2 (`CWHCR2`) reply carrying
/// [`TokensAck`] (#8109).
pub(super) async fn send_hosted_target_with_ack(
    hybrid: &HybridVsockTarget,
    token: &str,
    vm_id: Uuid,
    generation: u64,
    message: &HostedMessage,
) -> Result<TokensAck, HostedSendError> {
    let key = HostedControlKey::derive(token, vm_id, generation)?;
    let exchange = async {
        let mut stream = hybrid.connect_guest_port(HOSTED_CONTROL_VSOCK_PORT).await?;
        let mut hello = [0_u8; HOSTED_HELLO_LEN];
        stream.read_exact(&mut hello).await?;
        let challenge = decode_hello(&hello)?;
        stream.write_all(&message.encode(&key, &challenge)?).await?;
        stream.flush().await?;
        let mut header = [0_u8; HOSTED_REPLY_ACK_HEADER_LEN];
        stream.read_exact(&mut header).await?;
        let (applied, ack) = match reply_ack_payload_len(&header)? {
            None => {
                let mut reply = [0_u8; HOSTED_REPLY_LEN];
                reply[..HOSTED_REPLY_ACK_HEADER_LEN].copy_from_slice(&header);
                stream
                    .read_exact(&mut reply[HOSTED_REPLY_ACK_HEADER_LEN..])
                    .await?;
                decode_reply_with_ack(&reply, &key, &challenge)?
            }
            Some(payload_len) => {
                let mut reply = vec![0_u8; HOSTED_REPLY_ACK_HEADER_LEN + payload_len + 32];
                reply[..HOSTED_REPLY_ACK_HEADER_LEN].copy_from_slice(&header);
                stream
                    .read_exact(&mut reply[HOSTED_REPLY_ACK_HEADER_LEN..])
                    .await?;
                decode_reply_with_ack(&reply, &key, &challenge)?
            }
        };
        if !applied {
            return Err(HostedSendError::NotApplied);
        }
        Ok(ack)
    };
    tokio::time::timeout(EXCHANGE_TIMEOUT, exchange)
        .await
        .map_err(|_| HostedSendError::Timeout)?
}

/// One hosted control exchange with the guest of boot `vm_id`/`generation`
/// over its peer-pinned `hybrid` target, keyed by the boot's daemon `token`.
pub(super) async fn send_hosted_target(
    hybrid: &HybridVsockTarget,
    token: &str,
    vm_id: Uuid,
    generation: u64,
    message: &HostedMessage,
) -> Result<(), HostedSendError> {
    let key = HostedControlKey::derive(token, vm_id, generation)?;
    let exchange = async {
        let mut stream = hybrid.connect_guest_port(HOSTED_CONTROL_VSOCK_PORT).await?;
        let mut hello = [0_u8; HOSTED_HELLO_LEN];
        stream.read_exact(&mut hello).await?;
        let challenge = decode_hello(&hello)?;
        stream.write_all(&message.encode(&key, &challenge)?).await?;
        stream.flush().await?;
        let mut reply = [0_u8; HOSTED_REPLY_LEN];
        stream.read_exact(&mut reply).await?;
        if !decode_reply(&reply, &key, &challenge)? {
            return Err(HostedSendError::NotApplied);
        }
        Ok(())
    };
    tokio::time::timeout(EXCHANGE_TIMEOUT, exchange)
        .await
        .map_err(|_| HostedSendError::Timeout)?
}

/// Sends an atomic [`HostedMessage::ResumeAndBind`] over `hybrid`, collapsing
/// `Resume` + `RestoreSettings`/`Settings` + `Tokens` + `Thaw` into 1 vsock
/// round-trip (#8841).
pub(super) async fn send_resume_and_bind_target(
    hybrid: &HybridVsockTarget,
    token: &str,
    vm_id: Uuid,
    generation: u64,
    request: HostedResumeAndBind,
) -> Result<ResumeAndBindReply, HostedSendError> {
    let key = HostedControlKey::derive(token, vm_id, generation)?;
    let message = HostedMessage::ResumeAndBind(Box::new(request));
    let exchange = async {
        let mut stream = hybrid.connect_guest_port(HOSTED_CONTROL_VSOCK_PORT).await?;
        let mut hello = [0_u8; HOSTED_HELLO_LEN];
        stream.read_exact(&mut hello).await?;
        let challenge = decode_hello(&hello)?;
        stream.write_all(&message.encode(&key, &challenge)?).await?;
        stream.flush().await?;
        let mut header = [0_u8; HOSTED_REPLY_ACK_HEADER_LEN];
        stream.read_exact(&mut header).await?;
        let payload_len = reply_resume_payload_len(&header)?;
        let mut reply = vec![0_u8; HOSTED_REPLY_ACK_HEADER_LEN + payload_len + 32];
        reply[..HOSTED_REPLY_ACK_HEADER_LEN].copy_from_slice(&header);
        stream
            .read_exact(&mut reply[HOSTED_REPLY_ACK_HEADER_LEN..])
            .await?;
        let (applied, body) = decode_resume_and_bind_reply(&reply, &key, &challenge)?;
        if !applied {
            return Err(HostedSendError::NotApplied);
        }
        Ok(body)
    };
    tokio::time::timeout(EXCHANGE_TIMEOUT, exchange)
        .await
        .map_err(|_| HostedSendError::Timeout)?
}

/// Sends `HostedMessage::RestoreSettings` over `hybrid`, retrying once without
/// `CODEWIRE_INLINE_BINDING_PUBKEY` if an older guest initramfs rejects it.
pub(super) async fn send_restore_settings_target(
    hybrid: &HybridVsockTarget,
    token: &str,
    vm_id: Uuid,
    generation: u64,
    settings: HostedSettings,
) -> Result<(), HostedSendError> {
    send_restore_settings_with(settings, |message| async move {
        send_hosted_target(hybrid, token, vm_id, generation, &message).await
    })
    .await
}

async fn send_restore_settings_with<F, Fut>(
    mut settings: HostedSettings,
    mut send: F,
) -> Result<(), HostedSendError>
where
    F: FnMut(HostedMessage) -> Fut,
    Fut: std::future::Future<Output = Result<(), HostedSendError>>,
{
    match send(HostedMessage::RestoreSettings(settings.clone())).await {
        Ok(()) => Ok(()),
        Err(ref error)
            if error.is_settings_rejected()
                && settings
                    .environment
                    .remove(codewire_daemon_proto::INLINE_BINDING_PUBKEY_ENV)
                    .is_some() =>
        {
            send(HostedMessage::RestoreSettings(settings)).await
        }
        Err(error) => Err(error),
    }
}

/// One hosted control exchange with the guest of boot `vm_id`/`generation`
/// over its hybrid vsock `socket`, keyed by the boot's daemon `token`.
pub(super) async fn send_hosted_to(
    socket: &Path,
    token: &str,
    vm_id: Uuid,
    generation: u64,
    message: &HostedMessage,
) -> Result<(), HostedSendError> {
    let key = HostedControlKey::derive(token, vm_id, generation)?;
    let exchange = async {
        let mut stream = connect_hybrid_vsock(socket, HOSTED_CONTROL_VSOCK_PORT).await?;
        let mut hello = [0_u8; HOSTED_HELLO_LEN];
        stream.read_exact(&mut hello).await?;
        let challenge = decode_hello(&hello)?;
        stream.write_all(&message.encode(&key, &challenge)?).await?;
        stream.flush().await?;
        let mut reply = [0_u8; HOSTED_REPLY_LEN];
        stream.read_exact(&mut reply).await?;
        if !decode_reply(&reply, &key, &challenge)? {
            return Err(HostedSendError::NotApplied);
        }
        Ok(())
    };
    tokio::time::timeout(EXCHANGE_TIMEOUT, exchange)
        .await
        .map_err(|_| HostedSendError::Timeout)?
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::io::{Error as IoError, ErrorKind};

    use super::*;

    fn settings_with_inline_pubkey() -> HostedSettings {
        let mut environment = BTreeMap::new();
        environment.insert("CODEWIRE_POD_UID".to_owned(), "pod-uid-1".to_owned());
        environment.insert(
            codewire_daemon_proto::INLINE_BINDING_PUBKEY_ENV.to_owned(),
            "a".repeat(64),
        );
        HostedSettings {
            environment,
            binding_tls_roots: BTreeMap::new(),
            coordinator_extra_roots: BTreeMap::new(),
            preboot_without_tokens: false,
            volume_mounts: Vec::new(),
        }
    }

    #[tokio::test]
    async fn restore_settings_strips_inline_pubkey_on_legacy_guest_early_eof() {
        let mut seen_keys = Vec::new();
        send_restore_settings_with(settings_with_inline_pubkey(), |message| {
            let has_pubkey = match message {
                HostedMessage::RestoreSettings(settings) => settings
                    .environment
                    .contains_key(codewire_daemon_proto::INLINE_BINDING_PUBKEY_ENV),
                other => panic!("unexpected message: {other:?}"),
            };
            seen_keys.push(has_pubkey);
            async move {
                if has_pubkey {
                    Err(HostedSendError::Io(IoError::new(
                        ErrorKind::UnexpectedEof,
                        "early eof",
                    )))
                } else {
                    Ok(())
                }
            }
        })
        .await
        .expect("retry without CODEWIRE_INLINE_BINDING_PUBKEY must succeed");
        assert_eq!(seen_keys, vec![true, false]);
    }

    #[tokio::test]
    async fn restore_settings_does_not_retry_timeout_or_without_inline_pubkey() {
        let mut attempts = 0usize;
        let err = send_restore_settings_with(settings_with_inline_pubkey(), |_| {
            attempts += 1;
            async { Err(HostedSendError::Timeout) }
        })
        .await
        .expect_err("timeout must not trigger pubkey stripping");
        assert!(matches!(err, HostedSendError::Timeout));
        assert_eq!(attempts, 1);

        let mut plain = settings_with_inline_pubkey();
        plain
            .environment
            .remove(codewire_daemon_proto::INLINE_BINDING_PUBKEY_ENV);
        let mut plain_attempts = 0usize;
        let err = send_restore_settings_with(plain, |_| {
            plain_attempts += 1;
            async {
                Err(HostedSendError::Io(IoError::new(
                    ErrorKind::UnexpectedEof,
                    "early eof",
                )))
            }
        })
        .await
        .expect_err("early eof without inline pubkey must fail immediately");
        assert!(matches!(err, HostedSendError::Io(_)));
        assert_eq!(plain_attempts, 1);
    }
}
