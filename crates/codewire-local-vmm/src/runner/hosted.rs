//! A standard Pod's hosted control exchange (#5602): the host's side of
//! `codewire_vmm_guest_probe::hosted_control`. The boot's daemon token keys
//! it and never leaves this process.

use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use codewire_vmm_guest_probe::hosted_control::{
    HOSTED_CONTROL_VSOCK_PORT, HOSTED_HELLO_LEN, HOSTED_REPLY_ACK_HEADER_LEN, HOSTED_REPLY_LEN,
    HostedControlError, HostedControlKey, HostedMessage, TokensAck, decode_hello, decode_reply,
    decode_reply_with_ack, reply_ack_payload_len,
};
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

impl RunningVm {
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
            api: self.api.clone(),
            hybrid: self.hybrid.clone(),
            token: self.token.clone(),
            vm_id: self.vm_id(),
            generation: self.generation(),
            checkpoints_dir: self.paths().checkpoints_dir.clone(),
            request: Box::new(self.request.clone()),
            setup_disk_bytes,
            docker: self.request.docker_disk_bytes.is_some(),
            vmm_sha256,
        }
    }
}

/// A boot's suspend, live snapshot checkpoint capture, and wake (#5529, #7242),
/// held apart from its [`RunningVm`] so the Pod runtime's listeners can pause,
/// snapshot, and wake it. Every call is the host's: the guest can ask for a
/// pause or snapshot-pause, never for a resume.
#[derive(Clone)]
pub struct SuspendControl {
    api: ChApiClient,
    hybrid: HybridVsockTarget,
    token: Zeroizing<String>,
    vm_id: Uuid,
    generation: u64,
    checkpoints_dir: PathBuf,
    request: Box<CreateVmRequest>,
    setup_disk_bytes: Option<u64>,
    docker: bool,
    vmm_sha256: String,
}

impl SuspendControl {
    /// Freezes the workload through PID 1's checkpoint hook, then pauses
    /// every vCPU. A refused freeze leaves the VM running and thawed; a
    /// failed pause thaws it again.
    pub async fn freeze_and_pause(&self, operation: Uuid) -> Result<(), RunnerError> {
        let freeze = self.hook(CheckpointAction::Freeze, operation).await?;
        if freeze.status != CheckpointStatus::Done {
            return Err(RunnerError::Checkpoint(
                "the guest could not freeze its workload for a suspend",
            ));
        }
        if let Err(error) = self.api.pause().await {
            let _ = self.hook(CheckpointAction::Thaw, operation).await;
            return Err(error.into());
        }
        Ok(())
    }

    /// Captures a sealed Cloud Hypervisor `vm.snapshot` into
    /// `checkpoints/snapshot` while the VM is already frozen and paused
    /// (#7242), without stopping or resuming the VMM. Preserves the
    /// `checkpoints/` directory inode so Landlock rules remain intact.
    pub async fn capture_snapshot_while_paused(
        &self,
        operation: Uuid,
    ) -> Result<RestoreBoot, RunnerError> {
        let checkpoints = PrivateRoot::open(&self.checkpoints_dir)?;
        for name in checkpoint_tree_names(&checkpoints)? {
            if name == CHECKPOINT_SNAPSHOT || name.starts_with(CHECKPOINT_OUT_PREFIX) {
                remove_checkpoint_tree(&checkpoints, &name)?;
            }
        }
        let out_name = format!("{CHECKPOINT_OUT_PREFIX}{operation}");
        let out = checkpoints.create_dir(Path::new(&out_name), 0o700)?;
        let vmm = PrivateRoot::open(&out)?.create_dir(Path::new("vmm"), 0o700)?;
        let timeout = super::checkpoint::snapshot_timeout(self.request.memory_mib);
        let snapshot_started = Instant::now();
        if let Err(error) = self.api.snapshot(&vmm, timeout).await {
            // Best effort cleanup; the VM stays paused for disk-only capture.
            let _ = remove_checkpoint_tree(&checkpoints, &out_name);
            return Err(error.into());
        }
        let snapshot_ms = snapshot_started.elapsed().as_millis();
        let seal_started = Instant::now();
        let vmm_for_seal = vmm.clone();
        let memory_mib = self.request.memory_mib;
        // Offload multi-GiB `fsync` to the blocking pool so sealing never
        // starves async timeouts or inbound reject loops while preserving full
        // durability before CSI VolumeSnapshot.
        let memory_bytes = match tokio::task::spawn_blocking(move || {
            super::checkpoint::seal_vmm_files(&vmm_for_seal, memory_mib)
        })
        .await
        {
            Ok(Ok(bytes)) => bytes,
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
        let seal_ms = seal_started.elapsed().as_millis();
        let allocated_bytes = std::fs::metadata(vmm.join("memory-ranges"))
            .map(|meta| meta.blocks().saturating_mul(512))
            .unwrap_or(memory_bytes);
        eprintln!(
            "standard runtime: captured vm.snapshot in {snapshot_ms} ms (seal {seal_ms} ms, logical {memory_bytes} bytes, allocated {allocated_bytes} bytes)"
        );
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
        let snapshot_dir = checkpoints.path().join(CHECKPOINT_SNAPSHOT);
        match super::checkpoint::build_hibernate_restore(
            &snapshot_dir,
            &self.request,
            operation,
            memory_bytes,
            self.setup_disk_bytes,
            self.docker,
            self.vmm_sha256.clone(),
        ) {
            Ok(restore) => Ok(restore),
            Err(error) => {
                // Best effort cleanup if building metadata failed.
                let _ = remove_checkpoint_tree(&checkpoints, CHECKPOINT_SNAPSHOT);
                Err(error)
            }
        }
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
        Ok(self.api.resume().await?)
    }

    /// Thaws the workload. A Linux guest's clock runs on through a pause
    /// (kvm-clock), so the thaw is the checkpoints' ABI 1, which carries no
    /// clock to step.
    pub async fn thaw(&self, operation: Uuid) -> Result<(), RunnerError> {
        self.hook(CheckpointAction::Thaw, operation).await.map(drop)
    }

    /// [`RunningVm::send_hosted`], for this boot.
    pub async fn send_hosted(&self, message: &HostedMessage) -> Result<(), HostedSendError> {
        send_hosted_target(
            &self.hybrid,
            &self.token,
            self.vm_id,
            self.generation,
            message,
        )
        .await
    }

    async fn hook(
        &self,
        action: CheckpointAction,
        operation_id: Uuid,
    ) -> Result<codewire_vmm_guest_probe::CheckpointReply, RunnerError> {
        super::checkpoint::hook_exchange_target(
            &self.hybrid,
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
