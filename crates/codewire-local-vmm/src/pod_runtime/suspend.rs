//! Suspend (#5529, `docs/dev/IDLE-STOP.md`, "Suspend"): a standard Pod's VM
//! pauses inside its Pod, keeping every process, and resumes on use.
//!
//! The guest may ask for a pause on [`HOSTED_SUSPEND_VSOCK_PORT`]; only this
//! runtime resumes it, for a connection on one of the Pod's published ports
//! or for a stop. Nothing the guest sends resumes it. While the VM is paused
//! the readiness file stays, so the Pod stays Ready, and the kubelet's token
//! renewals are held. A wake resumes the vCPUs, delivers the tokens renewed
//! meanwhile while the workload is still frozen, then thaws it, and only then
//! does the waking connection reach the guest. Each pause and resume this
//! runtime performs is recorded on its own line ([`PauseRecord`]), and the
//! boot's state on another ([`StateRecord`]) at each of them and every
//! [`STATE_RECORD_INTERVAL`]; billing reads both.

use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use codewire_vmm_guest_probe::hosted_control::{
    HOSTED_BOUND_REQUEST, HOSTED_HIBERNATE_REQUEST, HOSTED_REBIND_COMPLETE_REQUEST,
    HOSTED_SNAPSHOT_PAUSE_REQUEST, HOSTED_SUSPEND_ACCEPTED, HOSTED_SUSPEND_EXCHANGE,
    HOSTED_SUSPEND_REFUSED, HOSTED_SUSPEND_REQUEST, HOSTED_SUSPEND_VSOCK_PORT, HostedMessage,
    HostedTokens,
};
use codewire_vmm_guest_probe::vsock_auth::{VsockRelayPreface, verify_stream_preface};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::net::UnixListener;
use uuid::Uuid;

use super::hibernate::{self, HibernateControl};
use super::snapshot_checkpoint;
use super::{PodRuntimeError, PodSettings};
use crate::runner::{FreezePauseTimings, RestoreBoot, SnapshotCaptureOutcome};

/// What starts this runtime's record of a pause or resume. Guest output
/// reaches the Pod log only escaped and prefixed with
/// [`super::guest_log::PREFIX`], so a line starting with this was written
/// here and nowhere else.
pub(super) const RECORD_MARKER: &str = "standard runtime: vm-pause-record ";

/// What starts this runtime's record of a boot's pause state, for the same
/// reason.
pub(super) const STATE_MARKER: &str = "standard runtime: vm-pause-state ";

/// How often the state record is written, paused or not, besides at each
/// pause and resume. Billing rebuilds a boot's state from the latest one it
/// has, so one lost line leaves at most this long unknown.
pub(super) const STATE_RECORD_INTERVAL: Duration = Duration::from_secs(30);

/// The guest's suspend requests are answered at most this often. A freeze
/// that fails after `ok` leaves the VM running and writes an error line, so
/// a guest asking in a loop could otherwise multiply that line in the Pod log
/// billing reads.
pub(super) const ANSWER_INTERVAL: Duration = Duration::from_secs(1);

/// The VM a [`Suspender`] pauses and wakes. Production's is the boot's
/// [`crate::runner::SuspendControl`]; a test's records what was asked.
pub(super) trait PausableVm: Send + Sync + 'static {
    fn freeze_and_pause(
        &self,
        operation: Uuid,
    ) -> impl Future<Output = Result<(), PodRuntimeError>> + Send;
    fn freeze_and_pause_timed(
        &self,
        operation: Uuid,
    ) -> impl Future<Output = Result<FreezePauseTimings, PodRuntimeError>> + Send {
        async move {
            self.freeze_and_pause(operation).await?;
            Ok(FreezePauseTimings::default())
        }
    }
    fn capture_snapshot_while_paused(
        &self,
        _operation: Uuid,
    ) -> impl Future<Output = Result<RestoreBoot, PodRuntimeError>> + Send {
        std::future::ready(Err(PodRuntimeError::GuestFailed(
            "live snapshot checkpoint capture is not enabled".to_owned(),
        )))
    }
    fn capture_snapshot_while_paused_with_sync(
        &self,
        operation: Uuid,
        _sync_files: bool,
    ) -> impl Future<Output = Result<RestoreBoot, PodRuntimeError>> + Send {
        self.capture_snapshot_while_paused(operation)
    }
    fn capture_snapshot_while_paused_with_timings(
        &self,
        operation: Uuid,
        sync_files: bool,
    ) -> impl Future<Output = Result<SnapshotCaptureOutcome, PodRuntimeError>> + Send {
        async move {
            let restore = self
                .capture_snapshot_while_paused_with_sync(operation, sync_files)
                .await?;
            Ok(SnapshotCaptureOutcome {
                restore,
                ch_snapshot_ms: 0,
                seal_hash_ms: 0,
                move_ms: 0,
            })
        }
    }
    fn clear_snapshot_files(&self) {}
    fn update_live_memory_mib(&self, _memory_mib: u32) {}
    fn resume(&self) -> impl Future<Output = Result<(), PodRuntimeError>> + Send;
    fn thaw(&self, operation: Uuid) -> impl Future<Output = Result<(), PodRuntimeError>> + Send;
    fn deliver_tokens(
        &self,
        tokens: &HostedTokens,
    ) -> impl Future<Output = Result<(), PodRuntimeError>> + Send;
}

impl PausableVm for crate::runner::SuspendControl {
    async fn freeze_and_pause(&self, operation: Uuid) -> Result<(), PodRuntimeError> {
        Ok(Self::freeze_and_pause(self, operation).await?)
    }

    async fn freeze_and_pause_timed(
        &self,
        operation: Uuid,
    ) -> Result<FreezePauseTimings, PodRuntimeError> {
        Ok(Self::freeze_and_pause_timed(self, operation).await?)
    }

    async fn capture_snapshot_while_paused(
        &self,
        operation: Uuid,
    ) -> Result<RestoreBoot, PodRuntimeError> {
        Ok(Self::capture_snapshot_while_paused(self, operation).await?)
    }

    async fn capture_snapshot_while_paused_with_sync(
        &self,
        operation: Uuid,
        sync_files: bool,
    ) -> Result<RestoreBoot, PodRuntimeError> {
        Ok(Self::capture_snapshot_while_paused_with_sync(self, operation, sync_files).await?)
    }

    async fn capture_snapshot_while_paused_with_timings(
        &self,
        operation: Uuid,
        sync_files: bool,
    ) -> Result<SnapshotCaptureOutcome, PodRuntimeError> {
        Ok(Self::capture_snapshot_while_paused_with_timings(self, operation, sync_files).await?)
    }

    fn clear_snapshot_files(&self) {
        Self::clear_snapshot_files(self);
    }

    fn update_live_memory_mib(&self, memory_mib: u32) {
        Self::update_live_memory_mib(self, memory_mib);
    }

    async fn resume(&self) -> Result<(), PodRuntimeError> {
        Ok(Self::resume(self).await?)
    }

    async fn thaw(&self, operation: Uuid) -> Result<(), PodRuntimeError> {
        Ok(Self::thaw(self, operation).await?)
    }

    async fn deliver_tokens(&self, tokens: &HostedTokens) -> Result<(), PodRuntimeError> {
        Ok(self
            .send_hosted(&HostedMessage::Tokens(tokens.clone()))
            .await?)
    }
}

/// One pause or resume, as this runtime performed it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct PauseRecord {
    pub(super) event: PauseEvent,
    /// The boot the VM is: a new Pod starts a new generation.
    pub(super) generation: u64,
    /// Counts this boot's records from 1, so a missing one shows.
    pub(super) sequence: u64,
    pub(super) at_unix_ms: u128,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PauseEvent {
    Paused,
    Resumed,
}

impl PauseRecord {
    /// The record's line: the marker, then one JSON object.
    pub(super) fn line(&self) -> String {
        let event = match self.event {
            PauseEvent::Paused => "paused",
            PauseEvent::Resumed => "resumed",
        };
        format!(
            "{RECORD_MARKER}{{\"event\":\"{event}\",\"generation\":{},\"sequence\":{},\"at_unix_ms\":{}}}",
            self.generation, self.sequence, self.at_unix_ms
        )
    }
}

/// A boot's pause state: its latest pause or resume record's sequence and
/// time, or 0 and the boot's start before the first.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct StateRecord {
    pub(super) generation: u64,
    pub(super) sequence: u64,
    pub(super) paused: bool,
    pub(super) since_unix_ms: u128,
}

impl StateRecord {
    /// The record's line: the marker, then one JSON object.
    pub(super) fn line(&self) -> String {
        let state = if self.paused { "paused" } else { "running" };
        format!(
            "{STATE_MARKER}{{\"generation\":{},\"sequence\":{},\"state\":\"{state}\",\"since_unix_ms\":{}}}",
            self.generation, self.sequence, self.since_unix_ms
        )
    }
}

/// A line this runtime writes for billing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Record {
    Pause(PauseRecord),
    State(StateRecord),
}

impl Record {
    pub(super) fn line(&self) -> String {
        match self {
            Self::Pause(record) => record.line(),
            Self::State(record) => record.line(),
        }
    }
}

type ReadTokens = Box<dyn Fn() -> Result<HostedTokens, PodRuntimeError> + Send + Sync>;
type RecordSink = Box<dyn Fn(&Record) + Send + Sync>;
type SnapshotLineSink = Box<dyn Fn(&str) + Send + Sync>;

/// Immutable per-boot metadata needed to capture and seal a live snapshot
/// checkpoint while the VM stays paused (#7242).
pub(super) struct SnapshotCaptureContext {
    pub(super) engine_root: PathBuf,
    pub(super) run_directory: PathBuf,
    pub(super) settings: PodSettings,
    pub(super) image_disk_id: String,
    pub(super) build_id: String,
    pub(super) vmm_sha256: String,
    pub(super) runtime_image_digest: String,
    /// True on `metal-v2` nodes where `engine_root` lives on persistent local
    /// NVMe even when `workspace_block_device` (`dm-thin`) backs the VM disk,
    /// so live checkpoints stay local instead of requiring a K8s R2 upload
    /// grant.
    pub(super) local_persistent_checkpoint_store: bool,
    pub(super) emit_line: SnapshotLineSink,
}

const PHASE_MASK: u64 = 0b11;
const MAX_SNAPSHOT_EPOCH: u64 = u64::MAX >> 2;

/// Lock-free mirror of [`Suspender`]'s pause phase packed alongside the
/// monotonic snapshot epoch inside a single [`AtomicU64`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PausePhase {
    Running,
    IdlePaused,
    SnapshotCapturing,
    SnapshotPaused,
}

impl PausePhase {
    const fn to_bits(self) -> u64 {
        match self {
            Self::Running => 0,
            Self::IdlePaused => 1,
            Self::SnapshotCapturing => 2,
            Self::SnapshotPaused => 3,
        }
    }

    const fn from_bits(bits: u64) -> Self {
        match bits & PHASE_MASK {
            1 => Self::IdlePaused,
            2 => Self::SnapshotCapturing,
            3 => Self::SnapshotPaused,
            _ => Self::Running,
        }
    }
}

const fn pack_phase(epoch: u64, phase: PausePhase) -> u64 {
    ((epoch & MAX_SNAPSHOT_EPOCH) << 2) | phase.to_bits()
}

const fn unpack_phase(packed: u64) -> (u64, PausePhase) {
    (packed >> 2, PausePhase::from_bits(packed))
}

/// Why the VM is currently paused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PauseKind {
    /// Normal idle/manual suspend (`suspend\n`): any inbound connection or
    /// bytes on an already-open stream wakes the VM immediately.
    Idle,
    /// Live snapshot/checkpoint/fork freeze (`snapshot\n`): inbound wakes
    /// arriving while capture is in flight or on pre-snapshot streams must
    /// leave the VM paused until orchestration completes its VolumeSnapshot.
    Snapshot { epoch: u64 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ActivePause {
    operation: Uuid,
    kind: PauseKind,
}

/// Outcome of an inbound connection or stream attempting to wake the VM.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum WakeOutcome {
    /// The VM was already running; no resume was needed.
    AlreadyRunning { snapshot_epoch: u64 },
    /// The VM was paused and has been resumed and thawed.
    Woke { snapshot_epoch: u64 },
    /// A live snapshot/checkpoint/fork freeze is active or started after this
    /// inbound traffic arrived; the VM was left paused.
    DeferredForSnapshotFreeze,
}

/// Restores `phase` on cancellation/early return while a pause transition holds
/// `state.lock()` so the lock-free mirror never gets stuck in an in-progress
/// phase.
struct PhaseResetGuard<'a> {
    phase: &'a AtomicU64,
    epoch: u64,
    fallback: PausePhase,
    disarmed: bool,
}

impl<'a> PhaseResetGuard<'a> {
    fn new(phase: &'a AtomicU64, epoch: u64, fallback: PausePhase) -> Self {
        Self {
            phase,
            epoch,
            fallback,
            disarmed: false,
        }
    }

    fn set_fallback(&mut self, fallback: PausePhase) {
        self.fallback = fallback;
    }

    fn disarm(&mut self) {
        self.disarmed = true;
    }
}

impl Drop for PhaseResetGuard<'_> {
    fn drop(&mut self) {
        if !self.disarmed {
            self.phase
                .store(pack_phase(self.epoch, self.fallback), Ordering::Release);
        }
    }
}

/// A boot's suspend state. One lock serializes every pause, live snapshot
/// capture, wake, and token delivery, so a wake can't come between a pause's
/// answer and the pause or while `vm.snapshot` is still writing.
pub(super) struct Suspender<V> {
    vm: Arc<V>,
    generation: u64,
    read_tokens: ReadTokens,
    record: RecordSink,
    snapshot_capture: Option<SnapshotCaptureContext>,
    /// Effective live vCPU count after any in-place `PUT /api/v1/vm.resize`
    /// hotplug (`0` means use `snapshot_capture.settings.vcpus`).
    live_vcpus: std::sync::atomic::AtomicU8,
    /// Effective live memory (MiB) after any in-place `PUT /api/v1/vm.resize`
    /// hotplug (`0` means use `snapshot_capture.settings.memory_mib`).
    live_memory_mib: std::sync::atomic::AtomicU32,
    /// Packed `(snapshot_epoch, PausePhase)`; lets hot inbound reads skip the
    /// mutex while running and refuse inbound wakes immediately while
    /// `suspend_and_snapshot` is capturing.
    phase: AtomicU64,
    /// Monotonic counter incremented on every wake attempt; lets `serve`
    /// cancel a queued `suspend\n` if an inbound connection arrived after it
    /// was accepted.
    inbound_wake_seq: AtomicU64,
    state: tokio::sync::Mutex<State>,
}

struct State {
    /// The active pause (operation + whether it is an idle pause or live
    /// snapshot freeze), while the VM is paused.
    paused: Option<ActivePause>,
    /// Whether temporary live-snapshot checkpoint files may still be present on
    /// the source PVC and must be deleted on wake.
    snapshot_artifacts_present: bool,
    /// In-flight background cleanup spawned by `wake()` so `wake()` returns
    /// immediately after `thaw()` without blocking inbound ingress on large
    /// file unlink. Awaited before the next pause, snapshot capture, or
    /// hibernate.
    pending_snapshot_cleanup: Option<tokio::task::JoinHandle<bool>>,
    /// The tokens the guest last applied.
    delivered: HostedTokens,
    sequence: u64,
    /// The latest pause or resume record's time, or the boot's start.
    since_unix_ms: u128,
    /// When the state record was last written.
    state_written: Option<tokio::time::Instant>,
}

impl<V: PausableVm> Suspender<V> {
    pub(super) fn new(
        vm: V,
        generation: u64,
        delivered: HostedTokens,
        read_tokens: ReadTokens,
        record: RecordSink,
    ) -> Self {
        Self {
            vm: Arc::new(vm),
            generation,
            read_tokens,
            record,
            snapshot_capture: None,
            live_vcpus: std::sync::atomic::AtomicU8::new(0),
            live_memory_mib: std::sync::atomic::AtomicU32::new(0),
            phase: AtomicU64::new(pack_phase(0, PausePhase::Running)),
            inbound_wake_seq: AtomicU64::new(0),
            state: tokio::sync::Mutex::new(State {
                paused: None,
                snapshot_artifacts_present: false,
                pending_snapshot_cleanup: None,
                delivered,
                sequence: 0,
                since_unix_ms: now_unix_ms(),
                state_written: None,
            }),
        }
    }

    fn load_phase(&self) -> (u64, PausePhase) {
        unpack_phase(self.phase.load(Ordering::Acquire))
    }

    pub(super) fn inbound_wake_seq(&self) -> u64 {
        self.inbound_wake_seq.load(Ordering::Acquire)
    }

    fn store_phase(&self, epoch: u64, phase: PausePhase) {
        self.phase
            .store(pack_phase(epoch, phase), Ordering::Release);
    }

    pub(super) fn with_snapshot_capture(mut self, context: SnapshotCaptureContext) -> Self {
        self.live_vcpus
            .store(context.settings.vcpus, Ordering::Release);
        self.live_memory_mib
            .store(context.settings.memory_mib, Ordering::Release);
        self.snapshot_capture = Some(context);
        self
    }

    /// Updates the live vCPU and memory shape recorded into live snapshot
    /// checkpoints after in-place `PUT /api/v1/vm.resize` hotplug (#9041).
    pub(super) fn update_live_resources(&self, vcpus: u8, memory_mib: u32) {
        self.live_vcpus.store(vcpus, Ordering::Release);
        self.live_memory_mib.store(memory_mib, Ordering::Release);
        self.vm.update_live_memory_mib(memory_mib);
    }

    #[cfg(test)]
    pub(super) async fn is_paused(&self) -> bool {
        self.state.lock().await.paused.is_some()
    }

    /// Answers a guest's suspend request with `answer(accepted)`, then, when
    /// accepted, freezes the workload and pauses the VM. A VM already paused
    /// refuses. Returns whether it paused.
    pub(super) async fn suspend<F>(
        &self,
        answer: impl FnOnce(bool) -> F,
    ) -> Result<bool, PodRuntimeError>
    where
        F: Future<Output = ()>,
    {
        self.suspend_inner(None, answer).await
    }

    /// Like [`Self::suspend`], but also refuses if an inbound wake arrived
    /// after `inbound_seq` was sampled (preventing a queued `suspend\n` from
    /// freezing the VM right after an immediate `Resume` probe succeeded).
    pub(super) async fn suspend_unless_woken_since<F>(
        &self,
        inbound_seq: u64,
        answer: impl FnOnce(bool) -> F,
    ) -> Result<bool, PodRuntimeError>
    where
        F: Future<Output = ()>,
    {
        self.suspend_inner(Some(inbound_seq), answer).await
    }

    async fn suspend_inner<F>(
        &self,
        woken_since: Option<u64>,
        answer: impl FnOnce(bool) -> F,
    ) -> Result<bool, PodRuntimeError>
    where
        F: Future<Output = ()>,
    {
        let mut state = self.state.lock().await;
        let accepted =
            state.paused.is_none() && woken_since.is_none_or(|seq| self.inbound_wake_seq() == seq);
        let (epoch, _) = self.load_phase();
        // Mark before answering so a wake arriving between the answer and the
        // pause serializes on `state` rather than taking the unlocked fast path.
        let mut phase_guard = if accepted {
            self.store_phase(epoch, PausePhase::IdlePaused);
            Some(PhaseResetGuard::new(
                &self.phase,
                epoch,
                PausePhase::Running,
            ))
        } else {
            None
        };
        answer(accepted).await;
        if !accepted {
            return Ok(false);
        }
        self.wait_for_snapshot_cleanup_locked(&mut state).await;
        let operation = Uuid::new_v4();
        self.vm.freeze_and_pause(operation).await?;
        state.paused = Some(ActivePause {
            operation,
            kind: PauseKind::Idle,
        });
        if let Some(guard) = phase_guard.as_mut() {
            guard.disarm();
        }
        self.note(&mut state, PauseEvent::Paused);
        Ok(true)
    }

    /// Answers a guest's `snapshot\n` request, freezes & pauses the VM, and
    /// captures a sealed live Cloud Hypervisor `vm.snapshot` into
    /// `checkpoints/snapshot` + `snapshot-checkpoint/{record.json,generation}`
    /// while holding the pause mutex (#7242).
    ///
    /// Emits `vm-snapshot-record` BEFORE `vm-pause-record {"event":"paused"}`
    /// so orchestration sees both durable artifacts and the host log line as
    /// soon as the fresh pause is observed. While capture is in progress,
    /// inbound wakes refuse immediately without queuing behind `state.lock()`,
    /// so an unrelated inbound probe cannot resume the VM right after
    /// `vm-pause-record paused`. If `vm.snapshot` fails or times out, cleans up
    /// partial files and leaves the VM paused so disk-only live snapshot still
    /// succeeds cleanly.
    pub(super) async fn suspend_and_snapshot<F>(
        &self,
        answer: impl FnOnce(bool) -> F,
    ) -> Result<bool, PodRuntimeError>
    where
        F: Future<Output = ()>,
    {
        let mut state = self.state.lock().await;
        let snapshot_ctx = if state.paused.is_none() {
            self.snapshot_capture
                .as_ref()
                .filter(|ctx| hibernate::is_valid_runtime_image_digest(&ctx.runtime_image_digest))
        } else {
            None
        };
        let Some(ctx) = snapshot_ctx else {
            answer(false).await;
            return Ok(false);
        };
        let (prior_epoch, _) = self.load_phase();
        let epoch = prior_epoch.wrapping_add(1) & MAX_SNAPSHOT_EPOCH;
        // Publish `(epoch, SnapshotCapturing)` atomically before answering so
        // inbound wakes arriving before or during capture never queue behind
        // `state.lock()` to resume the VM right after `vm-pause-record paused`.
        self.store_phase(epoch, PausePhase::SnapshotCapturing);
        let mut phase_guard = PhaseResetGuard::new(&self.phase, epoch, PausePhase::Running);
        let freeze_started = std::time::Instant::now();
        answer(true).await;
        let t_cleanup = std::time::Instant::now();
        self.wait_for_snapshot_cleanup_locked(&mut state).await;
        let cleanup_wait_ms = t_cleanup.elapsed().as_millis();
        let operation = Uuid::new_v4();
        let t_freeze_pause = std::time::Instant::now();
        let freeze_pause_timings = self.vm.freeze_and_pause_timed(operation).await?;
        let freeze_pause_ms = t_freeze_pause.elapsed().as_millis();
        state.paused = Some(ActivePause {
            operation,
            kind: PauseKind::Snapshot { epoch },
        });
        phase_guard.set_fallback(PausePhase::SnapshotPaused);
        // Leave `snapshot_artifacts_present = true` even when capture fails or
        // times out so `wake()` retries cleanup after `vm.resume()` in case
        // Cloud Hypervisor was still flushing `checkpoints/out-<op>/vmm`.
        state.snapshot_artifacts_present = true;
        // Metal V2 nodes keep `engine_root` on the same local host XFS VFS that
        // `cw-metal-worker` immediately reflinks via `FICLONE` and unlinks on
        // wake, so per-file `fsync()` on ephemeral staging adds pure NVMe flush
        // latency without affecting crash safety. K8s CSI LINSTOR snapshots
        // (`local_persistent_checkpoint_store = false`) still fsync every file
        // and directory before block-level CSI capture.
        let sync_staging = !ctx.local_persistent_checkpoint_store;
        let mut effective_settings = ctx.settings.clone();
        let live_vcpus = self.live_vcpus.load(Ordering::Acquire);
        if live_vcpus > 0 {
            effective_settings.vcpus = live_vcpus;
        }
        let live_memory_mib = self.live_memory_mib.load(Ordering::Acquire);
        if live_memory_mib > 0 {
            effective_settings.memory_mib = live_memory_mib;
        }
        let timeout = hibernate::hibernate_timeout(effective_settings.memory_mib);
        let t_snapshot_capture = std::time::Instant::now();
        let mut ch_snapshot_ms = 0u64;
        let mut seal_hash_ms = 0u64;
        let mut move_ms = 0u64;
        let mut record_write_ms = 0u128;
        let mut verify_clean_ms = 0u128;
        let mut skip_vmm_rehash = false;
        match tokio::time::timeout(
            timeout,
            self.vm
                .capture_snapshot_while_paused_with_timings(operation, sync_staging),
        )
        .await
        {
            Ok(Ok(capture_outcome)) => {
                ch_snapshot_ms = capture_outcome.ch_snapshot_ms;
                seal_hash_ms = capture_outcome.seal_hash_ms;
                move_ms = capture_outcome.move_ms;
                let restore_boot = capture_outcome.restore;
                let verified_state_bytes =
                    if ctx.local_persistent_checkpoint_store && restore_boot.sealed_verified {
                        restore_boot.state_bytes
                    } else {
                        None
                    };
                skip_vmm_rehash = verified_state_bytes.is_some();
                let record = hibernate::build_record(
                    &effective_settings,
                    &ctx.image_disk_id,
                    &ctx.build_id,
                    self.generation,
                    ctx.vmm_sha256.clone(),
                    ctx.runtime_image_digest.clone(),
                    restore_boot,
                );
                let t_record = std::time::Instant::now();
                let write_res = snapshot_checkpoint::write_snapshot_record_with_sync(
                    &ctx.engine_root,
                    &record,
                    sync_staging,
                );
                record_write_ms = t_record.elapsed().as_millis();
                match write_res {
                    Ok(()) => {
                        let t_verify = std::time::Instant::now();
                        let verified_clean =
                            match snapshot_checkpoint::verify_and_clean_for_direct_keep_with_options(
                                &ctx.engine_root,
                                &record,
                                ctx.settings.workspace_block_device.as_deref(),
                                sync_staging,
                                verified_state_bytes,
                            ) {
                                Ok(()) => true,
                                Err(reason) => {
                                    eprintln!(
                                        "standard runtime: live snapshot direct-keep verification declined ({reason}); falling back to clearing Pod"
                                    );
                                    false
                                }
                            };
                        verify_clean_ms = t_verify.elapsed().as_millis();
                        // Raw Block PVCs keep `/state` on an ephemeral emptyDir, so
                        // live memory checkpoints MUST be uploaded off-disk via a
                        // one-shot presigned R2 RAM blob grant before emitting
                        // `captured`; otherwise fail closed to disk-only (#8177).
                        // Metal V2 `dm-thin` nodes keep `engine_root` on persistent
                        // local NVMe (`local_persistent_checkpoint_store = true`)
                        // and stage `checkpoints/snapshot` directly into the
                        // worker's capture store.
                        let raw_block_upload_err = if ctx.settings.workspace_block_device.is_some()
                            && !ctx.local_persistent_checkpoint_store
                        {
                            let grant_path = std::env::var_os(
                                super::ram_blob::RAM_BLOB_SNAPSHOT_UPLOAD_GRANT_FILE_ENV,
                            )
                            .map(std::path::PathBuf::from)
                            .unwrap_or_else(|| {
                                ctx.run_directory
                                    .join(super::ram_blob::RAM_BLOB_SNAPSHOT_UPLOAD_GRANT_FILE_NAME)
                            });
                            match super::ram_blob::RamBlobUploadGrant::consume_from_file(
                                &grant_path,
                            ) {
                                Ok(grant) => {
                                    match super::ram_blob::upload_snapshot_bundle(
                                        &ctx.engine_root,
                                        &grant,
                                    )
                                    .await
                                    {
                                        Ok(stats) => {
                                            eprintln!(
                                                "standard runtime: uploaded encrypted R2 live snapshot RAM blob ({} plaintext bytes -> {} ciphertext bytes in {} chunks)",
                                                stats.plaintext_bytes,
                                                stats.ciphertext_bytes,
                                                stats.chunk_count
                                            );
                                            None
                                        }
                                        Err(error) => {
                                            eprintln!(
                                                "standard runtime: encrypted R2 live snapshot RAM blob upload failed: {error}"
                                            );
                                            Some("ram-blob-upload-failed")
                                        }
                                    }
                                }
                                Err(_) => {
                                    eprintln!(
                                        "standard runtime: raw-block live snapshot missing upload grant at {}; failing closed to disk-only",
                                        grant_path.display()
                                    );
                                    Some("ram-blob-upload-grant-missing")
                                }
                            }
                        } else {
                            None
                        };
                        if let Some(reason) = raw_block_upload_err {
                            snapshot_checkpoint::clear_snapshot_artifacts(&ctx.engine_root);
                            self.vm.clear_snapshot_files();
                            (ctx.emit_line)(&snapshot_checkpoint::format_capture_failed_line(
                                reason,
                            ));
                        } else {
                            (ctx.emit_line)(&snapshot_checkpoint::format_captured_line(
                                &record,
                                verified_clean,
                            ));
                        }
                    }
                    Err(error) => {
                        eprintln!(
                            "standard runtime: failed to write snapshot checkpoint record: {error}"
                        );
                        snapshot_checkpoint::clear_snapshot_artifacts(&ctx.engine_root);
                        self.vm.clear_snapshot_files();
                        (ctx.emit_line)(&snapshot_checkpoint::format_capture_failed_line(
                            "record-write-failed",
                        ));
                    }
                }
            }
            Ok(Err(error)) => {
                eprintln!("standard runtime: live snapshot checkpoint capture failed: {error}");
                snapshot_checkpoint::clear_snapshot_artifacts(&ctx.engine_root);
                self.vm.clear_snapshot_files();
                (ctx.emit_line)(&snapshot_checkpoint::format_capture_failed_line(
                    "capture-failed",
                ));
            }
            Err(_) => {
                eprintln!("standard runtime: live snapshot checkpoint capture timed out");
                snapshot_checkpoint::clear_snapshot_artifacts(&ctx.engine_root);
                self.vm.clear_snapshot_files();
                (ctx.emit_line)(&snapshot_checkpoint::format_capture_failed_line(
                    "capture-timed-out",
                ));
            }
        }
        let snapshot_capture_ms = t_snapshot_capture.elapsed().as_millis();
        self.note(&mut state, PauseEvent::Paused);
        self.store_phase(epoch, PausePhase::SnapshotPaused);
        phase_guard.disarm();
        let total_freeze_ms = freeze_started.elapsed().as_millis();
        eprintln!(
            "standard runtime: snapshot-freeze-timing local_store={} sync_staging={} skip_vmm_rehash={} cleanup_wait_ms={} guest_freeze_ms={} vm_pause_ms={} freeze_pause_ms={} ch_snapshot_ms={} seal_hash_ms={} move_ms={} snapshot_capture_ms={} record_write_ms={} verify_clean_ms={} total_freeze_ms={}",
            ctx.local_persistent_checkpoint_store,
            sync_staging,
            skip_vmm_rehash,
            cleanup_wait_ms,
            freeze_pause_timings.guest_freeze_ms,
            freeze_pause_timings.vm_pause_ms,
            freeze_pause_ms,
            ch_snapshot_ms,
            seal_hash_ms,
            move_ms,
            snapshot_capture_ms,
            record_write_ms,
            verify_clean_ms,
            total_freeze_ms,
        );
        Ok(true)
    }

    /// Explicit or shutdown wake (Pod SIGTERM stop/hibernate): waits for any
    /// in-flight pause or snapshot capture, resumes vCPUs, delivers renewed
    /// tokens while the workload is still frozen, thaws it, and schedules
    /// background removal of any temporary live-snapshot checkpoint files.
    pub(super) async fn wake(&self) -> Result<bool, PodRuntimeError> {
        self.inbound_wake_seq.fetch_add(1, Ordering::AcqRel);
        let (_, phase) = self.load_phase();
        if phase == PausePhase::Running {
            return Ok(false);
        }
        let state = self.state.lock().await;
        let (current_epoch, _) = self.load_phase();
        let Some(active) = state.paused else {
            self.store_phase(current_epoch, PausePhase::Running);
            return Ok(false);
        };
        let epoch = match active.kind {
            PauseKind::Idle => current_epoch,
            PauseKind::Snapshot { epoch } => epoch,
        };
        self.resume_locked(state, active.operation, epoch).await?;
        Ok(true)
    }

    /// Wakes a paused VM for a newly accepted inbound connection (published
    /// ports `7777`/`2222` or host-terminated tailnet SSH).
    ///
    /// Normal idle pauses wake immediately (even when the connection arrived
    /// while `suspend()` was in flight). Live snapshot freezes refuse any wake
    /// that arrived before `suspend_and_snapshot` finished emitting
    /// `vm-pause-record paused`, leaving the VM paused for orchestration.
    pub(super) async fn wake_inbound(&self) -> Result<WakeOutcome, PodRuntimeError> {
        self.inbound_wake_seq.fetch_add(1, Ordering::AcqRel);
        let (seen_epoch, seen_phase) = self.load_phase();
        match seen_phase {
            PausePhase::Running => {
                return Ok(WakeOutcome::AlreadyRunning {
                    snapshot_epoch: seen_epoch,
                });
            }
            PausePhase::SnapshotCapturing => {
                return Ok(WakeOutcome::DeferredForSnapshotFreeze);
            }
            PausePhase::IdlePaused | PausePhase::SnapshotPaused => {}
        }
        let state = self.state.lock().await;
        let (current_epoch, _) = self.load_phase();
        let Some(active) = state.paused else {
            self.store_phase(current_epoch, PausePhase::Running);
            return Ok(WakeOutcome::AlreadyRunning {
                snapshot_epoch: current_epoch,
            });
        };
        match active.kind {
            PauseKind::Idle => {
                self.resume_locked(state, active.operation, current_epoch)
                    .await?;
                Ok(WakeOutcome::Woke {
                    snapshot_epoch: current_epoch,
                })
            }
            PauseKind::Snapshot { epoch } => {
                if seen_phase != PausePhase::SnapshotPaused || epoch != seen_epoch {
                    return Ok(WakeOutcome::DeferredForSnapshotFreeze);
                }
                self.resume_locked(state, active.operation, epoch).await?;
                Ok(WakeOutcome::Woke {
                    snapshot_epoch: epoch,
                })
            }
        }
    }

    /// Wakes a paused VM before forwarding inbound bytes on a connection that
    /// was already open at `opened_epoch`.
    ///
    /// Normal idle pauses wake identically to a fresh connection (#6920), while
    /// any live snapshot freeze started after `opened_epoch` is left intact so
    /// delayed frames (e.g. HTTP/2 GOAWAY, TLS `close_notify`, or pooled
    /// keepalives) on pre-snapshot streams never prematurely resume the VM.
    pub(super) async fn wake_existing_stream(
        &self,
        opened_epoch: u64,
    ) -> Result<WakeOutcome, PodRuntimeError> {
        self.inbound_wake_seq.fetch_add(1, Ordering::AcqRel);
        let (seen_epoch, seen_phase) = self.load_phase();
        match seen_phase {
            PausePhase::Running => {
                return Ok(WakeOutcome::AlreadyRunning {
                    snapshot_epoch: seen_epoch,
                });
            }
            PausePhase::SnapshotCapturing => {
                return Ok(WakeOutcome::DeferredForSnapshotFreeze);
            }
            PausePhase::SnapshotPaused if seen_epoch != opened_epoch => {
                return Ok(WakeOutcome::DeferredForSnapshotFreeze);
            }
            PausePhase::IdlePaused | PausePhase::SnapshotPaused => {}
        }
        let state = self.state.lock().await;
        let (current_epoch, _) = self.load_phase();
        let Some(active) = state.paused else {
            self.store_phase(current_epoch, PausePhase::Running);
            return Ok(WakeOutcome::AlreadyRunning {
                snapshot_epoch: current_epoch,
            });
        };
        match active.kind {
            PauseKind::Idle => {
                self.resume_locked(state, active.operation, current_epoch)
                    .await?;
                Ok(WakeOutcome::Woke {
                    snapshot_epoch: current_epoch,
                })
            }
            PauseKind::Snapshot { epoch } => {
                if epoch != opened_epoch {
                    return Ok(WakeOutcome::DeferredForSnapshotFreeze);
                }
                self.resume_locked(state, active.operation, epoch).await?;
                Ok(WakeOutcome::Woke {
                    snapshot_epoch: epoch,
                })
            }
        }
    }

    async fn resume_locked(
        &self,
        mut state: tokio::sync::MutexGuard<'_, State>,
        operation: Uuid,
        epoch: u64,
    ) -> Result<(), PodRuntimeError> {
        let clear_snapshot = state.snapshot_artifacts_present;
        self.vm.resume().await?;
        state.paused = None;
        self.note(&mut state, PauseEvent::Resumed);
        // The workload thaws whatever the delivery did; a failed delivery is
        // this wake's error, as a failed refresh is the running loop's.
        let delivered = self.deliver_if_renewed(&mut state).await;
        let thawed = self.vm.thaw(operation).await;
        self.store_phase(epoch, PausePhase::Running);
        if clear_snapshot {
            self.spawn_snapshot_cleanup(&mut state);
        }
        drop(state);
        thawed?;
        delivered
    }

    /// Waits for any in-flight background snapshot cleanup spawned by
    /// Wait for any background snapshot/restore checkpoint cleanup to finish
    /// before a caller touches `checkpoints/` (e.g. hibernate, snapshot
    /// capture, or stop).
    pub(super) async fn wait_for_snapshot_cleanup(&self) {
        let mut state = self.state.lock().await;
        self.wait_for_snapshot_cleanup_locked(&mut state).await;
    }

    /// Schedules background removal of restored `checkpoints/in` entries right
    /// after `mark_ready` so multi-GiB memory-file unlink stays off restore
    /// TTI while still completing before any subsequent hibernate, snapshot
    /// capture, or stop (#7140).
    pub(super) async fn spawn_restore_checkpoint_cleanup(&self, engine_root: PathBuf) {
        let mut state = self.state.lock().await;
        let previous = state.pending_snapshot_cleanup.take();
        state.pending_snapshot_cleanup = Some(tokio::spawn(async move {
            let mut completed_ok = true;
            if let Some(prev) = previous {
                match prev.await {
                    Ok(ok) => completed_ok &= ok,
                    Err(error) => {
                        eprintln!(
                            "standard runtime: previous checkpoint cleanup task failed: {error}"
                        );
                        completed_ok = false;
                    }
                }
            }
            match tokio::task::spawn_blocking(move || {
                hibernate::clear_vm_checkpoint_entries(&engine_root);
            })
            .await
            {
                Ok(()) => completed_ok,
                Err(error) => {
                    eprintln!(
                        "standard runtime: background restore checkpoint cleanup failed: {error}"
                    );
                    false
                }
            }
        }));
    }

    fn spawn_snapshot_cleanup(&self, state: &mut State) {
        let previous = state.pending_snapshot_cleanup.take();
        let engine_root = self
            .snapshot_capture
            .as_ref()
            .map(|ctx| ctx.engine_root.clone());
        let vm = Arc::clone(&self.vm);
        state.pending_snapshot_cleanup = Some(tokio::spawn(async move {
            let mut completed_ok = true;
            if let Some(prev) = previous {
                match prev.await {
                    Ok(ok) => completed_ok &= ok,
                    Err(error) => {
                        eprintln!(
                            "standard runtime: previous snapshot cleanup task failed: {error}"
                        );
                        completed_ok = false;
                    }
                }
            }
            match tokio::task::spawn_blocking(move || {
                if let Some(root) = engine_root {
                    snapshot_checkpoint::clear_snapshot_artifacts(&root);
                }
                vm.clear_snapshot_files();
            })
            .await
            {
                Ok(()) => completed_ok,
                Err(error) => {
                    eprintln!("standard runtime: background snapshot cleanup task failed: {error}");
                    false
                }
            }
        }));
    }

    async fn wait_for_snapshot_cleanup_locked(&self, state: &mut State) {
        let Some(handle) = state.pending_snapshot_cleanup.take() else {
            return;
        };
        match handle.await {
            Ok(true) => {
                if state.paused.is_none() {
                    state.snapshot_artifacts_present = false;
                }
            }
            Ok(false) => {
                // Cleanup panicked; keep `snapshot_artifacts_present` set so
                // the next wake retries cleanup.
                state.snapshot_artifacts_present = true;
            }
            Err(error) => {
                eprintln!("standard runtime: snapshot cleanup join failed: {error}");
                state.snapshot_artifacts_present = true;
            }
        }
    }

    /// Delivers the tokens when the kubelet has renewed one, as the running
    /// loop does every tick; while paused they are held for the wake.
    pub(super) async fn refresh(&self) -> Result<(), PodRuntimeError> {
        let mut state = self.state.lock().await;
        if state.paused.is_some() {
            return Ok(());
        }
        self.deliver_if_renewed(&mut state).await
    }

    async fn deliver_if_renewed(&self, state: &mut State) -> Result<(), PodRuntimeError> {
        let current = (self.read_tokens)()?;
        if current != state.delivered {
            self.vm.deliver_tokens(&current).await?;
            state.delivered = current;
        }
        Ok(())
    }

    /// Writes the state record when it wasn't written in the last
    /// [`STATE_RECORD_INTERVAL`], paused or not. The boot's loop calls it
    /// every tick.
    pub(super) async fn write_state_when_due(&self) {
        let mut state = self.state.lock().await;
        if state
            .state_written
            .is_none_or(|written| written.elapsed() >= STATE_RECORD_INTERVAL)
        {
            self.write_state(&mut state);
        }
    }

    fn note(&self, state: &mut State, event: PauseEvent) {
        state.sequence += 1;
        state.since_unix_ms = now_unix_ms();
        (self.record)(&Record::Pause(PauseRecord {
            event,
            generation: self.generation,
            sequence: state.sequence,
            at_unix_ms: state.since_unix_ms,
        }));
        self.write_state(state);
    }

    fn write_state(&self, state: &mut State) {
        state.state_written = Some(tokio::time::Instant::now());
        (self.record)(&Record::State(StateRecord {
            generation: self.generation,
            sequence: state.sequence,
            paused: state.paused.is_some(),
            since_unix_ms: state.since_unix_ms,
        }));
    }
}

fn now_unix_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_millis())
}

/// A stop of a paused VM wakes it first, so the guest shuts down cleanly
/// rather than being killed paused at the stop's timeout. `stop` runs either
/// way.
pub(super) async fn stop_awake<V: PausableVm, T>(
    suspender: &Suspender<V>,
    stop: impl Future<Output = T>,
) -> T {
    if let Err(error) = suspender.wake().await {
        eprintln!("standard runtime: the stop could not wake the paused VM: {error}");
    }
    let result = stop.await;
    suspender.wait_for_snapshot_cleanup().await;
    result
}

/// Listens for the guest's suspend, live snapshot pause (`snapshot\n`),
/// hibernate, restore re-bind completion, and bind-completion (`bound\n`)
/// requests on vsock 7784 until the Pod ends (#5529, #6647, #6836, #7242).
///
/// Every connection must start with `expected_preface` (#8584) so direct
/// unprivileged guest `AF_VSOCK` connections bypassing guest PID 1's `0600`
/// Unix socket relay are rejected fail-closed.
/// Binds the private host-side Unix socket for vsock port 7784 so guest
/// `rebind-ok\n` connections queue in the kernel immediately on restore thaw
/// without racing `listen_with_listener`.
pub(super) fn bind_listener(vsock_socket: &Path) -> std::io::Result<(UnixListener, PathBuf)> {
    let path = super::guest_log::host_socket(vsock_socket, HOSTED_SUSPEND_VSOCK_PORT);
    // A socket left by this Pod's last boot would refuse the bind.
    match std::fs::remove_file(&path) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => return Err(error),
        _ => {}
    }
    let listener = UnixListener::bind(&path)?;
    crate::linux::path::set_socket_private(&path).map_err(std::io::Error::other)?;
    Ok((listener, path))
}

/// Starts serving sleep/hibernate/rebind control on a pre-bound `listener`.
pub(super) fn listen_with_listener<V: PausableVm>(
    listener: UnixListener,
    suspender: Arc<Suspender<V>>,
    hibernate: Arc<HibernateControl>,
    bound_notify: Option<Arc<tokio::sync::Notify>>,
    expected_preface: VsockRelayPreface,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(serve(
        listener,
        suspender,
        hibernate,
        bound_notify,
        expected_preface,
    ))
}

pub(super) fn listen<V: PausableVm>(
    vsock_socket: &Path,
    suspender: Arc<Suspender<V>>,
    hibernate: Arc<HibernateControl>,
    bound_notify: Option<Arc<tokio::sync::Notify>>,
    expected_preface: VsockRelayPreface,
) -> std::io::Result<tokio::task::JoinHandle<()>> {
    let (listener, _path) = bind_listener(vsock_socket)?;
    Ok(listen_with_listener(
        listener,
        suspender,
        hibernate,
        bound_notify,
        expected_preface,
    ))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ControlPace {
    Paced,
    /// First `bound\n` notification on a boot: skip `ANSWER_INTERVAL` once so
    /// an immediate `suspend\n` after sandbox bind is not stalled for 1 s.
    UnpacedBound,
    /// Accepted one-shot `rebind-ok\n` notification.
    UnpacedRebind,
}

/// One request at a time, each at least [`ANSWER_INTERVAL`] after the last
/// paced request ended: a second waits.
async fn serve<V: PausableVm>(
    listener: UnixListener,
    suspender: Arc<Suspender<V>>,
    hibernate: Arc<HibernateControl>,
    bound_notify: Option<Arc<tokio::sync::Notify>>,
    expected_preface: VsockRelayPreface,
) {
    let mut next = tokio::time::Instant::now();
    let mut unpaced_bound_used = false;
    loop {
        let Ok((stream, _)) = listener.accept().await else {
            // An accept error such as EMFILE would otherwise spin.
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        };
        let inbound_seq = suspender.inbound_wake_seq();
        tokio::time::sleep_until(next).await;
        let pace = match answer_control(
            stream,
            &suspender,
            &hibernate,
            bound_notify.as_deref(),
            Some(inbound_seq),
            &expected_preface,
        )
        .await
        {
            Ok(pace) => pace,
            Err(error) => {
                eprintln!("standard runtime: the guest's sleep control request failed: {error}");
                ControlPace::Paced
            }
        };
        match pace {
            ControlPace::UnpacedBound if !unpaced_bound_used => {
                unpaced_bound_used = true;
            }
            ControlPace::UnpacedRebind => {}
            ControlPace::Paced | ControlPace::UnpacedBound => {
                next = tokio::time::Instant::now() + ANSWER_INTERVAL;
            }
        }
    }
}

#[cfg(test)]
async fn answer<V, S>(
    stream: S,
    suspender: &Suspender<V>,
    expected_preface: &VsockRelayPreface,
) -> Result<(), PodRuntimeError>
where
    V: PausableVm,
    S: AsyncRead + AsyncWrite + Unpin,
{
    answer_with_hibernate(
        stream,
        suspender,
        &HibernateControl::normal(),
        None,
        expected_preface,
    )
    .await
}

/// Reads one newline-terminated request line (at most 16 bytes) after verifying
/// the per-boot capability preface (#8584):
/// - `suspend\n`: pauses the VM (refused if hibernate is already armed).
/// - `snapshot\n`: pauses the VM and captures a live Cloud Hypervisor
///   `vm.snapshot` into `checkpoints/snapshot` (refused if hibernate is armed
///   or runtime digest is absent).
/// - `hibernate\n`: arms hibernate-on-SIGTERM (at most once; non-billing).
/// - `rebind-ok\n`: signals post-restore re-bind complete (at most once, only
///   while actively restoring), and notifies `bound_notify` when present.
/// - `bound\n`: notifies `bound_notify` (storing a permit if not yet awaited)
///   so host-terminated tailnet fetches the bound access grant immediately.
///
/// Anything else (including a missing or invalid preface) is closed unanswered.
#[cfg(test)]
pub(super) async fn answer_with_hibernate<V, S>(
    stream: S,
    suspender: &Suspender<V>,
    hibernate: &HibernateControl,
    bound_notify: Option<&tokio::sync::Notify>,
    expected_preface: &VsockRelayPreface,
) -> Result<(), PodRuntimeError>
where
    V: PausableVm,
    S: AsyncRead + AsyncWrite + Unpin,
{
    answer_control(
        stream,
        suspender,
        hibernate,
        bound_notify,
        None,
        expected_preface,
    )
    .await
    .map(drop)
}

async fn answer_control<V, S>(
    mut stream: S,
    suspender: &Suspender<V>,
    hibernate: &HibernateControl,
    bound_notify: Option<&tokio::sync::Notify>,
    woken_since: Option<u64>,
    expected_preface: &VsockRelayPreface,
) -> Result<ControlPace, PodRuntimeError>
where
    V: PausableVm,
    S: AsyncRead + AsyncWrite + Unpin,
{
    if !verify_stream_preface(&mut stream, expected_preface, HOSTED_SUSPEND_EXCHANGE).await {
        return Ok(ControlPace::Paced);
    }
    let Some(line) = read_control_line(&mut stream).await else {
        return Ok(ControlPace::Paced);
    };
    if line.as_slice() == HOSTED_SUSPEND_REQUEST {
        if hibernate.is_armed() {
            write_control_reply(&mut stream, false).await;
            return Ok(ControlPace::Paced);
        }
        let result = match woken_since {
            Some(seq) => {
                suspender
                    .suspend_unless_woken_since(seq, |accepted| async move {
                        write_control_reply(&mut stream, accepted).await;
                    })
                    .await
            }
            None => {
                suspender
                    .suspend(|accepted| async move {
                        write_control_reply(&mut stream, accepted).await;
                    })
                    .await
            }
        };
        return result.map(|_| ControlPace::Paced);
    }
    if line.as_slice() == HOSTED_SNAPSHOT_PAUSE_REQUEST {
        if hibernate.is_armed() {
            write_control_reply(&mut stream, false).await;
            return Ok(ControlPace::Paced);
        }
        return suspender
            .suspend_and_snapshot(|accepted| async move {
                write_control_reply(&mut stream, accepted).await;
            })
            .await
            .map(|_| ControlPace::Paced);
    }
    if line.as_slice() == HOSTED_HIBERNATE_REQUEST {
        let accepted = hibernate.arm();
        write_control_reply(&mut stream, accepted).await;
        return Ok(ControlPace::Paced);
    }
    if line.as_slice() == HOSTED_REBIND_COMPLETE_REQUEST {
        let accepted = hibernate.signal_rebind_ok();
        if accepted && let Some(notify) = bound_notify {
            notify.notify_one();
        }
        write_control_reply(&mut stream, accepted).await;
        return Ok(if accepted {
            ControlPace::UnpacedRebind
        } else {
            ControlPace::Paced
        });
    }
    if line.as_slice() == HOSTED_BOUND_REQUEST {
        if let Some(notify) = bound_notify {
            notify.notify_one();
        }
        let accepted = bound_notify.is_some();
        write_control_reply(&mut stream, accepted).await;
        return Ok(if accepted {
            ControlPace::UnpacedBound
        } else {
            ControlPace::Paced
        });
    }
    Ok(ControlPace::Paced)
}

async fn read_control_line<S: AsyncRead + Unpin>(stream: &mut S) -> Option<Vec<u8>> {
    const MAX_CONTROL_LINE: usize = 16;
    let mut line = Vec::with_capacity(MAX_CONTROL_LINE);
    let read = async {
        let mut byte = [0_u8; 1];
        while line.len() < MAX_CONTROL_LINE {
            match stream.read(&mut byte).await {
                Ok(0) => return None,
                Ok(_) => {
                    line.push(byte[0]);
                    if byte[0] == b'\n' {
                        return Some(line);
                    }
                }
                Err(_) => return None,
            }
        }
        None
    };
    tokio::time::timeout(HOSTED_SUSPEND_EXCHANGE, read)
        .await
        .ok()
        .flatten()
}

async fn write_control_reply<S: AsyncWrite + Unpin>(stream: &mut S, accepted: bool) {
    let reply = if accepted {
        HOSTED_SUSPEND_ACCEPTED
    } else {
        HOSTED_SUSPEND_REFUSED
    };
    let sent = async {
        stream.write_all(reply).await?;
        stream.shutdown().await
    };
    let _ = tokio::time::timeout(HOSTED_SUSPEND_EXCHANGE, sent).await;
}

#[cfg(test)]
mod tests;
