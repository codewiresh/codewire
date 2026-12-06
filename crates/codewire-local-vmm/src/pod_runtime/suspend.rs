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
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use codewire_vmm_guest_probe::hosted_control::{
    HOSTED_BOUND_REQUEST, HOSTED_HIBERNATE_REQUEST, HOSTED_REBIND_COMPLETE_REQUEST,
    HOSTED_SNAPSHOT_PAUSE_REQUEST, HOSTED_SUSPEND_ACCEPTED, HOSTED_SUSPEND_EXCHANGE,
    HOSTED_SUSPEND_REFUSED, HOSTED_SUSPEND_REQUEST, HOSTED_SUSPEND_VSOCK_PORT, HostedMessage,
    HostedTokens,
};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::net::UnixListener;
use uuid::Uuid;

use super::hibernate::{self, HibernateControl};
use super::snapshot_checkpoint;
use super::{PodRuntimeError, PodSettings};
use crate::runner::RestoreBoot;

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
    fn capture_snapshot_while_paused(
        &self,
        _operation: Uuid,
    ) -> impl Future<Output = Result<RestoreBoot, PodRuntimeError>> + Send {
        std::future::ready(Err(PodRuntimeError::GuestFailed(
            "live snapshot checkpoint capture is not enabled".to_owned(),
        )))
    }
    fn clear_snapshot_files(&self) {}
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

    async fn capture_snapshot_while_paused(
        &self,
        operation: Uuid,
    ) -> Result<RestoreBoot, PodRuntimeError> {
        Ok(Self::capture_snapshot_while_paused(self, operation).await?)
    }

    fn clear_snapshot_files(&self) {
        Self::clear_snapshot_files(self);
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
    pub(super) settings: PodSettings,
    pub(super) image_disk_id: String,
    pub(super) build_id: String,
    pub(super) vmm_sha256: String,
    pub(super) runtime_image_digest: String,
    pub(super) emit_line: SnapshotLineSink,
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
    /// True while a pause is in progress or active; lets `wake()` skip the
    /// mutex on hot inbound reads while the VM is running.
    paused: AtomicBool,
    state: tokio::sync::Mutex<State>,
}

struct State {
    /// The operation of the pause in force, while the VM is paused.
    paused: Option<Uuid>,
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
            paused: AtomicBool::new(false),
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

    pub(super) fn with_snapshot_capture(mut self, context: SnapshotCaptureContext) -> Self {
        self.snapshot_capture = Some(context);
        self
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
        let mut state = self.state.lock().await;
        let accepted = state.paused.is_none();
        // Mark before answering so a wake arriving between the answer and the
        // pause serializes on `state` rather than taking the unlocked fast path.
        if accepted {
            self.paused.store(true, Ordering::Release);
        }
        answer(accepted).await;
        if !accepted {
            return Ok(false);
        }
        self.wait_for_snapshot_cleanup_locked(&mut state).await;
        let operation = Uuid::new_v4();
        if let Err(error) = self.vm.freeze_and_pause(operation).await {
            self.paused.store(false, Ordering::Release);
            return Err(error);
        }
        state.paused = Some(operation);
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
    /// soon as the fresh pause is observed. If `vm.snapshot` fails or times
    /// out, cleans up partial files and leaves the VM paused so disk-only live
    /// snapshot still succeeds cleanly.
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
        self.paused.store(true, Ordering::Release);
        answer(true).await;
        self.wait_for_snapshot_cleanup_locked(&mut state).await;
        let operation = Uuid::new_v4();
        if let Err(error) = self.vm.freeze_and_pause(operation).await {
            self.paused.store(false, Ordering::Release);
            return Err(error);
        }
        state.paused = Some(operation);
        // Leave `snapshot_artifacts_present = true` even when capture fails or
        // times out so `wake()` retries cleanup after `vm.resume()` in case
        // Cloud Hypervisor was still flushing `checkpoints/out-<op>/vmm`.
        state.snapshot_artifacts_present = true;
        let timeout = hibernate::hibernate_timeout(ctx.settings.memory_mib);
        match tokio::time::timeout(timeout, self.vm.capture_snapshot_while_paused(operation)).await
        {
            Ok(Ok(restore_boot)) => {
                let record = hibernate::build_record(
                    &ctx.settings,
                    &ctx.image_disk_id,
                    &ctx.build_id,
                    self.generation,
                    ctx.vmm_sha256.clone(),
                    ctx.runtime_image_digest.clone(),
                    restore_boot,
                );
                match snapshot_checkpoint::write_snapshot_record(&ctx.engine_root, &record) {
                    Ok(()) => {
                        (ctx.emit_line)(&snapshot_checkpoint::format_captured_line(&record));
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
        self.note(&mut state, PauseEvent::Paused);
        Ok(true)
    }

    /// Wakes a paused VM: resumes its vCPUs, delivers any token renewed since
    /// the pause while the workload is still frozen, then thaws it. Schedules
    /// background removal of any temporary live-snapshot checkpoint files from
    /// the source PVC after releasing the pause lock so inbound ingress is not
    /// blocked on large-file unlink while thin-LVM blocks are reclaimed. A VM
    /// that isn't paused is left alone. Returns whether it woke.
    pub(super) async fn wake(&self) -> Result<bool, PodRuntimeError> {
        if !self.paused.load(Ordering::Acquire) {
            return Ok(false);
        }
        let mut state = self.state.lock().await;
        let Some(operation) = state.paused else {
            self.paused.store(false, Ordering::Release);
            return Ok(false);
        };
        let clear_snapshot = state.snapshot_artifacts_present;
        self.vm.resume().await?;
        state.paused = None;
        self.note(&mut state, PauseEvent::Resumed);
        // The workload thaws whatever the delivery did; a failed delivery is
        // this wake's error, as a failed refresh is the running loop's.
        let delivered = self.deliver_if_renewed(&mut state).await;
        let thawed = self.vm.thaw(operation).await;
        self.paused.store(false, Ordering::Release);
        if clear_snapshot {
            self.spawn_snapshot_cleanup(&mut state);
        }
        drop(state);
        thawed?;
        delivered.map(|()| true)
    }

    /// Waits for any in-flight background snapshot cleanup spawned by
    /// [`Self::wake`] to finish before a caller touches `checkpoints/` (e.g.
    /// hibernate or stop).
    pub(super) async fn wait_for_snapshot_cleanup(&self) {
        let mut state = self.state.lock().await;
        self.wait_for_snapshot_cleanup_locked(&mut state).await;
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
pub(super) fn listen<V: PausableVm>(
    vsock_socket: &Path,
    suspender: Arc<Suspender<V>>,
    hibernate: Arc<HibernateControl>,
    bound_notify: Option<Arc<tokio::sync::Notify>>,
) -> std::io::Result<tokio::task::JoinHandle<()>> {
    let path = super::guest_log::host_socket(vsock_socket, HOSTED_SUSPEND_VSOCK_PORT);
    // A socket left by this Pod's last boot would refuse the bind.
    match std::fs::remove_file(&path) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => return Err(error),
        _ => {}
    }
    let listener = UnixListener::bind(&path)?;
    Ok(tokio::spawn(serve(
        listener,
        suspender,
        hibernate,
        bound_notify,
    )))
}

/// One request at a time, each at least [`ANSWER_INTERVAL`] after the last
/// one ended: a second waits.
async fn serve<V: PausableVm>(
    listener: UnixListener,
    suspender: Arc<Suspender<V>>,
    hibernate: Arc<HibernateControl>,
    bound_notify: Option<Arc<tokio::sync::Notify>>,
) {
    let mut next = tokio::time::Instant::now();
    loop {
        let Ok((stream, _)) = listener.accept().await else {
            // An accept error such as EMFILE would otherwise spin.
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        };
        tokio::time::sleep_until(next).await;
        if let Err(error) =
            answer_with_hibernate(stream, &suspender, &hibernate, bound_notify.as_deref()).await
        {
            eprintln!("standard runtime: the guest's sleep control request failed: {error}");
        }
        next = tokio::time::Instant::now() + ANSWER_INTERVAL;
    }
}

#[cfg(test)]
async fn answer<V, S>(stream: S, suspender: &Suspender<V>) -> Result<(), PodRuntimeError>
where
    V: PausableVm,
    S: AsyncRead + AsyncWrite + Unpin,
{
    answer_with_hibernate(stream, suspender, &HibernateControl::normal(), None).await
}

/// Reads one newline-terminated request line (at most 16 bytes):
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
/// Anything else is closed unanswered.
pub(super) async fn answer_with_hibernate<V, S>(
    mut stream: S,
    suspender: &Suspender<V>,
    hibernate: &HibernateControl,
    bound_notify: Option<&tokio::sync::Notify>,
) -> Result<(), PodRuntimeError>
where
    V: PausableVm,
    S: AsyncRead + AsyncWrite + Unpin,
{
    let Some(line) = read_control_line(&mut stream).await else {
        return Ok(());
    };
    if line.as_slice() == HOSTED_SUSPEND_REQUEST {
        if hibernate.is_armed() {
            write_control_reply(&mut stream, false).await;
            return Ok(());
        }
        return suspender
            .suspend(|accepted| async move {
                write_control_reply(&mut stream, accepted).await;
            })
            .await
            .map(drop);
    }
    if line.as_slice() == HOSTED_SNAPSHOT_PAUSE_REQUEST {
        if hibernate.is_armed() {
            write_control_reply(&mut stream, false).await;
            return Ok(());
        }
        return suspender
            .suspend_and_snapshot(|accepted| async move {
                write_control_reply(&mut stream, accepted).await;
            })
            .await
            .map(drop);
    }
    if line.as_slice() == HOSTED_HIBERNATE_REQUEST {
        let accepted = hibernate.arm();
        write_control_reply(&mut stream, accepted).await;
        return Ok(());
    }
    if line.as_slice() == HOSTED_REBIND_COMPLETE_REQUEST {
        let accepted = hibernate.signal_rebind_ok();
        if accepted && let Some(notify) = bound_notify {
            notify.notify_one();
        }
        write_control_reply(&mut stream, accepted).await;
        return Ok(());
    }
    if line.as_slice() == HOSTED_BOUND_REQUEST {
        if let Some(notify) = bound_notify {
            notify.notify_one();
        }
        write_control_reply(&mut stream, bound_notify.is_some()).await;
        return Ok(());
    }
    Ok(())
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
