//! Guest PID 1's VM checkpoint hook (#3046 R4), a child of `guest`.
//!
//! PID 1 is never frozen. It answers the runner's `Freeze`, `Thaw` and
//! `Resume` (see `checkpoint_protocol`) on its own thread, one connection at a
//! time, so a freeze, a resume and a thaw never interleave.
//!
//! `Resume` arrives in a VM restored from a VM checkpoint while its workload
//! is still frozen. PID 1 rereads the seed the runner wrote for the restored
//! boot straight from the seed disk (`O_DIRECT`: the page cache holds the
//! captured boot's copy), checks the request against it, mixes the host's
//! entropy into the kernel CRNG and reseeds it, steps the wall clock if it is
//! two seconds or more off, and moves this boot's identity: the progress
//! server's key, the machine-id on a fork, and through `SIGUSR1` the daemon's
//! token and credential bridge identity and the network agent's key. Each of
//! those processes acknowledges by writing the identity it moved to. The
//! workload thaws only on a later authenticated `Thaw`.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read as _, Write as _};
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock, PoisonError};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail, ensure};
use tokio_vsock::{VMADDR_CID_ANY, VsockAddr, VsockListener, VsockStream};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::checkpoint_protocol::{
    CHECKPOINT_CHALLENGE_LEN, CHECKPOINT_REQUEST_LEN, CheckpointAction, CheckpointHello,
    CheckpointKey, CheckpointReply, CheckpointRequest, CheckpointStatus, GUEST_CHECKPOINT_ABI,
    GUEST_CHECKPOINT_VSOCK_PORT, ResumeReport, resume_transition_allowed,
};
use crate::workload_cgroup::{FREEZE_TIMEOUT, THAW_TIMEOUT, WorkloadCgroup};
use crate::{SEED_DISK_SERIAL, SEED_LEN, Seed};

/// Where the daemon and the network agent acknowledge a re-key.
const ACK_DIRECTORY: &str = "/run/codewire/checkpoint";
const DAEMON_ACK: &str = "daemon";
const NETWORK_ACK: &str = "network";
/// How long each re-keyed process may take to acknowledge.
const REKEY_TIMEOUT: Duration = Duration::from_secs(5);
/// How long one connection may take, request to reply.
const CONNECTION_TIMEOUT: Duration = Duration::from_secs(20);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
/// A wall clock this far from the host's is stepped on `Resume`, and on a
/// `Thaw` that carries the host's clock.
const MAX_SKEW: Duration = Duration::from_secs(2);
/// The same for a guest that follows the RTC: its clocks stopped for the
/// whole pause, so any pause leaves it behind (#4654).
const MAX_SKEW_FOLLOWING_RTC: Duration = Duration::from_millis(50);
const HOST_ENTROPY_BITS: i32 = 512;
const VMGENID_DRIVERS: [&str; 2] = [
    "/sys/bus/acpi/drivers/vmgenid",
    "/sys/bus/platform/drivers/vmgenid",
];
/// Persistent VM block filesystems flushed via `syncfs` after `/workload` is
/// frozen so dirty guest page-cache writes reach their backing disks before
/// the VMM pauses or discards guest memory (#6647). Required mounts are always
/// present in a booted guest; optional mounts are synced when present.
const REQUIRED_FREEZE_SYNC_PATHS: [&str; 2] = [super::STATE_MOUNT_PATH, super::ROOT_MOUNT_PATH];
const OPTIONAL_FREEZE_SYNC_PATHS: [&str; 1] = [super::DOCKER_DATA_PATH];
/// Unified 1-disk layout (#7265): `/state` backs `/generation` and optional
/// `/var/lib/docker` on one ext4 superblock, so syncing `/state` flushes all
/// three.
const UNIFIED_FREEZE_SYNC_PATHS: [&str; 1] = [super::STATE_MOUNT_PATH];

fn freeze_sync_paths(unified_disk: bool) -> (&'static [&'static str], &'static [&'static str]) {
    if unified_disk {
        (&UNIFIED_FREEZE_SYNC_PATHS, &[])
    } else {
        (&REQUIRED_FREEZE_SYNC_PATHS, &OPTIONAL_FREEZE_SYNC_PATHS)
    }
}

static UNIFIED_DISK: AtomicBool = AtomicBool::new(false);
/// Maximum wall-clock time spent on best-effort `FITRIM` during `Freeze`.
/// Kept tight so heavy-disk live snapshots never stall for seconds while
/// `/workload` is frozen; the background idle `codewire-trim` worker handles
/// full sparse block reclamation off the snapshot critical path.
const PRE_FREEZE_TRIM_BUDGET: Duration = Duration::from_millis(100);
/// Total `Freeze` hook elapsed budget within which pre-freeze `FITRIM` may
/// run, preserving headroom under the host's 10 s `HOOK_TIMEOUT`.
const FREEZE_HOOK_TRIM_HEADROOM: Duration = Duration::from_secs(7);

/// This boot's identity: what the progress server and the hook authenticate
/// with. `Resume` replaces it.
pub(super) struct BootIdentity {
    pub(super) vm_id: Uuid,
    pub(super) generation: u64,
    pub(super) token: Zeroizing<String>,
}

static IDENTITY: OnceLock<Mutex<BootIdentity>> = OnceLock::new();
/// The daemon's and the network agent's PIDs, once both run.
static REKEY_TARGETS: OnceLock<(u32, u32)> = OnceLock::new();
/// The network agent's PID, recorded as soon as it is ready so pre-handover
/// standby golden snapshots (#8109) can re-key the network agent before the
/// workspace daemon or systemd has ever started.
static NETWORK_REKEY_TARGET: OnceLock<u32> = OnceLock::new();

/// Installs this boot's identity. The progress server and the hook read it.
pub(super) fn install_identity(seed: &Seed) -> Result<()> {
    IDENTITY
        .set(Mutex::new(BootIdentity {
            vm_id: seed.vm_id(),
            generation: seed.generation(),
            token: Zeroizing::new(seed.auth_token().to_owned()),
        }))
        .map_err(|_| anyhow::anyhow!("the boot identity is already installed"))
}

/// Runs `read` on the current boot identity.
pub(super) fn with_identity<T>(read: impl FnOnce(&BootIdentity) -> T) -> Result<T> {
    let identity = IDENTITY
        .get()
        .context("the boot identity is not installed")?
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    Ok(read(&identity))
}

/// Records the network agent PID once it is ready, before hosted handover.
pub(super) fn set_network_rekey_target(network: u32) -> Result<()> {
    NETWORK_REKEY_TARGET
        .set(network)
        .map_err(|_| anyhow::anyhow!("network checkpoint re-key target is already set"))
}

/// Records the processes `Resume` re-keys.
pub(super) fn set_rekey_targets(daemon: u32, network: u32) -> Result<()> {
    REKEY_TARGETS
        .set((daemon, network))
        .map_err(|_| anyhow::anyhow!("checkpoint re-key targets are already set"))
}

/// Starts the hook server on its own thread and waits until it listens.
pub(super) fn start(unified_disk: bool) -> Result<()> {
    UNIFIED_DISK.store(unified_disk, Ordering::Release);
    // PID 1 starts the hook before it lays out the rest of /run/codewire.
    super::create_dir(Path::new("/run/codewire"), 0o700)?;
    super::create_dir(Path::new(ACK_DIRECTORY), 0o700)?;
    let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel(1);
    thread::Builder::new()
        .name("codewire-checkpoint".to_owned())
        .spawn(move || {
            let runtime = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(runtime) => runtime,
                Err(error) => {
                    let _ = ready_tx.send(Err(error));
                    return;
                }
            };
            runtime.block_on(async move {
                let listener = match VsockListener::bind(VsockAddr::new(
                    VMADDR_CID_ANY,
                    GUEST_CHECKPOINT_VSOCK_PORT,
                )) {
                    Ok(listener) => listener,
                    Err(error) => {
                        let _ = ready_tx.send(Err(error));
                        return;
                    }
                };
                let _ = ready_tx.send(Ok(()));
                loop {
                    let Ok((stream, peer)) = listener.accept().await else {
                        continue;
                    };
                    if !super::is_host_cid(peer.cid()) {
                        continue;
                    }
                    // One exchange at a time: the next connection waits.
                    if let Ok(Err(error)) =
                        tokio::time::timeout(CONNECTION_TIMEOUT, serve(stream)).await
                    {
                        eprintln!("codewire guest: checkpoint hook: {error:#}");
                    }
                }
            });
        })
        .context("spawn the checkpoint hook")?;
    ready_rx
        .recv_timeout(Duration::from_secs(2))
        .context("wait for the checkpoint hook listener")??;
    Ok(())
}

async fn serve(mut stream: VsockStream) -> Result<()> {
    let mut challenge = [0_u8; CHECKPOINT_CHALLENGE_LEN];
    fill_random(&mut challenge)?;
    tokio::io::AsyncWriteExt::write_all(
        &mut stream,
        &CheckpointHello {
            challenge,
            abi: GUEST_CHECKPOINT_ABI,
        }
        .encode(),
    )
    .await
    .context("write the checkpoint hello")?;
    let mut bytes = [0_u8; CHECKPOINT_REQUEST_LEN];
    tokio::time::timeout(
        REQUEST_TIMEOUT,
        tokio::io::AsyncReadExt::read_exact(&mut stream, &mut bytes),
    )
    .await
    .context("the checkpoint request timed out")?
    .context("read the checkpoint request")?;
    let (action, vm_id, generation) =
        CheckpointRequest::peek_identity(&bytes).context("decode the checkpoint request")?;
    let (key, request) = match action {
        CheckpointAction::Freeze | CheckpointAction::Thaw => {
            let key = with_identity(|current| {
                ensure!(
                    current.vm_id == vm_id && current.generation == generation,
                    "the checkpoint request names another boot"
                );
                CheckpointKey::derive(&current.token, vm_id, generation)
                    .context("derive this boot's checkpoint key")
            })??;
            let request = CheckpointRequest::decode(&bytes, &key, &challenge)
                .context("authenticate the checkpoint request")?;
            (key, request)
        }
        CheckpointAction::Resume => {
            let seed = tokio::task::spawn_blocking(read_seed_direct)
                .await
                .context("reread the seed")??;
            ensure!(
                seed.vm_id() == vm_id && seed.generation() == generation,
                "the resume request does not name the identity in the seed"
            );
            let key = CheckpointKey::derive(seed.auth_token(), vm_id, generation)
                .context("derive the restored boot's checkpoint key")?;
            let request = CheckpointRequest::decode(&bytes, &key, &challenge)
                .context("authenticate the resume request")?;
            (key, request)
        }
    };
    let reply = tokio::task::spawn_blocking(move || act(request))
        .await
        .context("run the checkpoint action")?;
    tokio::io::AsyncWriteExt::write_all(&mut stream, &reply.encode(&key, &challenge))
        .await
        .context("write the checkpoint reply")?;
    tokio::io::AsyncWriteExt::flush(&mut stream)
        .await
        .context("flush the checkpoint reply")
}

fn act(request: CheckpointRequest) -> CheckpointReply {
    let started = Instant::now();
    let mut reply = CheckpointReply {
        action: request.action,
        status: CheckpointStatus::Done,
        operation_id: request.operation_id,
        vm_id: request.vm_id,
        generation: request.generation,
        elapsed_us: 0,
        clock_skew_ms: 0,
        clock_not_stepped: false,
        resume: ResumeReport::default(),
    };
    let workload = WorkloadCgroup::at(Path::new(super::CGROUP_HIERARCHY_PATH));
    let result = match request.action {
        CheckpointAction::Freeze => freeze_and_sync_for_layout_with(
            UNIFIED_DISK.load(Ordering::Acquire),
            || workload.freeze(FREEZE_TIMEOUT).map(drop),
            || workload.thaw(THAW_TIMEOUT),
            sync_filesystem_for_freeze,
            || pre_freeze_trim_budget(started.elapsed()),
            |budget| {
                // Best effort: pre-freeze FITRIM must never fail snapshot capture.
                let _ = super::trim::trim_for_freeze(budget);
            },
        ),
        CheckpointAction::Thaw => super::hosted::admit_thaw().and_then(|()| {
            thaw_stepping_clock(
                request.host_time_ns,
                |host_time_ns| step_clock(host_time_ns, max_skew()),
                || workload.thaw(THAW_TIMEOUT),
            )
            .map(|clock| {
                reply.clock_skew_ms = clock.skew_ms;
                reply.clock_not_stepped = clock.not_stepped;
            })
        }),
        CheckpointAction::Resume => match resume(&request) {
            Ok(Some((report, skew_ms))) => {
                reply.resume = report;
                reply.clock_skew_ms = skew_ms;
                Ok(())
            }
            Ok(None) => {
                reply.status = CheckpointStatus::Refused;
                Ok(())
            }
            Err(error) => Err(error),
        },
    };
    if let Err(error) = result {
        eprintln!(
            "codewire guest: checkpoint {:?} failed: {error:#}",
            request.action
        );
        reply.status = CheckpointStatus::Failed;
    }
    reply.elapsed_us = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
    reply
}

/// Computes the bounded wall-clock budget available for best-effort pre-freeze
/// `FITRIM`, capping at [`PRE_FREEZE_TRIM_BUDGET`] and skipping when earlier
/// freeze/sync work already consumed [`FREEZE_HOOK_TRIM_HEADROOM`].
fn pre_freeze_trim_budget(elapsed: Duration) -> Duration {
    FREEZE_HOOK_TRIM_HEADROOM
        .saturating_sub(elapsed)
        .min(PRE_FREEZE_TRIM_BUDGET)
}

/// Freezes the workload cgroup, flushes dirty buffers on the VM's persistent
/// block filesystems so a subsequent hibernate fallback or crash recovery
/// never loses files written right before freeze (#6647), and runs a bounded,
/// best-effort `FITRIM` pass while the workload is frozen so newly freed
/// sparse blocks are reclaimed before the VMM pauses. Thaws the workload if
/// any sync fails so a failed freeze never leaves it stopped.
#[cfg(test)]
fn freeze_and_sync_with(
    freeze: impl FnOnce() -> Result<()>,
    thaw: impl FnOnce() -> Result<()>,
    sync_path: impl FnMut(&Path, bool) -> Result<()>,
    trim_budget: impl FnOnce() -> Duration,
    trim: impl FnOnce(Duration),
) -> Result<()> {
    freeze_and_sync_for_layout_with(false, freeze, thaw, sync_path, trim_budget, trim)
}

fn freeze_and_sync_for_layout_with(
    unified_disk: bool,
    freeze: impl FnOnce() -> Result<()>,
    thaw: impl FnOnce() -> Result<()>,
    mut sync_path: impl FnMut(&Path, bool) -> Result<()>,
    trim_budget: impl FnOnce() -> Duration,
    trim: impl FnOnce(Duration),
) -> Result<()> {
    freeze()?;
    let (required_paths, optional_paths) = freeze_sync_paths(unified_disk);
    let synced = required_paths
        .iter()
        .try_for_each(|path| sync_path(Path::new(path), true))
        .and_then(|()| {
            optional_paths
                .iter()
                .try_for_each(|path| sync_path(Path::new(path), false))
        });
    if let Err(error) = synced {
        if let Err(thaw_error) = thaw() {
            eprintln!("codewire guest: thaw after failed freeze sync failed: {thaw_error:#}");
        }
        return Err(error);
    }
    let budget = trim_budget();
    if !budget.is_zero() {
        trim(budget);
    }
    Ok(())
}

fn sync_filesystem_for_freeze(path: &Path, required: bool) -> Result<()> {
    let filesystem = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
    {
        Ok(file) => file,
        Err(error) if !required && error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(error).with_context(|| format!("open {} for freeze sync", path.display()));
        }
    };
    rustix::fs::syncfs(&filesystem)
        .with_context(|| format!("sync {} after freeze", path.display()))?;
    Ok(())
}

/// Moves this guest to the restored boot's identity, with the workload still
/// frozen. `None` refuses a transition that is neither a fork nor a newer
/// generation; nothing changes then.
fn resume(request: &CheckpointRequest) -> Result<Option<(ResumeReport, i64)>> {
    let current = with_identity(|current| (current.vm_id, current.generation))?;
    if !resume_transition_allowed(current.0, current.1, request.vm_id, request.generation) {
        return Ok(None);
    }
    let pre_handover_standby = REKEY_TARGETS.get().is_none()
        && super::hosted::active()
        && !super::hosted::has_received_first();
    let prebooted_standby = super::hosted::active() && super::hosted::is_prebooted_standby();
    let (daemon, network) = if let Some(&(daemon, network)) = REKEY_TARGETS.get() {
        (Some(daemon), network)
    } else if pre_handover_standby {
        let network = *NETWORK_REKEY_TARGET
            .get()
            .context("the guest network agent is not ready yet")?;
        (None, network)
    } else {
        anyhow::bail!("the guest daemon and network agent are not running yet");
    };
    // The seed was authenticated by the request's MAC; read it again for the
    // token now that the transition is allowed.
    let seed = read_seed_direct()?;
    ensure!(
        seed.vm_id() == request.vm_id && seed.generation() == request.generation,
        "the seed changed during resume"
    );

    reseed(&request.host_entropy)?;
    let skew_ms = step_clock(request.host_time_ns, max_skew())?;

    let fork = request.vm_id != current.0;
    let skip_hosted_restore = pre_handover_standby || prebooted_standby;
    // Lock a post-handover tenant hosted guest into a non-thawable restoring
    // phase BEFORE rotating IDENTITY, so any failure below (egress trust,
    // rekey, or prepare_restore) fails closed and never allows a subsequent
    // Thaw under the new key (#6647). Pre-handover and prebooted zero-secret
    // golden snapshots have zero tenant state and stay in RestorePhase::Idle
    // to receive their first tenant handover/tokens on activate.
    if super::hosted::active() && !skip_hosted_restore {
        super::hosted::begin_restore()
            .context("lock the hosted workspace before rotating boot identity")?;
    }
    {
        let mut identity = IDENTITY
            .get()
            .context("the boot identity is not installed")?
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        identity.vm_id = request.vm_id;
        identity.generation = request.generation;
        identity.token = Zeroizing::new(seed.auth_token().to_owned());
    }
    // This boot's own trust in its front door, before the workload thaws:
    // the checkpoint's files name the captured boot's CA (#3999).
    super::egress_trust::publish(&seed, Path::new(super::ROOT_MERGED_PATH))
        .context("publish the restored boot's egress trust")?;
    drop(seed);
    if fork {
        rewrite_container_identity(request.vm_id, request.generation)?;
    } else if prebooted_standby {
        // Post-systemd golden snapshots share `POD_VM_ID` across restores;
        // mint a fresh per-VM machine-id from the freshly-reseeded CRNG and
        // clear any stale systemd random-seed before `/workload` thaws.
        let fresh_machine_id = Uuid::new_v4();
        rewrite_container_identity_with_machine_id(
            request.vm_id,
            request.generation,
            fresh_machine_id,
        )?;
        clear_stale_systemd_random_seed(Path::new(super::ROOT_MERGED_PATH));
    }
    let mut removed_logins = false;
    if let Some(daemon) = daemon
        && !prebooted_standby
    {
        removed_logins |= rekey(DAEMON_ACK, daemon, request.vm_id, request.generation)?;
    }
    removed_logins |= rekey(NETWORK_ACK, network, request.vm_id, request.generation)?;
    if super::hosted::active() && !skip_hosted_restore {
        super::hosted::prepare_restore(request.generation)
            .context("prepare the hosted workspace for restore")?;
    }
    Ok(Some((
        ResumeReport {
            reseeded: true,
            vmgenid_driver: VMGENID_DRIVERS.iter().any(|path| Path::new(path).exists()),
            removed_logins,
        },
        skew_ms,
    )))
}

/// Execute the `CheckpointAction::Resume` step on behalf of an atomic
/// `HostedMessage::ResumeAndBind` exchange (#8841).
pub(super) fn resume_for_atomic_bind(
    request: &CheckpointRequest,
) -> Result<Option<(ResumeReport, i64)>> {
    resume(request)
}

/// Execute the `CheckpointAction::Thaw` step on behalf of an atomic
/// `HostedMessage::ResumeAndBind` exchange (#8841), enforcing `admit_thaw()`
/// before thawing `/workload`.
pub(super) fn thaw_for_atomic_bind() -> Result<()> {
    super::hosted::admit_thaw()?;
    let workload = WorkloadCgroup::at(Path::new(super::CGROUP_HIERARCHY_PATH));
    workload.thaw(THAW_TIMEOUT)
}

/// Reads the restored boot's seed disk directly (bypassing page cache) so
/// `Resume` and atomic `ResumeAndBind` authenticate against the new boot's
/// identity.
pub(super) fn read_seed_direct_for_hosted() -> Result<Seed> {
    read_seed_direct()
}

/// Mixes the host's entropy into the input pool, credited in full, and
/// reseeds the CRNG from it, so every later draw differs between forks.
fn reseed(entropy: &[u8]) -> Result<()> {
    // struct rand_pool_info { int entropy_count; int buf_size; __u32 buf[]; }
    let mut request = Vec::with_capacity(8 + entropy.len());
    request.extend_from_slice(&HOST_ENTROPY_BITS.to_ne_bytes());
    request.extend_from_slice(&(entropy.len() as i32).to_ne_bytes());
    request.extend_from_slice(entropy);
    let random = File::open("/dev/urandom").context("open the guest RNG")?;
    use std::os::fd::AsRawFd as _;
    // RNDADDENTROPY = _IOW('R', 0x03, int[2]); RNDRESEEDCRNG = _IO('R', 0x07).
    const RNDADDENTROPY: libc::c_ulong = 0x4008_5203;
    const RNDRESEEDCRNG: libc::c_ulong = 0x5207;
    // SAFETY: the buffer is a valid rand_pool_info of exactly buf_size bytes.
    if unsafe { libc::ioctl(random.as_raw_fd(), RNDADDENTROPY as _, request.as_ptr()) } != 0 {
        return Err(io::Error::last_os_error()).context("add host entropy to the guest RNG");
    }
    zeroize::Zeroize::zeroize(&mut request);
    // SAFETY: an argument-free ioctl on the RNG device.
    if unsafe { libc::ioctl(random.as_raw_fd(), RNDRESEEDCRNG as _) } != 0 {
        return Err(io::Error::last_os_error()).context("reseed the guest CRNG");
    }
    Ok(())
}

/// What a thaw did with the wall clock.
#[derive(Debug, PartialEq, Eq)]
struct ThawedClock {
    /// The skew before any step, in milliseconds: zero without the host's
    /// clock or when the step failed.
    skew_ms: i64,
    /// The host's clock came with the request, but the step failed.
    not_stepped: bool,
}

/// Thaws the workload. An ABI 2 thaw carries the host's clock (`host_time_ns`
/// is not zero): the clock the capture pause stopped is stepped first, so the
/// workload never runs on it. The workload thaws even when the step fails,
/// and the reply then says its clock was not stepped (#4654). A failed thaw
/// is the error, since the workload may still be frozen.
fn thaw_stepping_clock(
    host_time_ns: u64,
    step: impl FnOnce(u64) -> Result<i64>,
    thaw: impl FnOnce() -> Result<()>,
) -> Result<ThawedClock> {
    let stepped = if host_time_ns == 0 {
        Ok(0)
    } else {
        step(host_time_ns)
    };
    thaw()?;
    Ok(match stepped {
        Ok(skew_ms) => ThawedClock {
            skew_ms,
            not_stepped: false,
        },
        Err(error) => {
            eprintln!("codewire guest: the thaw's clock step failed: {error:#}");
            ThawedClock {
                skew_ms: 0,
                not_stepped: true,
            }
        }
    })
}

fn max_skew() -> Duration {
    max_skew_for(crate::rtc_clock::followed())
}

/// The skew at which the wall clock is stepped: 50 ms on a guest that
/// follows the RTC, 2 s otherwise.
fn max_skew_for(follows_rtc: bool) -> Duration {
    if follows_rtc {
        MAX_SKEW_FOLLOWING_RTC
    } else {
        MAX_SKEW
    }
}

/// Whether a skew of `skew_ns` is stepped at `max_skew`.
fn steps(skew_ns: i128, max_skew: Duration) -> bool {
    skew_ns.unsigned_abs() >= max_skew.as_nanos()
}

/// Steps the wall clock to the host's when they differ by `max_skew` or
/// more; returns the skew in milliseconds before any step.
fn step_clock(host_time_ns: u64, max_skew: Duration) -> Result<i64> {
    let guest_ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("read the guest wall clock")?
        .as_nanos();
    let skew_ns = i128::try_from(guest_ns).unwrap_or(i128::MAX) - i128::from(host_time_ns);
    let skew_ms = i64::try_from(skew_ns / 1_000_000).unwrap_or(i64::MAX);
    if steps(skew_ns, max_skew) {
        let time = libc::timespec {
            tv_sec: (host_time_ns / 1_000_000_000) as _,
            tv_nsec: (host_time_ns % 1_000_000_000) as _,
        };
        // SAFETY: a valid timespec; guest init runs as root.
        if unsafe { libc::clock_settime(libc::CLOCK_REALTIME, &time) } != 0 {
            return Err(io::Error::last_os_error()).context("step the guest wall clock");
        }
    }
    Ok(skew_ms)
}

/// Rewrites the machine-id and the container's identity record in place:
/// the workspace sees each through a read-only bind of that same inode.
fn rewrite_container_identity(vm_id: Uuid, generation: u64) -> Result<()> {
    rewrite_container_identity_with_machine_id(vm_id, generation, vm_id)
}

fn rewrite_container_identity_with_machine_id(
    vm_id: Uuid,
    generation: u64,
    machine_id_uuid: Uuid,
) -> Result<()> {
    let identity = super::GuestIdentity { vm_id, generation };
    identity.validate()?;
    let machine_identity = super::GuestIdentity {
        vm_id: machine_id_uuid,
        generation,
    };
    machine_identity.validate()?;
    overwrite_in_place(
        Path::new(super::CONTAINER_MACHINE_ID_PATH),
        machine_identity.machine_id().as_bytes(),
    )
    .context("rewrite the machine-id")?;
    overwrite_in_place(
        Path::new(super::CONTAINER_IDENTITY_PATH),
        &serde_json::to_vec(&identity).context("encode the guest identity record")?,
    )
    .context("rewrite the guest identity record")
}

/// Best-effort removal of any persisted systemd random-seed inside a restored
/// post-systemd golden snapshot rootfs so no seed file is reused across VMs.
fn clear_stale_systemd_random_seed(rootfs: &Path) {
    let path = rootfs.join("var/lib/systemd/random-seed");
    if let Ok(meta) = fs::symlink_metadata(&path)
        && meta.file_type().is_file()
    {
        // Best-effort cleanup of optional systemd random-seed file; CRNG is
        // already reseeded unconditionally via RNDADDENTROPY + RNDRESEEDCRNG.
        let _ = fs::remove_file(&path);
    }
}

fn overwrite_in_place(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .truncate(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

/// Signals one re-keyed process and waits for its acknowledgement of
/// `(vm_id, generation)`. Returns whether it removed delivered sign-ins.
fn rekey(name: &str, pid: u32, vm_id: Uuid, generation: u64) -> Result<bool> {
    let path = Path::new(ACK_DIRECTORY).join(name);
    match fs::remove_file(&path) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error).context("clear a stale re-key acknowledgement"),
    }
    let pid = libc::pid_t::try_from(pid).context("re-key target pid")?;
    // SAFETY: signalling a child PID 1 started and still supervises.
    if unsafe { libc::kill(pid, libc::SIGUSR1) } != 0 {
        return Err(io::Error::last_os_error()).with_context(|| format!("signal the {name}"));
    }
    let deadline = Instant::now() + REKEY_TIMEOUT;
    loop {
        if let Some(acknowledged) = read_acknowledgement(&path)? {
            ensure!(
                acknowledged.0 == vm_id && acknowledged.1 == generation,
                "the {name} acknowledged another identity"
            );
            return Ok(acknowledged.2);
        }
        if Instant::now() >= deadline {
            bail!("the {name} did not acknowledge its re-key");
        }
        thread::sleep(Duration::from_millis(2));
    }
}

fn read_acknowledgement(path: &Path) -> Result<Option<(Uuid, u64, bool)>> {
    let text = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).context("read a re-key acknowledgement"),
    };
    parse_acknowledgement(&text).map(Some)
}

fn parse_acknowledgement(text: &str) -> Result<(Uuid, u64, bool)> {
    let mut fields = text.trim_end_matches('\n').split(' ');
    let (Some(vm_id), Some(generation), Some(removed), None) =
        (fields.next(), fields.next(), fields.next(), fields.next())
    else {
        bail!("a re-key acknowledgement is malformed");
    };
    Ok((
        Uuid::parse_str(vm_id).context("re-key acknowledgement environment")?,
        generation
            .parse()
            .context("re-key acknowledgement generation")?,
        match removed {
            "0" => false,
            "1" => true,
            _ => bail!("a re-key acknowledgement is malformed"),
        },
    ))
}

/// The daemon or the network agent records that it moved to `seed`'s
/// identity.
pub(super) fn acknowledge_rekey(name: &str, seed: &Seed, removed_logins: bool) -> Result<()> {
    let text = format!(
        "{} {} {}\n",
        seed.vm_id().hyphenated(),
        seed.generation(),
        u8::from(removed_logins)
    );
    super::write_durable(&Path::new(ACK_DIRECTORY).join(name), text.as_bytes(), 0o600)
}

pub(super) const DAEMON_REKEY: &str = DAEMON_ACK;
pub(super) const NETWORK_REKEY: &str = NETWORK_ACK;

/// Reads the seed disk past the page cache. A restored VM's cache still holds
/// the captured boot's seed; the runner has since written a new one.
pub(super) fn read_seed_direct() -> Result<Seed> {
    let device = super::wait_for_disk_by_serial(
        Path::new(super::SYS_BLOCK_PATH),
        Path::new(super::DEV_PATH),
        SEED_DISK_SERIAL,
        super::DISK_DISCOVERY_TIMEOUT,
    )?;
    super::validate_block_device(&device)?;
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECT | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&device)
        .with_context(|| format!("open the seed disk {} directly", device.display()))?;
    let mut buffer = AlignedSeed::new();
    file.read_exact(buffer.as_mut())
        .context("read the seed disk directly")?;
    Seed::decode(buffer.as_mut()).context("decode the reread seed")
}

/// One seed-sized buffer aligned for `O_DIRECT`, zeroed when dropped.
struct AlignedSeed(Box<Aligned>);

#[repr(C, align(4096))]
struct Aligned([u8; SEED_LEN]);

impl AlignedSeed {
    fn new() -> Self {
        Self(Box::new(Aligned([0; SEED_LEN])))
    }

    fn as_mut(&mut self) -> &mut [u8] {
        &mut self.0.0
    }
}

impl Drop for AlignedSeed {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.0.0);
    }
}

pub(super) fn fill_random(buffer: &mut [u8]) -> Result<()> {
    let mut filled = 0;
    while filled < buffer.len() {
        // SAFETY: writes at most the remaining bytes of `buffer`.
        let read = unsafe {
            libc::getrandom(
                buffer[filled..].as_mut_ptr().cast(),
                buffer.len() - filled,
                0,
            )
        };
        if read < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error).context("draw a checkpoint challenge");
        }
        filled += read as usize;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn acknowledgements_parse_exactly() {
        let vm_id = Uuid::new_v4();
        assert_eq!(
            parse_acknowledgement(&format!("{vm_id} 3 1\n")).unwrap(),
            (vm_id, 3, true)
        );
        assert_eq!(
            parse_acknowledgement(&format!("{vm_id} 3 0")).unwrap(),
            (vm_id, 3, false)
        );
        for malformed in [
            String::new(),
            format!("{vm_id} 3"),
            format!("{vm_id} 3 2"),
            format!("{vm_id} x 1"),
            format!("{vm_id} 3 1 extra"),
            "not-a-uuid 3 1".to_owned(),
        ] {
            assert!(parse_acknowledgement(&malformed).is_err(), "{malformed:?}");
        }
    }

    #[test]
    fn the_seed_buffer_is_aligned_for_direct_reads() {
        let mut buffer = AlignedSeed::new();
        let slice = buffer.as_mut();
        assert_eq!(slice.len(), SEED_LEN);
        assert_eq!(slice.as_ptr() as usize % 4096, 0);
    }

    #[test]
    fn a_thaw_steps_the_clock_first_and_thaws_even_when_the_step_fails() {
        let order = std::cell::RefCell::new(Vec::new());
        let step = |result: Result<i64>| {
            let order = &order;
            move |host_time_ns: u64| {
                order.borrow_mut().push(format!("step {host_time_ns}"));
                result
            }
        };
        let thaw = |result: Result<()>| {
            let order = &order;
            move || {
                order.borrow_mut().push("thaw".to_owned());
                result
            }
        };

        let clock = |skew_ms, not_stepped| ThawedClock {
            skew_ms,
            not_stepped,
        };
        // An ABI 2 thaw: step, then thaw, and report the skew.
        assert_eq!(
            thaw_stepping_clock(7, step(Ok(-1290)), thaw(Ok(()))).unwrap(),
            clock(-1290, false)
        );
        assert_eq!(order.take(), ["step 7", "thaw"]);
        // Without the host's clock only the thaw runs.
        assert_eq!(
            thaw_stepping_clock(0, step(Ok(5)), thaw(Ok(()))).unwrap(),
            clock(0, false)
        );
        assert_eq!(order.take(), ["thaw"]);
        // A failed step still thaws, and says the clock was not stepped.
        assert_eq!(
            thaw_stepping_clock(7, step(Err(anyhow::anyhow!("step"))), thaw(Ok(()))).unwrap(),
            clock(0, true)
        );
        assert_eq!(order.take(), ["step 7", "thaw"]);
        // A failed thaw is the error, even after a good step.
        let error =
            thaw_stepping_clock(7, step(Ok(3)), thaw(Err(anyhow::anyhow!("thaw")))).unwrap_err();
        assert_eq!(error.to_string(), "thaw");
    }

    /// #4654: a guest that follows the RTC steps from 50 ms either way; any
    /// other steps from 2 s.
    #[test]
    fn a_guest_that_follows_the_rtc_steps_from_50_ms() {
        let ms = |ms: i128| ms * 1_000_000;
        let rtc = max_skew_for(true);
        assert!(steps(ms(50), rtc) && steps(ms(-50), rtc) && steps(ms(1290), rtc));
        assert!(!steps(ms(49), rtc) && !steps(ms(-49), rtc));
        let other = max_skew_for(false);
        assert!(!steps(ms(1290), other) && !steps(ms(-1999), other));
        assert!(steps(ms(2000), other) && steps(ms(-2000), other));
    }

    #[test]
    fn small_skews_are_left_alone() {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos() as u64;
        // Within the bound nothing is stepped, so this needs no privilege.
        let skew = step_clock(now, MAX_SKEW).unwrap();
        assert!(skew.abs() < 1_000, "{skew}");
    }

    #[test]
    fn freeze_syncs_and_trims_persistent_filesystems_and_thaws_on_sync_error() {
        let events = std::cell::RefCell::new(Vec::new());
        freeze_and_sync_with(
            || {
                events.borrow_mut().push("freeze".to_owned());
                Ok(())
            },
            || {
                events.borrow_mut().push("thaw".to_owned());
                Ok(())
            },
            |path, required| {
                events
                    .borrow_mut()
                    .push(format!("sync:{}:{required}", path.display()));
                Ok(())
            },
            || Duration::from_secs(2),
            |budget| {
                events
                    .borrow_mut()
                    .push(format!("trim:{}ms", budget.as_millis()));
            },
        )
        .unwrap();
        assert_eq!(
            events.take(),
            [
                "freeze",
                "sync:/state:true",
                "sync:/generation:true",
                "sync:/var/lib/docker:false",
                "trim:2000ms",
            ]
        );

        // Zero remaining budget skips trim without failing or thawing.
        freeze_and_sync_with(
            || {
                events.borrow_mut().push("freeze".to_owned());
                Ok(())
            },
            || {
                events.borrow_mut().push("thaw".to_owned());
                Ok(())
            },
            |path, _required| {
                events.borrow_mut().push(format!("sync:{}", path.display()));
                Ok(())
            },
            || Duration::ZERO,
            |_| {
                events.borrow_mut().push("trim".to_owned());
            },
        )
        .unwrap();
        assert_eq!(
            events.take(),
            [
                "freeze",
                "sync:/state",
                "sync:/generation",
                "sync:/var/lib/docker",
            ]
        );

        let err = freeze_and_sync_with(
            || {
                events.borrow_mut().push("freeze".to_owned());
                Ok(())
            },
            || {
                events.borrow_mut().push("thaw".to_owned());
                Ok(())
            },
            |path, _required| {
                events.borrow_mut().push(format!("sync:{}", path.display()));
                if path == Path::new(crate::guest::ROOT_MOUNT_PATH) {
                    bail!("injected syncfs failure");
                }
                Ok(())
            },
            || Duration::from_secs(3),
            |_| {
                events.borrow_mut().push("trim".to_owned());
            },
        )
        .unwrap_err();
        assert!(err.to_string().contains("injected syncfs failure"));
        assert_eq!(
            events.take(),
            ["freeze", "sync:/state", "sync:/generation", "thaw"]
        );

        // Unified 1-disk layout syncs only `/state` (covering `/generation` and
        // optional `/var/lib/docker` on the same ext4 superblock) before FITRIM.
        freeze_and_sync_for_layout_with(
            true,
            || {
                events.borrow_mut().push("freeze".to_owned());
                Ok(())
            },
            || {
                events.borrow_mut().push("thaw".to_owned());
                Ok(())
            },
            |path, required| {
                events
                    .borrow_mut()
                    .push(format!("sync:{}:{required}", path.display()));
                Ok(())
            },
            || Duration::from_secs(2),
            |budget| {
                events
                    .borrow_mut()
                    .push(format!("trim:{}ms", budget.as_millis()));
            },
        )
        .unwrap();
        assert_eq!(events.take(), ["freeze", "sync:/state:true", "trim:2000ms"]);

        let unified_err = freeze_and_sync_for_layout_with(
            true,
            || {
                events.borrow_mut().push("freeze".to_owned());
                Ok(())
            },
            || {
                events.borrow_mut().push("thaw".to_owned());
                Ok(())
            },
            |path, _required| {
                events.borrow_mut().push(format!("sync:{}", path.display()));
                bail!("injected unified syncfs failure")
            },
            || Duration::from_secs(2),
            |_| {
                events.borrow_mut().push("trim".to_owned());
            },
        )
        .unwrap_err();
        assert!(
            unified_err
                .to_string()
                .contains("injected unified syncfs failure")
        );
        assert_eq!(events.take(), ["freeze", "sync:/state", "thaw"]);
    }

    #[test]
    fn pre_freeze_trim_budget_preserves_hook_timeout_headroom() {
        assert_eq!(
            pre_freeze_trim_budget(Duration::from_millis(50)),
            PRE_FREEZE_TRIM_BUDGET
        );
        assert_eq!(
            pre_freeze_trim_budget(Duration::from_secs(4)),
            PRE_FREEZE_TRIM_BUDGET
        );
        assert_eq!(
            pre_freeze_trim_budget(FREEZE_HOOK_TRIM_HEADROOM - Duration::from_millis(40)),
            Duration::from_millis(40)
        );
        assert_eq!(
            pre_freeze_trim_budget(FREEZE_HOOK_TRIM_HEADROOM),
            Duration::ZERO
        );
        assert_eq!(
            pre_freeze_trim_budget(Duration::from_secs(9)),
            Duration::ZERO
        );
    }

    #[test]
    fn sync_filesystem_for_freeze_skips_absent_optional_mount() {
        let missing = Path::new("/nonexistent-codewire-optional-mount-for-test");
        assert!(sync_filesystem_for_freeze(missing, false).is_ok());
        assert!(sync_filesystem_for_freeze(missing, true).is_err());
    }

    #[test]
    fn clear_stale_systemd_random_seed_removes_regular_file_and_ignores_missing_or_symlink() {
        let dir = tempfile::tempdir().unwrap();
        let seed_dir = dir.path().join("var/lib/systemd");
        fs::create_dir_all(&seed_dir).unwrap();
        let seed_file = seed_dir.join("random-seed");
        fs::write(&seed_file, b"stale-seed-bytes").unwrap();

        clear_stale_systemd_random_seed(dir.path());
        assert!(!seed_file.exists());

        clear_stale_systemd_random_seed(dir.path());

        let target = dir.path().join("outside-target");
        fs::write(&target, b"keep-me").unwrap();
        std::os::unix::fs::symlink(&target, &seed_file).unwrap();
        clear_stale_systemd_random_seed(dir.path());
        assert_eq!(fs::read(&target).unwrap(), b"keep-me");
    }
}
