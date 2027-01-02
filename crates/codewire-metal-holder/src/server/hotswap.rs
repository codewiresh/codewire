//! `cw-holder-init` (PID 1) FDSTORE restoration, live state synchronization,
//! and verified `HotUpgrade` execution for [`super::linux::HolderServer`] (#8109).

use std::collections::{HashMap, HashSet};
use std::io;
use std::os::fd::{AsFd as _, OwnedFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::time::Instant;

use ed25519_dalek::VerifyingKey;
use rustix::event::epoll::{self, CreateFlags, EventData, EventFlags};
use rustix::event::{EventfdFlags, eventfd};

use crate::cgroup;
use crate::error::HolderError;
use crate::hotswap::{self, DEFAULT_RELEASE_PUBKEY_PATH, linux as hs_linux};
use crate::init_protocol::{
    ENV_RELEASE_PUBKEY_FILE, ENV_RUNTIME_CACHE_DIR, HolderStateSnapshot, HolderToInit,
    InitToHolder, PersistedVmRecord, STATE_SNAPSHOT_VERSION,
    linux::{self as ip_linux, InheritedInitFds},
};
use crate::procfs;
use crate::protocol::{
    FdDescriptor, HolderResponse, HotUpgradeRequest, HotUpgradeResponse, binary_sha256_from_env,
};
use crate::vmm_upgrade::VmmUpgradeLeaseTracker;

use super::linux::{
    HeldVm, HolderConfig, HolderServer, PidfdRole, TOKEN_CLIENT_BASE, TOKEN_LISTENER,
    TOKEN_PIDFD_BASE, TOKEN_SHUTDOWN, TOKEN_TEARDOWN_DONE, TeardownFinalizeJob, TeardownPool,
    TrackedProcess, error_to_response, open_pidfd, send_pidfd_signal,
};
use super::teardown::FinalizingTeardown;

/// Active PID 1 (`cw-holder-init`) supervision handles owned by PID 2.
pub(super) struct InitBridge {
    pub(super) control_fd: OwnedFd,
    pub(super) _init_pid: u32,
    pub(super) binary_sha256: String,
    pub(super) verifying_key: VerifyingKey,
    pub(super) runtime_cache_dir: Option<PathBuf>,
}

impl HolderServer {
    /// Initialize `HolderServer` from descriptors inherited from `cw-holder-init`
    /// (`listener_fd`, `state_fd`, `control_fd`), restore live VMs and FDSTORE
    /// handles, register `listener_fd` in `epoll`, and send `Ready` to PID 1.
    pub fn bind_inherited(
        config: HolderConfig,
        inherited: InheritedInitFds,
        release_pubkey_file: Option<&Path>,
        runtime_cache_dir: Option<PathBuf>,
    ) -> Result<Self, HolderError> {
        if let Err(err) = cgroup::set_self_oom_score_adj(cgroup::HOLDER_OOM_SCORE_ADJ)
            && err.kind() != io::ErrorKind::PermissionDenied
        {
            eprintln!("cw-metal-holder: best-effort oom_score_adj=-500 failed: {err}");
        }
        let effective_cgroup_root = match config.cgroup_root.as_deref() {
            Some(root) => Some(cgroup::resolve_and_prepare_cgroup_root(
                root,
                config.socket_path.parent(),
            )?),
            None => None,
        };

        let effective_pubkey = release_pubkey_file
            .map(Path::to_path_buf)
            .or_else(|| std::env::var_os(ENV_RELEASE_PUBKEY_FILE).map(PathBuf::from))
            .or_else(|| {
                let default_path = PathBuf::from(DEFAULT_RELEASE_PUBKEY_PATH);
                default_path.exists().then_some(default_path)
            });
        let verifying_key = hotswap::load_verifying_key(effective_pubkey.as_deref())?;
        let resolved_cache_dir = runtime_cache_dir
            .or_else(|| std::env::var_os(ENV_RUNTIME_CACHE_DIR).map(PathBuf::from))
            .or_else(|| config.socket_path.parent().map(|p| p.join("runtime-cache")));

        let listener = UnixListener::from(inherited.listener_fd);
        listener.set_nonblocking(true)?;

        let epoll_fd = epoll::create(CreateFlags::CLOEXEC).map_err(io::Error::from)?;
        let shutdown_fd =
            eventfd(0, EventfdFlags::CLOEXEC | EventfdFlags::NONBLOCK).map_err(io::Error::from)?;
        let teardown_done_fd =
            eventfd(0, EventfdFlags::CLOEXEC | EventfdFlags::NONBLOCK).map_err(io::Error::from)?;
        let teardown_notify_fd = ip_linux::dup_fd_cloexec(teardown_done_fd.as_fd())?;
        let teardown_pool = TeardownPool::new(teardown_notify_fd)?;

        epoll::add(
            epoll_fd.as_fd(),
            shutdown_fd.as_fd(),
            EventData::new_u64(TOKEN_SHUTDOWN),
            EventFlags::IN,
        )
        .map_err(io::Error::from)?;
        epoll::add(
            epoll_fd.as_fd(),
            teardown_done_fd.as_fd(),
            EventData::new_u64(TOKEN_TEARDOWN_DONE),
            EventFlags::IN,
        )
        .map_err(io::Error::from)?;

        let restored_fds = recv_restored_fdstore(&inherited.control_fd)?;
        let snapshot = ip_linux::read_state_snapshot(inherited.state_fd.as_fd())?;
        // Inherited state_fd is a sealed, read-only snapshot; drop it after
        // reading so PID 2 never holds or mutates an active state_fd in place.
        drop(inherited.state_fd);

        let binary_sha256 = (!inherited.binary_sha256.is_empty())
            .then(|| inherited.binary_sha256.clone())
            .or_else(binary_sha256_from_env);
        let init_bridge = InitBridge {
            control_fd: inherited.control_fd,
            _init_pid: inherited.init_pid,
            binary_sha256: inherited.binary_sha256,
            verifying_key,
            runtime_cache_dir: resolved_cache_dir,
        };

        let mut server = Self {
            config,
            binary_sha256,
            effective_cgroup_root,
            listener,
            epoll_fd,
            shutdown_fd,
            teardown_done_fd,
            teardown_pool,
            started_at: Instant::now(),
            next_client_token: TOKEN_CLIENT_BASE,
            next_pidfd_token: TOKEN_PIDFD_BASE,
            next_vm_seq: 1,
            clients: HashMap::new(),
            vms: HashMap::new(),
            pending_teardowns: HashMap::new(),
            finalizing_teardowns: HashMap::new(),
            pidfd_index: HashMap::new(),
            init_bridge: Some(init_bridge),
            draining_for_hotswap: false,
            vmm_upgrades: VmmUpgradeLeaseTracker::default_bounded(),
        };

        if let Some(snap) = snapshot {
            server.restore_snapshot(snap, restored_fds)?;
        }

        // Register listener AFTER state/FDSTORE restoration so the first
        // accepted client sees 100% consistent VM inventory.
        epoll::add(
            server.epoll_fd.as_fd(),
            server.listener.as_fd(),
            EventData::new_u64(TOKEN_LISTENER),
            EventFlags::IN,
        )
        .map_err(io::Error::from)?;

        if let Some(bridge) = server.init_bridge.as_ref() {
            ip_linux::send_to_init(
                bridge.control_fd.as_fd(),
                &HolderToInit::Ready {
                    pid: std::process::id(),
                    binary_sha256: bridge.binary_sha256.clone(),
                },
                &[],
            )?;
        }
        Ok(server)
    }

    fn restore_snapshot(
        &mut self,
        snapshot: HolderStateSnapshot,
        mut restored_fds: HashMap<String, Vec<(FdDescriptor, OwnedFd)>>,
    ) -> Result<(), HolderError> {
        if snapshot.version != STATE_SNAPSHOT_VERSION {
            return Err(HolderError::Protocol(format!(
                "unsupported state snapshot version {} (expected {STATE_SNAPSHOT_VERSION})",
                snapshot.version
            )));
        }
        self.next_vm_seq = self.next_vm_seq.max(snapshot.next_vm_seq);
        let mut pruned_any = false;

        for mut rec in snapshot.vms {
            if rec.tearing_down {
                let _ = restored_fds.remove(&rec.vm_id);
                if self.resume_teardown_from_snapshot(rec) {
                    pruned_any = true;
                }
                continue;
            }
            let Some(sup_tracked) = self.adopt_pidfd(
                &rec.vm_id,
                rec.supervisor_pid,
                rec.supervisor_start_ticks,
                PidfdRole::Supervisor,
            ) else {
                pruned_any = true;
                // Supervisor exited during swap window: clean up companion
                // launcher (verifying pidfd + start_ticks + cgroup before
                // signaling to eliminate PID-reuse TOCTOU), cgroup, vsock_api
                // socket, and FDSTORE entry.
                if let (Some(lpid), Some(lticks)) = (rec.launcher_pid, rec.launcher_start_ticks) {
                    verify_and_kill_orphaned_launcher(lpid, lticks, rec.cgroup_path.as_deref());
                }
                if rec.cgroup_path.is_some() || rec.vsock_api_socket_path.is_some() {
                    let vm_id = rec.vm_id.clone();
                    let cgroup_path = rec.cgroup_path.clone();
                    let vsock_api_socket_path = rec.vsock_api_socket_path.clone();
                    rec.tearing_down = true;
                    self.finalizing_teardowns.insert(
                        vm_id.clone(),
                        FinalizingTeardown {
                            persisted: rec,
                            waiters: Vec::new(),
                        },
                    );
                    self.teardown_pool.submit(TeardownFinalizeJob {
                        vm_id,
                        clients: Vec::new(),
                        exited_cleanly: true,
                        supervisor_to_reap: None,
                        launcher_to_reap: None,
                        adopted_pidfds_to_wait: Vec::new(),
                        cgroup_path,
                        vsock_api_socket_path,
                    });
                } else {
                    self.remove_init_vm_fds(&rec.vm_id);
                }
                continue;
            };

            let launcher = match (rec.launcher_pid, rec.launcher_start_ticks) {
                (Some(lpid), Some(lticks)) => {
                    self.adopt_pidfd(&rec.vm_id, lpid, lticks, PidfdRole::Launcher)
                }
                _ => None,
            };

            let mut stdin_write = None;
            let mut stdout_read = None;
            let mut stderr_read = None;
            let mut vsock_api_listener = None;
            if let Some(entries) = restored_fds.remove(&rec.vm_id) {
                for (kind, fd) in entries {
                    match kind {
                        FdDescriptor::SupervisorStdin => stdin_write = Some(fd),
                        FdDescriptor::SupervisorStdout => stdout_read = Some(fd),
                        FdDescriptor::SupervisorStderr => stderr_read = Some(fd),
                        FdDescriptor::VsockApiListener => vsock_api_listener = Some(fd),
                    }
                }
            }

            let vm_id = rec.vm_id.clone();
            self.vms.insert(
                vm_id,
                HeldVm {
                    vm_id: rec.vm_id,
                    holder_vm_token: rec.holder_vm_token,
                    role: rec.role,
                    uid: rec.uid,
                    gid: rec.gid,
                    supervisor: sup_tracked,
                    launcher,
                    cgroup_path: rec.cgroup_path,
                    direct_udp_port: rec.direct_udp_port,
                    vsock_api_socket_path: rec.vsock_api_socket_path,
                    vsock_api_listener,
                    stdin_write,
                    stdout_read,
                    stderr_read,
                    runtime_artifact_sha256: rec.runtime_artifact_sha256,
                    image_disk_build_id: rec.image_disk_build_id,
                },
            );
        }

        let live_vm_ids: HashSet<String> = self.vms.keys().cloned().collect();
        if self
            .vmm_upgrades
            .restore_leases(snapshot.vmm_upgrades, &live_vm_ids)
        {
            pruned_any = true;
        }
        if !self.vmm_upgrades.expire_overdue().is_empty() {
            pruned_any = true;
        }

        if pruned_any {
            self.sync_init_state();
        }
        Ok(())
    }

    pub(super) fn adopt_pidfd(
        &mut self,
        vm_id: &str,
        pid: u32,
        start_ticks: u64,
        role: PidfdRole,
    ) -> Option<TrackedProcess> {
        if !procfs::is_proc_alive_with_start_ticks(pid, start_ticks) {
            return None;
        }
        let pidfd = open_pidfd(pid).ok()?;
        // Re-check start_ticks after pidfd_open to eliminate PID-reuse race.
        if !procfs::is_proc_alive_with_start_ticks(pid, start_ticks) {
            return None;
        }
        let token = self.next_pidfd_token;
        self.next_pidfd_token = self.next_pidfd_token.saturating_add(1);
        if epoll::add(
            self.epoll_fd.as_fd(),
            pidfd.as_fd(),
            EventData::new_u64(token),
            EventFlags::IN,
        )
        .is_err()
        {
            return None;
        }
        self.pidfd_index.insert(token, (vm_id.to_owned(), role));
        Some(TrackedProcess {
            child: None,
            pid,
            start_ticks,
            pidfd,
            epoll_token: token,
        })
    }

    /// Atomically persist the current VM registry snapshot to PID 1 by sealing
    /// a fresh `memfd` and handing it over `control_fd` (`UpdateStateSnapshot`).
    /// Never truncates or overwrites an active `state_fd` in place.
    pub(super) fn sync_init_state(&self) {
        let Some(bridge) = self.init_bridge.as_ref() else {
            return;
        };
        let snapshot = self.build_state_snapshot();
        let fresh_fd = match ip_linux::create_sealed_state_snapshot_memfd(&snapshot) {
            Ok(fd) => fd,
            Err(err) => {
                eprintln!("cw-metal-holder: failed creating sealed state snapshot memfd: {err}");
                return;
            }
        };
        if let Err(err) = ip_linux::send_to_init(
            bridge.control_fd.as_fd(),
            &HolderToInit::UpdateStateSnapshot,
            &[fresh_fd.as_fd()],
        ) {
            eprintln!("cw-metal-holder: failed sending UpdateStateSnapshot to PID 1: {err}");
        }
    }

    /// Synchronize a VM's retained FDs to PID 1's FDSTORE.
    pub(super) fn sync_init_vm_fds(&self, vm_id: &str) {
        let Some(bridge) = self.init_bridge.as_ref() else {
            return;
        };
        let Some(vm) = self.vms.get(vm_id) else {
            return;
        };
        let mut descs = Vec::new();
        let mut borrowed = Vec::new();
        if let Some(fd) = &vm.stdin_write {
            descs.push(FdDescriptor::SupervisorStdin);
            borrowed.push(fd.as_fd());
        }
        if let Some(fd) = &vm.stdout_read {
            descs.push(FdDescriptor::SupervisorStdout);
            borrowed.push(fd.as_fd());
        }
        if let Some(fd) = &vm.stderr_read {
            descs.push(FdDescriptor::SupervisorStderr);
            borrowed.push(fd.as_fd());
        }
        if let Some(fd) = &vm.vsock_api_listener {
            descs.push(FdDescriptor::VsockApiListener);
            borrowed.push(fd.as_fd());
        }
        if descs.is_empty() {
            return;
        }
        if let Err(err) = ip_linux::send_to_init(
            bridge.control_fd.as_fd(),
            &HolderToInit::StoreVmFds {
                vm_id: vm_id.to_owned(),
                fds: descs,
            },
            &borrowed,
        ) {
            eprintln!("cw-metal-holder: failed syncing FDSTORE for {vm_id}: {err}");
        }
    }

    /// Remove a VM's retained FDs from PID 1's FDSTORE.
    pub(super) fn remove_init_vm_fds(&self, vm_id: &str) {
        let Some(bridge) = self.init_bridge.as_ref() else {
            return;
        };
        if let Err(err) = ip_linux::send_to_init(
            bridge.control_fd.as_fd(),
            &HolderToInit::RemoveVmFds {
                vm_id: vm_id.to_owned(),
            },
            &[],
        ) {
            eprintln!("cw-metal-holder: failed removing FDSTORE for {vm_id}: {err}");
        }
    }

    fn build_state_snapshot(&self) -> HolderStateSnapshot {
        let mut vms: Vec<PersistedVmRecord> = self
            .vms
            .values()
            .map(|vm| vm.to_persisted_record(false))
            .chain(
                self.pending_teardowns
                    .values()
                    .map(|pending| pending.persisted.clone()),
            )
            .chain(
                self.finalizing_teardowns
                    .values()
                    .map(|fin| fin.persisted.clone()),
            )
            .collect();
        vms.sort_by(|a, b| a.vm_id.cmp(&b.vm_id));
        HolderStateSnapshot {
            version: STATE_SNAPSHOT_VERSION,
            next_vm_seq: self.next_vm_seq,
            vms,
            vmm_upgrades: self.vmm_upgrades.snapshot_leases(),
        }
    }

    /// Execute `HolderRequest::HotUpgrade`: seal & verify candidate binary,
    /// flush state_fd, pause accept on `listener_fd`, ask PID 1 to spawn and
    /// await `READY` on new PID 2, then drain cleanly or resume on rollback.
    pub(super) fn handle_hot_upgrade(
        &mut self,
        req: HotUpgradeRequest,
        token: u64,
        stream: UnixStream,
    ) {
        let (verifying_key, cache_root) = match self.init_bridge.as_ref() {
            Some(bridge) => (bridge.verifying_key, bridge.runtime_cache_dir.clone()),
            None => {
                let resp = error_to_response(HolderError::UpgradeUnavailable(
                    "cw-metal-holder is not supervised by cw-holder-init".to_owned(),
                ));
                self.send_client_reply(token, stream, &resp, Vec::new());
                return;
            }
        };

        // Flush any already-completed teardown replies and expired deadlines
        // before checking whether teardowns or in-place VMM upgrades are active.
        self.handle_teardown_completions();
        self.poll_expired_teardowns();
        if !self.vmm_upgrades.expire_overdue().is_empty() {
            self.sync_init_state();
        }
        if !self.pending_teardowns.is_empty()
            || !self.finalizing_teardowns.is_empty()
            || self.teardown_pool.has_pending_work()
        {
            let resp = error_to_response(HolderError::UpgradeBusy(format!(
                "cannot hot-swap while {} pending and {} finalizing teardown(s) are in flight; retry after teardowns finish",
                self.pending_teardowns.len(),
                self.finalizing_teardowns.len()
            )));
            self.send_client_reply(token, stream, &resp, Vec::new());
            return;
        }
        if self.vmm_upgrades.active_count() > 0 {
            let resp = error_to_response(HolderError::UpgradeBusy(format!(
                "cannot hot-swap while {} in-place VMM upgrade(s) are in flight; retry after upgrades finish",
                self.vmm_upgrades.active_count()
            )));
            self.send_client_reply(token, stream, &resp, Vec::new());
            return;
        }

        let sig_bytes = match hs_linux::resolve_candidate_signature(
            &req.candidate_path,
            req.signature_hex.as_deref(),
        ) {
            Ok(sig) => sig,
            Err(err) => {
                let resp = error_to_response(err);
                self.send_client_reply(token, stream, &resp, Vec::new());
                return;
            }
        };

        let verified = match hs_linux::stage_and_verify_candidate_path(
            &req.candidate_path,
            &req.binary_sha256,
            &sig_bytes,
            &verifying_key,
            cache_root.as_deref(),
        ) {
            Ok(v) => v,
            Err(err) => {
                let resp = error_to_response(err);
                self.send_client_reply(token, stream, &resp, Vec::new());
                return;
            }
        };

        // Serialize the latest live VM registry into a brand-new sealed memfd
        // BEFORE pausing `listener_fd` so an active `state_fd` is never
        // truncated or overwritten in place.
        let snapshot = self.build_state_snapshot();
        let snapshot_memfd = match ip_linux::create_sealed_state_snapshot_memfd(&snapshot) {
            Ok(fd) => fd,
            Err(err) => {
                let resp = error_to_response(err);
                self.send_client_reply(token, stream, &resp, Vec::new());
                return;
            }
        };

        // Pause accept() on this PID 2 while keeping listener_fd open in the
        // kernel so incoming connections queue cleanly for new PID 2.
        // Best-effort epoll delete; listener_fd remains registered in PID 1.
        let _ = epoll::delete(self.epoll_fd.as_fd(), self.listener.as_fd());

        let init_reply = {
            let Some(bridge) = self.init_bridge.as_ref() else {
                // Best-effort re-registration on impossible bridge absence.
                let _ = self.reregister_listener();
                let resp = error_to_response(HolderError::UpgradeUnavailable(
                    "init bridge unavailable".to_owned(),
                ));
                self.send_client_reply(token, stream, &resp, Vec::new());
                return;
            };
            let msg = HolderToInit::BeginHotSwap {
                binary_sha256: verified.sha256_hex.clone(),
                signature_hex: hotswap::hex_encode(&verified.signature_bytes),
            };
            ip_linux::send_to_init(
                bridge.control_fd.as_fd(),
                &msg,
                &[verified.memfd.as_fd(), snapshot_memfd.as_fd()],
            )
            .and_then(|()| ip_linux::recv_from_init(bridge.control_fd.as_fd()))
        };

        match init_reply {
            Ok(Some((
                InitToHolder::SwapCommitted {
                    new_pid,
                    binary_sha256,
                    cutover_ms,
                },
                _,
            ))) => {
                let resp = HolderResponse::HotUpgrade(HotUpgradeResponse {
                    upgraded: true,
                    old_pid: std::process::id(),
                    new_pid,
                    binary_sha256,
                    cutover_ms,
                });
                self.send_client_reply(token, stream, &resp, Vec::new());
                self.draining_for_hotswap = true;
            }
            Ok(Some((InitToHolder::SwapRejected { reason }, _))) => {
                let _ = self.reregister_listener();
                let resp = error_to_response(HolderError::SignatureRejected(reason));
                self.send_client_reply(token, stream, &resp, Vec::new());
            }
            Ok(Some((InitToHolder::SwapRolledBack { reason }, _))) => {
                let _ = self.reregister_listener();
                let resp = error_to_response(HolderError::UpgradeRolledBack(reason));
                self.send_client_reply(token, stream, &resp, Vec::new());
            }
            Ok(other) => {
                let _ = self.reregister_listener();
                let resp = error_to_response(HolderError::UpgradeRolledBack(format!(
                    "unexpected cw-holder-init reply during hot-swap: {other:?}"
                )));
                self.send_client_reply(token, stream, &resp, Vec::new());
            }
            Err(err) => {
                let _ = self.reregister_listener();
                let resp = error_to_response(HolderError::UpgradeRolledBack(format!(
                    "cw-holder-init control channel error: {err}"
                )));
                self.send_client_reply(token, stream, &resp, Vec::new());
            }
        }
    }

    fn reregister_listener(&self) -> Result<(), HolderError> {
        epoll::add(
            self.epoll_fd.as_fd(),
            self.listener.as_fd(),
            EventData::new_u64(TOKEN_LISTENER),
            EventFlags::IN,
        )
        .map_err(|err| HolderError::Io(io::Error::from(err)))
    }
}

fn recv_restored_fdstore(
    control_fd: &OwnedFd,
) -> Result<HashMap<String, Vec<(FdDescriptor, OwnedFd)>>, HolderError> {
    let mut restored: HashMap<String, Vec<(FdDescriptor, OwnedFd)>> = HashMap::new();
    loop {
        match ip_linux::recv_from_init(control_fd.as_fd())? {
            Some((InitToHolder::RestoreVmFds { vm_id, fds }, received)) => {
                if fds.len() != received.len() {
                    return Err(HolderError::Protocol(format!(
                        "RestoreVmFds for {vm_id} declared {} fds but delivered {}",
                        fds.len(),
                        received.len()
                    )));
                }
                restored.insert(vm_id, fds.into_iter().zip(received).collect());
            }
            Some((InitToHolder::RestoreComplete, _)) => return Ok(restored),
            Some((other, _)) => {
                return Err(HolderError::Protocol(format!(
                    "unexpected init message during FDSTORE restore: {other:?}"
                )));
            }
            None => {
                return Err(HolderError::Protocol(
                    "cw-holder-init closed control socket during FDSTORE restore".to_owned(),
                ));
            }
        }
    }
}

/// Safely `SIGKILL` an orphaned companion launcher by pinning the process with
/// `pidfd_open` FIRST and verifying `start_ticks` and optional cgroup
/// membership AFTER opening `pidfd`, eliminating the PID-reuse TOCTOU race.
pub(super) fn verify_and_kill_orphaned_launcher(
    lpid: u32,
    lticks: u64,
    cgroup_path: Option<&Path>,
) -> bool {
    if lticks == 0 {
        return false;
    }
    let Ok(lfd) = open_pidfd(lpid) else {
        return false;
    };
    if !procfs::is_proc_alive_with_start_ticks(lpid, lticks) {
        return false;
    }
    if let Some(cg_dir) = cgroup_path
        && !procfs::is_proc_in_cgroup(lpid, cg_dir)
    {
        return false;
    }
    send_pidfd_signal(&lfd, lpid, libc::SIGKILL)
}

#[cfg(test)]
mod tests;
