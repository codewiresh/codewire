//! Crash-safe VM teardown state machine for [`super::linux::HolderServer`] (#8109).
//!
//! Keeps every tearing-down VM recorded in PID 1's `state_fd` (`tearing_down: true`)
//! until both process exit/reap and cgroup removal complete, coalesces retried
//! `TeardownVm` RPCs instead of returning premature `NotFound`, and resumes
//! interrupted teardowns on PID 2 crash recovery.

use std::fs;
use std::os::fd::AsFd as _;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use rustix::event::Timespec;
use rustix::event::epoll;

use crate::error::HolderError;
use crate::init_protocol::PersistedVmRecord;
use crate::procfs;
use crate::protocol::{
    AdoptedVmEntry, DEFAULT_TEARDOWN_GRACE_MS, HolderResponse, MAX_TEARDOWN_GRACE_MS,
    TeardownVmResponse, VmStatusResponse,
};

use super::linux::{
    HeldVm, HolderServer, PidfdRole, TeardownFinalizeJob, TrackedProcess, drain_eventfd,
    error_to_response, send_pidfd_signal,
};

pub(super) struct PendingTeardown {
    pub(super) vm_id: String,
    pub(super) clients: Vec<(u64, UnixStream)>,
    pub(super) supervisor: TrackedProcess,
    pub(super) launcher: Option<TrackedProcess>,
    pub(super) sup_exited: bool,
    pub(super) launch_exited: bool,
    pub(super) cgroup_path: Option<PathBuf>,
    pub(super) vsock_api_socket_path: Option<PathBuf>,
    pub(super) deadline: Instant,
    pub(super) persisted: PersistedVmRecord,
}

pub(super) struct FinalizingTeardown {
    pub(super) persisted: PersistedVmRecord,
    pub(super) waiters: Vec<(u64, UnixStream)>,
}

impl HeldVm {
    pub(super) fn to_persisted_record(&self, tearing_down: bool) -> PersistedVmRecord {
        PersistedVmRecord {
            vm_id: self.vm_id.clone(),
            holder_vm_token: self.holder_vm_token.clone(),
            role: self.role,
            uid: self.uid,
            gid: self.gid,
            supervisor_pid: self.supervisor.pid,
            supervisor_start_ticks: self.supervisor.start_ticks,
            launcher_pid: self.launcher.as_ref().map(|l| l.pid),
            launcher_start_ticks: self.launcher.as_ref().map(|l| l.start_ticks),
            cgroup_path: self.cgroup_path.clone(),
            direct_udp_port: self.direct_udp_port,
            vsock_api_socket_path: self.vsock_api_socket_path.clone(),
            runtime_artifact_sha256: self.runtime_artifact_sha256.clone(),
            image_disk_build_id: self.image_disk_build_id.clone(),
            tearing_down,
        }
    }
}

impl HolderServer {
    /// Return `AdoptInventory` entries for VMs with in-flight teardowns
    /// (`pending_teardowns` and `finalizing_teardowns`), marked
    /// `tearing_down: true` so a restarted worker never adopts them as live
    /// while still quarantining their UIDs, preserving their TC egress
    /// filters, and pinning their runtime-cache digests until teardown finishes.
    pub(super) fn adopt_inventory_teardown_entries(&self) -> Vec<AdoptedVmEntry> {
        let mut out =
            Vec::with_capacity(self.pending_teardowns.len() + self.finalizing_teardowns.len());
        for pending in self.pending_teardowns.values() {
            let live_launcher = pending
                .launcher
                .as_ref()
                .filter(|l| procfs::is_proc_alive_with_start_ticks(l.pid, l.start_ticks));
            let (ch_pid, ch_start_ticks) =
                match live_launcher.and_then(|l| procfs::find_first_child(l.pid)) {
                    Some((pid, ticks)) => (Some(pid), Some(ticks)),
                    None => (None, None),
                };
            out.push(AdoptedVmEntry {
                vm_id: pending.persisted.vm_id.clone(),
                holder_vm_token: pending.persisted.holder_vm_token.clone(),
                role: pending.persisted.role,
                supervisor_pid: pending.supervisor.pid,
                supervisor_start_ticks: pending.supervisor.start_ticks,
                launcher_pid: pending.launcher.as_ref().map(|p| p.pid),
                launcher_start_ticks: pending.launcher.as_ref().map(|p| p.start_ticks),
                ch_pid,
                ch_start_ticks,
                uid: pending
                    .persisted
                    .uid
                    .or_else(|| procfs::read_proc_uid(pending.supervisor.pid)),
                cgroup_path: pending.cgroup_path.clone(),
                direct_udp_port: pending.persisted.direct_udp_port,
                has_vsock_api_fd: false,
                has_log_fds: false,
                runtime_artifact_sha256: pending.persisted.runtime_artifact_sha256.clone(),
                image_disk_build_id: pending.persisted.image_disk_build_id.clone(),
                tearing_down: true,
            });
        }
        for fin in self.finalizing_teardowns.values() {
            out.push(AdoptedVmEntry {
                vm_id: fin.persisted.vm_id.clone(),
                holder_vm_token: fin.persisted.holder_vm_token.clone(),
                role: fin.persisted.role,
                supervisor_pid: fin.persisted.supervisor_pid,
                supervisor_start_ticks: fin.persisted.supervisor_start_ticks,
                launcher_pid: fin.persisted.launcher_pid,
                launcher_start_ticks: fin.persisted.launcher_start_ticks,
                ch_pid: None,
                ch_start_ticks: None,
                uid: fin
                    .persisted
                    .uid
                    .or_else(|| procfs::read_proc_uid(fin.persisted.supervisor_pid)),
                cgroup_path: fin.persisted.cgroup_path.clone(),
                direct_udp_port: fin.persisted.direct_udp_port,
                has_vsock_api_fd: false,
                has_log_fds: false,
                runtime_artifact_sha256: fin.persisted.runtime_artifact_sha256.clone(),
                image_disk_build_id: fin.persisted.image_disk_build_id.clone(),
                tearing_down: true,
            });
        }
        out
    }

    pub(super) fn vm_status_for_teardown(&self, vm_id: &str) -> Option<VmStatusResponse> {
        if let Some(pending) = self.pending_teardowns.get(vm_id) {
            let supervisor_alive = procfs::is_proc_alive_with_start_ticks(
                pending.supervisor.pid,
                pending.supervisor.start_ticks,
            );
            let live_launcher = pending
                .launcher
                .as_ref()
                .filter(|l| procfs::is_proc_alive_with_start_ticks(l.pid, l.start_ticks));
            let launcher_alive = pending.launcher.as_ref().map(|_| live_launcher.is_some());
            let (ch_pid, ch_start_ticks) =
                match live_launcher.and_then(|l| procfs::find_first_child(l.pid)) {
                    Some((pid, ticks)) => (Some(pid), Some(ticks)),
                    None => (None, None),
                };
            return Some(VmStatusResponse {
                vm_id: pending.vm_id.clone(),
                alive: true,
                supervisor_alive,
                launcher_alive,
                ch_pid,
                ch_start_ticks,
                uid: pending
                    .persisted
                    .uid
                    .or_else(|| procfs::read_proc_uid(pending.supervisor.pid)),
            });
        }
        let fin = self.finalizing_teardowns.get(vm_id)?;
        let supervisor_alive = procfs::is_proc_alive_with_start_ticks(
            fin.persisted.supervisor_pid,
            fin.persisted.supervisor_start_ticks,
        );
        let launcher_alive = fin
            .persisted
            .launcher_pid
            .zip(fin.persisted.launcher_start_ticks)
            .map(|(pid, ticks)| procfs::is_proc_alive_with_start_ticks(pid, ticks));
        Some(VmStatusResponse {
            vm_id: fin.persisted.vm_id.clone(),
            alive: true,
            supervisor_alive,
            launcher_alive,
            ch_pid: None,
            ch_start_ticks: None,
            uid: fin
                .persisted
                .uid
                .or_else(|| procfs::read_proc_uid(fin.persisted.supervisor_pid)),
        })
    }

    pub(super) fn handle_teardown_vm(
        &mut self,
        vm_id: &str,
        grace_timeout_ms: Option<u64>,
        client_token: u64,
        stream: UnixStream,
    ) {
        if let Some(pending) = self.pending_teardowns.get_mut(vm_id) {
            // Best-effort epoll deregistration while parked on in-flight teardown.
            let _ = epoll::delete(self.epoll_fd.as_fd(), stream.as_fd());
            pending.clients.push((client_token, stream));
            if let Some(ms) = grace_timeout_ms {
                let now = Instant::now();
                let grace = Duration::from_millis(ms.min(MAX_TEARDOWN_GRACE_MS));
                let requested_deadline = now.checked_add(grace).unwrap_or(now);
                pending.deadline = pending.deadline.min(requested_deadline);
                if now >= pending.deadline
                    && let Some(ready) = self.pending_teardowns.remove(vm_id)
                {
                    self.finalize_pending_teardown(ready);
                }
            }
            return;
        }
        if let Some(fin) = self.finalizing_teardowns.get_mut(vm_id) {
            // Best-effort epoll deregistration while parked on cgroup finalization.
            let _ = epoll::delete(self.epoll_fd.as_fd(), stream.as_fd());
            fin.waiters.push((client_token, stream));
            return;
        }
        let Some(mut vm) = self.vms.remove(vm_id) else {
            let resp = error_to_response(HolderError::VmNotFound(vm_id.to_owned()));
            self.send_client_reply(client_token, stream, &resp, Vec::new());
            return;
        };
        self.vmm_upgrades.on_vm_removed(vm_id);
        let persisted = vm.to_persisted_record(true);

        // Deregister the client UDS fd while parked in PendingTeardown or
        // TeardownFinalizeJob so a peer disconnect or timeout cannot busy-spin
        // level-triggered epoll while waiting for teardown completion.
        let _ = epoll::delete(self.epoll_fd.as_fd(), stream.as_fd());

        // Phase 1: send SIGTERM ONLY to the supervisor without blocking the
        // single-threaded epoll loop. Never signal the companion VMM netns
        // launcher while the supervisor is still alive: killing the launcher
        // delivers PR_SET_PDEATHSIG(SIGKILL) to Cloud Hypervisor mid-hibernate
        // or mid-ACPI shutdown, losing unflushed guest disk state.
        send_pidfd_signal(&vm.supervisor.pidfd, vm.supervisor.pid, libc::SIGTERM);

        let sup_exited = vm.supervisor.try_check_exited();
        if sup_exited && let Some(launcher) = &vm.launcher {
            send_pidfd_signal(&launcher.pidfd, launcher.pid, libc::SIGTERM);
        }
        let launch_exited = match &mut vm.launcher {
            Some(launcher) => launcher.try_check_exited(),
            None => true,
        };
        if sup_exited {
            self.pidfd_index.remove(&vm.supervisor.epoll_token);
            // Best-effort epoll delete for already-exited supervisor pidfd.
            let _ = epoll::delete(self.epoll_fd.as_fd(), vm.supervisor.pidfd.as_fd());
        }
        if launch_exited && let Some(launcher) = &vm.launcher {
            self.pidfd_index.remove(&launcher.epoll_token);
            // Best-effort epoll delete for already-exited launcher pidfd.
            let _ = epoll::delete(self.epoll_fd.as_fd(), launcher.pidfd.as_fd());
        }

        let clamped_ms = grace_timeout_ms
            .unwrap_or(DEFAULT_TEARDOWN_GRACE_MS)
            .min(MAX_TEARDOWN_GRACE_MS);
        let effective_ms = if sup_exited && !launch_exited {
            clamped_ms.min(DEFAULT_TEARDOWN_GRACE_MS)
        } else {
            clamped_ms
        };
        let grace = Duration::from_millis(effective_ms);
        let now = Instant::now();
        let deadline = now.checked_add(grace).unwrap_or(now);
        let pending = PendingTeardown {
            vm_id: vm.vm_id,
            clients: vec![(client_token, stream)],
            supervisor: vm.supervisor,
            launcher: vm.launcher,
            sup_exited,
            launch_exited,
            cgroup_path: vm.cgroup_path,
            vsock_api_socket_path: vm.vsock_api_socket_path,
            deadline,
            persisted,
        };

        if (sup_exited && launch_exited) || grace.is_zero() {
            self.finalize_pending_teardown(pending);
        } else {
            self.pending_teardowns
                .insert(pending.vm_id.clone(), pending);
            self.sync_init_state();
        }
    }

    /// Resume a teardown that was interrupted by an unplanned PID 2 crash.
    /// Returns `true` if the VM had no surviving processes or cgroup/socket
    /// artifacts and was pruned immediately.
    pub(super) fn resume_teardown_from_snapshot(&mut self, mut rec: PersistedVmRecord) -> bool {
        rec.tearing_down = true;
        let sup = self.adopt_pidfd(
            &rec.vm_id,
            rec.supervisor_pid,
            rec.supervisor_start_ticks,
            PidfdRole::Supervisor,
        );
        let launcher = match (rec.launcher_pid, rec.launcher_start_ticks) {
            (Some(lpid), Some(lticks)) => {
                self.adopt_pidfd(&rec.vm_id, lpid, lticks, PidfdRole::Launcher)
            }
            _ => None,
        };

        if let Some(mut sup_tracked) = sup {
            send_pidfd_signal(&sup_tracked.pidfd, sup_tracked.pid, libc::SIGTERM);
            let sup_exited = sup_tracked.try_check_exited();
            if sup_exited && let Some(l) = &launcher {
                send_pidfd_signal(&l.pidfd, l.pid, libc::SIGTERM);
            }
            let mut launcher = launcher;
            let launch_exited = match &mut launcher {
                Some(l) => l.try_check_exited(),
                None => true,
            };
            if sup_exited {
                self.pidfd_index.remove(&sup_tracked.epoll_token);
                let _ = epoll::delete(self.epoll_fd.as_fd(), sup_tracked.pidfd.as_fd());
            }
            if launch_exited && let Some(l) = &launcher {
                self.pidfd_index.remove(&l.epoll_token);
                let _ = epoll::delete(self.epoll_fd.as_fd(), l.pidfd.as_fd());
            }
            let now = Instant::now();
            let grace = Duration::from_millis(DEFAULT_TEARDOWN_GRACE_MS);
            let pending = PendingTeardown {
                vm_id: rec.vm_id.clone(),
                clients: Vec::new(),
                supervisor: sup_tracked,
                launcher,
                sup_exited,
                launch_exited,
                cgroup_path: rec.cgroup_path.clone(),
                vsock_api_socket_path: rec.vsock_api_socket_path.clone(),
                deadline: now.checked_add(grace).unwrap_or(now),
                persisted: rec,
            };
            if sup_exited && launch_exited {
                self.finalize_pending_teardown(pending);
            } else {
                self.pending_teardowns
                    .insert(pending.vm_id.clone(), pending);
            }
            return false;
        }

        let mut adopted_pidfds_to_wait = Vec::new();
        if let Some(launch_tracked) = launcher {
            self.pidfd_index.remove(&launch_tracked.epoll_token);
            let _ = epoll::delete(self.epoll_fd.as_fd(), launch_tracked.pidfd.as_fd());
            send_pidfd_signal(&launch_tracked.pidfd, launch_tracked.pid, libc::SIGKILL);
            adopted_pidfds_to_wait.push(launch_tracked.pidfd);
        }

        if adopted_pidfds_to_wait.is_empty()
            && rec.cgroup_path.is_none()
            && rec.vsock_api_socket_path.is_none()
        {
            self.remove_init_vm_fds(&rec.vm_id);
            return true;
        }

        let vm_id = rec.vm_id.clone();
        let cgroup_path = rec.cgroup_path.clone();
        let vsock_api_socket_path = rec.vsock_api_socket_path.clone();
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
            exited_cleanly: false,
            supervisor_to_reap: None,
            launcher_to_reap: None,
            adopted_pidfds_to_wait,
            cgroup_path,
            vsock_api_socket_path,
        });
        false
    }

    pub(super) fn next_teardown_timeout(&self) -> Option<Timespec> {
        let earliest_teardown = self.pending_teardowns.values().map(|p| p.deadline).min();
        let earliest_upgrade = self.vmm_upgrades.next_deadline();
        let earliest = match (earliest_teardown, earliest_upgrade) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }?;
        let remaining = earliest.saturating_duration_since(Instant::now());
        Some(Timespec {
            tv_sec: i64::try_from(remaining.as_secs()).unwrap_or(i64::MAX),
            tv_nsec: i64::from(remaining.subsec_nanos()),
        })
    }

    pub(super) fn handle_pending_teardown_pidfd(&mut self, vm_id: &str, role: PidfdRole) {
        let done = if let Some(pending) = self.pending_teardowns.get_mut(vm_id) {
            match role {
                PidfdRole::Supervisor => {
                    let _ = epoll::delete(self.epoll_fd.as_fd(), pending.supervisor.pidfd.as_fd());
                    let _ = pending.supervisor.try_check_exited();
                    pending.sup_exited = true;
                    if !pending.launch_exited
                        && let Some(launcher) = &mut pending.launcher
                    {
                        send_pidfd_signal(&launcher.pidfd, launcher.pid, libc::SIGTERM);
                        if launcher.try_check_exited() {
                            self.pidfd_index.remove(&launcher.epoll_token);
                            let _ = epoll::delete(self.epoll_fd.as_fd(), launcher.pidfd.as_fd());
                            pending.launch_exited = true;
                        } else {
                            let launcher_deadline =
                                Instant::now() + Duration::from_millis(DEFAULT_TEARDOWN_GRACE_MS);
                            pending.deadline = pending.deadline.min(launcher_deadline);
                        }
                    }
                }
                PidfdRole::Launcher => {
                    if let Some(launcher) = &mut pending.launcher {
                        let _ = epoll::delete(self.epoll_fd.as_fd(), launcher.pidfd.as_fd());
                        let _ = launcher.try_check_exited();
                    }
                    pending.launch_exited = true;
                }
            }
            pending.sup_exited && pending.launch_exited
        } else {
            false
        };
        if done && let Some(pending) = self.pending_teardowns.remove(vm_id) {
            self.finalize_pending_teardown(pending);
        }
    }

    pub(super) fn poll_expired_teardowns(&mut self) {
        if self.pending_teardowns.is_empty() {
            return;
        }
        let now = Instant::now();
        let expired_ids: Vec<String> = self
            .pending_teardowns
            .iter()
            .filter(|(_, p)| now >= p.deadline)
            .map(|(id, _)| id.clone())
            .collect();
        for vm_id in expired_ids {
            if let Some(pending) = self.pending_teardowns.remove(&vm_id) {
                self.finalize_pending_teardown(pending);
            }
        }
    }

    pub(super) fn handle_teardown_completions(&mut self) {
        drain_eventfd(self.teardown_done_fd.as_fd());
        let completed = self.teardown_pool.drain_completed();
        if completed.is_empty() {
            return;
        }
        let mut replies = Vec::new();
        let mut any_removed = false;
        for done in completed {
            let extra_waiters = match self.finalizing_teardowns.remove(&done.vm_id) {
                Some(fin) => {
                    any_removed = true;
                    fin.waiters
                }
                None => Vec::new(),
            };
            if !done.vm_id.is_empty() {
                self.remove_init_vm_fds(&done.vm_id);
            }
            let mut all_clients = done.clients;
            all_clients.extend(extra_waiters);
            if !all_clients.is_empty() {
                replies.push((
                    done.vm_id,
                    done.exited_cleanly,
                    done.cgroup_killed,
                    all_clients,
                ));
            }
        }
        if any_removed {
            self.sync_init_state();
        }
        for (vm_id, exited_cleanly, cgroup_killed, clients) in replies {
            let response = HolderResponse::TeardownVm(TeardownVmResponse {
                vm_id,
                exited_cleanly,
                cgroup_killed,
            });
            for (token, stream) in clients {
                self.send_parked_client_reply(token, stream, &response, Vec::new());
            }
        }
    }

    pub(super) fn finalize_pending_teardown(&mut self, mut pending: PendingTeardown) {
        if !pending.sup_exited && pending.supervisor.try_check_exited() {
            pending.sup_exited = true;
        }
        if !pending.launch_exited
            && let Some(launcher) = &mut pending.launcher
            && launcher.try_check_exited()
        {
            pending.launch_exited = true;
        }

        let exited_cleanly = pending.sup_exited && pending.launch_exited;
        let mut adopted_pidfds_to_wait = Vec::new();

        self.pidfd_index.remove(&pending.supervisor.epoll_token);
        // Best-effort epoll delete before escalating or dropping pidfd.
        let _ = epoll::delete(self.epoll_fd.as_fd(), pending.supervisor.pidfd.as_fd());
        let supervisor_to_reap = if !pending.sup_exited {
            send_pidfd_signal(
                &pending.supervisor.pidfd,
                pending.supervisor.pid,
                libc::SIGKILL,
            );
            let reapable = pending.supervisor.child.take();
            if reapable.is_none() {
                adopted_pidfds_to_wait.push(pending.supervisor.pidfd);
            }
            reapable
        } else {
            None
        };

        let launcher_to_reap = if let Some(mut launcher) = pending.launcher.take() {
            self.pidfd_index.remove(&launcher.epoll_token);
            let _ = epoll::delete(self.epoll_fd.as_fd(), launcher.pidfd.as_fd());
            if !pending.launch_exited {
                send_pidfd_signal(&launcher.pidfd, launcher.pid, libc::SIGKILL);
                let reapable = launcher.child.take();
                if reapable.is_none() {
                    adopted_pidfds_to_wait.push(launcher.pidfd);
                }
                reapable
            } else {
                None
            }
        } else {
            None
        };

        if supervisor_to_reap.is_none()
            && launcher_to_reap.is_none()
            && adopted_pidfds_to_wait.is_empty()
            && pending.cgroup_path.is_none()
        {
            if let Some(sock_path) = &pending.vsock_api_socket_path {
                // Best-effort removal of holder-owned vsock_api socket on teardown.
                let _ = fs::remove_file(sock_path);
            }
            self.remove_init_vm_fds(&pending.vm_id);
            self.sync_init_state();
            if !pending.clients.is_empty() {
                let response = HolderResponse::TeardownVm(TeardownVmResponse {
                    vm_id: pending.vm_id,
                    exited_cleanly,
                    cgroup_killed: false,
                });
                for (token, stream) in pending.clients {
                    self.send_parked_client_reply(token, stream, &response, Vec::new());
                }
            }
            return;
        }

        // Keep `vm_id` recorded (`tearing_down: true`) in PID 1's init state
        // until `TeardownPool` finishes reaping processes and removing the cgroup.
        self.finalizing_teardowns.insert(
            pending.vm_id.clone(),
            FinalizingTeardown {
                persisted: pending.persisted,
                waiters: Vec::new(),
            },
        );
        self.sync_init_state();

        self.teardown_pool.submit(TeardownFinalizeJob {
            vm_id: pending.vm_id,
            clients: pending.clients,
            exited_cleanly,
            supervisor_to_reap,
            launcher_to_reap,
            adopted_pidfds_to_wait,
            cgroup_path: pending.cgroup_path,
            vsock_api_socket_path: pending.vsock_api_socket_path,
        });
    }
}
