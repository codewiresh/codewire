//! Background teardown finalization pool off the single-threaded `epoll` loop.

use std::collections::VecDeque;
use std::fs;
use std::io;
use std::os::fd::{AsFd as _, AsRawFd as _, BorrowedFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::Child;
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use crate::cgroup;
use crate::error::HolderError;

const TEARDOWN_WORKER_THREADS: usize = 8;
const ADOPTED_PIDFD_WAIT_TIMEOUT: Duration = Duration::from_secs(5);

pub(super) struct TeardownFinalizeJob {
    pub(super) vm_id: String,
    pub(super) clients: Vec<(u64, UnixStream)>,
    pub(super) exited_cleanly: bool,
    pub(super) supervisor_to_reap: Option<Child>,
    pub(super) launcher_to_reap: Option<Child>,
    pub(super) adopted_pidfds_to_wait: Vec<OwnedFd>,
    pub(super) cgroup_path: Option<PathBuf>,
    pub(super) vsock_api_socket_path: Option<PathBuf>,
}

pub(super) struct TeardownCompleted {
    pub(super) vm_id: String,
    pub(super) clients: Vec<(u64, UnixStream)>,
    pub(super) exited_cleanly: bool,
    pub(super) cgroup_killed: bool,
}

struct TeardownQueueState {
    jobs: VecDeque<TeardownFinalizeJob>,
    active_jobs: usize,
    shutdown: bool,
}

/// Bounded background worker pool that executes blocking child `wait()`
/// reaps and cgroup drain/removal off the single-threaded `epoll` loop,
/// waking `epoll` via an `eventfd` when client replies are ready.
pub(super) struct TeardownPool {
    queue: Arc<(Mutex<TeardownQueueState>, Condvar)>,
    completed: Arc<Mutex<VecDeque<TeardownCompleted>>>,
    workers: Vec<thread::JoinHandle<()>>,
}

impl TeardownPool {
    pub(super) fn new(done_eventfd: OwnedFd) -> Result<Self, HolderError> {
        let queue = Arc::new((
            Mutex::new(TeardownQueueState {
                jobs: VecDeque::new(),
                active_jobs: 0,
                shutdown: false,
            }),
            Condvar::new(),
        ));
        let completed = Arc::new(Mutex::new(VecDeque::new()));
        let notify_fd = Arc::new(done_eventfd);
        let mut workers = Vec::with_capacity(TEARDOWN_WORKER_THREADS);

        for idx in 0..TEARDOWN_WORKER_THREADS {
            let queue_ref = Arc::clone(&queue);
            let completed_ref = Arc::clone(&completed);
            let notify_ref = Arc::clone(&notify_fd);
            let handle = thread::Builder::new()
                .name(format!("holder-teardown-{idx}"))
                .spawn(move || {
                    loop {
                        let job = {
                            let (lock, cvar) = &*queue_ref;
                            let mut state = lock.lock().unwrap_or_else(PoisonError::into_inner);
                            loop {
                                if let Some(job) = state.jobs.pop_front() {
                                    state.active_jobs = state.active_jobs.saturating_add(1);
                                    break Some(job);
                                }
                                if state.shutdown {
                                    break None;
                                }
                                state = cvar.wait(state).unwrap_or_else(PoisonError::into_inner);
                            }
                        };
                        let Some(job) = job else {
                            break;
                        };
                        run_teardown_finalize_job(job, &completed_ref, notify_ref.as_fd());
                        let (lock, _) = &*queue_ref;
                        let mut state = lock.lock().unwrap_or_else(PoisonError::into_inner);
                        state.active_jobs = state.active_jobs.saturating_sub(1);
                    }
                })
                .map_err(HolderError::Io)?;
            workers.push(handle);
        }

        Ok(Self {
            queue,
            completed,
            workers,
        })
    }

    pub(super) fn submit(&self, job: TeardownFinalizeJob) {
        let (lock, cvar) = &*self.queue;
        let mut state = lock.lock().unwrap_or_else(PoisonError::into_inner);
        state.jobs.push_back(job);
        cvar.notify_one();
    }

    /// Return `true` if any teardown finalization job is queued, executing, or
    /// awaiting reply delivery to a parked client.
    pub(super) fn has_pending_work(&self) -> bool {
        let (lock, _) = &*self.queue;
        let state = lock.lock().unwrap_or_else(PoisonError::into_inner);
        if !state.jobs.is_empty() || state.active_jobs > 0 {
            return true;
        }
        let completed = self
            .completed
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        !completed.is_empty()
    }

    pub(super) fn drain_completed(&self) -> Vec<TeardownCompleted> {
        let mut guard = self
            .completed
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        guard.drain(..).collect()
    }
}

impl Drop for TeardownPool {
    fn drop(&mut self) {
        {
            let (lock, cvar) = &*self.queue;
            let mut state = lock.lock().unwrap_or_else(PoisonError::into_inner);
            state.shutdown = true;
            cvar.notify_all();
        }
        for worker in self.workers.drain(..) {
            // Best-effort join on server shutdown.
            let _ = worker.join();
        }
    }
}

fn run_teardown_finalize_job(
    mut job: TeardownFinalizeJob,
    completed: &Mutex<VecDeque<TeardownCompleted>>,
    notify_fd: BorrowedFd<'_>,
) {
    if let Some(mut sup) = job.supervisor_to_reap.take() {
        // Reap SIGKILLed direct child off the epoll thread.
        let _ = sup.wait();
    }
    if let Some(mut launcher) = job.launcher_to_reap.take() {
        // Reap SIGKILLed direct child off the epoll thread.
        let _ = launcher.wait();
    }
    for pidfd in &job.adopted_pidfds_to_wait {
        wait_pidfd_exit(pidfd.as_fd(), ADOPTED_PIDFD_WAIT_TIMEOUT);
    }
    let cgroup_killed = match &job.cgroup_path {
        Some(cg_dir) => cgroup::kill_and_remove_cgroup(cg_dir).unwrap_or(false),
        None => false,
    };
    if let Some(sock_path) = &job.vsock_api_socket_path {
        // Best-effort removal of holder-owned vsock_api socket on teardown.
        let _ = fs::remove_file(sock_path);
    }
    completed
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .push_back(TeardownCompleted {
            vm_id: job.vm_id,
            clients: job.clients,
            exited_cleanly: job.exited_cleanly,
            cgroup_killed,
        });
    // Best-effort eventfd wakeup; non-blocking eventfd only fails if
    // saturated, in which case epoll is already readable.
    let _ = write_eventfd_one(notify_fd);
}

fn wait_pidfd_exit(pidfd: BorrowedFd<'_>, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        let timeout_ms = libc::c_int::try_from(remaining.as_millis().min(500)).unwrap_or(500);
        let mut pfd = libc::pollfd {
            fd: pidfd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: `pfd` is a valid single-element stack `pollfd`.
        let rc = unsafe { libc::poll(&raw mut pfd, 1, timeout_ms) };
        if rc > 0 {
            break;
        }
        if rc < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
            continue;
        }
        if remaining.is_zero() {
            break;
        }
    }
}

fn write_eventfd_one(fd: BorrowedFd<'_>) -> io::Result<()> {
    let val: u64 = 1;
    let bytes = val.to_ne_bytes();
    // SAFETY: `bytes` is a valid 8-byte buffer for writing to an `eventfd`.
    let rc = unsafe {
        libc::write(
            fd.as_raw_fd(),
            bytes.as_ptr().cast::<libc::c_void>(),
            bytes.len(),
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
