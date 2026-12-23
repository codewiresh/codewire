//! Child PID-namespace supervisor and boundary verification for guest-local `dockerd`
//! (`docs/journeys/local-vm-docker.md` step 7, `docs/journeys/standard-runtime.md`
//! `standard-docker` step 5).

use super::*;

pub(super) const DOCKER_EXEC_ROOT_PATH: &str = "/run/codewire/docker-exec";
const DOCKER_PIDFILE_PATH: &str = "/run/codewire/docker-exec/dockerd.pid";
const DOCKER_NAMESPACE_INIT_NAME: &str = "docker-init";
const DOCKER_NAMESPACE_INIT_COMM: &[u8] = b"docker-init\0";
const FORBIDDEN_DOCKER_HOST_PATHS: &[&str] = &[
    "state",
    "generation",
    "run/codewire/container",
    "dev/vda",
    "dev/vdb",
    "dev/vdc",
    "dev/vdd",
    "dev/vde",
    "dev/vsock",
    "dev/net/tun",
];
const FORWARDED_SIGNALS: [libc::c_int; 4] =
    [libc::SIGTERM, libc::SIGINT, libc::SIGQUIT, libc::SIGHUP];

#[derive(Clone, Copy)]
pub(super) enum RootSwitchMode {
    /// Guest initramfs root (`rootfs`), which cannot `pivot_root`: make `/`
    /// slave, move `root_path` onto `/`, and `chroot(".")`.
    MoveOverInitramfs,
    /// Non-initramfs host test root under an unprivileged user namespace.
    #[cfg(test)]
    PrivateChroot,
}

pub(super) struct DockerNamespaceConfig {
    pub(super) root_path: PathBuf,
    pub(super) program: PathBuf,
    pub(super) args: Vec<String>,
    pub(super) envs: Vec<(String, String)>,
    pub(super) root_switch: RootSwitchMode,
}

impl DockerNamespaceConfig {
    fn production() -> Self {
        Self {
            root_path: PathBuf::from(DOCKER_ROOT_PATH),
            program: PathBuf::from(DOCKER_ROOT_BINARY_PATH),
            args: dockerd_arguments(),
            envs: vec![
                (
                    "PATH".to_owned(),
                    "/run/codewire/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
                        .to_owned(),
                ),
                // The Codewire resolver admits one bounded canonical question.
                // Keep dockerd inside that seam instead of widening it for EDNS.
                ("GODEBUG".to_owned(), "netedns0=0".to_owned()),
                (
                    "SSL_CERT_FILE".to_owned(),
                    "/etc/ssl/certs/ca-certificates.crt".to_owned(),
                ),
            ],
            root_switch: RootSwitchMode::MoveOverInitramfs,
        }
    }
}

pub(super) fn dockerd_arguments() -> Vec<String> {
    vec![
        "--host=unix:///run/codewire/docker/docker.sock".to_owned(),
        "--data-root=/var/lib/docker".to_owned(),
        format!("--exec-root={DOCKER_EXEC_ROOT_PATH}"),
        format!("--pidfile={DOCKER_PIDFILE_PATH}"),
        "--storage-driver=overlay2".to_owned(),
        "--iptables=true".to_owned(),
        "--ip-masq=true".to_owned(),
        "--userland-proxy=false".to_owned(),
        "--log-driver=local".to_owned(),
        "--log-opt=max-size=10m".to_owned(),
        "--log-opt=max-file=3".to_owned(),
        "--log-level=error".to_owned(),
        "--shutdown-timeout=5".to_owned(),
        format!(
            "--cgroup-parent={}",
            crate::workload_cgroup::DOCKER_CGROUP_PARENT
        ),
    ]
}

pub(super) fn start_docker_daemon() -> Result<std::process::Child> {
    let metadata = fs::symlink_metadata(DOCKERD_PATH).context("inspect sealed dockerd binary")?;
    ensure!(
        metadata.file_type().is_file()
            && metadata.uid() == 0
            && metadata.permissions().mode() & 0o111 != 0,
        "sealed dockerd binary metadata is invalid"
    );
    let namespace = File::open(NETWORK_NAMESPACE_PATH)
        .context("open pinned workspace network namespace for dockerd")?;
    let namespace_fd = namespace.as_raw_fd();
    // Join the workload cgroup before exec so docker-init, dockerd, containerd,
    // shims and nested containers are frozen and accounted with the workload.
    let cgroup = OpenOptions::new()
        .write(true)
        .open(crate::workload_cgroup::WorkloadCgroup::dockerd_procs(
            Path::new(CGROUP_HIERARCHY_PATH),
        ))
        .context("open dockerd's workload cgroup")?;
    let cgroup_fd = cgroup.as_raw_fd();
    let mut command = Command::new(INIT_PATH);
    command
        .arg("docker-namespace-init")
        .env_clear()
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    // SAFETY: pre_exec runs in the forked single-threaded child before execve,
    // calling only async-signal-safe syscalls on descriptors kept open in the parent.
    unsafe {
        command.pre_exec(move || {
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) == -1
                || libc::getppid() != 1
                || libc::write(cgroup_fd, b"0".as_ptr().cast(), 1) != 1
                || libc::setns(namespace_fd, libc::CLONE_NEWNET) == -1
            {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    write_durable(Path::new(DOCKER_ENABLED_PATH), b"", 0o444)
        .context("publish guest-local Docker enabled marker")?;
    let child = command.spawn().context("start guest-local Docker daemon")?;
    drop(namespace);
    drop(cgroup);
    Ok(child)
}

pub fn run_docker_namespace_init() -> Result<()> {
    let code = run_docker_namespace_supervisor(&DockerNamespaceConfig::production())?;
    std::process::exit(code);
}

extern "C" fn noop_signal_handler(_: libc::c_int) {}

fn install_and_block_supervisor_signals() -> Result<libc::sigset_t> {
    // SAFETY: sigset_t and sigaction are POD C structs initialized via sigemptyset.
    // Installing a caught no-op handler (rather than SIG_DFL) ensures namespace
    // PID 1 queues SIGTERM/SIGINT/SIGQUIT/SIGHUP/SIGCHLD instead of dropping
    // default-ignored signals under SIGNAL_UNKILLABLE.
    unsafe {
        let mut mask: libc::sigset_t = std::mem::zeroed();
        if libc::sigemptyset(&mut mask) == -1 {
            return Err(io::Error::last_os_error()).context("initialize Docker signal mask");
        }
        for sig in FORWARDED_SIGNALS
            .into_iter()
            .chain(std::iter::once(libc::SIGCHLD))
        {
            if libc::sigaddset(&mut mask, sig) == -1 {
                return Err(io::Error::last_os_error()).context("populate Docker signal mask");
            }
        }
        let mut action: libc::sigaction = std::mem::zeroed();
        action.sa_sigaction = noop_signal_handler as *const () as libc::sighandler_t;
        action.sa_mask = mask;
        action.sa_flags = libc::SA_NOCLDSTOP;
        for sig in FORWARDED_SIGNALS
            .into_iter()
            .chain(std::iter::once(libc::SIGCHLD))
        {
            if libc::sigaction(sig, &action, std::ptr::null_mut()) == -1 {
                return Err(io::Error::last_os_error()).context("install Docker signal handler");
            }
        }
        if libc::sigprocmask(libc::SIG_BLOCK, &mask, std::ptr::null_mut()) == -1 {
            return Err(io::Error::last_os_error()).context("block Docker supervisor signals");
        }
        Ok(mask)
    }
}

pub(super) fn run_docker_namespace_supervisor(config: &DockerNamespaceConfig) -> Result<i32> {
    // SAFETY: PR_SET_DUMPABLE with argument 0 takes no pointers and hardens /proc/<pid>.
    unsafe {
        if libc::prctl(libc::PR_SET_DUMPABLE, 0) == -1 {
            return Err(io::Error::last_os_error()).context("mark Docker supervisor undumpable");
        }
    }
    let mask = install_and_block_supervisor_signals()?;
    let (mut alive_read, mut alive_write) =
        rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC)
            .map(|(r, w)| (File::from(r), File::from(w)))
            .context("create Docker PID-namespace liveness pipe")?;

    // SAFETY: This process is single-threaded; CLONE_NEWPID places the immediately
    // forked child as PID 1 of a dedicated Docker PID namespace.
    if unsafe { libc::unshare(libc::CLONE_NEWPID) } == -1 {
        return Err(io::Error::last_os_error()).context("unshare Docker child PID namespace");
    }

    // SAFETY: Single-threaded process; child never unwinds into the caller and
    // terminates exclusively via libc::_exit.
    let child_pid = unsafe { libc::fork() };
    if child_pid < 0 {
        return Err(io::Error::last_os_error()).context("fork Docker PID-namespace init");
    }
    if child_pid == 0 {
        drop(alive_write);
        docker_namespace_pid1_main(config, &mut alive_read, &mask);
    }

    drop(alive_read);
    // If the child exited early before reading, EPIPE is harmless and waitpid reaps it.
    let _ = alive_write.write_all(b"1");
    drop(alive_write);

    loop {
        if let Some(code) = try_wait_exact_child(child_pid)? {
            return Ok(code);
        }
        if let Some(sig) = wait_next_signal(&mask)
            && FORWARDED_SIGNALS.contains(&sig)
        {
            // SAFETY: child_pid is our direct un-reaped child process.
            unsafe {
                libc::kill(child_pid, sig);
            }
        }
    }
}

fn enter_private_docker_root_and_mount_proc(
    root_path: &Path,
    mode: RootSwitchMode,
) -> io::Result<()> {
    let proc_path = root_path.join("proc");
    let root_cstr = CString::new(root_path.as_os_str().as_bytes())
        .map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?;
    let proc_cstr = CString::new(proc_path.as_os_str().as_bytes())
        .map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?;
    let propagation = match mode {
        RootSwitchMode::MoveOverInitramfs => libc::MS_REC | libc::MS_SLAVE,
        #[cfg(test)]
        RootSwitchMode::PrivateChroot => libc::MS_REC | libc::MS_PRIVATE,
    };

    // SAFETY: All CStrings are NUL-terminated and live across their mount/chdir/chroot
    // calls inside the single-threaded child PID 1. Mounting proc after fork into
    // CLONE_NEWPID scopes /proc strictly to the Docker PID namespace before
    // moving root_path onto `/` (#5418, #8582).
    unsafe {
        if libc::unshare(libc::CLONE_NEWNS) == -1
            || libc::mount(
                std::ptr::null(),
                c"/".as_ptr(),
                std::ptr::null(),
                propagation,
                std::ptr::null(),
            ) == -1
            || libc::mount(
                c"proc".as_ptr(),
                proc_cstr.as_ptr(),
                c"proc".as_ptr(),
                libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
                c"".as_ptr().cast(),
            ) == -1
            || libc::chdir(root_cstr.as_ptr()) == -1
        {
            return Err(io::Error::last_os_error());
        }
        if matches!(mode, RootSwitchMode::MoveOverInitramfs)
            && libc::mount(
                c".".as_ptr(),
                c"/".as_ptr(),
                std::ptr::null(),
                libc::MS_MOVE,
                std::ptr::null(),
            ) == -1
        {
            return Err(io::Error::last_os_error());
        }
        if libc::chroot(c".".as_ptr()) == -1 || libc::chdir(c"/".as_ptr()) == -1 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

fn docker_namespace_pid1_main(
    config: &DockerNamespaceConfig,
    alive_read: &mut File,
    mask: &libc::sigset_t,
) -> ! {
    // SAFETY: Child PID 1 of the Docker PID namespace arms PDEATHSIG before checking
    // parent liveness over the CLOEXEC pipe, sets its comm to `docker-init`, and
    // exits via _exit on any invariant failure.
    unsafe {
        if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) == -1 || libc::getpid() != 1 {
            libc::_exit(111);
        }
        // Best-effort process hardening inside the namespace.
        let _ = libc::prctl(libc::PR_SET_DUMPABLE, 0);
        let _ = libc::prctl(
            libc::PR_SET_NAME,
            DOCKER_NAMESPACE_INIT_COMM.as_ptr().cast::<libc::c_char>(),
        );
    }

    let mut token = [0_u8; 1];
    if alive_read.read_exact(&mut token).is_err() {
        // Parent exited before PDEATHSIG took effect.
        unsafe { libc::_exit(112) };
    }

    if enter_private_docker_root_and_mount_proc(&config.root_path, config.root_switch).is_err() {
        unsafe { libc::_exit(113) };
    }

    let mut command = Command::new(&config.program);
    command
        .args(&config.args)
        .env_clear()
        .envs(config.envs.iter().map(|(k, v)| (k.as_str(), v.as_str())))
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    // SAFETY: Runs in the forked child before execve of dockerd, arming PDEATHSIG
    // and restoring an unblocked signal mask; caught handlers reset to SIG_DFL on execve.
    unsafe {
        command.pre_exec(|| {
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) == -1 {
                return Err(io::Error::last_os_error());
            }
            let mut empty: libc::sigset_t = std::mem::zeroed();
            if libc::sigemptyset(&mut empty) == -1
                || libc::sigprocmask(libc::SIG_SETMASK, &empty, std::ptr::null_mut()) == -1
            {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }

    let Ok(daemon) = command.spawn() else {
        unsafe { libc::_exit(114) };
    };
    let Ok(daemon_pid) = libc::pid_t::try_from(daemon.id()) else {
        unsafe { libc::_exit(115) };
    };
    // Reaped directly by waitpid(-1) in the namespace PID 1 loop below.
    std::mem::forget(daemon);

    loop {
        if let Some(code) = reap_children_until_daemon_exits(daemon_pid) {
            // Exiting namespace PID 1 causes the kernel to SIGKILL all remaining
            // processes in the Docker PID namespace immediately.
            unsafe { libc::_exit(code) };
        }
        if let Some(sig) = wait_next_signal(mask)
            && FORWARDED_SIGNALS.contains(&sig)
        {
            // SAFETY: daemon_pid is a live child inside this PID namespace until
            // reap_children_until_daemon_exits observes it.
            unsafe {
                libc::kill(daemon_pid, sig);
            }
        }
    }
}

fn exit_code_from_wait_status(status: libc::c_int) -> i32 {
    if libc::WIFEXITED(status) {
        libc::WEXITSTATUS(status)
    } else if libc::WIFSIGNALED(status) {
        128_i32.saturating_add(libc::WTERMSIG(status))
    } else {
        1
    }
}

fn try_wait_exact_child(pid: libc::pid_t) -> Result<Option<i32>> {
    let mut status: libc::c_int = 0;
    // SAFETY: waitpid writes only to `status` with WNOHANG for our direct child `pid`.
    let waited = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
    if waited == 0 {
        return Ok(None);
    }
    if waited < 0 {
        let error = io::Error::last_os_error();
        if error.raw_os_error() == Some(libc::EINTR) {
            return Ok(None);
        }
        return Err(error).context("wait for Docker PID-namespace init");
    }
    Ok(Some(exit_code_from_wait_status(status)))
}

fn reap_children_until_daemon_exits(daemon_pid: libc::pid_t) -> Option<i32> {
    loop {
        let mut status: libc::c_int = 0;
        // SAFETY: Namespace PID 1 reaps any terminated descendant without blocking.
        let pid = unsafe { libc::waitpid(-1, &mut status, libc::WNOHANG) };
        if pid <= 0 {
            return None;
        }
        if pid == daemon_pid {
            return Some(exit_code_from_wait_status(status));
        }
    }
}

fn wait_next_signal(mask: &libc::sigset_t) -> Option<libc::c_int> {
    let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
    // SAFETY: `mask` was initialized by sigemptyset/sigaddset and `info` is valid
    // writable storage for siginfo_t.
    let sig = unsafe { libc::sigwaitinfo(mask, &mut info) };
    if sig < 0 {
        return None;
    }
    Some(sig)
}

pub(super) fn ensure_docker_host_mount_confined(host_root: &Path) -> Result<()> {
    for relative in FORBIDDEN_DOCKER_HOST_PATHS {
        let candidate = host_root.join(relative);
        ensure!(
            fs::symlink_metadata(&candidate)
                .is_err_and(|error| error.kind() == io::ErrorKind::NotFound),
            "private Docker root exposed forbidden guest authority at {}",
            candidate.display()
        );
    }

    let proc_dir = host_root.join("proc");
    let pid1_comm = fs::read_to_string(proc_dir.join("1/comm"))
        .context("read Docker PID-namespace init comm")?;
    ensure!(
        pid1_comm.trim() == DOCKER_NAMESPACE_INIT_NAME,
        "Docker procfs PID 1 is {:?}, expected {:?}",
        pid1_comm.trim(),
        DOCKER_NAMESPACE_INIT_NAME
    );

    let mut observed_pids = 0_usize;
    for entry in fs::read_dir(&proc_dir).context("read Docker procfs")? {
        let entry = entry?;
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if !name.bytes().all(|byte| byte.is_ascii_digit()) {
            continue;
        }
        observed_pids = observed_pids.saturating_add(1);
        let proc_root = entry.path().join("root");
        for relative in FORBIDDEN_DOCKER_HOST_PATHS {
            let escaped = proc_root.join(relative);
            ensure!(
                fs::symlink_metadata(&escaped)
                    .is_err_and(|error| error.kind() == io::ErrorKind::NotFound),
                "Docker procfs PID {name} root escaped private Docker root via {}",
                escaped.display()
            );
        }
    }
    ensure!(
        observed_pids > 0,
        "Docker procfs exposed no numeric process entries"
    );
    ensure!(
        host_root.join("workspace").is_dir(),
        "private Docker root omitted the admitted workspace"
    );
    Ok(())
}

#[cfg(test)]
mod tests;
