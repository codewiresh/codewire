use std::ffi::OsString;
use std::fs::{self, OpenOptions};
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::process::Stdio;

use portable_pty::CommandBuilder;
use serde::Serialize;
use uuid::Uuid;
use zeroize::Zeroize as _;

#[cfg(test)]
use crate::config::DAEMON_AUTH_TOKEN_ENV;
use crate::env::is_internal_environment_name;

#[cfg(target_os = "linux")]
mod bootstrap;
pub mod hosted_root_exec;
mod projection;
#[cfg(target_os = "linux")]
pub(crate) use bootstrap::StartupProjectionIngress;
#[cfg(target_os = "linux")]
pub use bootstrap::{BOOTSTRAP_FINISH, BOOTSTRAP_PROJECTION_SOCKET_NAME, BootstrapPhase};
#[cfg(target_os = "linux")]
pub use codewire_workload_secrets::launcher::run_environment_launcher;
pub use hosted_root_exec::HostedRootExec;
use projection::LaunchRendezvous;

/// Own the PTY child during launch awaits, before its normal monitor exists.
/// Dropping a request must not strand a helper waiting for projection commit.
pub(crate) struct PtyLaunchGuard(Option<Box<dyn portable_pty::Child + Send + Sync>>);

impl PtyLaunchGuard {
    pub(crate) fn new(child: Box<dyn portable_pty::Child + Send + Sync>) -> Self {
        Self(Some(child))
    }
    pub(crate) fn process_id(&self) -> Option<u32> {
        self.0.as_ref().and_then(|child| child.process_id())
    }
    pub(crate) fn release(mut self) -> Box<dyn portable_pty::Child + Send + Sync> {
        self.0.take().expect("PTY launch child is owned")
    }
    pub(crate) async fn terminate_confirmed(&mut self, timeout: std::time::Duration) -> bool {
        self.terminate_confirmed_spending(&crate::confirm::CheckBudget::new(timeout))
            .await
    }

    /// [`Self::terminate_confirmed`], spending a cleanup's shared checks.
    pub(crate) async fn terminate_confirmed_spending(
        &mut self,
        budget: &crate::confirm::CheckBudget,
    ) -> bool {
        let Some(child) = self.0.as_mut() else {
            return true;
        };
        // A failed signal is not proof either way: the exact child may have
        // already exited. Only a successful reap establishes completion.
        let _ = child.kill();
        let reaped = crate::confirm::check_spending(budget, || match child.try_wait() {
            Ok(Some(_)) => Some(true),
            Err(_) => Some(false),
            Ok(None) => None,
        })
        .await
        .unwrap_or(false);
        if reaped {
            self.0 = None;
        } else {
            // The session's record keeps one closed message (#5929).
            tracing::warn!("session leader was not reaped within its cleanup checks");
        }
        reaped
    }
}
impl Drop for PtyLaunchGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            // This drainer owns the exact child even if the requesting future
            // or Tokio runtime is dropped; it cannot unlink another launch.
            let _ = std::thread::Builder::new()
                .name("cw-launch-reap".into())
                .spawn(move || {
                    let _ = child.wait();
                });
        }
    }
}

const MAX_PROCESS_SPEC_BYTES: usize = 1024 * 1024;

/// Requested OS user for a single exec/PTY session (#7875).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ExecUser {
    #[default]
    Default,
    Root,
}

impl ExecUser {
    pub fn parse(value: &str) -> io::Result<Self> {
        match value {
            "" => Ok(Self::Default),
            "root" => Ok(Self::Root),
            _ => Err(invalid_input(
                "unsupported exec user; expected empty or \"root\"",
            )),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProcessExecution {
    Native,
    NativeWithRootExec(Box<HostedRootExec>),
    Runc(Box<RuncExecution>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuncExecution {
    pub helper_path: PathBuf,
    pub process_directory: PathBuf,
    pub container_id: String,
    pub process_wrapper: Vec<String>,
    pub default_shell: String,
    pub base_environment: Vec<String>,
    pub uid: u32,
    pub gid: u32,
    pub additional_gids: Vec<u32>,
    /// The pinned network namespace the workload container joins, which
    /// `ForwardTcp` connects inside (#3025).
    pub network_namespace: PathBuf,
    /// The workload may become root through a setuid program such as `sudo`
    /// (`docs/dev/LINUX-LOCAL-VMS.md`, "Root and sudo in a VM", #5464). A
    /// process still starts with no capabilities either way.
    pub workload_may_become_root: bool,
    /// The workload container's root filesystem as the daemon sees it. The
    /// daemon only looks there for what the image holds; it runs nothing
    /// from it and writes nothing to it.
    pub workload_root: PathBuf,
}

/// The capability bounding set a VM workload that may become root keeps: the
/// OCI runtime's default plus the in-VM CRIU checkpoint/restore capabilities
/// (`CAP_CHECKPOINT_RESTORE`, `CAP_DAC_READ_SEARCH`, `CAP_NET_ADMIN`,
/// `CAP_SYS_ADMIN`, `CAP_SYS_PTRACE`, `CAP_SYS_RESOURCE`). Only ever applied
/// inside KVM/VZ guest VMs where the VM and host egress broker form the hard
/// boundary (never on gVisor or `commodity` Pods). Never includes
/// `CAP_SYS_MODULE`, `CAP_SYS_RAWIO`, or `CAP_SYS_BOOT`.
pub const WORKLOAD_ROOT_CAPABILITIES: [&str; 20] = [
    "CAP_AUDIT_WRITE",
    "CAP_CHECKPOINT_RESTORE",
    "CAP_CHOWN",
    "CAP_DAC_OVERRIDE",
    "CAP_DAC_READ_SEARCH",
    "CAP_FOWNER",
    "CAP_FSETID",
    "CAP_KILL",
    "CAP_MKNOD",
    "CAP_NET_ADMIN",
    "CAP_NET_BIND_SERVICE",
    "CAP_NET_RAW",
    "CAP_SETFCAP",
    "CAP_SETGID",
    "CAP_SETPCAP",
    "CAP_SETUID",
    "CAP_SYS_ADMIN",
    "CAP_SYS_CHROOT",
    "CAP_SYS_PTRACE",
    "CAP_SYS_RESOURCE",
];

impl ProcessExecution {
    /// Where `path`, absolute inside the workload, is for the daemon: the
    /// same path where the daemon runs in the workload's own filesystem.
    pub fn workload_path(&self, path: &str) -> PathBuf {
        match self {
            Self::Native | Self::NativeWithRootExec(_) => PathBuf::from(path),
            Self::Runc(config) => config.workload_root.join(path.trim_start_matches('/')),
        }
    }

    pub fn default_shell(&self, native: impl FnOnce() -> String) -> String {
        match self {
            Self::Native | Self::NativeWithRootExec(_) => native(),
            Self::Runc(config) => config.default_shell.clone(),
        }
    }

    pub fn base_environment(
        &self,
        native: impl IntoIterator<Item = (String, String)>,
    ) -> Vec<(String, String)> {
        match self {
            Self::Native | Self::NativeWithRootExec(_) => native.into_iter().collect(),
            Self::Runc(config) => config
                .base_environment
                .iter()
                .filter_map(|entry| {
                    let (key, value) = entry.split_once('=')?;
                    Some((key.to_owned(), value.to_owned()))
                })
                .collect(),
        }
    }
}

pub struct PreparedProcess {
    program: OsString,
    arguments: Vec<OsString>,
    current_directory: PathBuf,
    environment: Vec<(String, String)>,
    pending_process_spec: Option<PathBuf>,
    launch: Option<LaunchRendezvous>,
    /// Set just before the launcher is told to execute (#2769).
    launch_committed: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl std::fmt::Debug for PreparedProcess {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PreparedProcess")
            .field("program", &self.program)
            .field("arguments", &self.arguments)
            .field("current_directory", &self.current_directory)
            .field(
                "environment_keys",
                &self
                    .environment
                    .iter()
                    .map(|(key, _)| key)
                    .collect::<Vec<_>>(),
            )
            .field("pending_process_spec", &self.pending_process_spec)
            .finish()
    }
}

impl PreparedProcess {
    #[cfg(test)]
    pub(crate) fn launch_rendezvous_absent_for_test(&self) -> bool {
        self.launch.is_none()
    }

    pub fn prepare(
        execution: &ProcessExecution,
        command: &[String],
        working_directory: &str,
        environment: &[String],
        terminal: bool,
        width: u16,
        height: u16,
    ) -> io::Result<Self> {
        Self::prepare_for_user(
            execution,
            ExecUser::Default,
            command,
            working_directory,
            environment,
            terminal,
            width,
            height,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn prepare_for_user(
        execution: &ProcessExecution,
        user: ExecUser,
        command: &[String],
        working_directory: &str,
        environment: &[String],
        terminal: bool,
        width: u16,
        height: u16,
    ) -> io::Result<Self> {
        if command.is_empty() || command[0].is_empty() {
            return Err(invalid_input("process command is empty"));
        }
        match execution {
            ProcessExecution::Native | ProcessExecution::NativeWithRootExec(_) => {
                if user == ExecUser::Root {
                    #[cfg(unix)]
                    let already_root = unsafe { libc::geteuid() } == 0;
                    #[cfg(not(unix))]
                    let already_root = false;
                    if !already_root {
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            "root execution is not available in this environment",
                        ));
                    }
                }
                Ok(Self {
                    program: OsString::from(&command[0]),
                    arguments: command[1..].iter().map(OsString::from).collect(),
                    current_directory: PathBuf::from(working_directory),
                    environment: split_environment(environment),
                    pending_process_spec: None,
                    launch: None,
                    launch_committed: Default::default(),
                })
            }
            ProcessExecution::Runc(config) => prepare_runc(
                config,
                user,
                command,
                working_directory,
                environment,
                terminal,
                width,
                height,
            ),
        }
    }

    pub(crate) fn spawn_error_context(&self, err: &impl std::fmt::Display) -> String {
        format!(
            "spawn {} (cwd {}): {err}",
            Path::new(&self.program).display(),
            self.current_directory.display()
        )
    }

    pub fn tokio_command(&self) -> tokio::process::Command {
        let mut command = tokio::process::Command::new(&self.program);
        command
            .args(&self.arguments)
            .current_dir(&self.current_directory)
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        for (key, value) in &self.environment {
            command.env(key, value);
        }
        #[cfg(unix)]
        // SAFETY: `reset_session_signals` runs between fork and exec and calls
        // only async-signal-safe libc functions without allocating.
        unsafe {
            command.pre_exec(reset_session_signals);
        }
        command
    }

    /// Build a PTY command. `portable_pty`'s Unix spawn resets `SIGCHLD`,
    /// `SIGHUP`, `SIGINT`, `SIGQUIT`, `SIGTERM`, `SIGALRM`, and the signal
    /// mask between fork and exec, matching [`Self::tokio_command`].
    pub fn pty_command(&self) -> CommandBuilder {
        let mut command = CommandBuilder::new(&self.program);
        command.args(&self.arguments);
        command.cwd(&self.current_directory);
        command.env_clear();
        if self.pending_process_spec.is_some() {
            // portable-pty always injects SHELL when it materializes a Unix
            // Command, even after env_clear. Bind that unavoidable helper-only
            // value to the sealed executable; the helper validates and clears
            // it before execing runc.
            command.env("SHELL", &self.program);
        } else {
            for (key, value) in &self.environment {
                command.env(key, value);
            }
        }
        command
    }

    /// The child now owns the spec: the helper opens and unlinks it. The
    /// returned guard removes it only once the caller drops it, so a caller
    /// must keep it until the child has exited, not merely until the launch
    /// returns (#4651). A launch with no rendezvous never waits for the
    /// helper, so dropping it earlier can remove the spec before the helper
    /// opens it. Before this call, this owner's drop removes the spec.
    #[must_use = "keep the guard until the child exits, or its runc spec may vanish first"]
    pub fn spawned(&mut self) -> ProcessSpecCleanup {
        ProcessSpecCleanup(self.pending_process_spec.take())
    }

    /// Whether the launcher was told to execute (#2769). After that, a
    /// failure or cancellation is never a denial: the program may have
    /// started.
    pub(crate) fn launch_committed(&self) -> bool {
        self.launch_committed
            .load(std::sync::atomic::Ordering::SeqCst)
    }
    /// Complete the exact-child rendezvous before the caller marks it Running.
    /// Cancellation drops the relay future and its existing bridge budget guard.
    pub(crate) async fn project_spawned(&mut self, pid: Option<u32>) -> io::Result<()> {
        if let Some(launch) = self.launch.take() {
            launch
                .deliver(pid.ok_or_else(|| invalid_input("launcher PID unavailable"))?)
                .await?;
        }
        Ok(())
    }
}

/// Removes a launched child's private runc process specification when dropped,
/// if the helper hasn't already unlinked it (#4651).
#[derive(Debug, Default)]
pub struct ProcessSpecCleanup(Option<PathBuf>);

impl Drop for ProcessSpecCleanup {
    fn drop(&mut self) {
        if let Some(path) = self.0.take() {
            let _ = fs::remove_file(path); // Already gone once the helper unlinked it.
        }
    }
}

impl Drop for PreparedProcess {
    fn drop(&mut self) {
        for (_, value) in &mut self.environment {
            value.zeroize();
        }
        if let Some(path) = self.pending_process_spec.take() {
            let _ = fs::remove_file(path);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn prepare_runc(
    config: &RuncExecution,
    user: ExecUser,
    command: &[String],
    working_directory: &str,
    environment: &[String],
    terminal: bool,
    width: u16,
    height: u16,
) -> io::Result<PreparedProcess> {
    validate_runc_config(config)?;
    if !working_directory.starts_with('/') {
        return Err(invalid_input(
            "runc process working directory is not absolute",
        ));
    }
    let mut args = config.process_wrapper.clone();
    args.extend_from_slice(command);
    let (process_user, capabilities, no_new_privileges) = match user {
        ExecUser::Default => (
            ProcessUser {
                uid: config.uid,
                gid: config.gid,
                additional_gids: config.additional_gids.clone(),
            },
            ProcessCapabilities::for_workload(config.workload_may_become_root),
            !config.workload_may_become_root,
        ),
        ExecUser::Root => {
            if !config.workload_may_become_root {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "root execution is not allowed in this environment",
                ));
            }
            (
                ProcessUser {
                    uid: 0,
                    gid: 0,
                    additional_gids: Vec::new(),
                },
                ProcessCapabilities::for_root(),
                false,
            )
        }
    };
    let process_spec = RuncProcessSpec {
        terminal,
        console_size: terminal.then_some(ConsoleSize { height, width }),
        user: process_user,
        args,
        env: environment
            .iter()
            .filter(|entry| !is_internal_environment_entry(entry))
            .cloned()
            .collect(),
        cwd: working_directory.to_owned(),
        capabilities,
        no_new_privileges,
    };
    let bytes = serde_json::to_vec(&process_spec)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    if bytes.is_empty() || bytes.len() > MAX_PROCESS_SPEC_BYTES {
        return Err(invalid_input("runc process specification is too large"));
    }
    validate_process_directory(&config.process_directory)?;
    let path = config
        .process_directory
        .join(format!("{}.json", Uuid::new_v4()));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut file = options.open(&path).map_err(|error| {
        io::Error::new(
            error.kind(),
            format!("create runc process spec {}: {error}", path.display()),
        )
    })?;
    file.write_all(&bytes)?;
    file.sync_all()?;
    drop(file);

    Ok(PreparedProcess {
        program: config.helper_path.as_os_str().to_owned(),
        arguments: vec![
            OsString::from("runc-exec"),
            OsString::from(&config.container_id),
            path.as_os_str().to_owned(),
        ],
        current_directory: PathBuf::from("/"),
        environment: Vec::new(),
        pending_process_spec: Some(path),
        launch: None,
        launch_committed: Default::default(),
    })
}

fn validate_runc_config(config: &RuncExecution) -> io::Result<()> {
    if !config.helper_path.is_absolute()
        || !config.process_directory.is_absolute()
        || config.process_wrapper.is_empty()
        || !config.process_wrapper[0].starts_with('/')
        || config.process_wrapper.iter().any(String::is_empty)
        || config.default_shell.is_empty()
        || !config.default_shell.starts_with('/')
        || config.container_id.is_empty()
        || config.container_id.len() > 64
        || !config
            .container_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    {
        return Err(invalid_input("invalid runc execution configuration"));
    }
    Ok(())
}

/// Create the owner-private process directory when it is missing, then apply
/// the same check every launch applies. Idempotent across daemon restarts; an
/// existing directory is never replaced or loosened.
pub fn ensure_process_directory(path: &Path) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        builder.mode(0o700);
    }
    match builder.create(path) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) => {
            return Err(io::Error::new(
                error.kind(),
                format!("create process directory {}: {error}", path.display()),
            ));
        }
    }
    validate_process_directory(path)
}

fn validate_process_directory(path: &Path) -> io::Result<()> {
    let metadata = fs::symlink_metadata(path).map_err(|error| {
        io::Error::new(
            error.kind(),
            format!("process directory {}: {error}", path.display()),
        )
    })?;
    if !metadata.file_type().is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("process directory {} is not a directory", path.display()),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        if metadata.uid() != unsafe { libc::geteuid() }
            || metadata.permissions().mode() & 0o777 != 0o700
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("process directory {} is not owner-private", path.display()),
            ));
        }
    }
    Ok(())
}

fn split_environment(environment: &[String]) -> Vec<(String, String)> {
    environment
        .iter()
        .filter_map(|entry| {
            let (key, value) = entry.split_once('=')?;
            if is_internal_environment_name(key) {
                return None;
            }
            Some((key.to_owned(), value.to_owned()))
        })
        .collect()
}

fn is_internal_environment_entry(entry: &str) -> bool {
    entry
        .split_once('=')
        .is_some_and(|(key, _)| is_internal_environment_name(key))
}

fn invalid_input(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RuncProcessSpec {
    terminal: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    console_size: Option<ConsoleSize>,
    user: ProcessUser,
    args: Vec<String>,
    env: Vec<String>,
    cwd: String,
    capabilities: ProcessCapabilities,
    no_new_privileges: bool,
}

#[derive(Serialize)]
struct ConsoleSize {
    height: u16,
    width: u16,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ProcessUser {
    uid: u32,
    gid: u32,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    additional_gids: Vec<u32>,
}

#[derive(Default, Serialize)]
#[serde(rename_all = "camelCase")]
struct ProcessCapabilities {
    bounding: Vec<String>,
    effective: Vec<String>,
    inheritable: Vec<String>,
    permitted: Vec<String>,
    ambient: Vec<String>,
}

impl ProcessCapabilities {
    /// None held; with `may_become_root`, a setuid exec may raise
    /// [`WORKLOAD_ROOT_CAPABILITIES`] and nothing else.
    fn for_workload(may_become_root: bool) -> Self {
        let bounding = if may_become_root {
            WORKLOAD_ROOT_CAPABILITIES.map(str::to_owned).to_vec()
        } else {
            Vec::new()
        };
        Self {
            bounding,
            ..Self::default()
        }
    }

    /// Capabilities for opt-in `user="root"` execution inside a VM workload
    /// container: bounded to [`WORKLOAD_ROOT_CAPABILITIES`] (never includes
    /// `CAP_SYS_MODULE`, `CAP_SYS_RAWIO`, or `CAP_SYS_BOOT`).
    fn for_root() -> Self {
        let caps = WORKLOAD_ROOT_CAPABILITIES.map(str::to_owned).to_vec();
        Self {
            bounding: caps.clone(),
            effective: caps.clone(),
            permitted: caps,
            ..Self::default()
        }
    }
}

/// Reset inherited signal dispositions and mask between fork and exec so
/// sessions started from a daemon whose `SIGHUP` or `SIGTERM` is ignored
/// (for example under `nohup` or a supervisor) still respond to hangup and
/// termination signals normally.
#[cfg(unix)]
fn reset_session_signals() -> io::Result<()> {
    // SAFETY: invoked between fork and exec; `signal`, `sigemptyset`, and
    // `sigprocmask` are async-signal-safe and touch only stack memory.
    unsafe {
        for signo in [
            libc::SIGCHLD,
            libc::SIGHUP,
            libc::SIGINT,
            libc::SIGQUIT,
            libc::SIGTERM,
            libc::SIGALRM,
        ] {
            libc::signal(signo, libc::SIG_DFL);
        }
        let mut empty_set = std::mem::MaybeUninit::<libc::sigset_t>::uninit();
        if libc::sigemptyset(empty_set.as_mut_ptr()) == 0 {
            libc::sigprocmask(libc::SIG_SETMASK, empty_set.as_ptr(), std::ptr::null_mut());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;
    use std::os::unix::fs::PermissionsExt as _;

    use super::*;

    #[derive(Clone, Debug)]
    struct CleanupChild {
        reaped: bool,
        wait_error: bool,
    }

    impl portable_pty::ChildKiller for CleanupChild {
        fn kill(&mut self) -> io::Result<()> {
            Err(io::Error::other("synthetic signal failure"))
        }

        fn clone_killer(&self) -> Box<dyn portable_pty::ChildKiller + Send + Sync> {
            Box::new(self.clone())
        }
    }

    impl portable_pty::Child for CleanupChild {
        fn try_wait(&mut self) -> io::Result<Option<portable_pty::ExitStatus>> {
            if self.wait_error {
                return Err(io::Error::other("synthetic reap failure"));
            }
            Ok(self
                .reaped
                .then(|| portable_pty::ExitStatus::with_exit_code(0)))
        }

        fn wait(&mut self) -> io::Result<portable_pty::ExitStatus> {
            Err(io::Error::other("synthetic child has no OS process"))
        }

        fn process_id(&self) -> Option<u32> {
            None
        }
    }

    #[tokio::test]
    async fn launch_cleanup_accepts_confirmed_reap_even_when_signal_races_exit() {
        let mut child = PtyLaunchGuard::new(Box::new(CleanupChild {
            reaped: true,
            wait_error: false,
        }));
        assert!(child.terminate_confirmed(std::time::Duration::ZERO).await);
        assert!(child.0.is_none());
    }

    #[tokio::test]
    async fn launch_cleanup_timeout_is_not_reap_confirmation() {
        let mut child = PtyLaunchGuard::new(Box::new(CleanupChild {
            reaped: false,
            wait_error: false,
        }));
        assert!(!child.terminate_confirmed(std::time::Duration::ZERO).await);
        assert!(child.0.is_some(), "the exact child remains guarded");
    }

    #[tokio::test]
    async fn launch_cleanup_wait_error_is_not_reap_confirmation() {
        let mut child = PtyLaunchGuard::new(Box::new(CleanupChild {
            reaped: false,
            wait_error: true,
        }));
        assert!(
            !child
                .terminate_confirmed(std::time::Duration::from_secs(1))
                .await
        );
        assert!(child.0.is_some(), "the exact child remains guarded");
    }

    #[test]
    fn process_directory_is_created_private_once_and_never_loosened_or_followed() {
        let parent = tempfile::tempdir().unwrap();
        let directory = parent.path().join("processes");
        ensure_process_directory(&directory).unwrap();
        let mode = fs::symlink_metadata(&directory)
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o700);
        let marker = directory.join("pending.json");
        fs::write(&marker, b"{}").unwrap();
        ensure_process_directory(&directory).unwrap();
        assert!(
            marker.exists(),
            "an existing directory is reused, not replaced"
        );

        fs::set_permissions(&directory, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(
            ensure_process_directory(&directory).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        let link = parent.path().join("linked");
        std::os::unix::fs::symlink(&directory, &link).unwrap();
        assert_eq!(
            ensure_process_directory(&link).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        let missing_dir = parent.path().join("missing/processes");
        let missing_err = ensure_process_directory(&missing_dir).unwrap_err();
        assert_eq!(missing_err.kind(), io::ErrorKind::NotFound);
        assert!(
            missing_err
                .to_string()
                .contains(&missing_dir.display().to_string()),
            "missing process directory error must name the missing path: {missing_err}"
        );
        let validate_err = validate_process_directory(&missing_dir).unwrap_err();
        assert_eq!(validate_err.kind(), io::ErrorKind::NotFound);
        assert!(
            validate_err
                .to_string()
                .contains(&missing_dir.display().to_string()),
            "validate_process_directory error must name the missing path: {validate_err}"
        );
    }

    #[test]
    fn runc_process_values_live_only_in_owner_private_tmpfs_spec() {
        let directory = tempfile::tempdir().unwrap();
        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let execution = ProcessExecution::Runc(Box::new(RuncExecution {
            helper_path: PathBuf::from("/init"),
            process_directory: directory.path().to_owned(),
            container_id: "codewire-workspace".into(),
            process_wrapper: vec!["/run/codewire-runtime/init".into(), "workspace-exec".into()],
            default_shell: "/bin/bash".into(),
            base_environment: vec!["PATH=/usr/bin:/bin".into()],
            uid: 1000,
            gid: 1000,
            additional_gids: vec![27],
            network_namespace: "/run/codewire/netns/workspace".into(),
            workload_may_become_root: false,
            workload_root: "/generation/merged".into(),
        }));
        let secret = "CW_TEST_SECRET=not-on-helper-command";
        let daemon_auth = format!("{DAEMON_AUTH_TOKEN_ENV}=must-not-enter-child");
        let managed_selection = format!(
            "{}=must-not-enter-child",
            crate::config::MANAGED_CREDENTIAL_CLIENTS_ENV
        );
        let prepared = PreparedProcess::prepare(
            &execution,
            &["/bin/sh".into(), "-lc".into(), "id".into()],
            "/workspace",
            &[secret.into(), daemon_auth, managed_selection],
            true,
            120,
            40,
        )
        .unwrap();

        assert_eq!(prepared.program, OsStr::new("/init"));
        assert!(
            prepared
                .arguments
                .iter()
                .all(|argument| !argument.to_string_lossy().contains("not-on-helper-command"))
        );
        assert!(prepared.environment.is_empty());
        assert_eq!(
            prepared.pty_command().get_env("SHELL"),
            Some(OsStr::new("/init"))
        );
        let spec_path = prepared.pending_process_spec.as_ref().unwrap().clone();
        let metadata = fs::symlink_metadata(&spec_path).unwrap();
        assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
        let value: serde_json::Value =
            serde_json::from_slice(&fs::read(&spec_path).unwrap()).unwrap();
        assert_eq!(value["env"], serde_json::json!([secret]));
        assert_eq!(
            value["args"],
            serde_json::json!([
                "/run/codewire-runtime/init",
                "workspace-exec",
                "/bin/sh",
                "-lc",
                "id"
            ])
        );
        assert_eq!(value["terminal"], true);
        assert_eq!(value["consoleSize"]["width"], 120);
        assert_eq!(value["user"]["uid"], 1000);
        drop(prepared);
        assert!(!spec_path.exists());
    }

    #[test]
    fn native_process_drops_internal_daemon_configuration_from_supplied_environment() {
        let prepared = PreparedProcess::prepare(
            &ProcessExecution::Native,
            &["/usr/bin/env".into()],
            "/",
            &[
                "VISIBLE=value".into(),
                format!("{DAEMON_AUTH_TOKEN_ENV}=must-not-enter-child"),
                format!(
                    "{}=must-not-enter-child",
                    crate::config::MANAGED_CREDENTIAL_CLIENTS_ENV
                ),
            ],
            false,
            0,
            0,
        )
        .unwrap();

        assert_eq!(
            prepared.environment,
            vec![("VISIBLE".into(), "value".into())]
        );
    }

    #[test]
    fn runc_rejects_non_private_process_directories() {
        let directory = tempfile::tempdir().unwrap();
        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o755)).unwrap();
        let execution = ProcessExecution::Runc(Box::new(RuncExecution {
            helper_path: PathBuf::from("/init"),
            process_directory: directory.path().to_owned(),
            container_id: "codewire-workspace".into(),
            process_wrapper: vec!["/run/codewire-runtime/init".into(), "workspace-exec".into()],
            default_shell: "/bin/sh".into(),
            base_environment: Vec::new(),
            uid: 0,
            gid: 0,
            additional_gids: Vec::new(),
            network_namespace: "/run/codewire/netns/workspace".into(),
            workload_may_become_root: false,
            workload_root: "/generation/merged".into(),
        }));
        let error =
            PreparedProcess::prepare(&execution, &["/bin/sh".into()], "/", &[], false, 0, 0)
                .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    }

    /// #5464, #7119: a workload that may become root starts with no
    /// capabilities and no no-new-privileges, so only a setuid exec such as
    /// `sudo` raises them, and never past `WORKLOAD_ROOT_CAPABILITIES`; one
    /// that may not keeps no-new-privileges and an empty bounding set.
    #[test]
    fn a_session_may_become_root_only_through_a_setuid_exec_when_allowed() {
        for may_become_root in [true, false] {
            let directory = tempfile::tempdir().unwrap();
            fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
            let execution = ProcessExecution::Runc(Box::new(RuncExecution {
                helper_path: PathBuf::from("/init"),
                process_directory: directory.path().to_owned(),
                container_id: "codewire-workspace".into(),
                process_wrapper: vec!["/run/codewire-runtime/init".into(), "workspace-exec".into()],
                default_shell: "/bin/bash".into(),
                base_environment: Vec::new(),
                uid: 1000,
                gid: 1000,
                additional_gids: Vec::new(),
                network_namespace: "/run/codewire/netns/workspace".into(),
                workload_may_become_root: may_become_root,
                workload_root: "/generation/merged".into(),
            }));
            let prepared = PreparedProcess::prepare(
                &execution,
                &["/bin/sh".into()],
                "/workspace",
                &[],
                false,
                0,
                0,
            )
            .unwrap();
            let spec_path = prepared.pending_process_spec.as_ref().unwrap().clone();
            let value: serde_json::Value =
                serde_json::from_slice(&fs::read(&spec_path).unwrap()).unwrap();
            assert_eq!(value["noNewPrivileges"], !may_become_root);
            let expected_bounding: Vec<&str> = if may_become_root {
                WORKLOAD_ROOT_CAPABILITIES.to_vec()
            } else {
                Vec::new()
            };
            assert_eq!(
                value["capabilities"]["bounding"],
                serde_json::json!(expected_bounding)
            );
            for held in ["effective", "permitted", "inheritable", "ambient"] {
                assert_eq!(value["capabilities"][held], serde_json::json!([]), "{held}");
            }
            for criu_cap in [
                "CAP_CHECKPOINT_RESTORE",
                "CAP_DAC_READ_SEARCH",
                "CAP_NET_ADMIN",
                "CAP_SYS_ADMIN",
                "CAP_SYS_PTRACE",
                "CAP_SYS_RESOURCE",
            ] {
                assert!(
                    WORKLOAD_ROOT_CAPABILITIES.contains(&criu_cap),
                    "{criu_cap} must be in WORKLOAD_ROOT_CAPABILITIES"
                );
                let bounding = value["capabilities"]["bounding"].as_array().unwrap();
                assert_eq!(
                    bounding.contains(&serde_json::json!(criu_cap)),
                    may_become_root,
                    "{criu_cap} bounding presence must match may_become_root={may_become_root}"
                );
            }
            for forbidden in [
                "CAP_SYS_MODULE",
                "CAP_SYS_RAWIO",
                "CAP_SYS_BOOT",
                "CAP_SYS_TIME",
                "CAP_SYSLOG",
                "CAP_PERFMON",
                "CAP_BPF",
            ] {
                assert!(
                    !WORKLOAD_ROOT_CAPABILITIES.contains(&forbidden),
                    "{forbidden} must never be in WORKLOAD_ROOT_CAPABILITIES"
                );
            }
            assert_eq!(value["user"]["uid"], 1000);
        }
    }

    #[test]
    fn exec_user_parse_accepts_empty_and_root_only() {
        assert_eq!(ExecUser::parse("").unwrap(), ExecUser::Default);
        assert_eq!(ExecUser::parse("root").unwrap(), ExecUser::Root);
        for invalid in ["codewire", "0", "ROOT", "nobody", "root "] {
            let err = ExecUser::parse(invalid).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput, "{invalid}");
        }
    }

    #[test]
    fn runc_root_exec_sets_uid_zero_and_root_capabilities() {
        let directory = tempfile::tempdir().unwrap();
        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let execution = ProcessExecution::Runc(Box::new(RuncExecution {
            helper_path: PathBuf::from("/init"),
            process_directory: directory.path().to_owned(),
            container_id: "codewire-workspace".into(),
            process_wrapper: vec!["/run/codewire-runtime/init".into(), "workspace-exec".into()],
            default_shell: "/bin/sh".into(),
            base_environment: Vec::new(),
            uid: 1000,
            gid: 1000,
            additional_gids: vec![1000],
            network_namespace: "/run/codewire/netns/workspace".into(),
            workload_may_become_root: true,
            workload_root: "/generation/merged".into(),
        }));

        let root_prepared = PreparedProcess::prepare_for_user(
            &execution,
            ExecUser::Root,
            &["/bin/sh".into(), "-c".into(), "mkdir -p /logs/agent".into()],
            "/workspace",
            &["HOME=/root".into(), "USER=root".into()],
            false,
            0,
            0,
        )
        .unwrap();
        let spec_path = root_prepared.pending_process_spec.as_ref().unwrap();
        let value: serde_json::Value =
            serde_json::from_slice(&fs::read(spec_path).unwrap()).unwrap();
        assert_eq!(value["user"]["uid"], 0);
        assert_eq!(value["user"]["gid"], 0);
        assert!(value["user"].get("additionalGids").is_none());
        assert_eq!(value["noNewPrivileges"], false);
        for set in ["bounding", "effective", "permitted"] {
            assert_eq!(
                value["capabilities"][set],
                serde_json::json!(WORKLOAD_ROOT_CAPABILITIES),
                "{set}"
            );
        }
        assert_eq!(value["capabilities"]["inheritable"], serde_json::json!([]));
        assert_eq!(value["capabilities"]["ambient"], serde_json::json!([]));
    }

    #[test]
    fn runc_root_exec_refused_when_workload_may_not_become_root() {
        let directory = tempfile::tempdir().unwrap();
        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let execution = ProcessExecution::Runc(Box::new(RuncExecution {
            helper_path: PathBuf::from("/init"),
            process_directory: directory.path().to_owned(),
            container_id: "codewire-workspace".into(),
            process_wrapper: vec!["/run/codewire-runtime/init".into(), "workspace-exec".into()],
            default_shell: "/bin/sh".into(),
            base_environment: Vec::new(),
            uid: 1000,
            gid: 1000,
            additional_gids: vec![1000],
            network_namespace: "/run/codewire/netns/workspace".into(),
            workload_may_become_root: false,
            workload_root: "/generation/merged".into(),
        }));

        let err = PreparedProcess::prepare_for_user(
            &execution,
            ExecUser::Root,
            &["/bin/id".into()],
            "/workspace",
            &[],
            false,
            0,
            0,
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    }

    #[test]
    fn native_root_exec_refused_without_relay_when_non_root() {
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        let err = PreparedProcess::prepare_for_user(
            &ProcessExecution::Native,
            ExecUser::Root,
            &["/bin/id".into()],
            "/",
            &[],
            false,
            0,
            0,
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    }

    #[tokio::test]
    async fn hosted_root_exec_child_roundtrip_over_unix_socket() {
        use std::io::{Read as _, Write as _};
        use std::os::unix::net::UnixListener;
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let dir = tempfile::tempdir().unwrap();
        let sock_path = dir.path().join("exec.sock");
        let listener = UnixListener::bind(&sock_path).unwrap();
        let expected_token = "a".repeat(64);
        let server_token = expected_token.clone();

        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let (req, [stdin_fd, stdout_fd, stderr_fd]) =
                hosted_root_exec::recv_request_with_fds(&stream).unwrap();
            assert_eq!(req.token, server_token);
            assert_eq!(req.command, vec!["echo", "hi"]);
            assert_eq!(req.working_dir, "/workspace");

            let started = format!(
                "{}\n",
                serde_json::to_string(&hosted_root_exec::RootExecReply::Started).unwrap()
            );
            stream.write_all(started.as_bytes()).unwrap();

            let mut stdin_file = fs::File::from(stdin_fd);
            let mut input = String::new();
            stdin_file.read_to_string(&mut input).unwrap();

            let mut stdout_file = fs::File::from(stdout_fd);
            write!(stdout_file, "out:{input}").unwrap();
            drop(stdout_file);

            let mut stderr_file = fs::File::from(stderr_fd);
            stderr_file.write_all(b"err:ok").unwrap();
            drop(stderr_file);

            let exit = format!(
                "{}\n",
                serde_json::to_string(&hosted_root_exec::RootExecReply::Exit { code: 7 }).unwrap()
            );
            stream.write_all(exit.as_bytes()).unwrap();
        });

        let relay = HostedRootExec {
            socket_path: sock_path,
            token: expected_token,
            default_root: false,
        };
        assert!(!format!("{relay:?}").contains(&"a".repeat(64)));

        let mut child = hosted_root_exec::HostedRootExecChild::spawn(
            &relay,
            &["echo".into(), "hi".into()],
            "/workspace",
            &["HOME=/root".into()],
        )
        .await
        .unwrap();

        let mut stdin = child.stdin.take().unwrap();
        stdin.write_all(b"hello-root").await.unwrap();
        stdin.shutdown().await.unwrap();
        drop(stdin);

        let mut stdout = child.stdout.take().unwrap();
        let mut out_buf = String::new();
        stdout.read_to_string(&mut out_buf).await.unwrap();

        let mut stderr = child.stderr.take().unwrap();
        let mut err_buf = String::new();
        stderr.read_to_string(&mut err_buf).await.unwrap();

        let code = child.wait().await.unwrap();
        server.join().unwrap();

        assert_eq!(out_buf, "out:hello-root");
        assert_eq!(err_buf, "err:ok");
        assert_eq!(code, 7);
    }

    #[test]
    fn hosted_root_exec_default_root_routing_and_internal_env_boundary() {
        let default_root_relay = HostedRootExec {
            socket_path: PathBuf::from("/run/codewire-hosted/root-exec/exec.sock"),
            token: "b".repeat(64),
            default_root: true,
        };
        assert!(default_root_relay.should_use_root_exec(ExecUser::Default, false));
        assert!(default_root_relay.should_use_root_exec(ExecUser::Root, false));
        // Projected application secrets never execute as root.
        assert!(!default_root_relay.should_use_root_exec(ExecUser::Default, true));
        assert!(!default_root_relay.should_use_root_exec(ExecUser::Root, true));

        let opt_in_only_relay = HostedRootExec {
            socket_path: PathBuf::from("/run/codewire-hosted/root-exec/exec.sock"),
            token: "c".repeat(64),
            default_root: false,
        };
        assert!(!opt_in_only_relay.should_use_root_exec(ExecUser::Default, false));
        assert!(opt_in_only_relay.should_use_root_exec(ExecUser::Root, false));
        assert!(!opt_in_only_relay.should_use_root_exec(ExecUser::Root, true));

        // Internal daemon env var controlling default root mode is stripped
        // from every child environment.
        assert!(crate::env::is_internal_environment_name(
            codewire_daemon_proto::HOSTED_ROOT_EXEC_DEFAULT_ROOT_ENV
        ));
    }
}
