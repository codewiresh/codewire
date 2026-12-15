//! Synchronizes the sandbox's projected environment variables into
//! `/codewire/run/env.sh` (mode `0600`, owned by the sandbox user) and the
//! sandbox user's `systemd --user` manager on boot and credential hot-sync
//! (#7833).
//!
//! Only the daemon's managed projected variables (proxy placeholders,
//! host-bound credential/Git variables, egress-trust CA variables,
//! `CARGO_NET_GIT_FETCH_WITH_CLI`, loopback `NO_PROXY`, and
//! `CODEWIRE_SANDBOX_SERVER_URL`) are written. Internal daemon secrets and
//! real upstream credentials never enter this surface.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use codewire_access::{Interception, ManagedCredentialClients};
use codewire_credential_bridge::CredentialBridge;
use tokio::sync::watch;

use crate::config::Config;
use crate::execution::{PreparedProcess, ProcessExecution};
use crate::private_files::{FileOwner, PrivateDirectory};

const ENV_FILE_MODE: u32 = 0o600;
const SYSTEMCTL_TIMEOUT: Duration = Duration::from_secs(5);
const RUNC_SYSTEMD_BOOT_DEADLINE: Duration = Duration::from_secs(15);
const RUNC_SYSTEMD_RETRY_INTERVAL: Duration = Duration::from_secs(1);

static NEXT_TEMP_NONCE: AtomicU64 = AtomicU64::new(0);

/// Outcome of pushing managed environment changes to `systemd --user`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SystemdSyncOutcome {
    /// `systemctl --user` accepted the update (or there were no keys to apply).
    Applied,
    /// `systemd --user` is not running or not yet reachable; non-fatal.
    NotRunning,
    /// `systemctl` is unavailable or failed unexpectedly; non-fatal.
    Unavailable,
}

/// How this daemon reaches the sandbox user's `systemd --user` instance.
#[derive(Clone)]
pub(crate) enum SystemdEnvTarget {
    /// Hosted sandbox: daemon runs as the sandbox user inside the container.
    Native {
        runtime_dir: PathBuf,
        systemctl_bin: PathBuf,
    },
    /// Local VM: daemon runs outside the workspace container and executes
    /// `systemctl --user` inside the container via `runc exec`.
    Runc { config: Box<Config>, uid: u32 },
    /// Disabled (e.g. unit tests covering file rendering only).
    #[cfg(test)]
    Disabled,
}

impl SystemdEnvTarget {
    pub(crate) fn for_config(config: &Config) -> Self {
        match &config.process_execution {
            ProcessExecution::Native | ProcessExecution::NativeWithRootExec(_) => {
                let runtime_dir = std::env::var_os("XDG_RUNTIME_DIR")
                    .filter(|value| !value.is_empty())
                    .map(PathBuf::from)
                    .unwrap_or_else(|| {
                        let uid = rustix::process::geteuid().as_raw();
                        PathBuf::from(format!("/run/user/{uid}"))
                    });
                Self::Native {
                    runtime_dir,
                    systemctl_bin: PathBuf::from("systemctl"),
                }
            }
            ProcessExecution::Runc(runc) => Self::Runc {
                config: Box::new(config.clone()),
                uid: runc.uid,
            },
        }
    }

    pub(crate) async fn apply(
        &self,
        values: &BTreeMap<String, String>,
        unset_keys: &BTreeSet<String>,
    ) -> SystemdSyncOutcome {
        let to_unset: Vec<String> = unset_keys
            .iter()
            .filter(|key| !values.contains_key(*key) && is_valid_posix_env_name(key))
            .cloned()
            .collect();
        let to_set: Vec<String> = values
            .iter()
            .filter(|(key, value)| is_valid_posix_env_name(key) && !value.contains('\0'))
            .map(|(key, value)| format!("{key}={value}"))
            .collect();
        if to_unset.is_empty() && to_set.is_empty() {
            return SystemdSyncOutcome::Applied;
        }
        match self {
            Self::Native {
                runtime_dir,
                systemctl_bin,
            } => apply_native_systemd(runtime_dir, systemctl_bin, &to_unset, &to_set).await,
            Self::Runc { config, uid } => {
                apply_runc_systemd(config, *uid, &to_unset, &to_set).await
            }
            #[cfg(test)]
            Self::Disabled => SystemdSyncOutcome::NotRunning,
        }
    }
}

/// Returns `true` when `name` is a valid POSIX shell variable identifier
/// (`[A-Za-z_][A-Za-z0-9_]*`).
pub(crate) fn is_valid_posix_env_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == b'_')
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

/// POSIX single-quote escaping: wraps `value` in `'...'` with every embedded
/// `'` escaped as `'\''`. Safe against all shell expansion and injection.
pub(crate) fn shell_single_quote(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('\'');
    for ch in value.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

/// Render `/codewire/run/env.sh` from the active projected variables and any
/// previously managed keys removed by a profile update or revocation.
pub(crate) fn render_env_file(
    values: &BTreeMap<String, String>,
    unset_keys: &BTreeSet<String>,
) -> String {
    let mut out = String::from(
        "# Managed by Codewire daemon. Do not edit; overwritten on boot and hot-sync.\n",
    );
    for key in unset_keys {
        if !values.contains_key(key) && is_valid_posix_env_name(key) {
            out.push_str("unset ");
            out.push_str(key);
            out.push('\n');
        }
    }
    for (key, value) in values {
        if !is_valid_posix_env_name(key) || value.contains('\0') {
            continue;
        }
        out.push_str("export ");
        out.push_str(key);
        out.push('=');
        out.push_str(&shell_single_quote(value));
        out.push('\n');
    }
    out
}

/// Atomically write `contents` to `path` with mode `0600` and optional `owner`,
/// refusing symlinks on both the parent directory and the temporary file.
pub(crate) fn write_env_file_atomic(
    path: &Path,
    owner: Option<FileOwner>,
    contents: &str,
) -> io::Result<()> {
    let parent = path.parent().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "env file path has no parent")
    })?;
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "env file path has no name"))?;
    let Some(dir) = PrivateDirectory::open_home_for(parent, owner)? else {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "env file parent directory is a symlink, not a directory, or owned by another user",
        ));
    };
    let nonce = NEXT_TEMP_NONCE.fetch_add(1, Ordering::Relaxed);
    let temp_name = format!(".{file_name}.{}.{nonce}.tmp", std::process::id());
    dir.write_new(&temp_name, contents.as_bytes(), ENV_FILE_MODE)?;
    if let Err(error) = dir.rename(&temp_name, file_name) {
        // Best-effort cleanup of the unpublished temp file on rename failure.
        let _ = dir.unlink(&temp_name);
        return Err(error);
    }
    dir.sync()
}

/// Tracks managed environment keys across boot and hot-sync so revocations and
/// profile removals emit `unset` lines and `systemctl --user unset-environment`.
pub(crate) struct EnvSyncer {
    env_file_path: PathBuf,
    owner: Option<FileOwner>,
    systemd: SystemdEnvTarget,
    daemon_env: Vec<(String, String)>,
    known_keys: BTreeSet<String>,
    last_synced: Option<BTreeMap<String, String>>,
}

impl EnvSyncer {
    #[cfg(test)]
    pub(crate) fn new(
        env_file_path: PathBuf,
        owner: Option<FileOwner>,
        systemd: SystemdEnvTarget,
    ) -> Self {
        Self::with_daemon_env(env_file_path, owner, systemd, Vec::new())
    }

    pub(crate) fn with_daemon_env(
        env_file_path: PathBuf,
        owner: Option<FileOwner>,
        systemd: SystemdEnvTarget,
        daemon_env: Vec<(String, String)>,
    ) -> Self {
        Self {
            env_file_path,
            owner,
            systemd,
            daemon_env,
            known_keys: BTreeSet::new(),
            last_synced: None,
        }
    }

    /// Synchronously render and write the initial `/codewire/run/env.sh` at
    /// daemon boot so login shells see the projected environment immediately.
    pub(crate) fn write_initial_file(&mut self, config: &Config) {
        let env =
            match crate::env::projected_sandbox_env_in(config, self.daemon_env.iter().cloned()) {
                Ok(env) => filter_valid_env(env),
                Err(error) => {
                    tracing::debug!(
                        error_kind = ?error.kind(),
                        "skipping initial sandbox env file sync"
                    );
                    return;
                }
            };
        let removed = self.compute_removed(&env);
        self.known_keys.extend(env.keys().cloned());
        self.write_file(&env, &removed);
        self.last_synced = Some(env);
    }

    /// Push the currently recorded environment to `systemd --user`.
    pub(crate) async fn sync_systemd_current(&self) -> SystemdSyncOutcome {
        let Some(current) = self.last_synced.as_ref() else {
            return SystemdSyncOutcome::Applied;
        };
        let removed = self.compute_removed(current);
        self.systemd.apply(current, &removed).await
    }

    /// Reconcile both `/codewire/run/env.sh` and `systemd --user` to `next`.
    pub(crate) async fn sync_env(&mut self, next: BTreeMap<String, String>) -> SystemdSyncOutcome {
        let next = filter_valid_env(next);
        if self.last_synced.as_ref() == Some(&next) {
            return SystemdSyncOutcome::Applied;
        }
        let removed = self.compute_removed(&next);
        self.known_keys.extend(next.keys().cloned());
        self.write_file(&next, &removed);
        let outcome = self.systemd.apply(&next, &removed).await;
        self.last_synced = Some(next);
        outcome
    }

    /// Reconcile to the projected environment of `config`.
    pub(crate) async fn sync_config(&mut self, config: &Config) -> SystemdSyncOutcome {
        match crate::env::projected_sandbox_env_in(config, self.daemon_env.iter().cloned()) {
            Ok(env) => self.sync_env(env).await,
            Err(error) => {
                tracing::debug!(
                    error_kind = ?error.kind(),
                    "skipping sandbox env sync for config"
                );
                SystemdSyncOutcome::Unavailable
            }
        }
    }

    /// Clear all managed credential variables on an epoch refusal while keeping
    /// non-credential sandbox variables (such as installed egress trust CA paths).
    pub(crate) async fn sync_refusal(&mut self, base_config: &Config) -> SystemdSyncOutcome {
        let cleared = cleared_refusal_config(base_config);
        self.sync_config(&cleared).await
    }

    fn compute_removed(&self, next: &BTreeMap<String, String>) -> BTreeSet<String> {
        self.known_keys
            .iter()
            .filter(|key| !next.contains_key(*key))
            .cloned()
            .collect()
    }

    fn write_file(&self, values: &BTreeMap<String, String>, removed: &BTreeSet<String>) {
        let rendered = render_env_file(values, removed);
        if let Err(error) = write_env_file_atomic(&self.env_file_path, self.owner, &rendered) {
            if error.kind() == io::ErrorKind::NotFound {
                tracing::debug!(
                    path = %self.env_file_path.display(),
                    "sandbox env file directory absent; skipping env.sh write"
                );
            } else {
                tracing::warn!(
                    path = %self.env_file_path.display(),
                    error_kind = ?error.kind(),
                    "failed to write sandbox env file"
                );
            }
        }
    }
}

/// Synchronously write the boot `/codewire/run/env.sh` and return the
/// background supervisor future that keeps `systemd --user` and
/// `/codewire/run/env.sh` synchronized across credential bridge epochs and
/// refusals until `shutdown` turns true (#7833).
pub(crate) fn prepare_env_sync(
    base_config: Config,
    env_file_path: PathBuf,
    owner: Option<FileOwner>,
    bridge: Option<CredentialBridge>,
    shutdown: watch::Receiver<bool>,
) -> impl std::future::Future<Output = ()> + Send + 'static {
    let systemd = SystemdEnvTarget::for_config(&base_config);
    let daemon_env: Vec<(String, String)> = std::env::vars().collect();
    prepare_env_sync_with(
        base_config,
        env_file_path,
        owner,
        systemd,
        daemon_env,
        bridge,
        shutdown,
    )
}

pub(crate) fn prepare_env_sync_with(
    base_config: Config,
    env_file_path: PathBuf,
    owner: Option<FileOwner>,
    systemd: SystemdEnvTarget,
    daemon_env: Vec<(String, String)>,
    bridge: Option<CredentialBridge>,
    mut shutdown: watch::Receiver<bool>,
) -> impl std::future::Future<Output = ()> + Send + 'static {
    let is_runc = matches!(systemd, SystemdEnvTarget::Runc { .. });
    let mut syncer = EnvSyncer::with_daemon_env(env_file_path, owner, systemd, daemon_env);
    syncer.write_initial_file(&base_config);

    async move {
        if *shutdown.borrow() {
            return;
        }
        let mut initial_systemd = syncer.sync_systemd_current().await;

        let Some(bridge) = bridge else {
            if is_runc && initial_systemd != SystemdSyncOutcome::Applied {
                retry_runc_systemd_boot(&syncer, &mut shutdown).await;
            }
            return;
        };

        let mut epochs = bridge.subscribe_epochs();
        let mut refusals = bridge.subscribe_refusals();
        let mut last_epoch = 0_u64;
        let mut last_refusal = 0_u64;

        let current_epoch = epochs.borrow_and_update().clone();
        if current_epoch.epoch > 0 {
            last_epoch = current_epoch.epoch;
            let effective = crate::credential_bridge::apply_epoch_projection(
                &base_config,
                &current_epoch.projection,
            );
            initial_systemd = syncer.sync_config(&effective).await;
        }
        let current_refusal = *refusals.borrow_and_update();
        if current_refusal != last_refusal {
            last_refusal = current_refusal;
            initial_systemd = syncer.sync_refusal(&base_config).await;
        }

        // In local VMs, the guest daemon starts before the workspace container
        // boots, so the first `runc exec systemctl --user` may fail until the
        // container's systemd --user is up. Retry briefly without blocking
        // epoch or refusal events.
        let mut boot_retry_deadline = if is_runc && initial_systemd != SystemdSyncOutcome::Applied {
            Some(tokio::time::Instant::now() + RUNC_SYSTEMD_BOOT_DEADLINE)
        } else {
            None
        };

        loop {
            let retry_sleep = async {
                match boot_retry_deadline {
                    Some(deadline) if tokio::time::Instant::now() < deadline => {
                        tokio::time::sleep(RUNC_SYSTEMD_RETRY_INTERVAL).await;
                    }
                    _ => std::future::pending::<()>().await,
                }
            };
            tokio::select! {
                biased;
                () = crate::agent_login::stopped(&mut shutdown) => break,
                changed = refusals.changed() => {
                    if changed.is_err() {
                        break;
                    }
                    let seq = *refusals.borrow_and_update();
                    if seq == last_refusal {
                        continue;
                    }
                    last_refusal = seq;
                    if syncer.sync_refusal(&base_config).await == SystemdSyncOutcome::Applied {
                        boot_retry_deadline = None;
                    }
                }
                changed = epochs.changed() => {
                    if changed.is_err() {
                        break;
                    }
                    let snapshot = epochs.borrow_and_update().clone();
                    if snapshot.epoch == 0 || snapshot.epoch == last_epoch {
                        continue;
                    }
                    last_epoch = snapshot.epoch;
                    let effective = crate::credential_bridge::apply_epoch_projection(
                        &base_config,
                        &snapshot.projection,
                    );
                    if syncer.sync_config(&effective).await == SystemdSyncOutcome::Applied {
                        boot_retry_deadline = None;
                    }
                }
                () = retry_sleep => {
                    if syncer.sync_systemd_current().await == SystemdSyncOutcome::Applied
                        || boot_retry_deadline.is_some_and(|d| tokio::time::Instant::now() >= d)
                    {
                        boot_retry_deadline = None;
                    }
                }
            }
        }
    }
}

async fn retry_runc_systemd_boot(syncer: &EnvSyncer, shutdown: &mut watch::Receiver<bool>) {
    let deadline = tokio::time::Instant::now() + RUNC_SYSTEMD_BOOT_DEADLINE;
    while tokio::time::Instant::now() < deadline {
        tokio::select! {
            biased;
            () = crate::agent_login::stopped(shutdown) => return,
            () = tokio::time::sleep(RUNC_SYSTEMD_RETRY_INTERVAL) => {}
        }
        if syncer.sync_systemd_current().await == SystemdSyncOutcome::Applied {
            return;
        }
    }
}

fn filter_valid_env(env: BTreeMap<String, String>) -> BTreeMap<String, String> {
    env.into_iter()
        .filter(|(key, value)| is_valid_posix_env_name(key) && !value.contains('\0'))
        .collect()
}

fn cleared_refusal_config(base_config: &Config) -> Config {
    let mut cleared = base_config.clone();
    cleared.managed_credential_clients = ManagedCredentialClients::default();
    cleared.interception = base_config.interception.as_ref().map(|interception| {
        let mut next = Interception::new(None);
        if interception.hosted_ca_installed() {
            next = next.with_hosted_ca_installed();
        }
        next
    });
    cleared
}

fn systemd_user_sockets_present(runtime_dir: &Path) -> bool {
    runtime_dir.join("bus").exists() || runtime_dir.join("systemd").join("private").exists()
}

async fn apply_native_systemd(
    runtime_dir: &Path,
    systemctl_bin: &Path,
    to_unset: &[String],
    to_set: &[String],
) -> SystemdSyncOutcome {
    if !systemd_user_sockets_present(runtime_dir) {
        tracing::debug!(
            runtime_dir = %runtime_dir.display(),
            "systemd --user socket absent; skipping user environment sync"
        );
        return SystemdSyncOutcome::NotRunning;
    }
    if !to_unset.is_empty() {
        let outcome =
            run_native_systemctl(runtime_dir, systemctl_bin, "unset-environment", to_unset).await;
        if outcome != SystemdSyncOutcome::Applied {
            return outcome;
        }
    }
    if !to_set.is_empty() {
        let outcome =
            run_native_systemctl(runtime_dir, systemctl_bin, "set-environment", to_set).await;
        if outcome != SystemdSyncOutcome::Applied {
            return outcome;
        }
    }
    SystemdSyncOutcome::Applied
}

async fn run_native_systemctl(
    runtime_dir: &Path,
    systemctl_bin: &Path,
    subcommand: &str,
    args: &[String],
) -> SystemdSyncOutcome {
    let mut command = tokio::process::Command::new(systemctl_bin);
    command
        .arg("--user")
        .arg(subcommand)
        .args(args)
        .env("XDG_RUNTIME_DIR", runtime_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let bus_path = runtime_dir.join("bus");
    if bus_path.exists() {
        command.env(
            "DBUS_SESSION_BUS_ADDRESS",
            format!("unix:path={}", bus_path.display()),
        );
    }
    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            tracing::debug!("systemctl binary not found; skipping systemd --user env sync");
            return SystemdSyncOutcome::NotRunning;
        }
        Err(error) => {
            tracing::debug!(
                subcommand,
                error_kind = ?error.kind(),
                "failed to spawn systemctl --user"
            );
            return SystemdSyncOutcome::Unavailable;
        }
    };
    match tokio::time::timeout(SYSTEMCTL_TIMEOUT, child.wait()).await {
        Ok(Ok(status)) if status.success() => SystemdSyncOutcome::Applied,
        Ok(Ok(status)) => {
            tracing::debug!(
                subcommand,
                exit_code = status.code(),
                "systemctl --user exited non-zero; systemd --user may not be active"
            );
            SystemdSyncOutcome::NotRunning
        }
        Ok(Err(error)) => {
            tracing::debug!(
                subcommand,
                error_kind = ?error.kind(),
                "waiting for systemctl --user failed"
            );
            SystemdSyncOutcome::Unavailable
        }
        Err(_) => {
            // Best-effort cleanup of a timed-out systemctl process.
            let _ = child.kill().await;
            let _ = child.wait().await;
            tracing::warn!(subcommand, "systemctl --user timed out");
            SystemdSyncOutcome::Unavailable
        }
    }
}

async fn apply_runc_systemd(
    config: &Config,
    uid: u32,
    to_unset: &[String],
    to_set: &[String],
) -> SystemdSyncOutcome {
    if !to_unset.is_empty() {
        let outcome = run_runc_systemctl(config, uid, "unset-environment", to_unset).await;
        if outcome != SystemdSyncOutcome::Applied {
            return outcome;
        }
    }
    if !to_set.is_empty() {
        let outcome = run_runc_systemctl(config, uid, "set-environment", to_set).await;
        if outcome != SystemdSyncOutcome::Applied {
            return outcome;
        }
    }
    SystemdSyncOutcome::Applied
}

async fn run_runc_systemctl(
    config: &Config,
    uid: u32,
    subcommand: &str,
    args: &[String],
) -> SystemdSyncOutcome {
    let runtime_dir = format!("/run/user/{uid}");
    let env = vec![
        format!("HOME={}", config.home_root.display()),
        format!("XDG_RUNTIME_DIR={runtime_dir}"),
        format!("DBUS_SESSION_BUS_ADDRESS=unix:path={runtime_dir}/bus"),
        "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".to_owned(),
    ];
    let mut command = Vec::with_capacity(args.len() + 3);
    command.push("systemctl".to_owned());
    command.push("--user".to_owned());
    command.push(subcommand.to_owned());
    command.extend(args.iter().cloned());

    let home = config.home_root.display().to_string();
    let mut prepared = match PreparedProcess::prepare(
        &config.process_execution,
        &command,
        &home,
        &env,
        false,
        0,
        0,
    ) {
        Ok(prepared) => prepared,
        Err(error) => {
            tracing::debug!(
                subcommand,
                error_kind = ?error.kind(),
                "could not prepare runc systemctl --user"
            );
            return SystemdSyncOutcome::NotRunning;
        }
    };
    let mut cmd = prepared.tokio_command();
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let mut child = match cmd.spawn() {
        Ok(child) => child,
        Err(error) => {
            tracing::debug!(
                subcommand,
                error_kind = ?error.kind(),
                "could not spawn runc systemctl --user"
            );
            return SystemdSyncOutcome::NotRunning;
        }
    };
    let _cleanup = prepared.spawned();
    match tokio::time::timeout(SYSTEMCTL_TIMEOUT, child.wait()).await {
        Ok(Ok(status)) if status.success() => SystemdSyncOutcome::Applied,
        Ok(Ok(status)) => {
            tracing::debug!(
                subcommand,
                exit_code = status.code(),
                "runc systemctl --user exited non-zero"
            );
            SystemdSyncOutcome::NotRunning
        }
        Ok(Err(error)) => {
            tracing::debug!(
                subcommand,
                error_kind = ?error.kind(),
                "waiting for runc systemctl --user failed"
            );
            SystemdSyncOutcome::Unavailable
        }
        Err(_) => {
            // Best-effort cleanup of a timed-out systemctl process.
            let _ = child.kill().await;
            let _ = child.wait().await;
            tracing::warn!(subcommand, "runc systemctl --user timed out");
            SystemdSyncOutcome::Unavailable
        }
    }
}

#[cfg(test)]
mod tests;
