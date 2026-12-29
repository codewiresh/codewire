//! The hosted daemon's hibernate and post-restore re-bind in a `standard` VM
//! (#6647, `docs/dev/SANDBOX-SLEEP.md`).
//!
//! When orchestrated hibernate begins:
//! 1. `hold_for_hibernate` closes tailnet/coordinator/DERP (`PlatformQuiet::hold`)
//!    and pauses any broker egress stream.
//! 2. `ask_hibernate` asks `pod-runtime` over vsock 7784 to arm
//!    hibernate-on-SIGTERM. On refusal or transport error, `release_on_refusal`
//!    releases `PlatformQuiet` so the Sandbox continues running normally.
//! 3. After restore in the new Pod, `wait_for_restore_and_rebind`:
//!    - Waits for guest PID 1's immutable read-only restore settings file
//!      (`/run/codewire-hosted/restore/settings.json`) to carry a strictly
//!      newer `restore_generation`.
//!    - Shuts down the old Pod's `hosted_access::serve` task and awaits its
//!      exit so old `:2222` and old tailnet/disco sockets are completely gone,
//!      and stops the old Pod's broker egress stream.
//!    - Runs `BindWorkspace` over the new Pod's interface (`pod_dial`) and
//!      restarts broker egress concurrently (matching cold boot): `EgressService.Admit`
//!      reports the new Pod's front door hosts (#6290) so `BindWorkspace` can
//!      succeed and record the interception decision (C5), after which the
//!      egress retry is admitted and completes its self-check, then refreshes
//!      the guest's front-door CA bundle (or runs guest-carried self-check
//!      before binding).
//!    - Records the secret-free bound marker (`/codewire/run/daemon/bound`)
//!      without writing a bearer token to `/codewire/run/daemon/credential`,
//!      and updates `app_ports` while keeping `PlatformQuiet` held.
//! 4. After `codewire-daemon` rotates the credential bridge and installs the
//!    new daemon credential (`complete_hosted_rebind`), `on_rebind_serving`
//!    releases `PlatformQuiet`, spawns a fresh `hosted_access::serve` (new
//!    SSH host key + new tailnet node/disco keys), and sends `rebind-ok\n`
//!    over vsock 7784 so `pod-runtime` deletes the memory file and opens Pod
//!    ports `7777` and `2222`.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, PoisonError};
use std::time::{Duration, Instant};

use codewire_daemon::WorkspaceBindingConfig;
use codewire_daemon::app_ports::AppPortsSender;
use codewire_daemon::hibernate::{
    HibernatePlatform, Pending, PendingRestore, ReboundHostedProjection, ReboundIdentity,
};
use codewire_daemon::hosted_state::HostedStatePaths;
use codewire_daemon::local_transport::LocalDaemonConnector;
use codewire_daemon::platform_refusal::PlatformRefusal;
use codewire_vmm_guest_probe::hosted_control::RestoreSettingsFile;
use codewire_workspace_access::daemon_access::{HostKeyStore, PendingHostKey};
use codewire_workspace_access::quiet::PlatformQuiet;
use tokio::sync::{Mutex, watch};

use crate::hosted_access;
use crate::hosted_binding::{self, BindTiming, BindingClient, BindingRoots};
use crate::hosted_egress::{self, EgressHandle};

const RESTORE_SETTINGS_POLL: Duration = Duration::from_millis(5);
const REBIND_OK_ATTEMPTS: u32 = 12;

fn ms_u64(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

/// Exponential backoff for `rebind-ok\n` retries over vsock 7784 so transient
/// host-listener startup races recover in ~10 ms instead of sleeping a flat
/// 200 ms, while preserving >1.5 s total retry budget under host load.
fn rebind_ok_retry_delay(attempt: u32) -> Duration {
    match attempt {
        0 | 1 => Duration::from_millis(10),
        2 => Duration::from_millis(25),
        3 => Duration::from_millis(50),
        4 => Duration::from_millis(100),
        _ => Duration::from_millis(200),
    }
}

pub(crate) struct AccessTask {
    shutdown: watch::Sender<bool>,
    join: tokio::task::JoinHandle<()>,
}

impl AccessTask {
    pub(crate) fn new(shutdown: watch::Sender<bool>, join: tokio::task::JoinHandle<()>) -> Self {
        Self { shutdown, join }
    }

    async fn stop(self) -> Result<(), String> {
        self.stop_within(Duration::from_secs(5)).await
    }

    async fn stop_within(self, limit: Duration) -> Result<(), String> {
        let _ = self.shutdown.send(true);
        let abort = self.join.abort_handle();
        match tokio::time::timeout(limit, self.join).await {
            Ok(_) => Ok(()),
            Err(_) => {
                abort.abort();
                Err("timed out shutting down old workspace access before re-bind".to_owned())
            }
        }
    }
}

pub(crate) struct HostedHibernateConfig {
    pub binding_config: WorkspaceBindingConfig,
    pub paths: HostedStatePaths,
    pub timing: BindTiming,
    pub quiet: PlatformQuiet,
    pub connector: LocalDaemonConnector,
    pub app_ports: AppPortsSender,
    pub exec_shell: String,
    pub daemon_port: Option<u16>,
    pub measured: bool,
    pub carried: bool,
    pub refusal: Option<PlatformRefusal>,
    pub derp_extra_roots: codewire_tailnet::platform_dial::PlatformRoots,
    pub egress: Option<Arc<EgressHandle>>,
    pub identity_tokens: crate::hosted_identity::SandboxTokens,
    pub home_root: PathBuf,
    pub workspace_root: PathBuf,
    pub suspend_binding: Arc<std::sync::Mutex<Arc<BindingClient>>>,
    pub inline_binding_pubkey: Option<String>,
}

struct PendingInlineAck {
    environment_id: String,
    pod_uid: String,
    operation_generation: u64,
    host_public_key_openssh: Option<String>,
    defaults_generation: Option<i64>,
}

struct PendingAccess {
    bound: hosted_access::BoundAccess,
    client: Arc<BindingClient>,
    inline_ack: Option<PendingInlineAck>,
}

pub(crate) struct HostedHibernate {
    config: HostedHibernateConfig,
    access: Mutex<Option<AccessTask>>,
    pending_access: Mutex<Option<PendingAccess>>,
    restore_settings_path: PathBuf,
    last_restore_generation: AtomicU64,
}

struct PreparedRestoreBinding {
    restored_config: WorkspaceBindingConfig,
    broker: Option<codewire_daemon::BrokerPlatform>,
    egress_settings: Option<hosted_egress::EgressSettings>,
    client: Arc<BindingClient>,
    host_key_store: HostKeyStore,
    bind_host_key: PendingHostKey,
}

impl HostedHibernate {
    pub(crate) fn new(config: HostedHibernateConfig, access: AccessTask) -> Self {
        Self {
            config,
            access: Mutex::new(Some(access)),
            pending_access: Mutex::new(None),
            restore_settings_path: PathBuf::from(
                codewire_daemon_proto::HOSTED_DAEMON_RESTORE_SETTINGS_FILE,
            ),
            last_restore_generation: AtomicU64::new(0),
        }
    }

    async fn rebind_after_restore(&self) -> Result<ReboundIdentity, String> {
        let t_total = Instant::now();
        let min_generation = self.last_restore_generation.load(Ordering::SeqCst);
        let t_settings = Instant::now();
        let settings =
            wait_for_restore_settings(&self.restore_settings_path, min_generation).await?;
        let wait_settings_elapsed = t_settings.elapsed();

        // Shut down the old Pod's workspace access (SSH :2222, tailnet, Mesh)
        // and stop the old Pod's broker egress stream before binding as the
        // new Pod. Fail re-bind closed (aborting the stuck task) if access
        // shutdown times out.
        let t_stop = Instant::now();
        if let Some(old_access) = self.access.lock().await.take() {
            old_access.stop().await?;
        }
        if let Some(handle) = self.config.egress.as_ref() {
            handle.stop_stream();
        }
        let stop_access_elapsed = t_stop.elapsed();

        let t_prepare = Instant::now();
        let mut prepared = self.prepare_restored_binding(&settings).await?;
        let prepare_elapsed = t_prepare.elapsed();
        let egress_settings = prepared.egress_settings.take();

        // Fast path for non-credentialed live snapshot/fork restores (#8109):
        // when guest PID 1 delivered a signed `inline-binding.json` alongside
        // the restored Pod's binding token and interception is off, verify it
        // locally in ~1 ms and restart broker egress asynchronously in the
        // background instead of blocking `rebind-ok\n` on `BindWorkspace` +
        // `EgressService.Admit` network round-trips.
        let t_inline = Instant::now();
        if let Some(bound) = try_inline_restore_binding(
            &prepared.restored_config,
            self.config.inline_binding_pubkey.as_deref(),
        )
        .await
        {
            let inline_verify_elapsed = t_inline.elapsed();
            if let (Some(handle), Some(egress_settings)) =
                (self.config.egress.as_ref().map(Arc::clone), egress_settings)
                && !self.config.carried
            {
                let refusal = self.config.refusal.clone().unwrap_or_default();
                let home_root = self.config.home_root.clone();
                tokio::spawn(async move {
                    match handle.restart(egress_settings, refusal).await {
                        Ok(trust) => {
                            let mut interception = None;
                            if let Err(error) =
                                hosted_egress::install_trust(&trust, &mut interception)
                            {
                                tracing::warn!(
                                    error = %format!("{error:#}"),
                                    "background restored egress trust install failed"
                                );
                            }
                            codewire_daemon::nss_trust::sync_hosted_nss_trust(&home_root, None);
                        }
                        Err(error) => {
                            tracing::warn!(
                                error = %format!("{error:#}"),
                                "background restored egress restart failed"
                            );
                        }
                    }
                });
            }
            let t_finalize = Instant::now();
            let rebound = self
                .finalize_restored_binding(&settings, prepared, bound, None, true)
                .await?;
            tracing::info!(
                from_inline = true,
                wait_settings_ms = ms_u64(wait_settings_elapsed),
                stop_access_ms = ms_u64(stop_access_elapsed),
                prepare_ms = ms_u64(prepare_elapsed),
                inline_verify_ms = ms_u64(inline_verify_elapsed),
                finalize_ms = ms_u64(t_finalize.elapsed()),
                total_ms = ms_u64(t_total.elapsed()),
                "post-restore daemon rebind completed"
            );
            return Ok(rebound);
        }

        // Run `BindWorkspace` (over `pod_dial`) and broker egress restart
        // concurrently, matching cold boot (`hosted_daemon::bind_with_check_and_pause`):
        // - `BindWorkspace` waits for `EgressService.Admit` to report the Pod's
        //   front-door hosts (#6290 / `front_door_serves`), returning 503 until
        //   an admission attempt has reported.
        // - `EgressService.Admit` waits for `BindWorkspace` to record the Pod's
        //   interception decision (C5 / `egress::service::intercepts`),
        //   returning 503 until `BindWorkspace` succeeds.
        // Running them sequentially in either order deadlocks; running them
        // concurrently resolves the two-step handshake while keeping ports
        // 7777/2222 and PlatformQuiet closed until both pass.
        let t_bind = Instant::now();
        let (bound, trust) = run_bind_and_broker_egress_concurrently(
            hosted_binding::bind_until_accepted(&prepared.client, &prepared.restored_config),
            async {
                if let (Some(handle), Some(egress_settings)) =
                    (self.config.egress.as_ref(), egress_settings)
                    && !self.config.carried
                {
                    let trust = handle
                        .restart(
                            egress_settings,
                            self.config.refusal.clone().unwrap_or_default(),
                        )
                        .await
                        .map_err(|error| {
                            format!("restored Pod egress self-check failed: {error:#}")
                        })?;
                    Ok(Some(trust))
                } else {
                    Ok(None)
                }
            },
        )
        .await?;
        let bind_and_egress_elapsed = t_bind.elapsed();

        let t_finalize = Instant::now();
        let rebound = self
            .finalize_restored_binding(&settings, prepared, bound, trust, false)
            .await?;
        tracing::info!(
            from_inline = false,
            wait_settings_ms = ms_u64(wait_settings_elapsed),
            stop_access_ms = ms_u64(stop_access_elapsed),
            prepare_ms = ms_u64(prepare_elapsed),
            bind_and_egress_ms = ms_u64(bind_and_egress_elapsed),
            finalize_ms = ms_u64(t_finalize.elapsed()),
            total_ms = ms_u64(t_total.elapsed()),
            "post-restore daemon rebind completed"
        );
        Ok(rebound)
    }

    async fn prepare_restored_binding(
        &self,
        settings: &RestoreSettingsFile,
    ) -> Result<PreparedRestoreBinding, String> {
        let new_pod_uid = settings
            .environment
            .get(codewire_daemon_proto::WORKSPACE_POD_UID_ENV)
            .filter(|uid| !uid.is_empty())
            .cloned()
            .ok_or_else(|| "restore settings missing CODEWIRE_POD_UID".to_owned())?;
        let new_binding_url = settings
            .environment
            .get(codewire_daemon_proto::WORKSPACE_BINDING_URL_ENV)
            .cloned();

        let restored_config = self
            .config
            .binding_config
            .for_restored_pod(new_pod_uid.clone(), new_binding_url)
            .map_err(|error| format!("invalid restored Pod binding config: {error}"))?;

        let lookup = |name: &str| {
            settings
                .environment
                .get(name)
                .cloned()
                .or_else(|| std::env::var(name).ok())
        };
        let os_lookup = |name: &str| lookup(name).map(std::ffi::OsString::from);

        let broker = codewire_daemon::BrokerPlatform::from_lookup(&os_lookup)
            .map_err(|error| format!("invalid restored broker platform settings: {error}"))?;
        let egress_settings = broker
            .as_ref()
            .map(|broker| hosted_egress::EgressSettings::from_broker(broker, &new_pod_uid, lookup))
            .transpose()
            .map_err(|error| format!("invalid restored egress settings: {error:#}"))?;
        let route = egress_settings
            .as_ref()
            .map(hosted_egress::EgressSettings::binding_route);

        let roots = match restored_config.measured() {
            Some(measured) => BindingRoots::Measured(measured.binding_roots_pem()),
            None => BindingRoots::Mounted(restored_config.tls_roots_file()),
        };
        let client = Arc::new(
            BindingClient::routed(
                restored_config.binding_url(),
                roots,
                restored_config.token_path(),
                self.config.timing,
                route,
            )
            .map_err(|error| format!("configure restored binding client: {error:#}"))?,
        );

        // Remove any prior boot's SSH host keys before binding and generate a
        // fresh Ed25519 host key from the freshly reseeded guest kernel RNG so
        // every hibernate restore and every snapshot fork (even at
        // operation_generation == 1) always uses its own host key (#7242).
        let host_key_store = HostKeyStore::new(&self.config.paths.state_directory);
        host_key_store
            .remove_all()
            .map_err(|error| format!("clear prior SSH host keys before re-bind: {error}"))?;
        let bind_host_key = PendingHostKey::generate();
        client.set_bind_host_key(bind_host_key.public_key_line());

        if self.config.carried {
            let dns = lookup(codewire_daemon_proto::CLUSTER_DNS_IP_ENV);
            let passed = hosted_egress::guest_carried_self_check(
                dns.and_then(|dns| dns.trim().parse().ok()),
            )
            .await
            .map_err(|error| format!("restored guest-carried self-check failed: {error:#}"))?;
            client.set_guest_carried_self_check(passed);
        }

        Ok(PreparedRestoreBinding {
            restored_config,
            broker,
            egress_settings,
            client,
            host_key_store,
            bind_host_key,
        })
    }

    async fn finalize_restored_binding(
        &self,
        settings: &RestoreSettingsFile,
        prepared: PreparedRestoreBinding,
        bound: hosted_binding::BoundWorkspace,
        trust: Option<codewire_network_session::EgressTrust>,
        from_inline: bool,
    ) -> Result<ReboundIdentity, String> {
        if let Some(trust) = trust {
            let mut interception = bound
                .binding
                .interception()
                .then(|| codewire_access::Interception::new(None));
            hosted_egress::install_trust(&trust, &mut interception)
                .map_err(|error| format!("install restored egress trust: {error:#}"))?;
            let ca_installed = interception
                .as_ref()
                .is_some_and(codewire_access::Interception::hosted_ca_installed);
            codewire_daemon::nss_trust::sync_hosted_nss_trust(
                &self.config.home_root,
                ca_installed.then_some(std::path::Path::new(
                    codewire_daemon_proto::HOSTED_EGRESS_TRUST_CA_PATH,
                )),
            );
            if ca_installed {
                codewire_daemon::java_trust::sync_hosted_system_cacerts(std::path::Path::new(
                    codewire_daemon_proto::HOSTED_EGRESS_TRUST_JAVA_CACERTS_PATH,
                ));
            }
        }
        self.config
            .paths
            .mark_bound()
            .map_err(|error| format!("record restored binding marker: {error:#}"))?;
        if bound.binding.projection_selection_sha256().is_some() {
            // A VM that originally booted without a credential profile never
            // created `/codewire/run/processes`; ensure it exists before
            // serving launches under the rebound projection.
            codewire_daemon::execution::ensure_process_directory(Path::new(
                codewire_daemon::config::HOSTED_PROCESS_DIRECTORY,
            ))
            .map_err(|error| format!("prepare restored launch process directory: {error}"))?;
            let interception = bound
                .binding
                .interception()
                .then(|| codewire_access::Interception::new(None));
            codewire_daemon::codex_home::CodexHome::default().prepare_intercepted(
                bound.binding.managed_credential_clients(),
                interception.as_ref(),
            );
            codewire_daemon::claude_home::ClaudeHome::new(
                &self.config.home_root,
                &self.config.workspace_root,
            )
            .prepare(
                bound.binding.managed_credential_clients(),
                interception.is_some(),
            );
            codewire_daemon::gh_config::GhConfig::default()
                .prepare(bound.binding.managed_credential_clients());
            codewire_daemon::ssh_known_hosts::SshKnownHosts::new(&self.config.home_root)
                .prepare(bound.binding.managed_credential_clients());
        } else {
            codewire_daemon::gh_config::GhConfig::default()
                .prepare(codewire_access::ManagedCredentialClients::default());
        }
        let recorded_host_key = if bound.host_key_recorded || from_inline {
            prepared
                .host_key_store
                .adopt(
                    bound.binding.operation_generation(),
                    &prepared.bind_host_key,
                )
                .map_err(|error| {
                    format!("store host key recorded by restored BindWorkspace: {error}")
                })?;
            Some(prepared.bind_host_key.public_key_line())
        } else {
            None
        };
        // Always clear Codewire-owned placeholder logins on restore (both
        // cross-environment snapshot forks and same-Sandbox in-place
        // checkpoint restores, #7242, #6819) so slots removed from the
        // Sandbox's profile since capture never retain stale placeholders;
        // `credential_relay` re-delivers current slots immediately.
        codewire_daemon::login_cleanup::reconcile_logins_after_restore_roots(
            &self.config.home_root,
            &self.config.workspace_root,
            bound.binding.environment_id(),
        );

        self.last_restore_generation
            .store(settings.restore_generation, Ordering::SeqCst);
        *self
            .config
            .suspend_binding
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Arc::clone(&prepared.client);

        let _ = self.config.app_ports.send(
            bound
                .access
                .as_ref()
                .map(|grant| grant.app_ports().clone())
                .unwrap_or_default(),
        );

        let platform = prepared
            .broker
            .as_ref()
            .zip(self.config.refusal.clone())
            .map(|(broker, refusal)| {
                hosted_egress::daemon_platform(
                    broker,
                    refusal,
                    self.config.derp_extra_roots.clone(),
                )
            });
        // Rotate the shared identity-socket and token-file cache onto the new
        // Pod's binding client and drop any tokens cached before hibernate.
        crate::hosted_identity::replace_client(
            &self.config.identity_tokens,
            prepared.client.clone(),
        );
        let identity_tokens = self.config.identity_tokens.clone();

        let defaults_outcome = apply_rebound_defaults(&prepared.restored_config, &bound).await;
        let defaults_generation = defaults_outcome
            .as_ref()
            .and_then(codewire_daemon::workspace_defaults::DefaultsOutcome::healthy_generation);
        let inline_ack = from_inline.then(|| PendingInlineAck {
            environment_id: bound.binding.environment_id().to_string(),
            pod_uid: prepared.restored_config.pod_uid().to_owned(),
            operation_generation: bound.binding.operation_generation(),
            host_public_key_openssh: recorded_host_key.clone(),
            defaults_generation,
        });

        // Hold the new workspace access (fresh per-generation SSH host key +
        // fresh tailnet node & disco keys) until `codewire-daemon` finishes
        // `complete_hosted_rebind` and calls `on_rebind_serving`.
        *self.pending_access.lock().await = Some(PendingAccess {
            bound: hosted_access::BoundAccess {
                environment_id: bound.binding.environment_id(),
                generation: bound.binding.operation_generation(),
                daemon_credential: bound.binding.daemon_credential().clone(),
                grant: hosted_access::InitialAccessGrant::from_binding(bound.access.clone(), false),
                daemon_port: self.config.daemon_port,
                exec_shell: self.config.exec_shell.clone(),
                measured: self.config.measured,
                platform,
                identity_tokens,
                recorded_host_key: if from_inline { None } else { recorded_host_key },
                notify_host_tailnet: false,
            },
            client: prepared.client,
            inline_ack,
        });

        Ok(ReboundIdentity {
            daemon_credential: bound.binding.daemon_credential().clone(),
            environment_id: bound.binding.environment_id(),
            operation_generation: bound.binding.operation_generation(),
            projection: Some(ReboundHostedProjection {
                selection_sha256: bound.binding.projection_selection_sha256(),
                managed_credential_clients: bound.binding.managed_credential_clients(),
                interception: bound.binding.interception(),
            }),
            defaults: defaults_outcome,
        })
    }

    async fn start_rebound_access(&self) {
        let Some(pending) = self.pending_access.lock().await.take() else {
            return;
        };
        if let Some(ack) = pending.inline_ack {
            crate::hosted_daemon::write_inline_bind_ack(
                &self.config.paths,
                &ack.environment_id,
                &ack.pod_uid,
                ack.operation_generation,
                ack.host_public_key_openssh.as_deref(),
                false,
                ack.defaults_generation,
                true,
                None,
            );
        }
        self.config.quiet.release();
        let (access_shutdown, access_shutdown_rx) = watch::channel(false);
        let access = hosted_access::serve(
            self.config.paths.clone(),
            pending.bound,
            self.config.connector.clone(),
            pending.client,
            self.config.app_ports.clone(),
            self.config.quiet.clone(),
            access_shutdown_rx,
        );
        let join = tokio::spawn(async move {
            if let Err(error) = access.await {
                tracing::error!(
                    error = %format!("{error:#}"),
                    "restored workspace access stopped"
                );
            }
        });
        *self.access.lock().await = Some(AccessTask::new(access_shutdown, join));
    }
}

impl HibernatePlatform for HostedHibernate {
    fn hold_for_hibernate(&self) {
        self.config.quiet.hold();
        self.config.identity_tokens.clear_cache();
    }

    fn release_on_refusal(&self) {
        self.config.quiet.release();
    }

    fn ask_hibernate(&self) -> Pending<'_, std::io::Result<bool>> {
        Box::pin(codewire_vmm_guest_probe::hosted_control::request_hibernate())
    }

    fn wait_for_restore_and_rebind(&self) -> Pending<'_, Result<ReboundIdentity, String>> {
        Box::pin(self.rebind_after_restore())
    }

    fn on_rebind_serving(&self) -> Pending<'_, ()> {
        Box::pin(async {
            let t_serving = Instant::now();
            self.start_rebound_access().await;
            let start_access_elapsed = t_serving.elapsed();
            let t_notify = Instant::now();
            for attempt in 1..=REBIND_OK_ATTEMPTS {
                match codewire_vmm_guest_probe::hosted_control::notify_rebind_complete().await {
                    Ok(true) => {
                        tracing::info!(
                            attempt,
                            start_access_ms = ms_u64(start_access_elapsed),
                            rebind_ok_ms = ms_u64(t_notify.elapsed()),
                            "notified Pod runtime that post-restore re-bind succeeded"
                        );
                        return;
                    }
                    Ok(false) => {
                        tracing::warn!(attempt, "Pod runtime refused rebind-ok notification");
                        if hosted_access::tailnet_host_terminated_from_env() {
                            tokio::spawn(hosted_access::notify_host_tailnet_bound());
                        }
                        return;
                    }
                    Err(error) => {
                        tracing::warn!(
                            attempt,
                            error = %error,
                            "could not notify Pod runtime of rebind-ok"
                        );
                    }
                }
                if attempt < REBIND_OK_ATTEMPTS {
                    tokio::time::sleep(rebind_ok_retry_delay(attempt)).await;
                }
            }
        })
    }

    fn check_pending_restore(&self) -> Result<PendingRestore, String> {
        let last_seen = self.last_restore_generation.load(Ordering::SeqCst);
        match read_newer_restore_settings(&self.restore_settings_path, last_seen)? {
            Some(_) => Ok(PendingRestore::Pending),
            None => Ok(PendingRestore::None),
        }
    }
}

/// Polls `path` (mounted read-only by guest PID 1 at
/// `/run/codewire-hosted/restore/settings.json`) until it parses cleanly and
/// carries `restore_generation > last_seen_generation`.
async fn wait_for_restore_settings(
    path: &Path,
    last_seen_generation: u64,
) -> Result<RestoreSettingsFile, String> {
    loop {
        if let Some(settings) = read_newer_restore_settings(path, last_seen_generation)? {
            return Ok(settings);
        }
        tokio::time::sleep(RESTORE_SETTINGS_POLL).await;
    }
}

fn read_newer_restore_settings(
    path: &Path,
    last_seen_generation: u64,
) -> Result<Option<RestoreSettingsFile>, String> {
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(format!("read restore settings file: {error}")),
    };
    let parsed: RestoreSettingsFile = serde_json::from_slice(&bytes)
        .map_err(|error| format!("parse restore settings file: {error}"))?;
    if parsed.restore_generation > last_seen_generation {
        return Ok(Some(parsed));
    }
    Ok(None)
}

/// Runs `bind` and `restart_egress` concurrently so `EgressService.Admit` can
/// report the Pod's front-door hosts (#6290) for `BindWorkspace` while
/// `BindWorkspace` records the Pod's interception decision (C5) for
/// `EgressService.Admit`. Fails closed (cancelling `bind`) if `restart_egress`
/// returns an error.
async fn run_bind_and_broker_egress_concurrently<B, T, BindFut, EgressFut>(
    bind: BindFut,
    restart_egress: EgressFut,
) -> Result<(B, T), String>
where
    BindFut: std::future::Future<Output = B>,
    EgressFut: std::future::Future<Output = Result<T, String>>,
{
    tokio::try_join!(async move { Ok::<B, String>(bind.await) }, restart_egress)
}

/// Verifies a host-delivered `SignedInlineBinding` for a restored Pod when
/// present, returning `Some(bound)` only when verification succeeds AND
/// `interception` is false (so credentialed sandboxes continue using the full
/// synchronous `BindWorkspace` + `EgressService.Admit` CA handshake).
async fn try_inline_restore_binding(
    restored_config: &WorkspaceBindingConfig,
    pubkey_hex: Option<&str>,
) -> Option<hosted_binding::BoundWorkspace> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_secs()).ok())
        .unwrap_or(0);
    match hosted_binding::try_verify_inline_binding(
        restored_config.token_path(),
        restored_config,
        pubkey_hex,
        false,
        now,
    )
    .await
    {
        Ok(Some((bound, _))) if !bound.binding.interception() => {
            tracing::info!("restored workspace binding accepted inline over vsock");
            Some(bound)
        }
        Ok(Some(_)) => {
            tracing::debug!(
                "restored inline binding requests interception; falling back to BindWorkspace + egress handshake"
            );
            None
        }
        Ok(None) => None,
        Err(reason) => {
            tracing::warn!(
                reason,
                "restored inline binding verification failed; falling back to BindWorkspace RPC"
            );
            None
        }
    }
}

/// Applies saved project defaults and Git author atomically during post-restore
/// or fork rebind before `complete_rebind` refreshes `/codewire/run/env.sh`,
/// updates the `workspace_defaults` health diagnostic, and emits `rebind-ok` /
/// `inline-bind-ack.json`. Failure leaves `healthy_generation() == None` so
/// orchestration falls back cleanly to `setup/git_identity.rs` with its exact
/// error and warning semantics.
async fn apply_rebound_defaults(
    restored_config: &WorkspaceBindingConfig,
    bound: &hosted_binding::BoundWorkspace,
) -> Option<codewire_daemon::workspace_defaults::DefaultsOutcome> {
    let defaults = bound.defaults.as_ref()?;
    let daemon_config = restored_config.clone().into_config(&bound.binding);
    Some(
        codewire_daemon::workspace_defaults::apply(
            &daemon_config,
            bound.binding.operation_generation(),
            defaults,
        )
        .await,
    )
}

#[cfg(test)]
mod tests;
