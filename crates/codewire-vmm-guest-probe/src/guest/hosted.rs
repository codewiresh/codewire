//! A standard Pod's guest (#5602): the hosted control listener, and the
//! settings, roots and tokens it receives laid out for the workspace
//! container, at the paths a Kata Pod mounts them.
//!
//! The host sends; this side only acknowledges (`hosted_control`). Settings
//! arrive once, before the workload starts. Tokens arrive then and after
//! every rotation, and each is written whole, 0600, owned by the workspace
//! user, so the daemon never reads half a token.

use std::collections::BTreeMap;
use std::ffi::{CStr, CString};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::sync::{Arc, Condvar, Mutex, PoisonError};

use tokio_vsock::{VMADDR_CID_ANY, VsockAddr, VsockListener, VsockStream};

use super::*;
use crate::hosted_control::{
    HOSTED_CONTROL_VSOCK_PORT, HOSTED_DAEMON_LISTENER_FD, HOSTED_DAEMON_LISTENER_FD_ENV,
    HOSTED_HELLO_LEN, HOSTED_MESSAGE_KIND_RESUME_AND_BIND, HOSTED_PLATFORM_DIAL_FD,
    HOSTED_PLATFORM_DIAL_FD_ENV, HOSTED_REQUEST_HEADER_LEN, HOSTED_SSH_LISTENER_FD,
    HOSTED_SSH_LISTENER_FD_ENV, HostedControlKey, HostedEgressMode, HostedMessage,
    HostedResumeAndBind, HostedSettings, HostedTokens, HostedWorkspaceInit, InlineBindAckFile,
    RestoreSettingsFile, ResumeAndBindReply, TokensAck, binding_token_sha256_hex, encode_hello,
    encode_reply, encode_reply_with_ack, encode_resume_and_bind_reply,
};

pub(super) mod api_relay;
pub(super) mod broker;
pub(super) mod platform_dial_relay;
pub(super) mod root_exec_relay;
mod sleep_relay;

/// Everything the guest keeps for the hosted workspace, in memory.
pub(super) const HOSTED_ROOT: &str = "/run/codewire/hosted";
/// The daemon's environment, read by the container's init before it starts
/// the daemon.
pub(super) const HOSTED_ENVIRONMENT_PATH: &str = "/run/codewire/hosted/environment.json";
pub(super) const HOSTED_BINDING_ROOTS_PATH: &str = "/run/codewire/hosted/binding-roots";
pub(super) const HOSTED_COORDINATOR_ROOTS_PATH: &str = "/run/codewire/hosted/coordinator-roots";
pub(super) const HOSTED_BINDING_TOKEN_PATH: &str = "/run/codewire/hosted/binding-token";
pub(super) const HOSTED_CREDENTIAL_TOKEN_PATH: &str = "/run/codewire/hosted/credential-token";
/// The Pod's `cw-egress` token, in broker mode only.
pub(super) const HOSTED_EGRESS_TOKEN_PATH: &str = "/run/codewire/hosted/egress-token";
/// The confidential guest's Trustee EAR attestation receipt, in confidential
/// SEV-SNP mode only.
pub(super) const HOSTED_ATTESTATION_DIR_PATH: &str = "/run/codewire/hosted/attestation";
const ATTESTATION_FILE_NAME: &str = "evidence.json";
/// The TUN device a broker-mode daemon attaches `cwegress0` through.
const TUN_DEVICE: (&str, i64, i64) = ("/dev/net/tun", 10, 200);
/// The daemon's own state directory, the container's `/codewire/run`.
pub(super) const HOSTED_RUN_PATH: &str = "/run/codewire/hosted/run";
/// The daemon's readiness marker, as the guest sees it.
pub(super) const HOSTED_READY_PATH: &str = "/run/codewire/hosted/run/daemon/ready";
/// Root-owned read-only directory bind-mounted into the workspace container at
/// [`codewire_daemon_proto::HOSTED_DAEMON_RESTORE_SETTINGS_MOUNT_PATH`] so the
/// restored daemon reads the new Pod's `CODEWIRE_POD_UID` and peer settings
/// from an immutable host-owned mount (#6647).
pub(super) const HOSTED_RESTORE_DIR_PATH: &str = "/run/codewire/hosted/restore";
const RESTORE_SETTINGS_NAME: &str = "settings.json";
const DAEMON_RUN_SUBDIR: &CStr = c"daemon";
const CREDENTIAL_FILE_NAME: &CStr = c"credential";
const BOUND_MARKER_FILE_NAME: &CStr = c"bound";
const ACCESS_READY_FILE_NAME: &CStr = c"access-ready";
const INLINE_BIND_ACK_CSTR: &CStr = c"inline-bind-ack.json";
const INLINE_BIND_SOCKET_CSTR: &CStr = c"inline-bind.sock";
const MAX_INLINE_BIND_ACK_BYTES: usize = 4 * 1024;
const INLINE_BIND_ACK_TIMEOUT: Duration = Duration::from_millis(1_000);
/// Bounded cold-boot wait for `cw-daemon` to start, verify `inline-binding.json`,
/// and write `inline-bind-ack.json` while `serve()` holds the `Tokens` reply.
/// Strictly shorter than `REQUEST_TIMEOUT` (10 s) so a timeout still returns a
/// clean `TokensAck::default()` fallback rather than an EOF.
const COLD_BOOT_INLINE_BIND_ACK_TIMEOUT: Duration = Duration::from_secs(8);
const INLINE_BIND_ACK_POLL: Duration = Duration::from_millis(1);
/// Prefix of per-generation Ed25519 SSH host keys written by
/// `codewire_workspace_access::daemon_access::HostKeyStore`. Removed before
/// thaw so a snapshot fork at `operation_generation == 1` can never reuse the
/// source sandbox's SSH host key (#7242).
const SSH_HOST_KEY_PREFIX: &[u8] = b"ssh_host_ed25519_g";
/// The file name both token directories hold, as the Kata Pod's do.
const TOKEN_NAME: &str = "token";
/// Where a Kata Pod's init puts `cw`, and where the daemon's launch
/// projection runs its helper from, so a sandbox with application secrets can
/// run commands.
const CONTAINER_CW_PATH: &str = "/codewire/bin/cw";
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// Filesystem paths owned by the hosted guest control plane. Production uses
/// [`HostedLayout::default`]; tests supply a temporary directory.
#[derive(Clone, Debug)]
struct HostedLayout {
    environment: PathBuf,
    binding_roots: PathBuf,
    coordinator_roots: PathBuf,
    binding_token_dir: PathBuf,
    credential_token_dir: PathBuf,
    egress_token_dir: PathBuf,
    run_dir: PathBuf,
    restore_dir: PathBuf,
    attestation_dir: PathBuf,
}

impl Default for HostedLayout {
    fn default() -> Self {
        Self {
            environment: PathBuf::from(HOSTED_ENVIRONMENT_PATH),
            binding_roots: PathBuf::from(HOSTED_BINDING_ROOTS_PATH),
            coordinator_roots: PathBuf::from(HOSTED_COORDINATOR_ROOTS_PATH),
            binding_token_dir: PathBuf::from(HOSTED_BINDING_TOKEN_PATH),
            credential_token_dir: PathBuf::from(HOSTED_CREDENTIAL_TOKEN_PATH),
            egress_token_dir: PathBuf::from(HOSTED_EGRESS_TOKEN_PATH),
            run_dir: PathBuf::from(HOSTED_RUN_PATH),
            restore_dir: PathBuf::from(HOSTED_RESTORE_DIR_PATH),
            attestation_dir: PathBuf::from(HOSTED_ATTESTATION_DIR_PATH),
        }
    }
}

/// Strict pre-thaw ordering for a hibernate restore (`docs/dev/SANDBOX-SLEEP.md`,
/// "After a restore", #6647):
/// 0. `checkpoint::resume` moves to `Resuming` before rotating `IDENTITY`, so
///    any failure during resume fails closed and refuses `Thaw`, `RestoreSettings`,
///    and `Tokens`.
/// 1. `prepare_restore` deletes the old daemon credential and access-ready
///    marker without following symlinks and arms `AwaitingSettings`.
/// 2. `HostedMessage::RestoreSettings` delivers the new Pod's settings and roots
///    into root-owned read-only mounts and moves to `AwaitingTokens`.
/// 3. `HostedMessage::Tokens` replaces every projected token whole and moves to
///    `ReadyToThaw`.
/// 4. `CheckpointAction::Thaw` verifies `ReadyToThaw` and the symlink-safe
///    absence of the old daemon credential before thawing `/workload`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum RestorePhase {
    #[default]
    Idle,
    Resuming,
    AwaitingSettings {
        generation: u64,
    },
    AwaitingTokens {
        generation: u64,
    },
    ReadyToThaw {
        generation: u64,
    },
}

/// What the host has sent this boot, and the workspace identity its files
/// are written for once the plan names it.
#[derive(Default)]
struct Received {
    settings: Option<HostedSettings>,
    tokens: Option<HostedTokens>,
    owner: Option<(u32, u32)>,
    restore: RestorePhase,
}

pub(super) struct HostedState {
    layout: HostedLayout,
    broker_mode: bool,
    confidential_init_data: Option<crate::confidential::init_data::ConfidentialInitData>,
    attestation_receipt: Mutex<Option<crate::confidential::kbs::ConfidentialAttestationReceipt>>,
    /// Per-boot attested binding bearer token fetched from Trustee KBS inside
    /// SEV-SNP RAM. When present, host-delivered binding and credential tokens
    /// are ignored so the untrusted host cannot inject or spoof :8087 auth.
    attested_binding_token: Option<zeroize::Zeroizing<String>>,
    received: Mutex<Received>,
    changed: Condvar,
}

impl HostedState {
    fn new(
        layout: HostedLayout,
        broker_mode: bool,
        confidential_init_data: Option<crate::confidential::init_data::ConfidentialInitData>,
        attestation_receipt: Option<crate::confidential::kbs::ConfidentialAttestationReceipt>,
        attested_binding_token: Option<zeroize::Zeroizing<String>>,
    ) -> Self {
        Self {
            layout,
            broker_mode,
            confidential_init_data,
            attestation_receipt: Mutex::new(attestation_receipt),
            attested_binding_token,
            received: Mutex::new(Received::default()),
            changed: Condvar::new(),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Received> {
        // A panic in one exchange leaves the last good message, which stays
        // valid for the next.
        self.received.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Waits until the host has sent the settings and the first tokens.
    ///
    /// Blocks on the condvar without a monotonic deadline so pre-handover
    /// warm-pool standbys never churn after 60s of idle time and golden
    /// snapshots restored minutes or hours after capture never fail when
    /// `kvmclock` steps forward across restore (#8109). Host-side boot
    /// supervision (`BOOT_TIMEOUT`) remains authoritative for stuck boots.
    pub(super) fn wait_for_first(&self) -> HostedSettings {
        let mut received = self.lock();
        loop {
            if let Some(settings) = &received.settings
                && (received.tokens.is_some() || settings.preboot_without_tokens)
            {
                return settings.clone();
            }
            received = self
                .changed
                .wait(received)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }

    /// Lays out the settings and tokens for the workspace user, and writes
    /// every later token to it.
    pub(super) fn publish(&self, uid: u32, gid: u32) -> Result<()> {
        let mut received = self.lock();
        received.owner = Some((uid, gid));
        let settings = received
            .settings
            .clone()
            .context("publish hosted settings before they arrived")?;
        if !settings.volume_mounts.is_empty() {
            ensure!(
                self.confidential_init_data.is_none() && !confidential(),
                "persistent volumes are not supported in confidential SEV-SNP sandboxes"
            );
            super::volumes::mount_hosted_volumes(&settings.volume_mounts, uid, gid)?;
        }
        write_settings(&self.layout, &settings)?;
        if let Some(tokens) = &received.tokens {
            write_tokens(
                &self.layout,
                tokens,
                self.attested_binding_token.as_deref().map(String::as_str),
                self.broker_mode,
                uid,
                gid,
            )?;
        } else {
            // Pre-booted standby (#8109): materialize empty 0700 token mount
            // directories with zero token files on disk so the workspace
            // container's bind mounts exist and receive atomic token writes
            // when `HostedMessage::Tokens` arrives on tenant claim.
            for directory in [
                &self.layout.binding_token_dir,
                &self.layout.credential_token_dir,
                &self.layout.egress_token_dir,
            ] {
                if directory == &self.layout.egress_token_dir && !self.broker_mode {
                    continue;
                }
                create_owned_dir(directory, uid, gid)?;
                remove_if_present(&directory.join(TOKEN_NAME))
                    .context("clear preboot hosted token")?;
            }
        }
        // Root-owned read-only directory bind-mounted into the workspace
        // container for post-restore settings (#6647).
        create_dir(&self.layout.restore_dir, 0o755)?;
        if self.confidential_init_data.is_some() {
            create_owned_dir(&self.layout.attestation_dir, uid, gid)?;
            if let Some(receipt) = self
                .attestation_receipt
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take()
            {
                let encoded = receipt
                    .encode_json()
                    .context("encode confidential attestation receipt")?;
                let staged = self
                    .layout
                    .attestation_dir
                    .join(format!(".{ATTESTATION_FILE_NAME}"));
                write_durable(&staged, encoded.as_slice(), 0o400)?;
                lchown(&staged, uid, gid)?;
                fs::rename(
                    &staged,
                    self.layout.attestation_dir.join(ATTESTATION_FILE_NAME),
                )
                .context("publish confidential attestation receipt")?;
            }
        }
        create_owned_dir(&self.layout.run_dir, uid, gid)
    }

    /// Returns whether the host has delivered any initial settings or tokens
    /// yet. Pre-handover standby snapshots capture before `wait_for_first`
    /// completes, with zero tenant state in memory or on disk.
    fn has_received_first(&self) -> bool {
        let received = self.lock();
        received.settings.is_some() || received.tokens.is_some()
    }

    /// Returns whether the guest is a pre-booted unbound standby (`systemd` +
    /// `cw-daemon` started via `preboot_without_tokens = true`, with zero
    /// tenant tokens delivered yet).
    fn is_prebooted_standby(&self) -> bool {
        let received = self.lock();
        received
            .settings
            .as_ref()
            .is_some_and(|settings| settings.preboot_without_tokens)
            && received.tokens.is_none()
    }

    /// Returns whether workspace ownership has been published (i.e. the
    /// workspace container is already started, as in a pre-booted warm standby).
    fn has_owner(&self) -> bool {
        self.lock().owner.is_some()
    }

    /// Returns whether this boot is running in confidential AMD SEV-SNP mode.
    fn is_confidential(&self) -> bool {
        self.confidential_init_data.is_some()
            || self.attested_binding_token.is_some()
            || confidential()
    }

    /// Apply the settings and tokens carried by an atomic
    /// [`HostedMessage::ResumeAndBind`] handover after `checkpoint::resume`
    /// has rotated identity and prepared the restore phase (#8841).
    fn apply_resume_and_bind_payload(
        &self,
        settings: Option<HostedSettings>,
        tokens: HostedTokens,
    ) -> Result<()> {
        ensure!(
            !self.is_confidential(),
            "atomic resume-and-bind is forbidden in confidential SEV-SNP mode"
        );
        let phase = self.lock().restore;
        match (phase, settings) {
            (RestorePhase::AwaitingSettings { .. }, Some(restore_settings)) => {
                self.accept(HostedMessage::RestoreSettings(restore_settings))?;
            }
            (RestorePhase::AwaitingSettings { .. }, None) => {
                anyhow::bail!("atomic resume-and-bind requires settings for post-handover restore");
            }
            (RestorePhase::Idle, Some(initial_settings)) => {
                if !self.has_received_first() {
                    self.accept(HostedMessage::Settings(initial_settings))?;
                }
            }
            (RestorePhase::Idle, None) => {}
            _ => {
                anyhow::bail!("atomic resume-and-bind refused in unexpected restore phase");
            }
        }
        self.accept(HostedMessage::Tokens(tokens))
    }

    /// Locks the hosted guest out of `Idle` before `checkpoint::resume`
    /// rotates `IDENTITY`, so any failure during resume fails closed and
    /// refuses `Thaw`, `RestoreSettings`, and `Tokens` (#6647).
    fn begin_restore(&self) {
        let mut received = self.lock();
        received.restore = RestorePhase::Resuming;
    }

    /// Called by `checkpoint::resume` while `/workload` is still frozen:
    /// deletes the old Pod's daemon credential and access-ready marker without
    /// following symlinks in workspace-writable `/run/codewire/hosted/run`,
    /// and arms the one-shot restore settings exchange for `generation`.
    fn prepare_restore(&self, generation: u64) -> Result<()> {
        let mut received = self.lock();
        // Fail closed immediately so any error below never leaves RestorePhase::Idle.
        received.restore = RestorePhase::Resuming;
        ensure!(generation > 0, "restore generation must be non-zero");
        if let Some(daemon_dir) = open_run_daemon_dir(&self.layout.run_dir)? {
            unlink_at_if_present(&daemon_dir, CREDENTIAL_FILE_NAME)
                .context("remove the old daemon credential before thaw")?;
            unlink_at_if_present(&daemon_dir, BOUND_MARKER_FILE_NAME)
                .context("remove the old daemon bound marker before thaw")?;
            unlink_at_if_present(&daemon_dir, ACCESS_READY_FILE_NAME)
                .context("remove the old access-ready marker before thaw")?;
            unlink_host_keys_at(&daemon_dir).context("remove old SSH host keys before thaw")?;
        }
        received.restore = RestorePhase::AwaitingSettings { generation };
        Ok(())
    }

    /// Called by `checkpoint::act` before thawing `/workload`: refuses a thaw
    /// while a hosted restore failed/is incomplete or still awaits new Pod
    /// settings or tokens, or if an old daemon credential (or symlink/non-dir
    /// parent) is present.
    fn admit_thaw(&self) -> Result<()> {
        let mut received = self.lock();
        match received.restore {
            RestorePhase::Idle => Ok(()),
            RestorePhase::Resuming => {
                anyhow::bail!("hosted restore is incomplete or failed; refusing to thaw")
            }
            RestorePhase::AwaitingSettings { .. } => {
                anyhow::bail!("hosted restore cannot thaw before new Pod settings arrive")
            }
            RestorePhase::AwaitingTokens { .. } => {
                anyhow::bail!("hosted restore cannot thaw before new Pod tokens arrive")
            }
            RestorePhase::ReadyToThaw { .. } => {
                if let Some(daemon_dir) = open_run_daemon_dir(&self.layout.run_dir)? {
                    ensure!(
                        entry_is_absent(&daemon_dir, CREDENTIAL_FILE_NAME)?,
                        "hosted restore refuses to thaw while the old daemon credential exists"
                    );
                }
                received.restore = RestorePhase::Idle;
                Ok(())
            }
        }
    }

    fn accept(&self, message: HostedMessage) -> Result<()> {
        let mut received = self.lock();
        match message {
            HostedMessage::Settings(mut settings) => {
                // Settings are a boot's, read once (cw-security's condition).
                ensure!(
                    received.settings.is_none(),
                    "this boot's hosted settings already arrived"
                );
                ensure!(
                    !(settings.preboot_without_tokens && self.confidential_init_data.is_some()),
                    "preboot without tokens is forbidden in confidential SEV-SNP mode"
                );
                if let Some(init_data) = &self.confidential_init_data {
                    crate::guest::confidential::apply_measured_overrides(&mut settings, init_data);
                }
                received.settings = Some(settings);
            }
            HostedMessage::RestoreSettings(settings) => {
                ensure!(
                    self.confidential_init_data.is_none(),
                    "restore settings are forbidden in confidential SEV-SNP mode"
                );
                let RestorePhase::AwaitingSettings { generation } = received.restore else {
                    anyhow::bail!("restore settings are refused outside a pending restore");
                };
                ensure!(
                    settings
                        .environment
                        .get(codewire_daemon_proto::WORKSPACE_POD_UID_ENV)
                        .is_some_and(|uid| !uid.is_empty()),
                    "restore settings must name the new Pod UID"
                );
                let (uid, gid) = received
                    .owner
                    .context("restore settings arrived before workspace ownership was set")?;
                write_roots(&self.layout, &settings)?;
                write_restore_settings(&self.layout, generation, &settings.environment, uid, gid)?;
                received.settings = Some(settings);
                received.restore = RestorePhase::AwaitingTokens { generation };
            }
            HostedMessage::Tokens(mut tokens) => {
                ensure!(
                    !matches!(
                        received.restore,
                        RestorePhase::Resuming | RestorePhase::AwaitingSettings { .. }
                    ),
                    "hosted tokens are refused before restore settings arrive"
                );
                ensure!(
                    received.settings.is_some(),
                    "hosted tokens arrived before the settings"
                );
                ensure!(
                    !(tokens.target_state_disk_bytes.is_some() && self.is_confidential()),
                    "inline state filesystem resize is forbidden in confidential SEV-SNP mode"
                );
                if self.attested_binding_token.is_some() {
                    // Confidential SEV-SNP guests never accept host-delivered
                    // binding or credential SA tokens, or inline bindings.
                    ensure!(
                        tokens.inline_binding.is_none(),
                        "inline binding is forbidden in confidential SEV-SNP mode"
                    );
                    tokens.binding.clear();
                    tokens.credential = None;
                } else {
                    ensure!(
                        !tokens.binding.is_empty(),
                        "hosted tokens require a non-empty binding token"
                    );
                    if let Some(inline) = &tokens.inline_binding {
                        ensure!(
                            self.confidential_init_data.is_none(),
                            "inline binding is forbidden in confidential SEV-SNP mode"
                        );
                        ensure!(
                            matches!(
                                received.restore,
                                RestorePhase::Idle | RestorePhase::AwaitingTokens { .. }
                            ),
                            "inline binding requires either normal activation or post-settings restore"
                        );
                        ensure!(
                            inline.binding_token_sha256
                                == binding_token_sha256_hex(&tokens.binding),
                            "inline binding token digest does not match hosted binding token"
                        );
                    }
                }
                // The egress token is broker mode's alone, and that mode's
                // need: the two modes stay apart.
                ensure!(
                    tokens.egress.is_some() == self.broker_mode,
                    "the hosted tokens do not match this boot's egress mode"
                );
                if let Some((uid, gid)) = received.owner {
                    write_tokens(
                        &self.layout,
                        &tokens,
                        self.attested_binding_token.as_deref().map(String::as_str),
                        self.broker_mode,
                        uid,
                        gid,
                    )?;
                }
                received.tokens = Some(tokens);
                if let RestorePhase::AwaitingTokens { generation } = received.restore {
                    received.restore = RestorePhase::ReadyToThaw { generation };
                }
            }
            HostedMessage::OciPull(_) => {
                anyhow::bail!("OCI pull control messages are refused on a workspace boot");
            }
            HostedMessage::ResumeAndBind(_) => {
                anyhow::bail!("atomic resume-and-bind must be handled by the atomic serve path");
            }
            HostedMessage::AttachVolumes(attach) => {
                ensure!(
                    !self.is_confidential(),
                    "persistent volume hotplug attach is forbidden in confidential SEV-SNP mode"
                );
                let (uid, gid) = received.owner.context(
                    "hotplug volume attach requires workspace ownership to be published",
                )?;
                drop(received);
                super::volumes::hotplug_attach_volumes(&attach.mounts, uid, gid)?;
                return Ok(());
            }
            HostedMessage::DetachVolumes(detach) => {
                ensure!(
                    !self.is_confidential(),
                    "persistent volume detach is forbidden in confidential SEV-SNP mode"
                );
                drop(received);
                super::volumes::hotplug_detach_volumes(&detach.serials)?;
                return Ok(());
            }
            HostedMessage::TrimFilesystems(trim) => {
                ensure!(
                    !self.is_confidential(),
                    "guest filesystem trim is forbidden in confidential SEV-SNP mode"
                );
                drop(received);
                // Best effort: pre-capture / pre-suspend FITRIM must never fail
                // snapshot capture or suspend.
                let _ =
                    super::trim::trim_for_capture(std::time::Duration::from_millis(trim.budget_ms));
                return Ok(());
            }
            HostedMessage::ResizeStateFilesystem(resize) => {
                ensure!(
                    !self.is_confidential(),
                    "online state filesystem resize is forbidden in confidential SEV-SNP mode"
                );
                drop(received);
                super::disk_resize::resize_state_filesystem_online(resize.target_bytes)?;
                return Ok(());
            }
        }
        self.changed.notify_all();
        Ok(())
    }
}

/// Active hosted control state for this boot, shared with `checkpoint::resume`
/// and `checkpoint::act` (`Thaw`).
static HOSTED_STATE: std::sync::OnceLock<Arc<HostedState>> = std::sync::OnceLock::new();

/// Returns whether the hosted guest has already received initial settings or
/// tokens from the host.
pub(super) fn has_received_first() -> bool {
    HOSTED_STATE
        .get()
        .is_some_and(|state| state.has_received_first())
}

/// Returns whether the hosted guest is currently a pre-booted unbound standby
/// (`preboot_without_tokens = true` with zero tenant tokens delivered yet).
pub(super) fn is_prebooted_standby() -> bool {
    HOSTED_STATE
        .get()
        .is_some_and(|state| state.is_prebooted_standby())
}

/// Lock the hosted guest into `RestorePhase::Resuming` before `checkpoint::resume`
/// rotates `IDENTITY`.
pub(super) fn begin_restore() -> Result<()> {
    let state = HOSTED_STATE
        .get()
        .context("hosted control state is not initialized")?;
    state.begin_restore();
    Ok(())
}

/// Prepare the hosted guest for a hibernate restore before thawing `/workload`.
pub(super) fn prepare_restore(generation: u64) -> Result<()> {
    let state = HOSTED_STATE
        .get()
        .context("hosted control state is not initialized")?;
    state.prepare_restore(generation)
}

/// Verify that a pending hosted restore has completed all pre-thaw steps
/// before `/workload` thaws. Non-hosted boots and normal suspend wakes pass.
pub(super) fn admit_thaw() -> Result<()> {
    match HOSTED_STATE.get() {
        Some(state) => state.admit_thaw(),
        None => Ok(()),
    }
}

/// Starts the listener on its own thread and waits until it listens. Each
/// exchange derives its key from the current boot identity (`checkpoint`), so
/// a post-restore `Resume` rotates the hosted control key automatically.
pub(super) fn start(seed: &Seed) -> Result<Arc<HostedState>> {
    start_with_confidential(seed, None, None, None)
}

/// Starts the hosted control listener in confidential AMD SEV-SNP mode
/// (`For #76`), forcing measured `init_data` trust roots and binding URL onto
/// every received `HostedSettings`, installing the Trustee-attested binding
/// token inside guest RAM, and refusing `RestoreSettings`.
pub(super) fn start_confidential(
    seed: &Seed,
    init_data: crate::confidential::init_data::ConfidentialInitData,
    attestation_receipt: Option<crate::confidential::kbs::ConfidentialAttestationReceipt>,
    attested_binding_token: zeroize::Zeroizing<String>,
) -> Result<Arc<HostedState>> {
    let _ = CONFIDENTIAL.set(());
    start_with_confidential(
        seed,
        Some(init_data),
        attestation_receipt,
        Some(attested_binding_token),
    )
}

fn start_with_confidential(
    _seed: &Seed,
    confidential_init_data: Option<crate::confidential::init_data::ConfidentialInitData>,
    attestation_receipt: Option<crate::confidential::kbs::ConfidentialAttestationReceipt>,
    attested_binding_token: Option<zeroize::Zeroizing<String>>,
) -> Result<Arc<HostedState>> {
    // Verify the current boot identity yields a valid key before listening.
    current_control_key()?;
    let command_line = kernel_command_line()?;
    let mode = HostedEgressMode::from_command_line(&command_line)
        .ok()
        .flatten()
        .context("a standard Pod's boot names exactly one hosted egress mode")?;
    let _ = MODE.set(mode); // Set once per boot.
    create_dir(Path::new("/run/codewire"), 0o700)?;
    create_dir(Path::new(HOSTED_ROOT), 0o755)?;
    let state = Arc::new(HostedState::new(
        HostedLayout::default(),
        mode == HostedEgressMode::Broker,
        confidential_init_data,
        attestation_receipt,
        attested_binding_token,
    ));
    let _ = HOSTED_STATE.set(Arc::clone(&state)); // Set once per boot.
    let served = Arc::clone(&state);
    let _ = ACTIVE.set(()); // Set once per boot; a second set changes nothing.
    let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel(1);
    std::thread::Builder::new()
        .name("codewire-hosted".to_owned())
        .spawn(move || {
            let runtime = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(runtime) => runtime,
                Err(error) => {
                    // The waiting side reports the failure.
                    let _ = ready_tx.send(Err(error));
                    return;
                }
            };
            runtime.block_on(async move {
                let listener = match VsockListener::bind(VsockAddr::new(
                    VMADDR_CID_ANY,
                    HOSTED_CONTROL_VSOCK_PORT,
                )) {
                    Ok(listener) => listener,
                    Err(error) => {
                        // As above.
                        let _ = ready_tx.send(Err(error));
                        return;
                    }
                };
                // The receiver waits for exactly this one message.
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
                        tokio::time::timeout(REQUEST_TIMEOUT, serve(stream, &served)).await
                    {
                        eprintln!("codewire guest: hosted control: {error:#}");
                    }
                }
            });
        })
        .context("spawn the hosted control listener")?;
    ready_rx
        .recv_timeout(Duration::from_secs(2))
        .context("wait for the hosted control listener")??;
    let workspace_init = HostedWorkspaceInit::from_command_line(&command_line)
        .ok()
        .flatten()
        .context("a standard Pod's boot names exactly one hosted workspace init")?;
    let _ = WORKSPACE_INIT.set(workspace_init); // Set once per boot.
    super::hosted_ingress::start(&command_line)?;
    Ok(state)
}

fn current_control_key() -> Result<HostedControlKey> {
    super::checkpoint::with_identity(|identity| {
        HostedControlKey::derive(&identity.token, identity.vm_id, identity.generation)
            .context("derive this boot's hosted control key")
    })?
}

/// A broker-mode guest's `eth0` address and gateway, the host worker's
/// `SessionAddresses::HOSTED_BROKER` (#5602).
const BROKER_POD_ADDRESS: &str = "192.0.2.6/30";
const BROKER_POD_GATEWAY: &str = "192.0.2.5";

/// The guest network's address and gateway on `eth0`. A broker-mode guest's
/// `cwegress0` holds the usual /30, so its `eth0` takes the next one; every
/// other guest's is unchanged. Read from the kernel command line, in
/// whichever process asks (the network agent is not this one).
pub(super) fn eth0() -> (&'static str, &'static str) {
    eth0_addresses_for(&fs::read_to_string("/proc/cmdline").unwrap_or_default())
}

pub(super) fn eth0_addresses_for(command_line: &str) -> (&'static str, &'static str) {
    match HostedEgressMode::from_command_line(command_line) {
        Ok(Some(HostedEgressMode::Broker)) => (BROKER_POD_ADDRESS, BROKER_POD_GATEWAY),
        _ => (super::NETWORK_GUEST_ADDRESS, super::NETWORK_GATEWAY_ADDRESS),
    }
}

/// This boot's hosted egress mode, from the kernel command line.
static MODE: std::sync::OnceLock<HostedEgressMode> = std::sync::OnceLock::new();
/// This boot's workspace container init mode, from the kernel command line.
static WORKSPACE_INIT: std::sync::OnceLock<HostedWorkspaceInit> = std::sync::OnceLock::new();

/// Initializes this boot's hosted egress mode from the kernel command line
/// before `hosted::start_confidential` runs, so early-boot `spawn_boot_network`
/// and confidential KBS attestation observe the same broker isolation mode as
/// `HostedState::prepare`.
pub(super) fn init_mode_from_command_line(command_line: &str) -> Result<Option<HostedEgressMode>> {
    init_mode_into(&MODE, command_line)
}

fn init_mode_into(
    slot: &std::sync::OnceLock<HostedEgressMode>,
    command_line: &str,
) -> Result<Option<HostedEgressMode>> {
    let mode = HostedEgressMode::from_command_line(command_line).map_err(|_| {
        anyhow::anyhow!("conflicting hosted egress mode parameters on kernel command line")
    })?;
    if let Some(mode) = mode {
        let _ = slot.set(mode); // Set once per boot.
    }
    Ok(mode)
}

/// Whether this boot runs hosted broker mode inside the VM.
pub(super) fn broker() -> bool {
    MODE.get() == Some(&HostedEgressMode::Broker)
}

/// The configured hosted workspace init mode from the kernel command line.
pub(super) fn configured_workspace_init() -> Option<HostedWorkspaceInit> {
    WORKSPACE_INIT.get().copied()
}

async fn serve(mut stream: VsockStream, state: &HostedState) -> Result<()> {
    let mut challenge = [0_u8; crate::hosted_control::HOSTED_CHALLENGE_LEN];
    super::checkpoint::fill_random(&mut challenge)?;
    let hello: [u8; HOSTED_HELLO_LEN] = encode_hello(&challenge);
    tokio::io::AsyncWriteExt::write_all(&mut stream, &hello)
        .await
        .context("write the hosted hello")?;
    let mut frame = vec![0_u8; HOSTED_REQUEST_HEADER_LEN];
    tokio::io::AsyncReadExt::read_exact(&mut stream, &mut frame)
        .await
        .context("read the hosted message header")?;
    let length = HostedMessage::payload_len(&frame).context("decode the hosted header")?;
    let kind = HostedMessage::peek_kind(&frame).context("peek the hosted message kind")?;
    frame.resize(HOSTED_REQUEST_HEADER_LEN + length + 32, 0);
    tokio::io::AsyncReadExt::read_exact(&mut stream, &mut frame[HOSTED_REQUEST_HEADER_LEN..])
        .await
        .context("read the hosted message")?;
    if kind == HOSTED_MESSAGE_KIND_RESUME_AND_BIND {
        return serve_resume_and_bind(stream, state, &frame, &challenge).await;
    }
    let key = current_control_key()?;
    let message = HostedMessage::decode(&frame, &key, &challenge)
        .context("authenticate the hosted message")?;
    let is_tokens = matches!(message, HostedMessage::Tokens(_));
    let target_state_disk_bytes = match &message {
        HostedMessage::Tokens(tokens) => tokens.target_state_disk_bytes,
        _ => None,
    };
    let inline_push = match &message {
        HostedMessage::Tokens(tokens) => tokens
            .inline_binding
            .as_ref()
            .map(|inline| ((**inline).clone(), tokens.binding.clone())),
        _ => None,
    };
    let applied = match state.accept(message) {
        Ok(()) => true,
        Err(error) => {
            eprintln!("codewire guest: hosted control: {error:#}");
            false
        }
    };
    let cpu_fut = async {
        if applied && is_tokens {
            let _ = tokio::task::spawn_blocking(|| {
                let summary = super::cpu_hotplug::online_offline_cpus();
                super::cpu_hotplug::log_scan_summary("tokens", &summary);
            })
            .await;
        }
    };
    let disk_fut = async {
        if applied
            && !state.is_confidential()
            && let Some(target_bytes) = target_state_disk_bytes
        {
            match tokio::task::spawn_blocking(move || {
                super::disk_resize::resize_state_filesystem_online(target_bytes)
            })
            .await
            {
                Ok(Ok(())) => true,
                Ok(Err(error)) => {
                    eprintln!(
                        "codewire guest: inline /state resize to {target_bytes} bytes failed (host may retry): {error:#}"
                    );
                    false
                }
                Err(error) => {
                    eprintln!(
                        "codewire guest: inline /state resize task panicked (host may retry): {error}"
                    );
                    false
                }
            }
        } else {
            false
        }
    };
    let bind_fut = async {
        let (inline, binding_token) = inline_push.as_ref()?;
        let ack = if applied && !state.is_confidential() {
            if state.has_owner() {
                deliver_inline_binding_and_wait_ack(&state.layout.run_dir, inline, binding_token)
                    .await
            } else {
                let generation = u64::try_from(inline.operation_generation).unwrap_or(0);
                let ack = wait_for_inline_bind_ack_with_timeout(
                    &state.layout.run_dir,
                    &inline.environment_id,
                    &inline.pod_uid,
                    generation,
                    COLD_BOOT_INLINE_BIND_ACK_TIMEOUT,
                )
                .await;
                if !ack.inline_bound {
                    let _ = remove_if_present(
                        &state
                            .layout
                            .binding_token_dir
                            .join(codewire_daemon_proto::INLINE_BINDING_FILE_NAME),
                    );
                }
                ack
            }
        } else {
            TokensAck::default()
        };
        Some(ack)
    };
    let ((), state_filesystem_resized, ack_opt) = tokio::join!(cpu_fut, disk_fut, bind_fut);
    if let Some(mut ack) = ack_opt {
        ack.state_filesystem_resized =
            target_state_disk_bytes.is_some() && state_filesystem_resized;
        let reply = encode_reply_with_ack(&key, &challenge, applied, &ack)
            .context("encode the hosted v2 reply")?;
        tokio::io::AsyncWriteExt::write_all(&mut stream, &reply)
            .await
            .context("write the hosted v2 reply")?;
    } else {
        tokio::io::AsyncWriteExt::write_all(&mut stream, &encode_reply(&key, &challenge, applied))
            .await
            .context("write the hosted reply")?;
    }
    tokio::io::AsyncWriteExt::flush(&mut stream)
        .await
        .context("flush the hosted reply")
}

/// Handles an atomic [`HostedMessage::ResumeAndBind`] exchange (#8841):
/// authenticates against the restored boot's seed disk, refuses confidential
/// SEV-SNP boots, executes `Resume` + `Settings`/`RestoreSettings` + `Tokens`
/// + `Thaw` in one vsock round-trip, and returns a v3 `CWHCR3` reply.
async fn serve_resume_and_bind(
    mut stream: VsockStream,
    state: &HostedState,
    frame: &[u8],
    challenge: &[u8; crate::hosted_control::HOSTED_CHALLENGE_LEN],
) -> Result<()> {
    let seed = tokio::task::spawn_blocking(super::checkpoint::read_seed_direct_for_hosted)
        .await
        .context("reread the seed for resume-and-bind")??;
    let key = HostedControlKey::derive(seed.auth_token(), seed.vm_id(), seed.generation())
        .context("derive the restored boot's hosted control key")?;
    let HostedMessage::ResumeAndBind(req) = HostedMessage::decode(frame, &key, challenge)
        .context("authenticate the resume-and-bind message")?
    else {
        anyhow::bail!("unexpected message decoded for resume-and-bind kind");
    };
    ensure!(
        req.vm_id == seed.vm_id() && req.generation == seed.generation(),
        "the resume-and-bind request does not name the identity in the seed"
    );
    let inline_push = req
        .tokens
        .inline_binding
        .as_ref()
        .map(|inline| ((**inline).clone(), req.tokens.binding.clone()));
    let (applied, mut reply) = if state.is_confidential() {
        eprintln!(
            "codewire guest: hosted control: refusing resume-and-bind in confidential SEV-SNP mode"
        );
        (false, ResumeAndBindReply::default())
    } else {
        let req_box: HostedResumeAndBind = *req;
        let state_ref = HOSTED_STATE
            .get()
            .cloned()
            .context("hosted control state is not initialized")?;
        tokio::task::spawn_blocking(move || run_atomic_resume_and_bind(&state_ref, req_box))
            .await
            .context("join atomic resume-and-bind task")?
    };
    if applied
        && !state.is_confidential()
        && state.has_owner()
        && let Some((inline, binding_token)) = inline_push
    {
        reply.tokens_ack =
            deliver_inline_binding_and_wait_ack(&state.layout.run_dir, &inline, &binding_token)
                .await;
    }
    let encoded = encode_resume_and_bind_reply(&key, challenge, applied, &reply)
        .context("encode the hosted v3 resume-and-bind reply")?;
    tokio::io::AsyncWriteExt::write_all(&mut stream, &encoded)
        .await
        .context("write the hosted v3 resume-and-bind reply")?;
    tokio::io::AsyncWriteExt::flush(&mut stream)
        .await
        .context("flush the hosted v3 resume-and-bind reply")
}

fn run_atomic_resume_and_bind(
    state: &HostedState,
    mut req: HostedResumeAndBind,
) -> (bool, ResumeAndBindReply) {
    let host_entropy = match req.decode_host_entropy() {
        Ok(entropy) => entropy,
        Err(error) => {
            eprintln!("codewire guest: resume-and-bind invalid entropy: {error:#}");
            return (false, ResumeAndBindReply::default());
        }
    };
    let checkpoint_req = crate::CheckpointRequest {
        abi: req.abi,
        action: crate::CheckpointAction::Resume,
        operation_id: req.operation_id,
        vm_id: req.vm_id,
        generation: req.generation,
        host_entropy,
        host_time_ns: req.host_time_ns,
    };
    let (resume_report, clock_skew_ms) =
        match super::checkpoint::resume_for_atomic_bind(&checkpoint_req) {
            Ok(Some((report, skew_ms))) => (report, skew_ms),
            Ok(None) => {
                eprintln!("codewire guest: resume-and-bind refused transition");
                return (false, ResumeAndBindReply::default());
            }
            Err(error) => {
                eprintln!("codewire guest: resume-and-bind resume failed: {error:#}");
                return (false, ResumeAndBindReply::default());
            }
        };
    if let Err(error) = state.apply_resume_and_bind_payload(req.settings.take(), req.tokens.clone())
    {
        eprintln!("codewire guest: resume-and-bind payload failed: {error:#}");
        return (false, ResumeAndBindReply::default());
    }
    if let Err(error) = super::checkpoint::thaw_for_atomic_bind() {
        eprintln!("codewire guest: resume-and-bind thaw failed: {error:#}");
        return (false, ResumeAndBindReply::default());
    }
    let summary = super::cpu_hotplug::online_offline_cpus();
    super::cpu_hotplug::log_scan_summary("resume-and-bind", &summary);
    (
        true,
        ResumeAndBindReply {
            reseeded: resume_report.reseeded,
            vmgenid_driver: resume_report.vmgenid_driver,
            removed_logins: resume_report.removed_logins,
            clock_skew_ms,
            tokens_ack: TokensAck::default(),
        },
    )
}

/// Delivers a verified `SignedInlineBinding` + binding token directly over the
/// in-VM Unix domain socket `/run/codewire/hosted/run/daemon/inline-bind.sock`
/// and awaits the `InlineBindAckFile` response on the same stream (zero
/// polling, zero tmpfs `sync_all()`). Falls back cleanly to polling
/// `inline-bind-ack.json` when the socket is not listening (e.g. cold boot or
/// legacy `cw-daemon`, #8109).
async fn deliver_inline_binding_and_wait_ack(
    run_dir: &Path,
    inline: &crate::hosted_control::SignedInlineBinding,
    binding_token: &str,
) -> TokensAck {
    let generation = u64::try_from(inline.operation_generation).unwrap_or(0);
    if let Some(ack) = push_inline_binding_over_socket(run_dir, inline, binding_token).await {
        return ack;
    }
    wait_for_inline_bind_ack(run_dir, &inline.environment_id, &inline.pod_uid, generation).await
}

/// Pushes `InlineBindSocketPush` over `<run_dir>/daemon/inline-bind.sock`
/// without following symlinks at any directory or socket component, and reads
/// the validated `TokensAck` back from the same socket before `INLINE_BIND_ACK_TIMEOUT`.
async fn push_inline_binding_over_socket(
    run_dir: &Path,
    inline: &crate::hosted_control::SignedInlineBinding,
    binding_token: &str,
) -> Option<TokensAck> {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let daemon_dir = open_run_daemon_dir(run_dir).ok().flatten()?;
    let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: `daemon_dir` is an open directory fd, `INLINE_BIND_SOCKET_CSTR` is
    // NUL-terminated, and `stat` is valid writable storage for `libc::stat`.
    let rc = unsafe {
        libc::fstatat(
            daemon_dir.as_raw_fd(),
            INLINE_BIND_SOCKET_CSTR.as_ptr(),
            stat.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if rc != 0 {
        return None;
    }
    // SAFETY: `fstatat` returned 0, so `stat` is initialized.
    let stat = unsafe { stat.assume_init() };
    if (stat.st_mode & libc::S_IFMT) != libc::S_IFSOCK {
        return None;
    }
    // Fail closed if the socket is group- or world-accessible so the binding
    // token is never written to a non-private socket.
    if (stat.st_mode & 0o077) != 0 {
        return None;
    }
    let socket_path = PathBuf::from(format!(
        "/proc/self/fd/{}/{}",
        daemon_dir.as_raw_fd(),
        codewire_daemon_proto::INLINE_BIND_SOCKET_NAME
    ));
    let mut stream = tokio::net::UnixStream::connect(&socket_path).await.ok()?;
    // Keep `daemon_dir` alive until after `connect()` resolves `/proc/self/fd/<fd>`.
    drop(daemon_dir);

    let push = crate::hosted_control::InlineBindSocketPush {
        binding_token: binding_token.to_owned(),
        inline_binding: inline.clone(),
    };
    let payload = zeroize::Zeroizing::new(serde_json::to_vec(&push).ok()?);
    let len = u32::try_from(payload.len()).ok()?;
    let generation = u64::try_from(inline.operation_generation).unwrap_or(0);
    let environment_id = inline.environment_id.as_str();
    let pod_uid = inline.pod_uid.as_str();

    tokio::time::timeout(INLINE_BIND_ACK_TIMEOUT, async {
        stream.write_all(&len.to_be_bytes()).await.ok()?;
        stream.write_all(&payload).await.ok()?;
        stream.shutdown().await.ok()?;

        let mut header = [0_u8; 4];
        stream.read_exact(&mut header).await.ok()?;
        let reply_len = usize::try_from(u32::from_be_bytes(header)).ok()?;
        if reply_len == 0 || reply_len > MAX_INLINE_BIND_ACK_BYTES {
            return None;
        }
        let mut raw = vec![0_u8; reply_len];
        stream.read_exact(&mut raw).await.ok()?;
        parse_inline_bind_ack(&raw, environment_id, pod_uid, generation)
    })
    .await
    .ok()
    .flatten()
}

/// Polls briefly for `cw-daemon` to verify and install the signed inline
/// binding and publish `inline-bind-ack.json` inside `/run/codewire/hosted/run/daemon`.
/// Returns `TokensAck::default()` (`inline_bound = false`) on timeout or
/// malformed/symlinked files so the host falls back cleanly to `BindWorkspace`.
async fn wait_for_inline_bind_ack(
    run_dir: &Path,
    environment_id: &str,
    pod_uid: &str,
    operation_generation: u64,
) -> TokensAck {
    wait_for_inline_bind_ack_with_timeout(
        run_dir,
        environment_id,
        pod_uid,
        operation_generation,
        INLINE_BIND_ACK_TIMEOUT,
    )
    .await
}

async fn wait_for_inline_bind_ack_with_timeout(
    run_dir: &Path,
    environment_id: &str,
    pod_uid: &str,
    operation_generation: u64,
    timeout: Duration,
) -> TokensAck {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if let Some(ack) =
            read_inline_bind_ack(run_dir, environment_id, pod_uid, operation_generation)
        {
            return ack;
        }
        if tokio::time::Instant::now() >= deadline {
            return TokensAck::default();
        }
        tokio::time::sleep(INLINE_BIND_ACK_POLL).await;
    }
}

/// Reads `/run/codewire/hosted/run/daemon/inline-bind-ack.json` without
/// following symlinks at any directory or file component (`O_NOFOLLOW`),
/// validating that the ack matches the exact claimed `(environment_id,
/// pod_uid, operation_generation)` and carries a valid OpenSSH Ed25519 key.
fn read_inline_bind_ack(
    run_dir: &Path,
    environment_id: &str,
    pod_uid: &str,
    operation_generation: u64,
) -> Option<TokensAck> {
    let daemon_dir = open_run_daemon_dir(run_dir).ok().flatten()?;
    let flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    // SAFETY: `daemon_dir` is an open directory fd and `INLINE_BIND_ACK_CSTR` is NUL-terminated.
    let fd = unsafe { libc::openat(daemon_dir.as_raw_fd(), INLINE_BIND_ACK_CSTR.as_ptr(), flags) };
    if fd < 0 {
        return None;
    }
    // SAFETY: `fd` is a newly opened regular file descriptor owned exclusively here.
    let file = std::fs::File::from(unsafe { OwnedFd::from_raw_fd(fd) });
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.len() > MAX_INLINE_BIND_ACK_BYTES as u64 {
        return None;
    }
    let mut raw = Vec::with_capacity(meta.len() as usize);
    std::io::Read::read_to_end(
        &mut file.take((MAX_INLINE_BIND_ACK_BYTES + 1) as u64),
        &mut raw,
    )
    .ok()?;
    if raw.len() > MAX_INLINE_BIND_ACK_BYTES {
        return None;
    }
    parse_inline_bind_ack(&raw, environment_id, pod_uid, operation_generation)
}

fn parse_inline_bind_ack(
    raw: &[u8],
    environment_id: &str,
    pod_uid: &str,
    operation_generation: u64,
) -> Option<TokensAck> {
    let parsed: InlineBindAckFile = serde_json::from_slice(raw).ok()?;
    if parsed.environment_id != environment_id
        || parsed.pod_uid != pod_uid
        || parsed.operation_generation != operation_generation
    {
        return None;
    }
    if let Some(generation) = parsed.defaults_generation
        && u64::try_from(generation).ok() != Some(operation_generation)
    {
        return None;
    }
    let ack = TokensAck {
        inline_bound: true,
        host_public_key_openssh: parsed.host_public_key_openssh,
        egress_self_check_passed: parsed.egress_self_check_passed,
        daemon_bound: true,
        defaults_generation: parsed.defaults_generation,
        daemon_ready: parsed.daemon_ready,
        async_access_supported: parsed.async_access_supported,
        state_filesystem_resized: false,
    };
    ack.validate().ok()?;
    Some(ack)
}

fn environment_with_volume_file_roots(
    environment: &BTreeMap<String, String>,
    volume_mounts: &[crate::volumes::HostedVolumeMount],
) -> BTreeMap<String, String> {
    let mut env = environment.clone();
    if volume_mounts.is_empty() {
        return env;
    }
    let mut roots: Vec<String> = match env.get(codewire_daemon::FILE_ROOTS_ENV) {
        Some(raw) => raw
            .split(':')
            .map(str::trim)
            .filter(|entry| !entry.is_empty())
            .map(str::to_owned)
            .collect(),
        None => codewire_daemon::DEFAULT_HOSTED_FILE_ROOTS
            .iter()
            .map(|root| (*root).to_owned())
            .collect(),
    };
    for mount in volume_mounts {
        if !roots.iter().any(|existing| existing == &mount.mount_path) {
            roots.push(mount.mount_path.clone());
        }
    }
    env.insert(codewire_daemon::FILE_ROOTS_ENV.to_owned(), roots.join(":"));
    env
}

fn write_settings(layout: &HostedLayout, settings: &HostedSettings) -> Result<()> {
    let resolved_env =
        environment_with_volume_file_roots(&settings.environment, &settings.volume_mounts);
    let environment =
        serde_json::to_vec(&resolved_env).context("encode the hosted daemon's environment")?;
    let staged = layout.environment.with_file_name(format!(
        ".{}",
        layout
            .environment
            .file_name()
            .and_then(OsStr::to_str)
            .unwrap_or("environment.json")
    ));
    write_atomic_tmpfs(&staged, &environment, 0o400)?;
    fs::rename(&staged, &layout.environment).context("publish the hosted daemon's environment")?;
    write_roots(layout, settings)
}

/// Replaces every TLS roots bundle directory cleanly, removing stale root
/// files from before a restore so only the current Pod's roots remain.
/// Propagates every directory-read and removal error so a stale or revoked
/// trust root cannot silently survive a restore.
fn write_roots(layout: &HostedLayout, settings: &HostedSettings) -> Result<()> {
    for (directory, files) in [
        (&layout.binding_roots, &settings.binding_tls_roots),
        (&layout.coordinator_roots, &settings.coordinator_extra_roots),
    ] {
        create_dir(directory, 0o755)?;
        for entry in fs::read_dir(directory).context("list hosted trust roots directory")? {
            let entry = entry.context("read hosted trust roots directory entry")?;
            let name = entry.file_name();
            let keep = name.to_str().is_some_and(|name| files.contains_key(name));
            if !keep {
                remove_if_present(&entry.path()).context("remove stale hosted trust root")?;
            }
        }
        for (name, contents) in files {
            let staged = directory.join(format!(".{name}"));
            write_atomic_tmpfs(&staged, contents.as_bytes(), 0o444)?;
            fs::rename(&staged, directory.join(name))
                .context("publish a hosted trust roots file")?;
        }
    }
    Ok(())
}

/// Publishes the restored Pod's settings atomically inside the root-owned
/// read-only restore mount (`HOSTED_RESTORE_DIR_PATH` ->
/// `/run/codewire-hosted/restore/settings.json`), mode 0400 owned by `(uid, gid)`,
/// so the restored daemon reloads `CODEWIRE_POD_UID` and peer addresses from an
/// immutable host-owned file before re-binding (#6647).
fn write_restore_settings(
    layout: &HostedLayout,
    generation: u64,
    environment: &BTreeMap<String, String>,
    uid: u32,
    gid: u32,
) -> Result<()> {
    create_dir(&layout.restore_dir, 0o755)?;
    let bytes = serde_json::to_vec(&RestoreSettingsFile {
        restore_generation: generation,
        environment: environment.clone(),
    })
    .context("encode hosted restore settings")?;
    let staged = layout.restore_dir.join(format!(".{RESTORE_SETTINGS_NAME}"));
    write_atomic_tmpfs(&staged, &bytes, 0o400)?;
    lchown(&staged, uid, gid)?;
    fs::rename(&staged, layout.restore_dir.join(RESTORE_SETTINGS_NAME))
        .context("publish hosted restore settings")
}

/// Opens `run_dir/daemon` without following symlinks at either component
/// (`O_DIRECTORY | O_NOFOLLOW`). Returns `Ok(None)` when either directory is
/// absent (`ENOENT`), and fails closed on symlinks (`ELOOP`), non-directories
/// (`ENOTDIR`), or any other error.
fn open_run_daemon_dir(run_dir: &Path) -> Result<Option<OwnedFd>> {
    let Some(run_fd) = open_dir_nofollow(run_dir)? else {
        return Ok(None);
    };
    open_child_dir_nofollow(&run_fd, DAEMON_RUN_SUBDIR)
}

fn open_dir_nofollow(path: &Path) -> Result<Option<OwnedFd>> {
    let c_path = CString::new(path.as_os_str().as_bytes())
        .context("hosted run directory path contains an interior NUL byte")?;
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    // SAFETY: `c_path` is a valid NUL-terminated path and `flags` needs no mode.
    let fd = unsafe { libc::open(c_path.as_ptr(), flags) };
    if fd >= 0 {
        // SAFETY: `fd` is a newly opened descriptor owned exclusively here.
        return Ok(Some(unsafe { OwnedFd::from_raw_fd(fd) }));
    }
    let error = io::Error::last_os_error();
    if error.kind() == io::ErrorKind::NotFound {
        return Ok(None);
    }
    Err(error).with_context(|| format!("open {} without following symlinks", path.display()))
}

fn open_child_dir_nofollow(parent: &OwnedFd, name: &CStr) -> Result<Option<OwnedFd>> {
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    // SAFETY: `parent` is a valid directory fd and `name` is NUL-terminated.
    let fd = unsafe { libc::openat(parent.as_raw_fd(), name.as_ptr(), flags) };
    if fd >= 0 {
        // SAFETY: `fd` is a newly opened descriptor owned exclusively here.
        return Ok(Some(unsafe { OwnedFd::from_raw_fd(fd) }));
    }
    let error = io::Error::last_os_error();
    if error.kind() == io::ErrorKind::NotFound {
        return Ok(None);
    }
    Err(error).with_context(|| {
        format!(
            "open hosted child directory {:?} without following symlinks",
            name
        )
    })
}

/// Unlinks `name` inside the already-verified directory `dir`, refusing
/// directories (`EISDIR`) or other errors while treating `ENOENT` as absent.
fn unlink_at_if_present(dir: &OwnedFd, name: &CStr) -> Result<()> {
    // SAFETY: `dir` is a valid directory fd and `name` is NUL-terminated.
    if unsafe { libc::unlinkat(dir.as_raw_fd(), name.as_ptr(), 0) } == 0 {
        return Ok(());
    }
    let error = io::Error::last_os_error();
    if error.kind() == io::ErrorKind::NotFound {
        return Ok(());
    }
    Err(error.into())
}

/// Removes every `ssh_host_ed25519_g*` entry directly inside `daemon_dir`
/// without following symlinks, so a restored hibernate or snapshot fork always
/// generates a fresh SSH host key after RNG reseed (#7242).
fn unlink_host_keys_at(daemon_dir: &OwnedFd) -> Result<()> {
    let mut keys = Vec::new();
    let mut dir = rustix::fs::Dir::read_from(daemon_dir)
        .context("list hosted daemon run directory for SSH host keys")?;
    for entry in &mut dir {
        let entry = entry.context("read hosted daemon run directory entry")?;
        let name = entry.file_name();
        if name.to_bytes().starts_with(SSH_HOST_KEY_PREFIX) {
            keys.push(name.to_owned());
        }
    }
    for key in &keys {
        unlink_at_if_present(daemon_dir, key)?;
    }
    Ok(())
}

/// Returns `Ok(true)` only when `fstatat(..., AT_SYMLINK_NOFOLLOW)` reports
/// `ENOENT`. Any regular file, directory, or symlink (including a dangling
/// symlink) returns `Ok(false)`; any other I/O error fails closed.
fn entry_is_absent(dir: &OwnedFd, name: &CStr) -> Result<bool> {
    let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: `dir` is a valid directory fd, `name` is NUL-terminated, and
    // `stat` points to valid writable storage for `libc::stat`.
    if unsafe {
        libc::fstatat(
            dir.as_raw_fd(),
            name.as_ptr(),
            stat.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } == 0
    {
        return Ok(false);
    }
    let error = io::Error::last_os_error();
    if error.kind() == io::ErrorKind::NotFound {
        return Ok(true);
    }
    Err(error).with_context(|| format!("inspect {:?} without following symlinks", name))
}

fn remove_if_present(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

/// Each token is written to a new file and renamed over the old one, so the
/// daemon reads the old token or the new one, never a mix. If an optional
/// token is absent in the new Pod (such as `credential`), any stale copy from
/// before a restore is removed.
fn write_tokens(
    layout: &HostedLayout,
    tokens: &HostedTokens,
    attested_binding_token: Option<&str>,
    broker_mode: bool,
    uid: u32,
    gid: u32,
) -> Result<()> {
    let (binding_token, credential_token) = match attested_binding_token {
        Some(attested) => (Some(attested), None),
        None => (Some(tokens.binding.as_str()), tokens.credential.as_deref()),
    };
    // Write `inline-binding.json` atomically BEFORE `token` so `cw-daemon`
    // sees both files the instant the binding token appears; remove any stale
    // copy whenever no inline binding is carried (e.g. token rotation/restore).
    create_owned_dir(&layout.binding_token_dir, uid, gid)?;
    let inline_path = layout
        .binding_token_dir
        .join(codewire_daemon_proto::INLINE_BINDING_FILE_NAME);
    if attested_binding_token.is_none()
        && let Some(inline) = tokens.inline_binding.as_ref()
    {
        let encoded =
            serde_json::to_vec(inline).context("encode hosted inline workspace binding")?;
        let staged = layout.binding_token_dir.join(format!(
            ".{}",
            codewire_daemon_proto::INLINE_BINDING_FILE_NAME
        ));
        write_atomic_tmpfs(&staged, &encoded, 0o600)?;
        lchown(&staged, uid, gid)?;
        fs::rename(&staged, &inline_path).context("publish hosted inline workspace binding")?;
    } else {
        remove_if_present(&inline_path).context("remove stale hosted inline workspace binding")?;
    }

    for (directory, token) in [
        (&layout.binding_token_dir, binding_token),
        (&layout.credential_token_dir, credential_token),
        (&layout.egress_token_dir, tokens.egress.as_deref()),
    ] {
        if directory == &layout.egress_token_dir && !broker_mode {
            continue;
        }
        create_owned_dir(directory, uid, gid)?;
        match token {
            Some(token) => write_token(directory, token, uid, gid)?,
            None => remove_if_present(&directory.join(TOKEN_NAME))
                .context("remove stale hosted token")?,
        }
    }
    Ok(())
}

/// Writes bytes to a staged file on memory-backed tmpfs without `sync_all()`
/// barriers; callers atomically rename the staged file over its target (#8109).
fn write_atomic_tmpfs(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    use std::io::Write as _;
    use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};

    remove_if_present(path)?;
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .with_context(|| format!("create tmpfs staged file {}", path.display()))?;
    let operation = (|| {
        file.set_permissions(fs::Permissions::from_mode(mode))
            .with_context(|| format!("set mode on tmpfs staged file {}", path.display()))?;
        file.write_all(bytes)
            .with_context(|| format!("write tmpfs staged file {}", path.display()))
    })();
    if let Err(error) = operation {
        let _ = remove_if_present(path);
        return Err(error);
    }
    Ok(())
}

/// One token, written whole beside its file and renamed over it. A daemon
/// rereading it on every reconnect (the egress stream's included) reads the
/// last token or this one, never part of either.
fn write_token(directory: &Path, token: &str, uid: u32, gid: u32) -> Result<()> {
    let staged = directory.join(format!(".{TOKEN_NAME}"));
    write_atomic_tmpfs(&staged, token.as_bytes(), 0o600)?;
    lchown(&staged, uid, gid)?;
    fs::rename(&staged, directory.join(TOKEN_NAME)).context("publish a hosted token")
}

fn create_owned_dir(path: &Path, uid: u32, gid: u32) -> Result<()> {
    create_dir(path, 0o700)?;
    lchown(path, uid, gid)
}

/// Set once this boot is hosted, so the workspace container's configuration
/// mounts the hosted files.
static ACTIVE: std::sync::OnceLock<()> = std::sync::OnceLock::new();
/// Set once this boot is confidential SEV-SNP so the workspace container
/// mounts the read-only Trustee attestation receipt directory.
static CONFIDENTIAL: std::sync::OnceLock<()> = std::sync::OnceLock::new();

pub(super) fn active() -> bool {
    ACTIVE.get().is_some()
}

pub(super) fn confidential() -> bool {
    CONFIDENTIAL.get().is_some()
}

/// The guest TUN's name. A hosted daemon (and the Phase 1 OCI pull helper)
/// binds its platform dials to the Pod interface's name (`eth0`), so both
/// hosted workspace boots and Phase 1 OCI pull boots take it.
pub(super) fn network_interface(seed: &crate::seed::Seed) -> &'static str {
    if seed.hosted() || seed.oci_pull() {
        codewire_network_session::hosted::HOSTED_POD_INTERFACE
    } else {
        super::NETWORK_INTERFACE
    }
}

/// Where the container reads the daemon's environment.
const CONTAINER_ENVIRONMENT_PATH: &str = "/run/codewire-hosted/environment.json";
/// How long the hosted daemon may take to come up once the container runs.
const READY_TIMEOUT: Duration = Duration::from_secs(120);

pub(super) fn should_enable_root_exec_relay(allow_root: bool, is_confidential: bool) -> bool {
    allow_root && !is_confidential
}

pub(super) fn should_enable_api_relay(is_confidential: bool) -> bool {
    !is_confidential
}

pub(super) fn should_enable_sleep_relay(is_confidential: bool) -> bool {
    !is_confidential
}

impl HostedState {
    /// Before the workspace container starts: the host's settings and first
    /// tokens, laid out for the workspace user.
    pub(super) fn prepare(&self, plan: &WorkspacePlan, allow_root: bool) -> Result<()> {
        self.wait_for_first();
        super::hosted_ingress::hold_daemon_listener(
            &kernel_command_line()?,
            plan.identity.uid,
            plan.identity.gid,
        )?;
        self.publish(plan.identity.uid, plan.identity.gid)?;
        let is_confidential = confidential();
        if should_enable_sleep_relay(is_confidential) {
            sleep_relay::start(plan.identity.uid, plan.identity.gid)?;
        }
        if should_enable_api_relay(is_confidential) {
            api_relay::start(plan.identity.uid, plan.identity.gid)?;
        }
        if should_enable_root_exec_relay(allow_root, is_confidential) {
            root_exec_relay::start(plan.identity.uid, plan.identity.gid)?;
        }
        // Broker mode's egress path exists before the workload's first packet,
        // and its platform-dial relay runs inside `/run/codewire/netns/platform`
        // so `eth0` stays isolated from `/run/codewire/netns/workspace` (#8581).
        if broker() {
            broker::make_egress_path(plan.identity.uid)?;
            platform_dial_relay::start()?;
        }
        Ok(())
    }
}

/// The hosted files' mounts in the workspace container, at the paths a Kata
/// Pod mounts them. The daemon's state directory is its only writable one.
#[cfg(test)]
pub(super) fn container_mounts(allow_root: bool) -> Vec<serde_json::Value> {
    container_mounts_for(allow_root, confidential())
}

pub(super) fn container_mounts_for(
    allow_root: bool,
    is_confidential: bool,
) -> Vec<serde_json::Value> {
    let token_directory = Path::new(codewire_access::CODEX_PLATFORM_TOKEN_FILE)
        .parent()
        .and_then(Path::to_str)
        .expect("the credential token file has a parent");
    [
        (HOSTED_ENVIRONMENT_PATH, CONTAINER_ENVIRONMENT_PATH, "ro"),
        (
            HOSTED_RESTORE_DIR_PATH,
            codewire_daemon_proto::HOSTED_DAEMON_RESTORE_SETTINGS_MOUNT_PATH,
            "ro",
        ),
        (
            HOSTED_BINDING_ROOTS_PATH,
            codewire_daemon_proto::WORKSPACE_BINDING_TLS_ROOTS_MOUNT_PATH,
            "ro",
        ),
        (
            HOSTED_COORDINATOR_ROOTS_PATH,
            codewire_daemon_proto::COORDINATOR_EXTRA_ROOTS_MOUNT_PATH,
            "ro",
        ),
        (
            HOSTED_BINDING_TOKEN_PATH,
            codewire_daemon_proto::WORKSPACE_BINDING_TOKEN_MOUNT_PATH,
            "ro",
        ),
        (HOSTED_CREDENTIAL_TOKEN_PATH, token_directory, "ro"),
        (HOSTED_RUN_PATH, "/codewire/run", "rw"),
        (
            api_relay::HOSTED_API_SOCKET_PATH,
            codewire_daemon_proto::HOSTED_API_PROXY_SOCKET,
            "ro",
        ),
        (
            sleep_relay::HOSTED_SLEEP_DIR,
            sleep_relay::CONTAINER_SLEEP_DIR,
            "ro",
        ),
        (
            root_exec_relay::HOSTED_ROOT_EXEC_DIR,
            codewire_daemon_proto::HOSTED_ROOT_EXEC_MOUNT_PATH,
            "ro",
        ),
        (
            HOSTED_EGRESS_TOKEN_PATH,
            codewire_daemon_proto::EGRESS_TOKEN_MOUNT_PATH,
            "ro",
        ),
        (
            HOSTED_ATTESTATION_DIR_PATH,
            codewire_daemon_proto::CONFIDENTIAL_ATTESTATION_EVIDENCE_MOUNT_PATH,
            "ro",
        ),
    ]
    .into_iter()
    .filter(|(source, ..)| *source != HOSTED_EGRESS_TOKEN_PATH || broker())
    .filter(|(source, ..)| *source != HOSTED_ATTESTATION_DIR_PATH || is_confidential)
    .filter(|(source, ..)| {
        *source != api_relay::HOSTED_API_SOCKET_PATH || should_enable_api_relay(is_confidential)
    })
    .filter(|(source, ..)| {
        *source != sleep_relay::HOSTED_SLEEP_DIR || should_enable_sleep_relay(is_confidential)
    })
    .filter(|(source, ..)| {
        *source != root_exec_relay::HOSTED_ROOT_EXEC_DIR
            || should_enable_root_exec_relay(allow_root, is_confidential)
    })
    .map(|(source, destination, access)| {
        serde_json::json!({
            "destination": destination, "type": "none", "source": source,
            "options": ["bind", access, "nosuid", "nodev", "noexec"]
        })
    })
    // A hosted boot always carries the runtime catalog: the Pod's runtime
    // installs it before every boot, and the daemon itself runs from its
    // launcher. Without it, this source is missing and the container fails
    // to start.
    .chain(std::iter::once(serde_json::json!({
        "destination": CONTAINER_CW_PATH, "type": "none",
        "source": format!("{}/cw", crate::cw_runtime_live::LIVE_RUNTIME_VIEW),
        "options": ["bind", "ro", "nosuid", "nodev", "exec"]
    })))
    .chain(super::volumes::container_mounts())
    .collect()
}

/// The devices a hosted workspace container adds to the standard set, and
/// their cgroup rules: in broker mode, the TUN device the daemon attaches
/// `cwegress0` through, as a Kata broker Pod's `egress-devnet` holds it.
pub(super) fn container_devices() -> (Vec<serde_json::Value>, Vec<serde_json::Value>) {
    if !broker() {
        return (Vec::new(), Vec::new());
    }
    let (path, major, minor) = TUN_DEVICE;
    (
        vec![serde_json::json!({
            "path": path, "type": "c", "major": major, "minor": minor,
            "fileMode": 0o666, "uid": 0, "gid": 0
        })],
        vec![serde_json::json!({
            "allow": true, "type": "c", "major": major, "minor": minor, "access": "rwm"
        })],
    )
}

/// Inside the container: the plan every readiness message is made from,
/// which the guest's own copy must match, and the plan the workload runs
/// from, which for a hosted workspace is [`container_plan`]'s.
pub(super) fn with_workload(plan: WorkspacePlan) -> Result<(WorkspacePlan, WorkspacePlan)> {
    let mut workload = container_plan(plan.clone())?;
    // A standard Pod's container's workload alone inherits the daemon's
    // listener, passed at its spawn, and the variable that names it. The
    // image and the project may not set that variable themselves.
    if super::hosted_ingress::claim_container_listener()? {
        anyhow::ensure!(
            !names_listener_variable(&plan.environment),
            "{HOSTED_DAEMON_LISTENER_FD_ENV} is reserved for the hosted daemon's listener"
        );
        workload.environment.push(format!(
            "{HOSTED_DAEMON_LISTENER_FD_ENV}={HOSTED_DAEMON_LISTENER_FD}"
        ));
    }
    if super::hosted_ingress::container_root_exec_token_fd().is_some() {
        anyhow::ensure!(
            !names_root_exec_token_variable(&plan.environment),
            "{} is reserved for the hosted daemon's root-exec token",
            codewire_daemon_proto::HOSTED_ROOT_EXEC_TOKEN_FD_ENV,
        );
        anyhow::ensure!(
            !names_default_root_variable(&plan.environment),
            "{} is reserved for the hosted daemon's root-exec mode",
            codewire_daemon_proto::HOSTED_ROOT_EXEC_DEFAULT_ROOT_ENV,
        );
        workload.environment.push(format!(
            "{}={}",
            codewire_daemon_proto::HOSTED_ROOT_EXEC_TOKEN_FD_ENV,
            codewire_daemon_proto::HOSTED_ROOT_EXEC_TOKEN_FD,
        ));
        workload.environment.push(format!(
            "{}=1",
            codewire_daemon_proto::HOSTED_ROOT_EXEC_DEFAULT_ROOT_ENV,
        ));
    }
    if super::hosted_ingress::container_ssh_listener_fd().is_some() {
        anyhow::ensure!(
            !names_ssh_listener_variable(&plan.environment),
            "{HOSTED_SSH_LISTENER_FD_ENV} is reserved for the hosted daemon's SSH listener"
        );
        workload.environment.push(format!(
            "{HOSTED_SSH_LISTENER_FD_ENV}={HOSTED_SSH_LISTENER_FD}"
        ));
    }
    if super::hosted_ingress::container_platform_dial_fd().is_some() {
        anyhow::ensure!(
            !names_platform_dial_variable(&plan.environment),
            "{HOSTED_PLATFORM_DIAL_FD_ENV} is reserved for the hosted daemon's platform-dial channel"
        );
        workload.environment.push(format!(
            "{HOSTED_PLATFORM_DIAL_FD_ENV}={HOSTED_PLATFORM_DIAL_FD}"
        ));
    }
    Ok((plan, workload))
}

/// The listener descriptor the hosted workload's spawn passes, and no other.
pub(super) fn workload_listener() -> Option<std::os::fd::RawFd> {
    super::hosted_ingress::container_listener_fd()
}

/// The root-exec token descriptor the hosted workload's spawn passes, and no other.
pub(super) fn workload_root_exec_token() -> Option<std::os::fd::RawFd> {
    super::hosted_ingress::container_root_exec_token_fd()
}

/// The root-only SSH Unix listener descriptor the hosted workload's spawn passes, and no other.
pub(super) fn workload_ssh_listener() -> Option<std::os::fd::RawFd> {
    super::hosted_ingress::container_ssh_listener_fd()
}

/// The broker-mode platform-dial control descriptor the hosted workload's spawn
/// passes, and no other (#8581).
pub(super) fn workload_platform_dial() -> Option<std::os::fd::RawFd> {
    super::hosted_ingress::container_platform_dial_fd()
}

fn names_platform_dial_variable(environment: &[String]) -> bool {
    environment.iter().any(|entry| {
        entry
            .split_once('=')
            .is_some_and(|(name, _)| name == HOSTED_PLATFORM_DIAL_FD_ENV)
    })
}

fn names_ssh_listener_variable(environment: &[String]) -> bool {
    environment.iter().any(|entry| {
        entry
            .split_once('=')
            .is_some_and(|(name, _)| name == HOSTED_SSH_LISTENER_FD_ENV)
    })
}

fn names_root_exec_token_variable(environment: &[String]) -> bool {
    environment.iter().any(|entry| {
        entry
            .split_once('=')
            .is_some_and(|(name, _)| name == codewire_daemon_proto::HOSTED_ROOT_EXEC_TOKEN_FD_ENV)
    })
}

fn names_default_root_variable(environment: &[String]) -> bool {
    environment.iter().any(|entry| {
        entry.split_once('=').is_some_and(|(name, _)| {
            name == codewire_daemon_proto::HOSTED_ROOT_EXEC_DEFAULT_ROOT_ENV
        })
    })
}

/// Whether container PID 1 spawns the local-VM credential loopback forwarder on
/// `CREDENTIAL_BRIDGE_LOOPBACK_PORT`. In a hosted `standard` Pod, the hosted
/// daemon binds that loopback port itself (`CredentialBridgeTransport::Hosted`),
/// so spawning the local forwarder holds the port and fails any Sandbox with a
/// credential profile with `EADDRINUSE`.
pub(super) fn uses_local_credential_forwarder() -> bool {
    uses_local_credential_forwarder_for(workload_listener())
}

fn uses_local_credential_forwarder_for(listener: Option<std::os::fd::RawFd>) -> bool {
    listener.is_none()
}

/// Whether an environment, as the image and the project give it, sets the
/// listener's variable.
fn names_listener_variable(environment: &[String]) -> bool {
    environment.iter().any(|entry| {
        entry
            .split_once('=')
            .is_some_and(|(name, _)| name == HOSTED_DAEMON_LISTENER_FD_ENV)
    })
}

/// The guest kernel's command line, which names this boot's hosted egress
/// mode.
fn kernel_command_line() -> Result<String> {
    fs::read_to_string("/proc/cmdline").context("read the guest kernel command line")
}

/// Inside the container: a hosted workspace's plan runs the hosted daemon in
/// place of the image's own command, with the settings' environment added and
/// `HOME`, `USER`, `LOGNAME`, and `CODEWIRE_HOME_ROOT` pinned to the
/// guest-validated workspace identity so Pod-template defaults (`HOME`/`USER`
/// for `codewire`) never clobber an arbitrary OCI image's uid-1000 home or
/// username, and untrusted image env entries can never override them. Any
/// other workspace's plan is unchanged.
fn container_plan(plan: WorkspacePlan) -> Result<WorkspacePlan> {
    let bytes = match fs::read(CONTAINER_ENVIRONMENT_PATH) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(plan),
        Err(error) => return Err(error).context("read the hosted daemon's environment"),
    };
    let environment: BTreeMap<String, String> =
        serde_json::from_slice(&bytes).context("decode the hosted daemon's environment")?;
    Ok(apply_hosted_container_plan(plan, &environment))
}

fn is_guest_identity_env(name: &str) -> bool {
    matches!(name, "HOME" | "USER" | "LOGNAME")
}

fn apply_hosted_container_plan(
    mut plan: WorkspacePlan,
    environment: &BTreeMap<String, String>,
) -> WorkspacePlan {
    let home_root = codewire_daemon::HOME_ROOT_ENV;
    plan.environment.retain(|entry| {
        entry.split_once('=').is_none_or(|(name, _)| {
            !environment.contains_key(name) && name != home_root && !is_guest_identity_env(name)
        })
    });
    plan.environment.extend(
        environment
            .iter()
            .filter(|(name, _)| !is_guest_identity_env(name))
            .map(|(name, value)| format!("{name}={value}")),
    );
    plan.environment
        .push(format!("HOME={}", plan.identity.home));
    plan.environment
        .push(format!("USER={}", plan.identity.username));
    plan.environment
        .push(format!("LOGNAME={}", plan.identity.username));
    if !environment.contains_key(home_root) {
        plan.environment
            .push(format!("{home_root}={}", plan.identity.home));
    }
    plan.workload_args = vec![
        crate::cw_runtime_live::LIVE_RUNTIME_LAUNCHER.to_owned(),
        "__hosted-daemon".to_owned(),
    ];
    plan.workload_cwd = "/".to_owned();
    plan
}

const READY_DIAGNOSTIC_RUNC_STDERR_LINES: usize = 8;
const READY_DIAGNOSTIC_WORKLOAD_LINES: usize = 16;
const READY_DIAGNOSTIC_MAX_LINE_BYTES: usize = 256;

#[derive(Debug, PartialEq, Eq)]
struct ReadyFailureDiagnostics {
    workspace_pid: u32,
    workspace_exit: Option<String>,
    hosted_daemon_running: Option<bool>,
    daemon_run_entries: Vec<String>,
    runc_stderr_tail: Vec<String>,
    workload_log_tail: Vec<String>,
}

/// After the container starts: the hosted daemon's own readiness marker, and
/// for a systemd workspace the workspace user's systemd bus so `systemctl
/// --user` works immediately on the first session.
pub(super) fn wait_until_ready(
    identity: &WorkspaceIdentity,
    workspace: &mut std::process::Child,
) -> Result<()> {
    let deadline = Instant::now() + READY_TIMEOUT;
    let daemon_run_dir = Path::new(HOSTED_RUN_PATH).join("daemon");
    while !Path::new(HOSTED_READY_PATH).exists() {
        if let Some(status) = workspace
            .try_wait()
            .context("observe workspace container waiting for hosted daemon ready")?
        {
            let diagnostics = collect_ready_failure_diagnostics(
                workspace.id(),
                Some(status.to_string()),
                &daemon_run_dir,
                Path::new(super::RUNC_STDERR_PATH),
                Path::new("/proc"),
                super::hosted_ingress::recent_workload_log_lines(),
            );
            bail!(
                "workspace container exited ({status}) before hosted daemon reported ready ({})",
                format_ready_failure_diagnostics(&diagnostics)
            );
        }
        if Instant::now() >= deadline {
            let diagnostics = collect_ready_failure_diagnostics(
                workspace.id(),
                None,
                &daemon_run_dir,
                Path::new(super::RUNC_STDERR_PATH),
                Path::new("/proc"),
                super::hosted_ingress::recent_workload_log_lines(),
            );
            bail!(
                "the hosted daemon did not report ready in time ({})",
                format_ready_failure_diagnostics(&diagnostics)
            );
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    if super::systemd_init::should_wait_for_user_manager_before_ready(
        super::systemd_init::hosted_user_manager_expected(),
        is_prebooted_standby(),
    ) {
        super::systemd_init::wait_for_user_manager(identity.uid, workspace, deadline)?;
    }
    Ok(())
}

fn collect_ready_failure_diagnostics(
    workspace_pid: u32,
    workspace_exit: Option<String>,
    daemon_run_dir: &Path,
    runc_stderr_path: &Path,
    proc_root: &Path,
    workload_log_lines: Vec<String>,
) -> ReadyFailureDiagnostics {
    let hosted_daemon_running = detect_hosted_daemon_in_proc(proc_root);
    let daemon_run_entries = list_directory_names(daemon_run_dir);
    let runc_stderr_tail = read_bounded_tail(runc_stderr_path, READY_DIAGNOSTIC_RUNC_STDERR_LINES);
    let skip = workload_log_lines
        .len()
        .saturating_sub(READY_DIAGNOSTIC_WORKLOAD_LINES);
    let workload_log_tail = workload_log_lines
        .into_iter()
        .skip(skip)
        .map(|line| sanitize_diagnostic_line(&line))
        .filter(|line| !line.is_empty())
        .collect();
    ReadyFailureDiagnostics {
        workspace_pid,
        workspace_exit,
        hosted_daemon_running,
        daemon_run_entries,
        runc_stderr_tail,
        workload_log_tail,
    }
}

fn format_ready_failure_diagnostics(diag: &ReadyFailureDiagnostics) -> String {
    let mut parts = Vec::new();
    match &diag.workspace_exit {
        Some(status) => parts.push(format!(
            "workspace_pid={} exit={status}",
            diag.workspace_pid
        )),
        None => parts.push(format!("workspace_pid={} alive", diag.workspace_pid)),
    }
    let daemon_state = match diag.hosted_daemon_running {
        Some(true) => "running",
        Some(false) => "not-running",
        None => "unknown",
    };
    parts.push(format!("hosted_daemon={daemon_state}"));
    if diag.daemon_run_entries.is_empty() {
        parts.push("daemon_run_entries=none".to_owned());
    } else {
        parts.push(format!(
            "daemon_run_entries=[{}]",
            diag.daemon_run_entries.join(",")
        ));
    }
    if !diag.runc_stderr_tail.is_empty() {
        parts.push(format!(
            "runc_stderr_tail=[{}]",
            diag.runc_stderr_tail.join(" | ")
        ));
    }
    if diag.workload_log_tail.is_empty() {
        parts.push("daemon_log_tail=none".to_owned());
    } else {
        parts.push(format!(
            "daemon_log_tail=[{}]",
            diag.workload_log_tail.join(" | ")
        ));
    }
    parts.join("; ")
}

fn detect_hosted_daemon_in_proc(proc_root: &Path) -> Option<bool> {
    let entries = fs::read_dir(proc_root).ok()?;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if !name_str.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let Ok(cmdline) = fs::read(entry.path().join("cmdline")) else {
            continue;
        };
        if cmdline
            .windows(b"__hosted-daemon".len())
            .any(|window| window == b"__hosted-daemon")
        {
            return Some(true);
        }
    }
    Some(false)
}

fn list_directory_names(dir: &Path) -> Vec<String> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut names: Vec<String> = entries
        .flatten()
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names.truncate(16);
    names
}

fn read_bounded_tail(path: &Path, max_lines: usize) -> Vec<String> {
    let Ok(bytes) = fs::read(path) else {
        return Vec::new();
    };
    let text = String::from_utf8_lossy(&bytes);
    let mut lines: Vec<String> = text
        .lines()
        .map(sanitize_diagnostic_line)
        .filter(|line| !line.is_empty())
        .collect();
    let skip = lines.len().saturating_sub(max_lines);
    lines.drain(..skip);
    lines
}

fn sanitize_diagnostic_line(line: &str) -> String {
    let cleaned: String = line
        .trim()
        .chars()
        .map(|ch| if ch.is_control() { ' ' } else { ch })
        .collect();
    if cleaned.len() > READY_DIAGNOSTIC_MAX_LINE_BYTES {
        let mut end = READY_DIAGNOSTIC_MAX_LINE_BYTES;
        while !cleaned.is_char_boundary(end) {
            end -= 1;
        }
        format!("{}...", &cleaned[..end])
    } else {
        cleaned
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A rotation replaces the token by rename: a reader holding the old
    /// file keeps reading all of it, the path reads all of the new one, and
    /// no staged file is left.
    #[test]
    fn a_rotated_token_replaces_the_old_one_whole() {
        let directory = tempfile::tempdir().unwrap();
        // SAFETY: getuid and getgid read this process's ids and cannot fail.
        let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
        write_token(directory.path(), "eyJh.eyJv.b2xk", uid, gid).unwrap();
        let mut held = fs::File::open(directory.path().join(TOKEN_NAME)).unwrap();
        write_token(directory.path(), "eyJh.eyJuZXc.bmV3", uid, gid).unwrap();
        let mut old = String::new();
        held.read_to_string(&mut old).unwrap();
        assert_eq!(old, "eyJh.eyJv.b2xk");
        assert_eq!(
            fs::read_to_string(directory.path().join(TOKEN_NAME)).unwrap(),
            "eyJh.eyJuZXc.bmV3"
        );
        let names: Vec<_> = fs::read_dir(directory.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(names, [std::ffi::OsString::from(TOKEN_NAME)]);
    }

    /// A broker-mode guest's `eth0` takes the /30 the host worker's session
    /// takes for it, beside `cwegress0`'s; every other guest's is unchanged.
    #[test]
    fn only_a_broker_mode_guests_eth0_takes_the_next_slash_30() {
        use codewire_network_session::hosted::{
            HOSTED_BROKER_POD_ADDRESS, HOSTED_BROKER_POD_GATEWAY, HOSTED_GUEST_ADDRESS,
            HOSTED_PREFIX_LEN,
        };
        let base = "console=ttyS0 rdinit=/init panic=-1";
        let broker = eth0_addresses_for(&format!("{base} codewire.hosted_broker=1"));
        assert_eq!(
            broker,
            (
                format!("{HOSTED_BROKER_POD_ADDRESS}/{HOSTED_PREFIX_LEN}").as_str(),
                HOSTED_BROKER_POD_GATEWAY.to_string().as_str(),
            )
        );
        // Not cwegress0's /30.
        assert!(!broker.0.starts_with(&format!("{HOSTED_GUEST_ADDRESS}/")));
        for line in [base.to_owned(), format!("{base} codewire.guest_carried=1")] {
            assert_eq!(
                eth0_addresses_for(&line),
                (
                    super::super::NETWORK_GUEST_ADDRESS,
                    super::super::NETWORK_GATEWAY_ADDRESS
                )
            );
        }
    }

    /// Both hosted workspace boots and Phase 1 OCI pull boots bring up
    /// `cwegress0` routing against `eth0` (`HOSTED_POD_INTERFACE`), while local
    /// VMs keep `cw0` (`NETWORK_INTERFACE`).
    #[test]
    fn network_interface_uses_pod_interface_for_hosted_and_oci_pull_seeds() {
        let vm_id = uuid::Uuid::new_v4();
        let synthetic_seed_auth = "a".repeat(64);
        let catalog = crate::Sha256Value::calculate(b"catalog");

        let local = crate::seed::Seed::new(vm_id, 1, 7777, &synthetic_seed_auth).unwrap();
        assert_eq!(network_interface(&local), super::super::NETWORK_INTERFACE);

        let hosted = crate::seed::Seed::new(vm_id, 1, 7777, &synthetic_seed_auth)
            .unwrap()
            .with_hosted();
        assert_eq!(
            network_interface(&hosted),
            codewire_network_session::hosted::HOSTED_POD_INTERFACE
        );

        let oci_pull =
            crate::seed::Seed::for_oci_pull(vm_id, 7777, &synthetic_seed_auth, catalog).unwrap();
        assert_eq!(
            network_interface(&oci_pull),
            codewire_network_session::hosted::HOSTED_POD_INTERFACE
        );
    }

    /// The broker-mode container adds exactly the TUN device, and no other
    /// boot adds any.
    #[test]
    fn only_a_broker_boot_adds_the_tun_device() {
        // MODE is unset in a test process: no hosted mode, no device.
        assert_eq!(container_devices(), (Vec::new(), Vec::new()));
        assert_eq!(TUN_DEVICE, ("/dev/net/tun", 10, 200));
    }

    /// The daemon's launch projection refuses to run without its helper at
    /// `/codewire/bin/cw` (`codewire-daemon`'s `apply_hosted_projection`), so
    /// the container gets the runtime's own `cw` there, read-only.
    #[test]
    fn the_container_has_cw_where_the_launch_projection_runs_it() {
        let mounts = container_mounts(false);
        let cw: Vec<_> = mounts
            .iter()
            .filter(|mount| mount["destination"] == "/codewire/bin/cw")
            .collect();
        assert_eq!(cw.len(), 1);
        assert_eq!(
            cw[0]["source"],
            format!("{}/cw", crate::cw_runtime_live::LIVE_RUNTIME_VIEW)
        );
        assert_eq!(
            cw[0]["options"],
            serde_json::json!(["bind", "ro", "nosuid", "nodev", "exec"])
        );
        // Every other hosted mount stays non-executable.
        for mount in mounts
            .iter()
            .filter(|mount| mount["destination"] != "/codewire/bin/cw")
        {
            assert!(
                mount["options"]
                    .as_array()
                    .unwrap()
                    .contains(&serde_json::json!("noexec"))
            );
        }
    }

    #[test]
    fn the_image_and_project_may_not_name_the_listener_variable() {
        let named = vec![
            "PATH=/bin".to_owned(),
            format!("{HOSTED_DAEMON_LISTENER_FD_ENV}=9"),
        ];
        assert!(names_listener_variable(&named));
        let other = vec![
            "PATH=/bin".to_owned(),
            format!("{HOSTED_DAEMON_LISTENER_FD_ENV}_OTHER=9"),
            "CODEWIRE_WORKSPACE_SHIM_ADDR=127.0.0.1:17777".to_owned(),
        ];
        assert!(!names_listener_variable(&other));
    }

    #[test]
    fn the_image_and_project_may_not_name_the_platform_dial_variable() {
        let named = vec![
            "PATH=/bin".to_owned(),
            format!("{HOSTED_PLATFORM_DIAL_FD_ENV}={HOSTED_PLATFORM_DIAL_FD}"),
        ];
        assert!(names_platform_dial_variable(&named));
        let other = vec![
            "PATH=/bin".to_owned(),
            format!("{HOSTED_PLATFORM_DIAL_FD_ENV}_OTHER={HOSTED_PLATFORM_DIAL_FD}"),
        ];
        assert!(!names_platform_dial_variable(&other));
    }

    #[test]
    fn the_image_and_project_may_not_name_the_ssh_listener_variable_or_mount_its_socket() {
        let named = vec![
            "PATH=/bin".to_owned(),
            format!("{HOSTED_SSH_LISTENER_FD_ENV}={HOSTED_SSH_LISTENER_FD}"),
        ];
        assert!(names_ssh_listener_variable(&named));
        let other = vec![
            "PATH=/bin".to_owned(),
            format!("{HOSTED_SSH_LISTENER_FD_ENV}_OTHER={HOSTED_SSH_LISTENER_FD}"),
        ];
        assert!(!names_ssh_listener_variable(&other));
        // The root-only SSH socket directory must never be bind-mounted into the container.
        for mount in container_mounts(true) {
            let source = mount["source"].as_str().unwrap_or("");
            let destination = mount["destination"].as_str().unwrap_or("");
            assert!(
                !source.contains("/ssh") && !destination.contains("/ssh"),
                "unexpected SSH mount in container_mounts: {mount}"
            );
        }
    }

    #[test]
    fn hosted_workspace_leaves_credential_loopback_port_for_hosted_daemon() {
        assert!(!uses_local_credential_forwarder_for(Some(
            HOSTED_DAEMON_LISTENER_FD
        )));
        assert!(uses_local_credential_forwarder_for(None));
    }

    #[test]
    fn hosted_workspace_mounts_sleep_relay_directory_read_only() {
        let mounts = container_mounts(false);
        let sleep: Vec<_> = mounts
            .iter()
            .filter(|mount| mount["destination"] == sleep_relay::CONTAINER_SLEEP_DIR)
            .collect();
        assert_eq!(sleep.len(), 1);
        assert_eq!(sleep[0]["source"], sleep_relay::HOSTED_SLEEP_DIR);
        assert_eq!(
            sleep[0]["options"],
            serde_json::json!(["bind", "ro", "nosuid", "nodev", "noexec"])
        );
    }

    #[test]
    fn root_exec_relay_is_gated_on_allow_root_and_non_confidential() {
        assert!(!should_enable_root_exec_relay(false, false));
        assert!(should_enable_root_exec_relay(true, false));
        assert!(!should_enable_root_exec_relay(true, true));
        assert!(!should_enable_root_exec_relay(false, true));

        let non_root_mounts = container_mounts(false);
        assert!(
            non_root_mounts.iter().all(|mount| {
                mount["destination"] != codewire_daemon_proto::HOSTED_ROOT_EXEC_MOUNT_PATH
                    && mount["source"] != root_exec_relay::HOSTED_ROOT_EXEC_DIR
            }),
            "allow_root = false must not mount the root-exec relay directory"
        );

        let root_mounts = container_mounts(true);
        let root_exec: Vec<_> = root_mounts
            .iter()
            .filter(|mount| {
                mount["destination"] == codewire_daemon_proto::HOSTED_ROOT_EXEC_MOUNT_PATH
            })
            .collect();
        assert_eq!(root_exec.len(), 1);
        assert_eq!(
            root_exec[0]["source"],
            root_exec_relay::HOSTED_ROOT_EXEC_DIR
        );
        assert_eq!(
            root_exec[0]["options"],
            serde_json::json!(["bind", "ro", "nosuid", "nodev", "noexec"])
        );
    }

    #[test]
    fn hosted_workspace_mounts_api_relay_socket_read_only() {
        let mounts = container_mounts(false);
        let api: Vec<_> = mounts
            .iter()
            .filter(|mount| mount["destination"] == codewire_daemon_proto::HOSTED_API_PROXY_SOCKET)
            .collect();
        assert_eq!(api.len(), 1);
        assert_eq!(api[0]["source"], api_relay::HOSTED_API_SOCKET_PATH);
        assert_eq!(
            api[0]["options"],
            serde_json::json!(["bind", "ro", "nosuid", "nodev", "noexec"])
        );
    }

    #[test]
    fn confidential_boot_disables_and_omits_api_relay_and_sleep_relay() {
        assert!(should_enable_api_relay(false));
        assert!(!should_enable_api_relay(true));
        assert!(should_enable_sleep_relay(false));
        assert!(!should_enable_sleep_relay(true));

        for allow_root in [false, true] {
            let mounts = container_mounts_for(allow_root, true);
            assert!(
                mounts.iter().all(|mount| {
                    mount["destination"] != codewire_daemon_proto::HOSTED_API_PROXY_SOCKET
                        && mount["source"] != api_relay::HOSTED_API_SOCKET_PATH
                }),
                "confidential workspace must not mount host api_relay socket"
            );
            assert!(
                mounts.iter().all(|mount| {
                    mount["destination"] != sleep_relay::CONTAINER_SLEEP_DIR
                        && mount["source"] != sleep_relay::HOSTED_SLEEP_DIR
                }),
                "confidential workspace must not mount host sleep_relay directory"
            );
            assert!(
                mounts.iter().all(|mount| {
                    mount["destination"] != codewire_daemon_proto::HOSTED_ROOT_EXEC_MOUNT_PATH
                        && mount["source"] != root_exec_relay::HOSTED_ROOT_EXEC_DIR
                }),
                "confidential workspace must not mount host root_exec_relay directory"
            );
        }
    }

    fn test_layout(root: &Path) -> HostedLayout {
        HostedLayout {
            environment: root.join("environment.json"),
            binding_roots: root.join("binding-roots"),
            coordinator_roots: root.join("coordinator-roots"),
            binding_token_dir: root.join("binding-token"),
            credential_token_dir: root.join("credential-token"),
            egress_token_dir: root.join("egress-token"),
            run_dir: root.join("run"),
            restore_dir: root.join("restore"),
            attestation_dir: root.join("attestation"),
        }
    }

    fn credential_path(layout: &HostedLayout) -> PathBuf {
        layout.run_dir.join("daemon/credential")
    }

    fn access_ready_path(layout: &HostedLayout) -> PathBuf {
        layout.run_dir.join("daemon/access-ready")
    }

    fn restore_settings_path(layout: &HostedLayout) -> PathBuf {
        layout.restore_dir.join(RESTORE_SETTINGS_NAME)
    }

    fn test_settings(pod_uid: &str, root_name: &str, root_pem: &str) -> HostedSettings {
        HostedSettings {
            environment: [
                ("CODEWIRE_POD_UID", pod_uid),
                ("CODEWIRE_WORKSPACE_SHIM_ADDR", "127.0.0.1:17777"),
            ]
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v.to_owned()))
            .collect(),
            binding_tls_roots: [(root_name.to_owned(), root_pem.to_owned())]
                .into_iter()
                .collect(),
            coordinator_extra_roots: BTreeMap::new(),
            preboot_without_tokens: false,
            volume_mounts: Vec::new(),
        }
    }

    fn init_running_boot(layout: HostedLayout) -> HostedState {
        // SAFETY: getuid and getgid read this process's ids and cannot fail.
        let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
        let state = HostedState::new(layout, true, None, None, None);
        state
            .accept(HostedMessage::Settings(test_settings(
                "old-pod-uid",
                "stale.crt",
                "old-ca",
            )))
            .unwrap();
        state
            .accept(HostedMessage::Tokens(HostedTokens {
                binding: "eyJh.eyJi.old".into(),
                credential: Some("eyJh.eyJj.old".into()),
                egress: Some("eyJh.eyJl.old".into()),
                inline_binding: None,
                target_state_disk_bytes: None,
            }))
            .unwrap();
        state.publish(uid, gid).unwrap();
        state
    }

    #[test]
    fn confidential_hosted_state_enforces_measured_overrides_and_refuses_restore() {
        let dir = tempfile::tempdir().unwrap();
        let raw_init_data = format!(
            concat!(
                "version = \"0.1.0\"\n",
                "algorithm = \"sha256\"\n",
                "[data]\n",
                "codewire_kbs_url = \"https://10.44.0.45:8080\"\n",
                "codewire_kbs_ca_pem = \"-----BEGIN CERTIFICATE-----\\nKBS\\n-----END CERTIFICATE-----\\n\"\n",
                "codewire_workspace_storage_key_id = \"550e8400-e29b-41d4-a716-446655440000\"\n",
                "codewire_workspace_storage_manifest_tag = \"sha256-{manifest}\"\n",
                "codewire_workspace_binding_url = \"https://measured.binding.internal:8087\"\n",
                "codewire_measured_binding_roots = \"-----BEGIN CERTIFICATE-----\\nMEASURED\\n-----END CERTIFICATE-----\\n\"\n",
            ),
            manifest = "a".repeat(64),
        );
        let init_data = crate::confidential::init_data::ConfidentialInitData::parse_raw(
            raw_init_data.as_bytes(),
        )
        .unwrap();
        let state = HostedState::new(
            test_layout(dir.path()),
            true,
            Some(init_data),
            None,
            Some(zeroize::Zeroizing::new(
                codewire_daemon_proto::format_confidential_attested_binding_token(
                    "550e8400-e29b-41d4-a716-446655440000",
                    &[0x33u8; codewire_daemon_proto::CONFIDENTIAL_ATTESTED_BINDING_SECRET_BYTES],
                ),
            )),
        );

        let mut hostile = test_settings("pod-uid-1", "rogue.crt", "ROGUE-CA");
        hostile.environment.insert(
            "CODEWIRE_WORKSPACE_BINDING_URL".to_owned(),
            "https://evil.invalid:8087".to_owned(),
        );
        hostile.environment.insert(
            codewire_daemon_proto::TAILNET_HOST_TERMINATED_ENV.to_owned(),
            "1".to_owned(),
        );
        hostile
            .coordinator_extra_roots
            .insert("extra.crt".to_owned(), "EXTRA".to_owned());

        state.accept(HostedMessage::Settings(hostile)).unwrap();
        let stored = state.lock().settings.clone().unwrap();
        assert_eq!(
            stored
                .environment
                .get("CODEWIRE_WORKSPACE_BINDING_URL")
                .map(String::as_str),
            Some("https://measured.binding.internal:8087")
        );
        assert!(
            !stored
                .environment
                .contains_key(codewire_daemon_proto::TAILNET_HOST_TERMINATED_ENV)
        );
        assert!(stored.coordinator_extra_roots.is_empty());
        assert_eq!(stored.binding_tls_roots.len(), 1);
        assert!(
            stored
                .binding_tls_roots
                .values()
                .next()
                .unwrap()
                .contains("MEASURED")
        );

        let restore_err = state
            .accept(HostedMessage::RestoreSettings(test_settings(
                "pod-uid-2",
                "rogue.crt",
                "ROGUE",
            )))
            .unwrap_err();
        assert!(restore_err.to_string().contains("forbidden"));
    }

    /// Restore settings are mounted from a dedicated root-owned directory with
    /// `ro,nosuid,nodev,noexec` so the workspace container can never tamper
    /// with or forge them.
    #[test]
    fn restore_settings_mount_is_read_only_and_host_owned() {
        let mounts = container_mounts(false);
        let restore: Vec<_> = mounts
            .iter()
            .filter(|mount| {
                mount["destination"]
                    == codewire_daemon_proto::HOSTED_DAEMON_RESTORE_SETTINGS_MOUNT_PATH
            })
            .collect();
        assert_eq!(restore.len(), 1);
        assert_eq!(restore[0]["source"], HOSTED_RESTORE_DIR_PATH);
        assert_eq!(
            restore[0]["options"],
            serde_json::json!(["bind", "ro", "nosuid", "nodev", "noexec"])
        );
    }

    /// On a normal running boot, `RestoreSettings` is always refused so a
    /// running boot can never receive a second settings message.
    #[test]
    fn restore_settings_is_refused_on_a_running_boot() {
        let dir = tempfile::tempdir().unwrap();
        let state = init_running_boot(test_layout(dir.path()));
        // Normal thaw (suspend wake) is allowed while Idle.
        state.admit_thaw().unwrap();
        // RestoreSettings is refused on a running boot.
        assert!(
            state
                .accept(HostedMessage::RestoreSettings(test_settings(
                    "new-pod-uid",
                    "ca.crt",
                    "new-ca"
                )))
                .is_err()
        );
    }

    /// Strict pre-thaw order (#5484, #6647): `prepare_restore` deletes the old
    /// daemon credential and arms `RestoreSettings`; `Tokens` before
    /// `RestoreSettings` are refused; `Thaw` is refused until both
    /// `RestoreSettings` (once only) and `Tokens` arrive and the old
    /// credential remains absent.
    #[test]
    fn restore_enforces_strict_pre_thaw_order_and_deletes_old_credential() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().unwrap();
        let layout = test_layout(dir.path());
        let state = init_running_boot(layout.clone());

        // Simulate bound daemon credential and access-ready files on the old Pod.
        let credential = credential_path(&layout);
        let access_ready = access_ready_path(&layout);
        let old_host_key = layout.run_dir.join("daemon/ssh_host_ed25519_g1");
        fs::create_dir_all(credential.parent().unwrap()).unwrap();
        fs::write(&credential, b"old-daemon-hmac").unwrap();
        fs::write(&access_ready, b"ready\n").unwrap();
        fs::write(&old_host_key, b"old-source-ssh-host-key").unwrap();

        // Step 0: begin_restore locks the guest out of Idle before IDENTITY moves.
        state.begin_restore();
        assert!(state.admit_thaw().is_err());
        assert!(
            state
                .accept(HostedMessage::RestoreSettings(test_settings(
                    "premature-pod-uid",
                    "new-ca.crt",
                    "new-ca",
                )))
                .is_err()
        );
        assert!(
            state
                .accept(HostedMessage::Tokens(HostedTokens {
                    binding: "eyJh.eyJi.early".into(),
                    credential: None,
                    egress: Some("eyJh.eyJl.early".into()),
                    inline_binding: None,
                    target_state_disk_bytes: None,
                }))
                .is_err()
        );

        // Step 1: checkpoint::resume calls prepare_restore while workload is frozen.
        state.prepare_restore(2).unwrap();
        assert!(!credential.exists());
        assert!(!access_ready.exists());
        assert!(!old_host_key.exists());
        // Cannot thaw before RestoreSettings and Tokens arrive.
        assert!(state.admit_thaw().is_err());

        // Tokens arriving before RestoreSettings are strictly refused.
        assert!(
            state
                .accept(HostedMessage::Tokens(HostedTokens {
                    binding: "eyJh.eyJi.early".into(),
                    credential: None,
                    egress: Some("eyJh.eyJl.early".into()),
                    inline_binding: None,
                    target_state_disk_bytes: None,
                }))
                .is_err()
        );
        assert!(state.admit_thaw().is_err());

        // RestoreSettings without CODEWIRE_POD_UID is refused.
        assert!(
            state
                .accept(HostedMessage::RestoreSettings(HostedSettings::default()))
                .is_err()
        );

        // Step 2a: RestoreSettings delivers new Pod UID and replaces roots cleanly.
        state
            .accept(HostedMessage::RestoreSettings(test_settings(
                "new-pod-uid",
                "new-ca.crt",
                "new-ca",
            )))
            .unwrap();
        assert!(!layout.binding_roots.join("stale.crt").exists());
        assert_eq!(
            fs::read_to_string(layout.binding_roots.join("new-ca.crt")).unwrap(),
            "new-ca"
        );
        let settings_file = restore_settings_path(&layout);
        assert_eq!(
            fs::symlink_metadata(&settings_file)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o400
        );
        let written: RestoreSettingsFile =
            serde_json::from_slice(&fs::read(&settings_file).unwrap()).unwrap();
        assert_eq!(written.restore_generation, 2);
        assert_eq!(
            written
                .environment
                .get("CODEWIRE_POD_UID")
                .map(String::as_str),
            Some("new-pod-uid")
        );
        // A second RestoreSettings is refused.
        assert!(
            state
                .accept(HostedMessage::RestoreSettings(test_settings(
                    "third-pod-uid",
                    "new-ca.crt",
                    "new-ca",
                )))
                .is_err()
        );
        // Still cannot thaw before new Pod tokens arrive.
        assert!(state.admit_thaw().is_err());

        // Step 2b: New Pod tokens replace old ones whole (and clear absent credential token).
        state
            .accept(HostedMessage::Tokens(HostedTokens {
                binding: "eyJh.eyJi.new".into(),
                credential: None,
                egress: Some("eyJh.eyJl.new".into()),
                inline_binding: None,
                target_state_disk_bytes: None,
            }))
            .unwrap();
        assert_eq!(
            fs::read_to_string(layout.binding_token_dir.join(TOKEN_NAME)).unwrap(),
            "eyJh.eyJi.new"
        );
        assert!(!layout.credential_token_dir.join(TOKEN_NAME).exists());
        assert_eq!(
            fs::read_to_string(layout.egress_token_dir.join(TOKEN_NAME)).unwrap(),
            "eyJh.eyJl.new"
        );

        // Step 3 guard: if old credential reappeared, thaw is still refused.
        fs::write(&credential, b"stale-credential").unwrap();
        assert!(state.admit_thaw().is_err());
        fs::remove_file(&credential).unwrap();

        // All 3 pre-thaw invariants hold: thaw succeeds and returns to Idle.
        state.admit_thaw().unwrap();
        assert!(
            state
                .accept(HostedMessage::RestoreSettings(test_settings(
                    "after-thaw",
                    "new-ca.crt",
                    "new-ca",
                )))
                .is_err()
        );
    }

    /// cw-security (#6647): a workspace-planted symlink at `/codewire/run/daemon`
    /// must never be followed by guest PID 1; target files outside `/codewire/run`
    /// stay untouched and the restore fails closed (both `admit_thaw` and
    /// `RestoreSettings` remain refused).
    #[test]
    fn prepare_restore_refuses_symlinked_daemon_dir_and_leaves_target_untouched() {
        let dir = tempfile::tempdir().unwrap();
        let layout = test_layout(dir.path());
        let state = init_running_boot(layout.clone());

        let outside = dir.path().join("outside-target");
        fs::create_dir_all(&outside).unwrap();
        let victim_cred = outside.join("credential");
        let victim_ready = outside.join("access-ready");
        fs::write(&victim_cred, b"do-not-delete").unwrap();
        fs::write(&victim_ready, b"do-not-delete").unwrap();

        std::os::unix::fs::symlink(&outside, layout.run_dir.join("daemon")).unwrap();

        assert!(state.prepare_restore(2).is_err());
        assert_eq!(fs::read(&victim_cred).unwrap(), b"do-not-delete");
        assert_eq!(fs::read(&victim_ready).unwrap(), b"do-not-delete");
        // Failed prepare_restore must NOT fall back to Idle.
        assert!(state.admit_thaw().is_err());
        assert!(
            state
                .accept(HostedMessage::RestoreSettings(test_settings(
                    "new-pod-uid",
                    "new-ca.crt",
                    "new-ca",
                )))
                .is_err()
        );
    }

    /// cw-security (#6647): if the workspace replaced `/codewire/run/daemon/credential`
    /// with a directory (`EISDIR`), `prepare_restore` fails and leaves both
    /// `admit_thaw` and `RestoreSettings` refused.
    #[test]
    fn prepare_restore_refuses_directory_at_credential_and_blocks_thaw() {
        let dir = tempfile::tempdir().unwrap();
        let layout = test_layout(dir.path());
        let state = init_running_boot(layout.clone());

        fs::create_dir_all(credential_path(&layout)).unwrap();

        assert!(state.prepare_restore(2).is_err());
        assert!(state.admit_thaw().is_err());
        assert!(
            state
                .accept(HostedMessage::RestoreSettings(test_settings(
                    "new-pod-uid",
                    "new-ca.crt",
                    "new-ca",
                )))
                .is_err()
        );
    }

    /// cw-security (#6647): `admit_thaw` uses `fstatat(AT_SYMLINK_NOFOLLOW)`, so
    /// a dangling symlink at `/codewire/run/daemon/credential` (where
    /// `Path::exists()` would return `false`) is caught and refused.
    #[test]
    fn admit_thaw_refuses_dangling_symlink_at_credential() {
        let dir = tempfile::tempdir().unwrap();
        let layout = test_layout(dir.path());
        let state = init_running_boot(layout.clone());

        state.begin_restore();
        state.prepare_restore(2).unwrap();
        state
            .accept(HostedMessage::RestoreSettings(test_settings(
                "new-pod-uid",
                "new-ca.crt",
                "new-ca",
            )))
            .unwrap();
        state
            .accept(HostedMessage::Tokens(HostedTokens {
                binding: "eyJh.eyJi.new".into(),
                credential: None,
                egress: Some("eyJh.eyJl.new".into()),
                inline_binding: None,
                target_state_disk_bytes: None,
            }))
            .unwrap();

        let daemon_dir = layout.run_dir.join("daemon");
        fs::create_dir_all(&daemon_dir).unwrap();
        std::os::unix::fs::symlink("/nonexistent/dangling-target", credential_path(&layout))
            .unwrap();

        assert!(state.admit_thaw().is_err());
    }

    #[test]
    fn hosted_container_plan_pins_daemon_home_root_to_workspace_identity_home() {
        let plan = WorkspacePlan {
            schema_version: 1,
            root_generation: "0".repeat(64),
            project_sha256: "0".repeat(64),
            installation_plan_sha256: None,
            identity: WorkspaceIdentity {
                username: "user".to_owned(),
                home: "/home/user".to_owned(),
                shell: "/bin/bash".to_owned(),
                uid: 1000,
                gid: 1000,
                additional_gids: Vec::new(),
            },
            environment: vec![
                "HOME=/home/user".to_owned(),
                format!("{}=/etc/untrusted", codewire_daemon::HOME_ROOT_ENV),
                "PATH=/usr/bin:/bin".to_owned(),
            ],
            explicit_environment_keys: Vec::new(),
            workload_args: vec!["/bin/bash".to_owned()],
            workload_cwd: "/home/user".to_owned(),
            session_cwd: "/home/user".to_owned(),
            install_command: String::new(),
            startup_script: String::new(),
            skills_selected: false,
            ssh_known_hosts: Vec::new(),
        };
        let host_env = BTreeMap::from([(
            "CODEWIRE_WORKSPACE_SHIM_ADDR".to_owned(),
            "127.0.0.1:17777".to_owned(),
        )]);

        let workload = apply_hosted_container_plan(plan.clone(), &host_env);
        let home_roots: Vec<_> = workload
            .environment
            .iter()
            .filter(|entry| entry.starts_with(&format!("{}=", codewire_daemon::HOME_ROOT_ENV)))
            .collect();
        assert_eq!(
            home_roots,
            vec![&format!("{}=/home/user", codewire_daemon::HOME_ROOT_ENV)]
        );
        assert_eq!(workload.workload_cwd, "/");
        assert_eq!(workload.workload_args[1], "__hosted-daemon");

        let explicit_host_env = BTreeMap::from([(
            codewire_daemon::HOME_ROOT_ENV.to_owned(),
            "/home/team".to_owned(),
        )]);
        let overridden = apply_hosted_container_plan(plan, &explicit_host_env);
        let overridden_roots: Vec<_> = overridden
            .environment
            .iter()
            .filter(|entry| entry.starts_with(&format!("{}=", codewire_daemon::HOME_ROOT_ENV)))
            .collect();
        assert_eq!(
            overridden_roots,
            vec![&format!("{}=/home/team", codewire_daemon::HOME_ROOT_ENV)]
        );
    }

    #[test]
    fn hosted_container_plan_preserves_guest_identity_home_and_user_over_pod_defaults() {
        let pod_defaults = BTreeMap::from([
            (
                "CODEWIRE_WORKSPACE_SHIM_ADDR".to_owned(),
                "127.0.0.1:17777".to_owned(),
            ),
            ("HOME".to_owned(), "/home/codewire".to_owned()),
            ("USER".to_owned(), "codewire".to_owned()),
        ]);

        let make_plan = |username: &str, home: &str, extra_env: Vec<String>| WorkspacePlan {
            schema_version: 1,
            root_generation: "0".repeat(64),
            project_sha256: "0".repeat(64),
            installation_plan_sha256: None,
            identity: WorkspaceIdentity {
                username: username.to_owned(),
                home: home.to_owned(),
                shell: "/bin/bash".to_owned(),
                uid: 1000,
                gid: 1000,
                additional_gids: Vec::new(),
            },
            environment: extra_env,
            explicit_environment_keys: Vec::new(),
            workload_args: vec!["/bin/sh".to_owned()],
            workload_cwd: home.to_owned(),
            session_cwd: home.to_owned(),
            install_command: String::new(),
            startup_script: String::new(),
            skills_selected: false,
            ssh_known_hosts: Vec::new(),
        };

        let env_values = |workload: &WorkspacePlan, key: &str| -> Vec<String> {
            let prefix = format!("{key}=");
            workload
                .environment
                .iter()
                .filter_map(|entry| entry.strip_prefix(&prefix).map(str::to_owned))
                .collect()
        };

        // 1. Default workspace image (`codewire` uid 1000 at `/home/codewire`).
        let default_workload = apply_hosted_container_plan(
            make_plan(
                "codewire",
                "/home/codewire",
                vec![
                    "HOME=/home/codewire".to_owned(),
                    "USER=codewire".to_owned(),
                    "LOGNAME=codewire".to_owned(),
                ],
            ),
            &pod_defaults,
        );
        assert_eq!(
            env_values(&default_workload, "HOME"),
            vec!["/home/codewire"]
        );
        assert_eq!(env_values(&default_workload, "USER"), vec!["codewire"]);
        assert_eq!(env_values(&default_workload, "LOGNAME"), vec!["codewire"]);
        assert_eq!(
            env_values(&default_workload, codewire_daemon::HOME_ROOT_ENV),
            vec!["/home/codewire"]
        );

        // 2. Arbitrary OCI image adopting an existing uid-1000 user at `/home/user`
        //    (Pod template's hardcoded `HOME=/home/codewire` and `USER=codewire`
        //    must not clobber the guest-validated identity).
        let uid1000_workload = apply_hosted_container_plan(
            make_plan(
                "user",
                "/home/user",
                vec![
                    "HOME=/home/user".to_owned(),
                    "USER=user".to_owned(),
                    "LOGNAME=user".to_owned(),
                    "PATH=/usr/bin:/bin".to_owned(),
                ],
            ),
            &pod_defaults,
        );
        assert_eq!(env_values(&uid1000_workload, "HOME"), vec!["/home/user"]);
        assert_eq!(env_values(&uid1000_workload, "USER"), vec!["user"]);
        assert_eq!(env_values(&uid1000_workload, "LOGNAME"), vec!["user"]);
        assert_eq!(
            env_values(&uid1000_workload, codewire_daemon::HOME_ROOT_ENV),
            vec!["/home/user"]
        );
        assert_eq!(
            env_values(&uid1000_workload, "CODEWIRE_WORKSPACE_SHIM_ADDR"),
            vec!["127.0.0.1:17777"]
        );

        // 3. Root-default arbitrary OCI image (e.g. Alpine) synthesized to uid 1000
        //    `codewire` at `/home/codewire`, even if the image sets untrusted
        //    `HOME`/`USER`/`LOGNAME`/`CODEWIRE_HOME_ROOT` entries.
        let root_default_workload = apply_hosted_container_plan(
            make_plan(
                "codewire",
                "/home/codewire",
                vec![
                    "HOME=/root".to_owned(),
                    "USER=root".to_owned(),
                    "LOGNAME=root".to_owned(),
                    format!("{}=/etc/untrusted", codewire_daemon::HOME_ROOT_ENV),
                ],
            ),
            &pod_defaults,
        );
        assert_eq!(
            env_values(&root_default_workload, "HOME"),
            vec!["/home/codewire"]
        );
        assert_eq!(env_values(&root_default_workload, "USER"), vec!["codewire"]);
        assert_eq!(
            env_values(&root_default_workload, "LOGNAME"),
            vec!["codewire"]
        );
        assert_eq!(
            env_values(&root_default_workload, codewire_daemon::HOME_ROOT_ENV),
            vec!["/home/codewire"]
        );
    }

    #[test]
    fn wait_for_first_blocks_until_settings_and_tokens_arrive() {
        let dir = tempfile::tempdir().unwrap();
        let state = Arc::new(HostedState::new(
            test_layout(dir.path()),
            true,
            None,
            None,
            None,
        ));
        let waiter_state = Arc::clone(&state);
        let waiter = std::thread::spawn(move || waiter_state.wait_for_first());

        std::thread::sleep(Duration::from_millis(20));
        assert!(!waiter.is_finished());

        {
            let mut received = state.lock();
            received.settings = Some(HostedSettings {
                environment: BTreeMap::from([("KEY".to_owned(), "VAL".to_owned())]),
                binding_tls_roots: BTreeMap::new(),
                coordinator_extra_roots: BTreeMap::new(),
                preboot_without_tokens: false,
                volume_mounts: Vec::new(),
            });
            state.changed.notify_all();
        }
        std::thread::sleep(Duration::from_millis(20));
        assert!(!waiter.is_finished());

        {
            let mut received = state.lock();
            received.tokens = Some(HostedTokens {
                binding: "binding-tok".to_owned(),
                credential: Some("cred-tok".to_owned()),
                egress: Some("egress-tok".to_owned()),
                inline_binding: None,
                target_state_disk_bytes: None,
            });
            state.changed.notify_all();
        }

        let settings = waiter.join().unwrap();
        assert_eq!(
            settings.environment.get("KEY").map(String::as_str),
            Some("VAL")
        );
    }

    #[test]
    fn preboot_without_tokens_unblocks_wait_for_first_with_zero_tokens_until_claim() {
        let dir = tempfile::tempdir().unwrap();
        let layout = test_layout(dir.path());
        let state = Arc::new(HostedState::new(layout.clone(), true, None, None, None));

        let mut settings = test_settings("11111111-2222-3333-4444-555555555555", "ca.crt", "PEM");
        settings.preboot_without_tokens = true;
        state.accept(HostedMessage::Settings(settings)).unwrap();

        let received = state.wait_for_first();
        assert!(received.preboot_without_tokens);
        assert!(state.is_prebooted_standby());

        let uid = unsafe { libc::geteuid() };
        let gid = unsafe { libc::getegid() };
        state.publish(uid, gid).unwrap();
        assert!(state.is_prebooted_standby());

        // Empty token mount directories exist, with zero token files on disk.
        assert!(layout.binding_token_dir.is_dir());
        assert!(layout.credential_token_dir.is_dir());
        assert!(layout.egress_token_dir.is_dir());
        assert!(!layout.binding_token_dir.join(TOKEN_NAME).exists());
        assert!(!layout.credential_token_dir.join(TOKEN_NAME).exists());
        assert!(!layout.egress_token_dir.join(TOKEN_NAME).exists());

        // On tenant claim, HostedMessage::Tokens atomically populates all three.
        state
            .accept(HostedMessage::Tokens(HostedTokens {
                binding: "tenant-binding-tok".to_owned(),
                credential: Some("tenant-cred-tok".to_owned()),
                egress: Some("tenant-egress-tok".to_owned()),
                inline_binding: None,
                target_state_disk_bytes: None,
            }))
            .unwrap();
        assert!(!state.is_prebooted_standby());
        assert_eq!(
            fs::read_to_string(layout.binding_token_dir.join(TOKEN_NAME)).unwrap(),
            "tenant-binding-tok"
        );
        assert_eq!(
            fs::read_to_string(layout.credential_token_dir.join(TOKEN_NAME)).unwrap(),
            "tenant-cred-tok"
        );
        assert_eq!(
            fs::read_to_string(layout.egress_token_dir.join(TOKEN_NAME)).unwrap(),
            "tenant-egress-tok"
        );
    }

    #[test]
    fn preboot_without_tokens_is_refused_in_confidential_mode() {
        let dir = tempfile::tempdir().unwrap();
        let layout = test_layout(dir.path());
        let raw_init_data = format!(
            concat!(
                "algorithm = \"sha256\"\n",
                "version = \"0.1.0\"\n",
                "[data]\n",
                "codewire_kbs_url = \"https://kbs.internal:8080\"\n",
                "codewire_kbs_ca_pem = \"-----BEGIN CERTIFICATE-----\\nKBS\\n-----END CERTIFICATE-----\\n\"\n",
                "codewire_workspace_storage_key_id = \"550e8400-e29b-41d4-a716-446655440000\"\n",
                "codewire_workspace_storage_manifest_tag = \"sha256-{manifest}\"\n",
                "codewire_workspace_binding_url = \"https://measured.binding.internal:8087\"\n",
                "codewire_measured_binding_roots = \"-----BEGIN CERTIFICATE-----\\nMEASURED\\n-----END CERTIFICATE-----\\n\"\n",
            ),
            manifest = "a".repeat(64),
        );
        let init_data = crate::confidential::init_data::ConfidentialInitData::parse_raw(
            raw_init_data.as_bytes(),
        )
        .unwrap();
        let state = HostedState::new(layout, true, Some(init_data), None, None);
        let mut settings = test_settings("11111111-2222-3333-4444-555555555555", "ca.crt", "PEM");
        settings.preboot_without_tokens = true;
        let err = state
            .accept(HostedMessage::Settings(settings))
            .expect_err("confidential SEV-SNP must refuse preboot_without_tokens");
        assert!(err.to_string().contains("confidential"));
    }

    #[test]
    fn inline_binding_writes_atomically_enforces_confidential_and_restore_guards_and_reads_ack_nofollow()
     {
        use crate::hosted_control::SignedInlineBinding;

        let dir = tempfile::tempdir().unwrap();
        let layout = test_layout(dir.path());
        let state = HostedState::new(layout.clone(), true, None, None, None);
        let mut settings = test_settings("11111111-2222-3333-4444-555555555555", "ca.crt", "PEM");
        settings.preboot_without_tokens = true;
        state.accept(HostedMessage::Settings(settings)).unwrap();
        // SAFETY: geteuid and getegid read this process's ids and cannot fail.
        let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
        state.publish(uid, gid).unwrap();

        let binding_tok = "cwmv2.daemon.sandbox-1.secret123";
        let inline = SignedInlineBinding {
            environment_id: "5f0c6a1e-0000-4000-8000-000000000010".to_owned(),
            pod_uid: "5f0c6a1e-0000-4000-8000-000000000020".to_owned(),
            operation_generation: 1,
            daemon_credential: "cwtok.payload.sig".to_owned(),
            projection_selection_sha256: String::new(),
            managed_credential_clients: String::new(),
            working_directory: "/workspace".to_owned(),
            server_url: "https://codewire.example".to_owned(),
            interception: false,
            has_defaults: false,
            defaults_environment: std::collections::BTreeMap::new(),
            git_email: None,
            git_name: None,
            migration_epoch: 1,
            binding_token_sha256: binding_token_sha256_hex(binding_tok),
            issued_at_unix_secs: 1_700_000_000,
            expires_at_unix_secs: 1_700_000_060,
            signature_hex: "ab".repeat(64),
        };

        // Token-fencing mismatch is refused.
        let mut bad_inline = inline.clone();
        bad_inline.binding_token_sha256 = "00".repeat(32);
        assert!(
            state
                .accept(HostedMessage::Tokens(HostedTokens {
                    binding: binding_tok.to_owned(),
                    credential: Some(binding_tok.to_owned()),
                    egress: Some("cwmv2.egress.sandbox-1.secret".to_owned()),
                    inline_binding: Some(Box::new(bad_inline)),
                    target_state_disk_bytes: None,
                }))
                .is_err()
        );

        // Valid inline binding writes inline-binding.json alongside token.
        state
            .accept(HostedMessage::Tokens(HostedTokens {
                binding: binding_tok.to_owned(),
                credential: Some(binding_tok.to_owned()),
                egress: Some("cwmv2.egress.sandbox-1.secret".to_owned()),
                inline_binding: Some(Box::new(inline.clone())),
                target_state_disk_bytes: None,
            }))
            .unwrap();
        let inline_path = layout
            .binding_token_dir
            .join(codewire_daemon_proto::INLINE_BINDING_FILE_NAME);
        assert!(inline_path.is_file());
        let decoded: SignedInlineBinding =
            serde_json::from_slice(&fs::read(&inline_path).unwrap()).unwrap();
        assert_eq!(decoded, inline);

        // Live snapshot/hibernate restore (`RestorePhase::AwaitingTokens`) also
        // accepts a token-fenced inline binding after RestoreSettings arrives,
        // while refusing it before RestoreSettings.
        state.prepare_restore(2).unwrap();
        assert!(
            state
                .accept(HostedMessage::Tokens(HostedTokens {
                    binding: binding_tok.to_owned(),
                    credential: Some(binding_tok.to_owned()),
                    egress: Some("cwmv2.egress.sandbox-1.secret".to_owned()),
                    inline_binding: Some(Box::new(inline.clone())),
                    target_state_disk_bytes: None,
                }))
                .is_err(),
            "inline binding must be refused before RestoreSettings arrives"
        );
        state
            .accept(HostedMessage::RestoreSettings(test_settings(
                "22222222-2222-3333-4444-555555555555",
                "ca.crt",
                "PEM",
            )))
            .unwrap();
        state
            .accept(HostedMessage::Tokens(HostedTokens {
                binding: binding_tok.to_owned(),
                credential: Some(binding_tok.to_owned()),
                egress: Some("cwmv2.egress.sandbox-1.secret".to_owned()),
                inline_binding: Some(Box::new(inline.clone())),
                target_state_disk_bytes: None,
            }))
            .unwrap();
        assert!(inline_path.is_file());
        state.admit_thaw().unwrap();

        // Subsequent token rotation without inline_binding removes stale inline-binding.json.
        state
            .accept(HostedMessage::Tokens(HostedTokens {
                binding: "cwmv2.daemon.sandbox-1.rotated".to_owned(),
                credential: None,
                egress: Some("cwmv2.egress.sandbox-1.rotated".to_owned()),
                inline_binding: None,
                target_state_disk_bytes: None,
            }))
            .unwrap();
        assert!(!inline_path.exists());

        // Symlinked ack file is refused by O_NOFOLLOW.
        let daemon_dir = layout.run_dir.join("daemon");
        fs::create_dir_all(&daemon_dir).unwrap();
        let outside = dir.path().join("outside-ack.json");
        let ack_json = serde_json::to_vec(&InlineBindAckFile {
            environment_id: inline.environment_id.clone(),
            pod_uid: inline.pod_uid.clone(),
            operation_generation: 1,
            host_public_key_openssh: Some(
                "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKeyMaterialForUnitTest".to_owned(),
            ),
            egress_self_check_passed: true,
            defaults_generation: Some(1),
            daemon_ready: true,
            async_access_supported: true,
        })
        .unwrap();
        fs::write(&outside, &ack_json).unwrap();
        let ack_path = daemon_dir.join(codewire_daemon_proto::INLINE_BIND_ACK_FILE_NAME);
        std::os::unix::fs::symlink(&outside, &ack_path).unwrap();
        assert!(
            read_inline_bind_ack(&layout.run_dir, &inline.environment_id, &inline.pod_uid, 1)
                .is_none()
        );
        fs::remove_file(&ack_path).unwrap();

        // Regular ack file with matching identity succeeds; mismatched pod_uid is ignored.
        fs::write(&ack_path, &ack_json).unwrap();
        assert!(
            read_inline_bind_ack(
                &layout.run_dir,
                &inline.environment_id,
                "99999999-9999-4999-8999-999999999999",
                1
            )
            .is_none()
        );
        let ack = read_inline_bind_ack(&layout.run_dir, &inline.environment_id, &inline.pod_uid, 1)
            .expect("valid ack");
        assert!(ack.inline_bound);
        assert!(ack.egress_self_check_passed);
        assert!(ack.daemon_bound);
        assert_eq!(ack.defaults_generation, Some(1));
        assert!(ack.daemon_ready);
        assert!(ack.async_access_supported);
        assert!(
            ack.host_public_key_openssh
                .as_deref()
                .is_some_and(|k| k.starts_with("ssh-ed25519 "))
        );

        // Mismatched defaults_generation in ack file is rejected fail-closed.
        let bad_gen_ack = serde_json::to_vec(&InlineBindAckFile {
            environment_id: inline.environment_id.clone(),
            pod_uid: inline.pod_uid.clone(),
            operation_generation: 1,
            host_public_key_openssh: Some(
                "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKeyMaterialForUnitTest".to_owned(),
            ),
            egress_self_check_passed: true,
            defaults_generation: Some(99),
            daemon_ready: true,
            async_access_supported: true,
        })
        .unwrap();
        fs::write(&ack_path, &bad_gen_ack).unwrap();
        assert!(
            read_inline_bind_ack(&layout.run_dir, &inline.environment_id, &inline.pod_uid, 1)
                .is_none()
        );
    }

    #[test]
    fn cold_boot_tokens_before_publish_materializes_inline_binding_and_rejects_confidential() {
        use crate::hosted_control::SignedInlineBinding;
        let dir = tempfile::tempdir().unwrap();
        let layout = test_layout(dir.path());
        let state = HostedState::new(layout.clone(), true, None, None, None);
        let settings = test_settings("11111111-2222-3333-4444-555555555555", "ca.crt", "PEM");
        state
            .accept(HostedMessage::Settings(settings.clone()))
            .unwrap();

        let binding_tok = "cwmv2.daemon.sandbox-cold.secret123";
        let inline = SignedInlineBinding {
            environment_id: "5f0c6a1e-0000-4000-8000-000000000011".to_owned(),
            pod_uid: "5f0c6a1e-0000-4000-8000-000000000022".to_owned(),
            operation_generation: 1,
            daemon_credential: "cwtok.payload.sig".to_owned(),
            projection_selection_sha256: String::new(),
            managed_credential_clients: String::new(),
            working_directory: "/workspace".to_owned(),
            server_url: "https://codewire.example".to_owned(),
            interception: true,
            has_defaults: false,
            defaults_environment: std::collections::BTreeMap::new(),
            git_email: None,
            git_name: None,
            migration_epoch: 1,
            binding_token_sha256: binding_token_sha256_hex(binding_tok),
            issued_at_unix_secs: 1_700_000_000,
            expires_at_unix_secs: 1_700_000_060,
            signature_hex: "ab".repeat(64),
        };
        state
            .accept(HostedMessage::Tokens(HostedTokens {
                binding: binding_tok.to_owned(),
                credential: Some(binding_tok.to_owned()),
                egress: Some("cwmv2.egress.sandbox-cold.secret".to_owned()),
                inline_binding: Some(Box::new(inline.clone())),
                target_state_disk_bytes: None,
            }))
            .unwrap();

        // Publish after non-confidential cold-boot Tokens must materialize
        // inline-binding.json atomically alongside token so cw-daemon binds
        // without an outbound TLS BindWorkspace round trip.
        // SAFETY: geteuid and getegid read this process's ids and cannot fail.
        let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
        state.publish(uid, gid).unwrap();
        let inline_path = layout
            .binding_token_dir
            .join(codewire_daemon_proto::INLINE_BINDING_FILE_NAME);
        assert!(
            inline_path.is_file(),
            "non-confidential cold-boot publish must write inline-binding.json"
        );
        let decoded: SignedInlineBinding =
            serde_json::from_slice(&fs::read(&inline_path).unwrap()).unwrap();
        assert_eq!(decoded.environment_id, inline.environment_id);
        assert_eq!(decoded.pod_uid, inline.pod_uid);
        assert!(layout.binding_token_dir.join(TOKEN_NAME).is_file());

        // Confidential SEV-SNP cold boot (before publish) must strictly reject
        // inline_binding.
        let conf_dir = tempfile::tempdir().unwrap();
        let conf_layout = test_layout(conf_dir.path());
        let conf_state = HostedState::new(
            conf_layout,
            true,
            None,
            None,
            Some(zeroize::Zeroizing::new("attested-kbs-token".to_owned())),
        );
        conf_state
            .accept(HostedMessage::Settings(settings))
            .unwrap();
        let err = conf_state
            .accept(HostedMessage::Tokens(HostedTokens {
                binding: binding_tok.to_owned(),
                credential: Some(binding_tok.to_owned()),
                egress: Some("cwmv2.egress.sandbox-cold.secret".to_owned()),
                inline_binding: Some(Box::new(inline)),
                target_state_disk_bytes: None,
            }))
            .unwrap_err();
        assert!(
            err.to_string()
                .contains("inline binding is forbidden in confidential SEV-SNP mode"),
            "unexpected confidential rejection error: {err:#}"
        );
    }

    #[tokio::test]
    async fn cold_boot_inline_bind_ack_waits_for_daemon_and_times_out_cleanly() {
        let dir = tempfile::tempdir().unwrap();
        let run_dir = dir.path().join("run");
        let daemon_dir = run_dir.join("daemon");
        fs::create_dir_all(&daemon_dir).unwrap();

        let env_id = "5f0c6a1e-0000-4000-8000-000000000011";
        let pod_uid = "5f0c6a1e-0000-4000-8000-000000000022";
        let ack_path = daemon_dir.join("inline-bind-ack.json");

        // Timeout returns TokensAck::default() (`inline_bound = false`) cleanly.
        let timed_out = wait_for_inline_bind_ack_with_timeout(
            &run_dir,
            env_id,
            pod_uid,
            1,
            Duration::from_millis(15),
        )
        .await;
        assert!(!timed_out.inline_bound);

        // Asynchronous cold-boot daemon startup writes inline-bind-ack.json
        // after Tokens arrived; waiter picks it up and returns inline_bound=true.
        let writer_path = ack_path.clone();
        let writer = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(15)).await;
            let ack = InlineBindAckFile {
                environment_id: env_id.to_owned(),
                pod_uid: pod_uid.to_owned(),
                operation_generation: 1,
                host_public_key_openssh: Some(
                    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey".to_owned(),
                ),
                egress_self_check_passed: true,
                defaults_generation: Some(1),
                daemon_ready: true,
                async_access_supported: true,
            };
            fs::write(&writer_path, serde_json::to_vec(&ack).unwrap()).unwrap();
        });
        let ack = wait_for_inline_bind_ack_with_timeout(
            &run_dir,
            env_id,
            pod_uid,
            1,
            Duration::from_secs(2),
        )
        .await;
        writer.await.unwrap();
        assert!(ack.inline_bound);
        assert!(ack.daemon_ready);
        assert!(ack.egress_self_check_passed);
        assert_eq!(ack.defaults_generation, Some(1));
    }

    #[test]
    fn init_mode_into_initializes_broker_before_early_boot_network_and_rejects_conflicts() {
        let broker_slot = std::sync::OnceLock::new();
        let mode = init_mode_into(
            &broker_slot,
            "console=ttyS0 rdinit=/init codewire.confidential=1 codewire.hosted_broker=1",
        )
        .unwrap();
        assert_eq!(mode, Some(HostedEgressMode::Broker));
        assert_eq!(broker_slot.get(), Some(&HostedEgressMode::Broker));

        let probe_slot = std::sync::OnceLock::new();
        let probe_mode = init_mode_into(
            &probe_slot,
            "console=ttyS0 rdinit=/init codewire.confidential=1",
        )
        .unwrap();
        assert_eq!(probe_mode, None);
        assert_eq!(probe_slot.get(), None);

        let conflict_slot = std::sync::OnceLock::new();
        assert!(
            init_mode_into(
                &conflict_slot,
                "console=ttyS0 codewire.guest_carried=1 codewire.hosted_broker=1",
            )
            .is_err()
        );
        assert_eq!(conflict_slot.get(), None);
    }

    #[test]
    fn ready_failure_diagnostics_capture_daemon_state_logs_and_runc_stderr() {
        let dir = tempfile::tempdir().unwrap();
        let daemon_run = dir.path().join("daemon-run");
        fs::create_dir_all(&daemon_run).unwrap();
        fs::write(daemon_run.join("access-ready"), b"1").unwrap();
        fs::write(daemon_run.join("credential"), b"secret-never-read").unwrap();

        let runc_stderr = dir.path().join("runc.stderr");
        fs::write(&runc_stderr, "line-a\ncontainer stderr failure\n").unwrap();

        let proc_root = dir.path().join("proc");
        fs::create_dir_all(proc_root.join("42")).unwrap();
        fs::write(
            proc_root.join("42/cmdline"),
            b"/run/codewire/runtime/cw\0__hosted-daemon\0",
        )
        .unwrap();

        let diag = collect_ready_failure_diagnostics(
            1234,
            None,
            &daemon_run,
            &runc_stderr,
            &proc_root,
            vec![
                "daemon: binding failed: EIO".to_owned(),
                "daemon: exiting status 1".to_owned(),
            ],
        );
        assert_eq!(diag.hosted_daemon_running, Some(true));
        assert_eq!(
            diag.daemon_run_entries,
            vec!["access-ready".to_owned(), "credential".to_owned()]
        );

        let formatted = format_ready_failure_diagnostics(&diag);
        assert!(formatted.contains("workspace_pid=1234 alive"));
        assert!(formatted.contains("hosted_daemon=running"));
        assert!(formatted.contains("daemon_run_entries=[access-ready,credential]"));
        assert!(!formatted.contains("secret-never-read"));
        assert!(formatted.contains("runc_stderr_tail=[line-a | container stderr failure]"));
        assert!(
            formatted.contains(
                "daemon_log_tail=[daemon: binding failed: EIO | daemon: exiting status 1]"
            )
        );

        let missing = collect_ready_failure_diagnostics(
            5678,
            Some("exit status: 1".to_owned()),
            &dir.path().join("missing-run"),
            &dir.path().join("missing-runc.stderr"),
            &dir.path().join("missing-proc"),
            Vec::new(),
        );
        let missing_formatted = format_ready_failure_diagnostics(&missing);
        assert!(missing_formatted.contains("workspace_pid=5678 exit=exit status: 1"));
        assert!(missing_formatted.contains("hosted_daemon=unknown"));
        assert!(missing_formatted.contains("daemon_run_entries=none"));
        assert!(missing_formatted.contains("daemon_log_tail=none"));
    }

    #[test]
    fn volume_mounts_append_to_daemon_file_roots_without_dropping_defaults() {
        let base = BTreeMap::from([("CODEWIRE_POD_UID".to_owned(), "pod-1".to_owned())]);
        let unchanged = environment_with_volume_file_roots(&base, &[]);
        assert!(!unchanged.contains_key(codewire_daemon::FILE_ROOTS_ENV));

        let mounts = vec![
            crate::volumes::HostedVolumeMount {
                serial: "CWVOL0".into(),
                mount_path: "/mnt/bench-volume".into(),
                read_only: false,
            },
            crate::volumes::HostedVolumeMount {
                serial: "CWVOL1".into(),
                mount_path: "/mnt/shared".into(),
                read_only: true,
            },
        ];
        let with_volumes = environment_with_volume_file_roots(&base, &mounts);
        let roots: Vec<&str> = with_volumes[codewire_daemon::FILE_ROOTS_ENV]
            .split(':')
            .collect();
        for default_root in codewire_daemon::DEFAULT_HOSTED_FILE_ROOTS {
            assert!(
                roots.contains(default_root),
                "missing default root {default_root}"
            );
        }
        assert!(roots.contains(&"/mnt/bench-volume"));
        assert!(roots.contains(&"/mnt/shared"));
    }

    #[tokio::test]
    async fn inline_binding_unix_socket_handover_pushes_binding_and_receives_ack_and_rejects_symlink()
     {
        use crate::hosted_control::{InlineBindSocketPush, SignedInlineBinding};
        use std::os::unix::fs::PermissionsExt as _;
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let root = tempfile::tempdir().unwrap();
        let run_dir = root.path().join("run");
        let daemon_dir = run_dir.join("daemon");
        fs::create_dir_all(&daemon_dir).unwrap();
        let socket_path = daemon_dir.join(codewire_daemon_proto::INLINE_BIND_SOCKET_NAME);
        let listener = tokio::net::UnixListener::bind(&socket_path).unwrap();
        fs::set_permissions(&socket_path, fs::Permissions::from_mode(0o600)).unwrap();

        let binding_tok = "cwmv2.bind.sock-test.secret";
        let inline = SignedInlineBinding {
            environment_id: "env-sock-1".to_owned(),
            pod_uid: "pod-sock-1".to_owned(),
            operation_generation: 4,
            daemon_credential: "cred-sock-1".to_owned(),
            projection_selection_sha256: "a".repeat(64),
            managed_credential_clients: String::new(),
            working_directory: "/workspace".to_owned(),
            server_url: "https://api.example.test".to_owned(),
            interception: false,
            has_defaults: false,
            defaults_environment: std::collections::BTreeMap::new(),
            git_email: None,
            git_name: None,
            migration_epoch: 1,
            binding_token_sha256: binding_token_sha256_hex(binding_tok),
            issued_at_unix_secs: 1_700_000_000,
            expires_at_unix_secs: 1_700_000_060,
            signature_hex: "cd".repeat(64),
        };

        let server = tokio::spawn(async move {
            let (mut peer, _) = listener.accept().await.unwrap();
            let mut hdr = [0_u8; 4];
            peer.read_exact(&mut hdr).await.unwrap();
            let len = u32::from_be_bytes(hdr) as usize;
            let mut buf = vec![0_u8; len];
            peer.read_exact(&mut buf).await.unwrap();
            let push: InlineBindSocketPush = serde_json::from_slice(&buf).unwrap();
            assert_eq!(push.binding_token, binding_tok);
            assert_eq!(push.inline_binding.environment_id, "env-sock-1");

            let ack = InlineBindAckFile {
                environment_id: "env-sock-1".to_owned(),
                pod_uid: "pod-sock-1".to_owned(),
                operation_generation: 4,
                host_public_key_openssh: Some(
                    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockHostKeyForSocketTest".to_owned(),
                ),
                egress_self_check_passed: true,
                defaults_generation: Some(4),
                daemon_ready: true,
                async_access_supported: true,
            };
            let reply = serde_json::to_vec(&ack).unwrap();
            peer.write_all(&u32::try_from(reply.len()).unwrap().to_be_bytes())
                .await
                .unwrap();
            peer.write_all(&reply).await.unwrap();
            peer.shutdown().await.unwrap();
        });

        let ack = push_inline_binding_over_socket(&run_dir, &inline, binding_tok)
            .await
            .expect("unix socket inline binding push must succeed without polling");
        server.await.unwrap();
        assert!(ack.inline_bound);
        assert!(ack.daemon_ready);
        assert_eq!(ack.defaults_generation, Some(4));
        assert_eq!(
            ack.host_public_key_openssh.as_deref(),
            Some("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockHostKeyForSocketTest")
        );

        // Group- and world-accessible inline-bind.sock must be refused fail-closed.
        for bad_mode in [0o640_u32, 0o660_u32, 0o666_u32] {
            let _ = fs::remove_file(&socket_path);
            let _bad_listener = tokio::net::UnixListener::bind(&socket_path).unwrap();
            fs::set_permissions(&socket_path, fs::Permissions::from_mode(bad_mode)).unwrap();
            assert!(
                push_inline_binding_over_socket(&run_dir, &inline, binding_tok)
                    .await
                    .is_none(),
                "inline-bind.sock with mode {bad_mode:04o} must be refused fail-closed"
            );
        }

        // Symlinked socket inside /codewire/run/daemon must be refused fail-closed.
        let outside_sock = root.path().join("outside.sock");
        let _outside_listener = tokio::net::UnixListener::bind(&outside_sock).unwrap();
        fs::remove_file(&socket_path).unwrap();
        std::os::unix::fs::symlink(&outside_sock, &socket_path).unwrap();
        assert!(
            push_inline_binding_over_socket(&run_dir, &inline, binding_tok)
                .await
                .is_none(),
            "symlinked inline-bind.sock must be refused fail-closed"
        );
    }

    #[test]
    fn tmpfs_settings_roots_and_restore_settings_publish_exact_modes_without_sync() {
        use std::os::unix::fs::PermissionsExt as _;

        let root = tempfile::tempdir().unwrap();
        let layout = HostedLayout {
            environment: root.path().join("environment.json"),
            binding_roots: root.path().join("binding-roots"),
            coordinator_roots: root.path().join("coordinator-roots"),
            binding_token_dir: root.path().join("binding-token"),
            credential_token_dir: root.path().join("credential-token"),
            egress_token_dir: root.path().join("egress-token"),
            run_dir: root.path().join("run"),
            restore_dir: root.path().join("restore"),
            attestation_dir: root.path().join("attestation"),
        };
        let mut settings = HostedSettings::default();
        settings.environment.insert(
            codewire_daemon_proto::WORKSPACE_POD_UID_ENV.to_owned(),
            "pod-tmpfs-1".to_owned(),
        );
        settings
            .binding_tls_roots
            .insert("ca.crt".to_owned(), "CERT-PEM".to_owned());
        write_settings(&layout, &settings).unwrap();

        let env_mode = fs::symlink_metadata(&layout.environment)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        let root_mode = fs::symlink_metadata(layout.binding_roots.join("ca.crt"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(env_mode, 0o400);
        assert_eq!(root_mode, 0o444);

        let uid = unsafe { libc::geteuid() };
        let gid = unsafe { libc::getegid() };
        write_restore_settings(&layout, 7, &settings.environment, uid, gid).unwrap();
        let restore_path = layout.restore_dir.join(RESTORE_SETTINGS_NAME);
        let restore_mode = fs::symlink_metadata(&restore_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(restore_mode, 0o400);
        // Re-writing over existing 0o400 files succeeds cleanly.
        write_restore_settings(&layout, 8, &settings.environment, uid, gid).unwrap();
        let parsed: RestoreSettingsFile =
            serde_json::from_slice(&fs::read(&restore_path).unwrap()).unwrap();
        assert_eq!(parsed.restore_generation, 8);
    }

    #[test]
    fn confidential_sev_snp_refuses_inline_binding_tokens() {
        use crate::hosted_control::SignedInlineBinding;

        let root = tempfile::tempdir().unwrap();
        let layout = HostedLayout {
            environment: root.path().join("environment.json"),
            binding_roots: root.path().join("binding-roots"),
            coordinator_roots: root.path().join("coordinator-roots"),
            binding_token_dir: root.path().join("binding-token"),
            credential_token_dir: root.path().join("credential-token"),
            egress_token_dir: root.path().join("egress-token"),
            run_dir: root.path().join("run"),
            restore_dir: root.path().join("restore"),
            attestation_dir: root.path().join("attestation"),
        };
        let state = HostedState::new(
            layout,
            false,
            None,
            None,
            Some(zeroize::Zeroizing::new("attested-kbs-token".into())),
        );
        state
            .accept(HostedMessage::Settings(HostedSettings::default()))
            .unwrap();
        let inline = SignedInlineBinding {
            environment_id: "env-conf-1".to_owned(),
            pod_uid: "pod-conf-1".to_owned(),
            operation_generation: 1,
            daemon_credential: "cred-conf-1".to_owned(),
            projection_selection_sha256: "a".repeat(64),
            managed_credential_clients: String::new(),
            working_directory: "/workspace".to_owned(),
            server_url: "https://api.example.test".to_owned(),
            interception: false,
            has_defaults: false,
            defaults_environment: std::collections::BTreeMap::new(),
            git_email: None,
            git_name: None,
            migration_epoch: 1,
            binding_token_sha256: binding_token_sha256_hex("attested-kbs-token"),
            issued_at_unix_secs: 1_700_000_000,
            expires_at_unix_secs: 1_700_000_060,
            signature_hex: "cd".repeat(64),
        };
        let err = state
            .accept(HostedMessage::Tokens(HostedTokens {
                binding: String::new(),
                credential: None,
                egress: None,
                inline_binding: Some(Box::new(inline)),
                target_state_disk_bytes: None,
            }))
            .expect_err("confidential SEV-SNP must refuse inline_binding");
        assert!(err.to_string().contains("confidential SEV-SNP"));

        let disk_err = state
            .accept(HostedMessage::Tokens(HostedTokens {
                binding: String::new(),
                credential: None,
                egress: None,
                inline_binding: None,
                target_state_disk_bytes: Some(132 * 1024 * 1024 * 1024),
            }))
            .expect_err("confidential SEV-SNP must refuse inline target_state_disk_bytes");
        assert!(disk_err.to_string().contains("confidential SEV-SNP"));
    }

    #[test]
    fn attach_and_detach_volumes_are_refused_in_confidential_mode() {
        let state = HostedState::new(
            HostedLayout::default(),
            true,
            None,
            None,
            Some(zeroize::Zeroizing::new("attested-token".into())),
        );
        let attach = HostedMessage::AttachVolumes(crate::volumes::HostedVolumeAttach {
            mounts: vec![crate::volumes::HostedVolumeMount {
                serial: "CWVOL0".into(),
                mount_path: "/mnt/data".into(),
                read_only: false,
            }],
        });
        assert!(
            state.accept(attach).is_err(),
            "confidential SEV-SNP must refuse hotplug AttachVolumes"
        );
        let detach = HostedMessage::DetachVolumes(crate::volumes::HostedVolumeDetach {
            serials: Vec::new(),
        });
        assert!(
            state.accept(detach).is_err(),
            "confidential SEV-SNP must refuse DetachVolumes"
        );
        let trim = HostedMessage::TrimFilesystems(crate::hosted_control::HostedTrimFilesystems {
            budget_ms: 500,
        });
        assert!(
            state.accept(trim).is_err(),
            "confidential SEV-SNP must refuse TrimFilesystems"
        );
        let resize = HostedMessage::ResizeStateFilesystem(
            crate::hosted_control::HostedResizeStateFilesystem {
                target_bytes: 120 * 1024 * 1024 * 1024,
            },
        );
        assert!(
            state.accept(resize).is_err(),
            "confidential SEV-SNP must refuse ResizeStateFilesystem"
        );
    }
}
