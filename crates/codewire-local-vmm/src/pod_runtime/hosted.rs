//! The Pod runtime's side of a hosted guest (#5602): what it reads from the
//! Pod for the hosted daemon, the platform peers its host end may reach, and
//! the two ports it publishes.

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddrV4};

use codewire_vmm_guest_probe::hosted_control::{
    HOSTED_DAEMON_GUEST_PORT, HOSTED_DAEMON_INGRESS_VSOCK_PORT, HOSTED_ENVIRONMENT_NAMES,
    HOSTED_INGRESS_CONNECT, HOSTED_INGRESS_IDLE, HOSTED_INGRESS_MAX_JOINS,
    HOSTED_SSH_INGRESS_VSOCK_PORT, HostedMessage, HostedSettings, HostedTokens, TokensAck,
    join_until_idle_waking,
};
use std::sync::Arc;

use tokio::net::TcpListener;

use super::hibernate::HibernateControl;
use super::suspend::{PausableVm, Suspender, WakeOutcome};
use super::*;
use crate::runner::RunningVm;

/// The daemon's ports on the Pod's address and the guest's ingress port each
/// is joined to. Exactly these two are published (cw-security's condition).
/// The guest joins each to one fixed address in the workspace namespace; the
/// runner's host-port forwarders, which go through the local daemon's
/// `ForwardTcp` and refuse the platform's own listeners, are not used.
pub(super) const PUBLISHED_PORTS: [(u16, u32); 2] = [
    (7_777, HOSTED_DAEMON_INGRESS_VSOCK_PORT),
    (2_222, HOSTED_SSH_INGRESS_VSOCK_PORT),
];

/// Confidential AMD SEV-SNP Pods never publish Pod-IP `:2222` (`none`-auth
/// SSH): user SSH runs exclusively over the in-guest WireGuard tailnet.
pub(super) const CONFIDENTIAL_PUBLISHED_PORTS: [(u16, u32); 1] =
    [(7_777, HOSTED_DAEMON_INGRESS_VSOCK_PORT)];
/// The daemon's listen address, which the Pod sets for a Kata guest.
const SHIM_ADDRESS_NAME: &str = "CODEWIRE_WORKSPACE_SHIM_ADDR";

/// How long a just-started guest may take to listen for its settings.
const HAND_OVER_TIMEOUT: Duration = Duration::from_secs(60);
const HAND_OVER_RETRY: Duration = Duration::from_millis(25);
const MAX_ROOT_FILE_BYTES: u64 = 64 * 1024;
const MAX_TOKEN_BYTES: u64 = 16 * 1024;

/// The roots and tokens, where a Kata Pod's daemon finds them; the template
/// mounts them at the same paths on this runtime's container.
#[derive(Debug, Clone)]
pub struct HostedPaths {
    pub binding_tls_roots: PathBuf,
    pub coordinator_extra_roots: PathBuf,
    pub binding_token: PathBuf,
    /// Host-only projected token for `IssueSandboxApiToken` (#8587). Never
    /// sent into the guest VM.
    pub sandbox_api_proxy_token: PathBuf,
    pub credential_token: PathBuf,
    /// The Pod's `cw-egress` token, read in broker mode only.
    pub egress_token: PathBuf,
}

impl Default for HostedPaths {
    fn default() -> Self {
        Self {
            binding_tls_roots: codewire_daemon_proto::WORKSPACE_BINDING_TLS_ROOTS_MOUNT_PATH.into(),
            coordinator_extra_roots: codewire_daemon_proto::COORDINATOR_EXTRA_ROOTS_MOUNT_PATH
                .into(),
            binding_token: Path::new(codewire_daemon_proto::WORKSPACE_BINDING_TOKEN_MOUNT_PATH)
                .join("token"),
            sandbox_api_proxy_token: codewire_daemon_proto::SANDBOX_API_PROXY_TOKEN_PATH.into(),
            credential_token: codewire_access::CODEX_PLATFORM_TOKEN_FILE.into(),
            egress_token: codewire_daemon_proto::EGRESS_TOKEN_PATH.into(),
        }
    }
}

/// The daemon's settings, read afresh from this Pod: the fixed variable
/// names only, and the roots ConfigMaps' files. When `host_tailnet_enabled` is
/// true, `pod-runtime` injects `CODEWIRE_TAILNET_HOST_TERMINATED=true` so the
/// guest daemon skips starting its own tailnet peer.
pub(super) fn read_settings(
    variable: impl Fn(&str) -> Option<String>,
    paths: &HostedPaths,
    host_tailnet_enabled: bool,
) -> Result<HostedSettings, PodRuntimeError> {
    let mut environment: BTreeMap<String, String> = HOSTED_ENVIRONMENT_NAMES
        .iter()
        .filter_map(|name| variable(name).map(|value| ((*name).to_owned(), value)))
        .collect();
    // The Pod's 7777 reaches the daemon at its own port in the guest.
    environment.insert(
        SHIM_ADDRESS_NAME.to_owned(),
        format!("127.0.0.1:{HOSTED_DAEMON_GUEST_PORT}"),
    );
    if host_tailnet_enabled {
        environment.insert(
            codewire_daemon_proto::TAILNET_HOST_TERMINATED_ENV.to_owned(),
            "true".to_owned(),
        );
    } else {
        environment.remove(codewire_daemon_proto::TAILNET_HOST_TERMINATED_ENV);
    }
    let settings = HostedSettings {
        environment,
        binding_tls_roots: read_roots(&paths.binding_tls_roots)?,
        coordinator_extra_roots: read_roots(&paths.coordinator_extra_roots)?,
        preboot_without_tokens: false,
        volume_mounts: Vec::new(),
    };
    settings
        .validate()
        .map_err(|_| PodRuntimeError::Setting("the hosted daemon's settings"))?;
    Ok(settings)
}

/// A ConfigMap volume's files. Its names are the keys; the kubelet's own
/// `..data` entries are skipped. An absent directory is an empty one: the
/// coordinator's extra roots are mounted only on local clusters.
fn read_roots(directory: &Path) -> Result<BTreeMap<String, String>, PodRuntimeError> {
    let entries = match fs::read_dir(directory) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(error) => return Err(error.into()),
    };
    let mut files = BTreeMap::new();
    for entry in entries {
        let name = entry?.file_name();
        let Some(name) = name.to_str().filter(|name| !name.starts_with('.')) else {
            continue;
        };
        let bytes = read_bounded(&directory.join(name), MAX_ROOT_FILE_BYTES)
            .map_err(|_| PodRuntimeError::Setting("a trust roots file"))?;
        let text =
            String::from_utf8(bytes).map_err(|_| PodRuntimeError::Setting("a trust roots file"))?;
        files.insert(name.to_owned(), text);
    }
    Ok(files)
}

/// The tokens that cross ([`HostedTokens`]): the binding token, which the Pod
/// always has; the credential workspace token, when the credential runtime is
/// set up; and in broker mode alone, the Pod's `cw-egress` token, which that
/// mode needs. A guest-carried guest never gets the egress token, though the
/// Pod mounts it.
pub(super) fn read_tokens(
    paths: &HostedPaths,
    mode: EgressMode,
) -> Result<HostedTokens, PodRuntimeError> {
    let token = |path: &Path| -> Result<Option<String>, PodRuntimeError> {
        match read_bounded(path, MAX_TOKEN_BYTES) {
            Ok(bytes) => String::from_utf8(bytes)
                .map(|text| Some(text.trim_end().to_owned()))
                .map_err(|_| PodRuntimeError::Setting("a projected token")),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(_) => Err(PodRuntimeError::Setting("a projected token")),
        }
    };
    let tokens = HostedTokens {
        binding: token(&paths.binding_token)?
            .ok_or(PodRuntimeError::Setting("the binding token"))?,
        credential: token(&paths.credential_token)?,
        egress: match mode {
            EgressMode::GuestCarried => None,
            EgressMode::Broker => Some(
                token(&paths.egress_token)?.ok_or(PodRuntimeError::Setting("the egress token"))?,
            ),
        },
        inline_binding: None,
        target_state_disk_bytes: None,
    };
    tokens
        .validate()
        .map_err(|_| PodRuntimeError::Setting("a projected token"))?;
    Ok(tokens)
}

/// Confidential SEV-SNP Pods mount neither `workspace-binding-identity` nor
/// `credential-workspace-identity` on the host `runc` container; only the
/// broker-mode `cw-egress` token crosses from the host.
pub(super) fn read_confidential_tokens(
    paths: &HostedPaths,
    mode: EgressMode,
) -> Result<HostedTokens, PodRuntimeError> {
    let token = |path: &Path| -> Result<Option<String>, PodRuntimeError> {
        match read_bounded(path, MAX_TOKEN_BYTES) {
            Ok(bytes) => String::from_utf8(bytes)
                .map(|text| Some(text.trim_end().to_owned()))
                .map_err(|_| PodRuntimeError::Setting("a projected token")),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(_) => Err(PodRuntimeError::Setting("a projected token")),
        }
    };
    let tokens = HostedTokens {
        binding: String::new(),
        credential: None,
        egress: match mode {
            EgressMode::GuestCarried => None,
            EgressMode::Broker => Some(
                token(&paths.egress_token)?.ok_or(PodRuntimeError::Setting("the egress token"))?,
            ),
        },
        inline_binding: None,
        target_state_disk_bytes: None,
    };
    tokens
        .validate()
        .map_err(|_| PodRuntimeError::Setting("a projected token"))?;
    Ok(tokens)
}

/// `CODEWIRE_POD_PLATFORM_PEERS`: comma-separated literal `IPv4:port` pairs.
/// The policy refuses names and the reserved classes; this also refuses any
/// address on one of the Pod's own interfaces.
pub(super) fn parse_platform_peers(value: &str) -> Result<Vec<SocketAddrV4>, PodRuntimeError> {
    let invalid = || PodRuntimeError::Setting("CODEWIRE_POD_PLATFORM_PEERS");
    let own = interface_addresses()?;
    value
        .split(',')
        .filter(|peer| !peer.is_empty())
        .map(|peer| {
            let address = codewire_egress_policy::platform_peer(peer).map_err(|_| invalid())?;
            if own.contains(address.ip()) {
                return Err(invalid());
            }
            Ok(address)
        })
        .collect()
}

/// `CODEWIRE_POD_UDP_PEERS`: optional comma-separated literal `IPv4:port`
/// tailnet UDP peers bridged on Pod `:31000` (#6637). Empty means the bridge
/// stays off and `:31000` is never bound. Non-empty strings fail closed on
/// empty tokens, special/invalid IPv4 addresses, port 0, own interface IPs,
/// or more than [`MAX_UDP_BRIDGE_PEERS`] unique entries.
pub(super) fn parse_udp_peers(value: &str) -> Result<Vec<SocketAddrV4>, PodRuntimeError> {
    if value.is_empty() {
        return Ok(Vec::new());
    }
    let own = interface_addresses()?;
    parse_udp_peers_with_own(value, &own)
}

pub(super) fn parse_udp_peers_with_own(
    value: &str,
    own: &[Ipv4Addr],
) -> Result<Vec<SocketAddrV4>, PodRuntimeError> {
    use codewire_daemon_proto::POD_RUNTIME_UDP_PEERS_ENV;
    use codewire_egress_worker::session::MAX_UDP_BRIDGE_PEERS;

    let invalid = || PodRuntimeError::Setting(POD_RUNTIME_UDP_PEERS_ENV);
    if value.is_empty() {
        return Ok(Vec::new());
    }
    let mut parsed = Vec::new();
    for peer in value.split(',') {
        if peer.is_empty() {
            return Err(invalid());
        }
        let address = codewire_egress_policy::platform_peer(peer).map_err(|_| invalid())?;
        if own.contains(address.ip()) {
            return Err(invalid());
        }
        parsed.push(address);
    }
    parsed.sort();
    parsed.dedup();
    if parsed.len() > MAX_UDP_BRIDGE_PEERS {
        return Err(invalid());
    }
    Ok(parsed)
}

/// The IPv4 addresses on this network namespace's interfaces.
fn interface_addresses() -> io::Result<Vec<Ipv4Addr>> {
    let mut list: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: getifaddrs writes a list it owns into a live local pointer.
    if unsafe { libc::getifaddrs(&mut list) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let mut addresses = Vec::new();
    let mut entry = list;
    while !entry.is_null() {
        // SAFETY: each entry is part of the list getifaddrs returned, which
        // stays alive until freeifaddrs below.
        let current = unsafe { &*entry };
        // SAFETY: an AF_INET address is a sockaddr_in, per getifaddrs(3).
        if !current.ifa_addr.is_null()
            && i32::from(unsafe { (*current.ifa_addr).sa_family }) == libc::AF_INET
        {
            // SAFETY: as above, the family says this is a sockaddr_in.
            let inet = unsafe { &*current.ifa_addr.cast::<libc::sockaddr_in>() };
            addresses.push(Ipv4Addr::from(u32::from_be(inet.sin_addr.s_addr)));
        }
        entry = current.ifa_next;
    }
    // SAFETY: the list came from getifaddrs and is freed exactly once.
    unsafe { libc::freeifaddrs(list) };
    Ok(addresses)
}

/// Outcome of attempting to deliver `preboot_without_tokens = true` standby
/// settings to a newly booted warm standby VM.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PrebootSettingsOutcome {
    /// Guest accepted `preboot_without_tokens = true` and is starting
    /// `systemd` + unbound `cw-daemon`.
    Accepted,
    /// Guest initramfs predates `preboot_without_tokens` /
    /// `CODEWIRE_PREBOOT_STANDBY`, rejected the frame before mutating state,
    /// and closed the vsock stream (`early eof`). The VM remains alive at the
    /// pre-handover gate and can serve as a pre-handover warm standby.
    UnsupportedByGuest,
}

/// Sends only the initial [`HostedSettings`] over vsock, retrying until the
/// guest's control listener answers or [`HAND_OVER_TIMEOUT`] passes.
///
/// Rolling-upgrade compatibility: if `settings.environment` carries
/// `CODEWIRE_INLINE_BINDING_PUBKEY` and an older guest initramfs rejects the
/// unknown variable name (closing the vsock stream before replying), retries
/// once with `CODEWIRE_INLINE_BINDING_PUBKEY` stripped.
pub(super) async fn send_settings_only(
    running: &RunningVm,
    settings: HostedSettings,
) -> Result<(), PodRuntimeError> {
    send_settings_with_retry(
        settings,
        HAND_OVER_TIMEOUT,
        HAND_OVER_RETRY,
        |message| async move { running.send_hosted(&message).await },
    )
    .await
}

/// Attempts to deliver `preboot_without_tokens = true` settings to a warm
/// standby VM and wait for its unbound daemon terminal stage. When an older
/// guest initramfs rejects the pre-boot fields while the VM remains running,
/// returns `Ok(PrebootSettingsOutcome::UnsupportedByGuest)` so the caller keeps
/// the VM as a pre-handover warm standby instead of tearing it down in a retry
/// loop.
pub(super) async fn preboot_standby_guest(
    running: &mut RunningVm,
    settings: HostedSettings,
    timeout: Duration,
) -> Result<PrebootSettingsOutcome, PodRuntimeError> {
    let outcome = try_send_preboot_settings(running, settings).await?;
    if outcome == PrebootSettingsOutcome::Accepted {
        let stage = running.authenticated_guest_terminal_stage(timeout).await?;
        if stage.is_failure() {
            return Err(PodRuntimeError::GuestFailed(guest_failure_stage_text(
                stage,
            )));
        }
    }
    Ok(outcome)
}

async fn try_send_preboot_settings(
    running: &mut RunningVm,
    settings: HostedSettings,
) -> Result<PrebootSettingsOutcome, PodRuntimeError> {
    let result = send_settings_only(running, settings).await;
    classify_preboot_settings_result(result, || running.try_exit())
}

async fn send_settings_with_retry<F, Fut>(
    mut settings: HostedSettings,
    timeout: Duration,
    max_retry_delay: Duration,
    mut send: F,
) -> Result<(), PodRuntimeError>
where
    F: FnMut(HostedMessage) -> Fut,
    Fut: std::future::Future<Output = Result<(), crate::runner::HostedSendError>>,
{
    let deadline = tokio::time::Instant::now() + timeout;
    let mut retry_delay = Duration::from_millis(2).min(max_retry_delay);
    loop {
        match send(HostedMessage::Settings(settings.clone())).await {
            Ok(()) => return Ok(()),
            Err(error @ crate::runner::HostedSendError::Connect(_)) => {
                let now = tokio::time::Instant::now();
                if now >= deadline {
                    return Err(error.into());
                }
                tokio::time::sleep(retry_delay.min(deadline - now)).await;
                retry_delay = (retry_delay * 2).min(max_retry_delay);
            }
            Err(ref error)
                if error.is_settings_rejected()
                    && settings
                        .environment
                        .remove(codewire_daemon_proto::INLINE_BINDING_PUBKEY_ENV)
                        .is_some() =>
            {
                continue;
            }
            Err(error) => return Err(error.into()),
        }
    }
}

fn classify_preboot_settings_result(
    result: Result<(), PodRuntimeError>,
    check_exit: impl FnOnce() -> Result<crate::runner::ExitClass, crate::RunnerError>,
) -> Result<PrebootSettingsOutcome, PodRuntimeError> {
    match result {
        Ok(()) => Ok(PrebootSettingsOutcome::Accepted),
        Err(PodRuntimeError::Hosted(error)) if error.is_settings_rejected() => {
            if matches!(check_exit(), Ok(crate::runner::ExitClass::StillRunning)) {
                Ok(PrebootSettingsOutcome::UnsupportedByGuest)
            } else {
                Err(error.into())
            }
        }
        Err(error) => Err(error),
    }
}

/// Sends only [`HostedTokens`] over vsock (for activating a pre-booted warm
/// standby whose [`HostedSettings`] were already delivered at standby boot).
pub(super) async fn send_tokens_only(
    running: &RunningVm,
    tokens: HostedTokens,
) -> Result<(), PodRuntimeError> {
    running.send_hosted(&HostedMessage::Tokens(tokens)).await?;
    Ok(())
}

/// Sends [`HostedTokens`] (optionally carrying a `SignedInlineBinding` and/or
/// `target_state_disk_bytes`) over vsock and returns the guest's [`TokensAck`]
/// (#8109).
///
/// Rolling-upgrade compatibility:
/// - If `tokens.target_state_disk_bytes` is `Some(_)` and an older guest
///   initramfs rejects the unknown field (`deny_unknown_fields`), retries once
///   with `target_state_disk_bytes: None` while keeping `inline_binding`.
/// - If `tokens.inline_binding` is `Some(_)` and an even older guest initramfs
///   rejects `inline_binding`, retries with both stripped and returns
///   `TokensAck::default()` so the guest falls back to `BindWorkspace`.
async fn send_tokens_with_ack_inner<FAck, FutAck, FPlain, FutPlain>(
    mut tokens: HostedTokens,
    mut send_with_ack: FAck,
    mut send_plain: FPlain,
) -> Result<TokensAck, PodRuntimeError>
where
    FAck: FnMut(HostedMessage) -> FutAck,
    FutAck: std::future::Future<Output = Result<TokensAck, crate::runner::HostedSendError>>,
    FPlain: FnMut(HostedMessage) -> FutPlain,
    FutPlain: std::future::Future<Output = Result<(), crate::runner::HostedSendError>>,
{
    if tokens.target_state_disk_bytes.is_some() {
        match send_with_ack(HostedMessage::Tokens(tokens.clone())).await {
            Ok(ack) => return Ok(ack),
            Err(
                crate::runner::HostedSendError::Io(_)
                | crate::runner::HostedSendError::Protocol(_)
                | crate::runner::HostedSendError::NotApplied,
            ) => {
                tokens.target_state_disk_bytes = None;
            }
            Err(error) => return Err(error.into()),
        }
    }
    let has_inline = tokens.inline_binding.is_some();
    match send_with_ack(HostedMessage::Tokens(tokens.clone())).await {
        Ok(ack) => Ok(ack),
        Err(
            crate::runner::HostedSendError::Io(_)
            | crate::runner::HostedSendError::Protocol(_)
            | crate::runner::HostedSendError::NotApplied,
        ) if has_inline => {
            tokens.inline_binding = None;
            send_plain(HostedMessage::Tokens(tokens)).await?;
            Ok(TokensAck::default())
        }
        Err(error) => Err(error.into()),
    }
}

/// Sends [`HostedTokens`] (optionally carrying a `SignedInlineBinding`) over
/// vsock and returns the guest's [`TokensAck`] (#8109).
pub(super) async fn send_tokens_with_ack(
    running: &RunningVm,
    tokens: HostedTokens,
) -> Result<TokensAck, PodRuntimeError> {
    send_tokens_with_ack_inner(
        tokens,
        |msg| async move { running.send_hosted_with_ack(&msg).await },
        |msg| async move { running.send_hosted(&msg).await },
    )
    .await
}

/// Sends the settings and first tokens, so the guest can start its
/// workspace. The VM has only just started, so the first send retries until
/// the guest's control listener answers or [`HAND_OVER_TIMEOUT`] passes.
pub(super) async fn hand_over(
    running: &RunningVm,
    settings: HostedSettings,
    tokens: HostedTokens,
) -> Result<(), PodRuntimeError> {
    send_settings_only(running, settings).await?;
    send_tokens_only(running, tokens).await
}

/// Sends the settings and first tokens, returning [`TokensAck`] (#8109).
pub(super) async fn hand_over_with_ack(
    running: &RunningVm,
    settings: HostedSettings,
    tokens: HostedTokens,
) -> Result<TokensAck, PodRuntimeError> {
    hand_over_with_ack_handle(&running.hosted_control_handle(), settings, tokens).await
}

/// Sends the settings and first tokens over a cloned
/// [`crate::runner::HostedControlHandle`], allowing ColdBoot to overlap
/// hosted handover with `RunningVm::start_network_worker`.
pub(super) async fn hand_over_with_ack_handle(
    handle: &crate::runner::HostedControlHandle,
    settings: HostedSettings,
    tokens: HostedTokens,
) -> Result<TokensAck, PodRuntimeError> {
    send_settings_with_retry(
        settings,
        HAND_OVER_TIMEOUT,
        HAND_OVER_RETRY,
        |message| async move { handle.send_hosted(&message).await },
    )
    .await?;
    send_tokens_with_ack_inner(
        tokens,
        |msg| async move { handle.send_hosted_with_ack(&msg).await },
        |msg| async move { handle.send_hosted(&msg).await },
    )
    .await
}

/// Sends an authenticated [`HostedMessage::AttachVolumes`] request to a
/// prebooted guest so PID 1 discovers, formats if blank, and mounts the
/// hotplugged persistent volumes inside the running workspace container (#8109).
pub(super) async fn attach_volumes(
    running: &RunningVm,
    mounts: Vec<codewire_vmm_guest_probe::volumes::HostedVolumeMount>,
) -> Result<(), PodRuntimeError> {
    let msg = HostedMessage::AttachVolumes(codewire_vmm_guest_probe::volumes::HostedVolumeAttach {
        mounts,
    });
    running.send_hosted(&msg).await?;
    Ok(())
}

/// Sends an authenticated [`HostedMessage::DetachVolumes`] request to a
/// running guest so PID 1 flushes and cleanly unmounts persistent volumes
/// prior to VMM teardown or reattach (#8109).
pub(super) async fn detach_volumes(
    running: &RunningVm,
    serials: Vec<String>,
) -> Result<(), PodRuntimeError> {
    let msg = HostedMessage::DetachVolumes(codewire_vmm_guest_probe::volumes::HostedVolumeDetach {
        serials,
    });
    running.send_hosted(&msg).await?;
    Ok(())
}

/// Sends an authenticated [`HostedMessage::TrimFilesystems`] request to a
/// running guest so PID 1 runs a bounded `syncfs` + `FITRIM` pass before
/// sparse snapshot capture or direct suspend (#9045).
pub(super) async fn trim_filesystems(
    running: &RunningVm,
    budget: std::time::Duration,
) -> Result<(), PodRuntimeError> {
    let budget_ms = u64::try_from(budget.as_millis())
        .unwrap_or(codewire_vmm_guest_probe::hosted_control::MAX_TRIM_FILESYSTEMS_BUDGET_MS)
        .clamp(
            1,
            codewire_vmm_guest_probe::hosted_control::MAX_TRIM_FILESYSTEMS_BUDGET_MS,
        );
    let msg = HostedMessage::TrimFilesystems(
        codewire_vmm_guest_probe::hosted_control::HostedTrimFilesystems { budget_ms },
    );
    running.send_hosted(&msg).await?;
    Ok(())
}

/// Sends an authenticated [`HostedMessage::ResizeStateFilesystem`] request to
/// a running guest so PID 1 expands `/state` (`CWSTATE1`) online after
/// host-side Cloud Hypervisor `PUT /api/v1/vm.resize-disk` (#9109).
pub(super) async fn resize_state_filesystem(
    running: &RunningVm,
    target_bytes: u64,
) -> Result<(), PodRuntimeError> {
    let msg = HostedMessage::ResizeStateFilesystem(
        codewire_vmm_guest_probe::hosted_control::HostedResizeStateFilesystem { target_bytes },
    );
    running.send_hosted(&msg).await?;
    Ok(())
}

/// Guest-to-host control channels: vsock `7784` (suspend, hibernate,
/// `rebind-ok`, `bound`) and guest log forwarding. Opened immediately on both
/// cold and restored boots without opening Pod TCP ports `7777`/`2222`.
pub(super) fn open_control_channels<V: PausableVm>(
    vsock_socket: &Path,
    suspender: Arc<Suspender<V>>,
    hibernate: Arc<HibernateControl>,
    bound_notify: Option<Arc<tokio::sync::Notify>>,
    suspend_preface: codewire_vmm_guest_probe::vsock_auth::VsockRelayPreface,
) -> Result<Vec<tokio::task::JoinHandle<()>>, PodRuntimeError> {
    let guest_log = super::guest_log::forward(vsock_socket)?;
    open_control_channels_with_log(
        vsock_socket,
        suspender,
        hibernate,
        bound_notify,
        suspend_preface,
        guest_log,
    )
}

/// Opens the suspend control channel and pairs it with a guest-log forwarder
/// that was already bound before VM start (#6501).
pub(super) fn open_control_channels_with_log<V: PausableVm>(
    vsock_socket: &Path,
    suspender: Arc<Suspender<V>>,
    hibernate: Arc<HibernateControl>,
    bound_notify: Option<Arc<tokio::sync::Notify>>,
    suspend_preface: codewire_vmm_guest_probe::vsock_auth::VsockRelayPreface,
    guest_log: super::guest_log::GuestLogForwarder,
) -> Result<Vec<tokio::task::JoinHandle<()>>, PodRuntimeError> {
    let suspend = match super::suspend::listen(
        vsock_socket,
        suspender,
        hibernate,
        bound_notify,
        suspend_preface,
    ) {
        Ok(task) => task,
        Err(error) => {
            guest_log.abort();
            return Err(error.into());
        }
    };
    Ok(vec![suspend, guest_log.into_task()])
}

/// Stops a failed cold-boot VM, aborts any auxiliary tasks, and drains
/// already-forwarded guest boot-failure log lines to stdout before returning
/// the boot error (#6501).
pub(super) async fn finish_failed_boot(
    mut running: RunningVm,
    guest_log: super::guest_log::GuestLogForwarder,
    tasks: Vec<tokio::task::JoinHandle<()>>,
    error: PodRuntimeError,
) -> PodRuntimeError {
    for task in tasks {
        task.abort();
    }
    // The boot already failed; stopping the VM closes the guest vsock end so
    // the log drain finishes promptly, and the original boot error wins.
    let _ = running.stop().await;
    guest_log
        .drain(super::guest_log::FAILURE_DRAIN_TIMEOUT)
        .await;
    error
}

/// Formats a terminal guest boot failure stage for [`PodRuntimeError::GuestFailed`],
/// naming the closed network-agent failure stage when one was recorded (#6501).
pub(super) fn guest_failure_stage_text(stage: codewire_vmm_guest_probe::GuestBootStage) -> String {
    stage
        .network_failure_stage()
        .map(str::to_owned)
        .unwrap_or_else(|| format!("{stage:?}"))
}

/// Timings from [`boot_hosted_vm`] once the guest has reached terminal readiness.
pub(super) struct ColdBootPhaseTimings {
    pub(super) start_ms: u128,
    pub(super) handover_ms: u128,
    pub(super) network_ms: u128,
    pub(super) guest_ms: u128,
}

/// Result of starting a cold-boot hosted VM and waiting for terminal guest
/// readiness with the guest-log channel open from before VM start (#6501).
pub(super) struct ReadyColdBoot {
    pub(super) running: RunningVm,
    pub(super) control_tasks: Vec<tokio::task::JoinHandle<()>>,
    pub(super) published_tasks: Vec<tokio::task::JoinHandle<()>>,
    pub(super) timings: ColdBootPhaseTimings,
}

/// Inputs to [`boot_hosted_vm`] for a cold-boot standard Pod VM.
pub(super) struct ColdBootInputs {
    pub(super) prepared: crate::PreparedVm,
    pub(super) hosted_settings: HostedSettings,
    pub(super) tokens: HostedTokens,
    pub(super) hibernate_control: Arc<HibernateControl>,
    pub(super) bound_notify: Option<Arc<tokio::sync::Notify>>,
    pub(super) boot_timeout: Duration,
}

/// Opens the guest-log forwarder before VM start, boots `inputs.prepared`, runs
/// handover + network startup + terminal readiness, and drains guest-log lines
/// on any failure before returning the runtime error (#6501).
pub(super) async fn boot_hosted_vm<F>(
    runner: &crate::CloudHypervisorRunner,
    inputs: ColdBootInputs,
    make_suspender: F,
) -> Result<(ReadyColdBoot, Arc<Suspender<crate::runner::SuspendControl>>), PodRuntimeError>
where
    F: FnOnce(&RunningVm, HostedTokens) -> Arc<Suspender<crate::runner::SuspendControl>>,
{
    let ColdBootInputs {
        prepared,
        hosted_settings,
        tokens,
        hibernate_control,
        bound_notify,
        boot_timeout,
    } = inputs;
    let phase = std::time::Instant::now();
    let guest_log = super::guest_log::forward(&prepared.paths().vsock_socket)?;
    let mut running = match runner.start(prepared).await {
        Ok(running) => running,
        Err(error) => {
            guest_log.abort();
            return Err(error.into());
        }
    };
    let start_ms = phase.elapsed().as_millis();
    let phase = std::time::Instant::now();
    if let Err(error) = hand_over(&running, hosted_settings, tokens.clone()).await {
        return Err(finish_failed_boot(running, guest_log, Vec::new(), error).await);
    }
    let handover_ms = phase.elapsed().as_millis();
    let suspender = make_suspender(&running, tokens);
    let executable = match std::env::current_exe().and_then(std::fs::canonicalize) {
        Ok(path) => path,
        Err(error) => {
            return Err(finish_failed_boot(running, guest_log, Vec::new(), error.into()).await);
        }
    };
    let phase = std::time::Instant::now();
    if let Err(error) = running
        .start_network_worker(&executable, boot_timeout)
        .await
    {
        return Err(finish_failed_boot(running, guest_log, Vec::new(), error.into()).await);
    }
    let suspend_preface = match running
        .vsock_relay_preface(codewire_vmm_guest_probe::hosted_control::HOSTED_SUSPEND_VSOCK_PORT)
    {
        Ok(preface) => preface,
        Err(error) => {
            return Err(finish_failed_boot(running, guest_log, Vec::new(), error.into()).await);
        }
    };
    let suspend_task = match super::suspend::listen(
        &running.paths().vsock_socket,
        Arc::clone(&suspender),
        Arc::clone(&hibernate_control),
        bound_notify.clone(),
        suspend_preface,
    ) {
        Ok(task) => task,
        Err(error) => {
            return Err(finish_failed_boot(running, guest_log, Vec::new(), error.into()).await);
        }
    };
    let published_tasks = match open_published_ports(
        &running.paths().vsock_socket,
        Arc::clone(&suspender),
        bound_notify,
    )
    .await
    {
        Ok(tasks) => tasks,
        Err(error) => {
            return Err(finish_failed_boot(running, guest_log, vec![suspend_task], error).await);
        }
    };
    let network_ms = phase.elapsed().as_millis();
    let phase = std::time::Instant::now();
    let stage = match running
        .authenticated_guest_terminal_stage(boot_timeout)
        .await
    {
        Ok(stage) => stage,
        Err(error) => {
            let mut tasks = published_tasks;
            tasks.push(suspend_task);
            return Err(finish_failed_boot(running, guest_log, tasks, error.into()).await);
        }
    };
    let guest_ms = phase.elapsed().as_millis();
    if stage.is_failure() {
        let mut tasks = published_tasks;
        tasks.push(suspend_task);
        let error = PodRuntimeError::GuestFailed(guest_failure_stage_text(stage));
        return Err(finish_failed_boot(running, guest_log, tasks, error).await);
    }
    let control_tasks = vec![suspend_task, guest_log.into_task()];
    Ok((
        ReadyColdBoot {
            running,
            control_tasks,
            published_tasks,
            timings: ColdBootPhaseTimings {
                start_ms,
                handover_ms,
                network_ms,
                guest_ms,
            },
        },
        suspender,
    ))
}

/// Returns `bound_notify` only for the SSH ingress port (`2222`).
///
/// Orchestration knocks port `7777` right after `write_binding` to wake a
/// paused warm-pool VM before the guest daemon has called `BindWorkspace`.
/// Triggering `bound_notify` on port `7777` lets `pod-runtime`'s host tailnet
/// seize orchestration's single per-Pod binding slot while the guest is still
/// waking, forcing the guest's `BindWorkspace` into `429 ResourceExhausted`
/// backoff. Current guests send `bound\n` on vsock `7784` once bound; older
/// guests still wake host tailnet on port `2222`, which orchestration dials
/// only after the guest's host key is recorded.
pub(super) fn bound_notify_for_published_port(
    published: u16,
    bound_notify: Option<&Arc<tokio::sync::Notify>>,
) -> Option<Arc<tokio::sync::Notify>> {
    (published == codewire_daemon_proto::WORKSPACE_SSH_PORT)
        .then(|| bound_notify.cloned())
        .flatten()
}

/// The Pod's two published TCP ports (`7777` and `2222`), each waking a
/// suspended VM first. On a restored boot these are opened ONLY after the
/// restored daemon signals `rebind-ok\n` (`docs/dev/SANDBOX-SLEEP.md`, #6647).
pub(super) async fn open_published_ports<V: PausableVm>(
    vsock_socket: &Path,
    suspender: Arc<Suspender<V>>,
    bound_notify: Option<Arc<tokio::sync::Notify>>,
) -> Result<Vec<tokio::task::JoinHandle<()>>, PodRuntimeError> {
    let mut tasks = Vec::new();
    for (published, ingress) in PUBLISHED_PORTS {
        let listener = TcpListener::bind((Ipv4Addr::UNSPECIFIED, published)).await?;
        tasks.push(tokio::spawn(serve_published(
            listener,
            vsock_socket.to_owned(),
            ingress,
            Arc::clone(&suspender),
            bound_notify_for_published_port(published, bound_notify.as_ref()),
        )));
    }
    Ok(tasks)
}

/// Publishes only the daemon control-plane port (`7777`) directly to hybrid
/// vsock for a confidential AMD SEV-SNP VM without suspend, wake, or snapshot
/// hooks. Pod-IP `:2222` is intentionally omitted so operators cannot reach
/// `none`-auth SSH; user SSH traverses the in-guest WireGuard tailnet.
pub(super) async fn open_direct_published_ports(
    vsock_socket: &Path,
) -> Result<Vec<tokio::task::JoinHandle<()>>, PodRuntimeError> {
    let mut tasks = Vec::new();
    for (published, ingress) in CONFIDENTIAL_PUBLISHED_PORTS {
        let listener = TcpListener::bind((Ipv4Addr::UNSPECIFIED, published)).await?;
        let socket = vsock_socket.to_owned();
        tasks.push(tokio::spawn(async move {
            let joins = Arc::new(tokio::sync::Semaphore::new(HOSTED_INGRESS_MAX_JOINS));
            loop {
                let Ok((inbound, _)) = listener.accept().await else {
                    continue;
                };
                let _ = inbound.set_nodelay(true);
                let Ok(permit) = Arc::clone(&joins).try_acquire_owned() else {
                    continue;
                };
                let socket = socket.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let Ok(Ok(guest)) = tokio::time::timeout(
                        HOSTED_INGRESS_CONNECT,
                        crate::hybrid_vsock::connect_hybrid_vsock(&socket, ingress),
                    )
                    .await
                    else {
                        return;
                    };
                    let _ = join_until_idle_waking(inbound, guest, HOSTED_INGRESS_IDLE, || async {
                        Ok(())
                    })
                    .await;
                });
            }
        }));
    }
    Ok(tasks)
}

/// Joins each connection on one of the Pod's published ports, byte for byte,
/// to the guest's ingress port for it over the VM's hybrid vsock socket: at
/// most [`HOSTED_INGRESS_MAX_JOINS`] at once, refused over that, each closed
/// after [`HOSTED_INGRESS_IDLE`] without a byte. A connection to a suspended
/// VM wakes it first and reaches the guest only once it runs again.
pub(super) async fn serve_published<V: PausableVm>(
    listener: TcpListener,
    socket: PathBuf,
    ingress: u32,
    suspender: Arc<Suspender<V>>,
    bound_notify: Option<Arc<tokio::sync::Notify>>,
) {
    let joins = Arc::new(tokio::sync::Semaphore::new(HOSTED_INGRESS_MAX_JOINS));
    loop {
        let Ok((inbound, _)) = listener.accept().await else {
            continue;
        };
        // Disable Nagle so small SSH (:2222) and daemon gRPC (:7777) frames
        // cross the Pod-to-vsock proxy without 40 ms delayed-ACK stalls; failure
        // only falls back to default TCP pacing.
        let _ = inbound.set_nodelay(true);
        if let Some(notify) = &bound_notify {
            notify.notify_one();
        }
        // Over the cap the connection is refused, never queued.
        let Ok(permit) = Arc::clone(&joins).try_acquire_owned() else {
            continue;
        };
        let socket = socket.clone();
        let suspender = Arc::clone(&suspender);
        tokio::spawn(async move {
            let _permit = permit;
            let opened_epoch = match suspender.wake_inbound().await {
                Ok(WakeOutcome::AlreadyRunning { snapshot_epoch })
                | Ok(WakeOutcome::Woke { snapshot_epoch }) => snapshot_epoch,
                Ok(WakeOutcome::DeferredForSnapshotFreeze) => return,
                Err(error) => {
                    eprintln!("standard runtime: a connection could not wake the VM: {error}");
                    return;
                }
            };
            let Ok(Ok(guest)) = tokio::time::timeout(
                HOSTED_INGRESS_CONNECT,
                crate::hybrid_vsock::connect_hybrid_vsock(&socket, ingress),
            )
            .await
            else {
                return;
            };
            // Either side closing, or an idle join, ends it. Wake the VM before
            // forwarding inbound bytes in case it suspended while this stream
            // was open (e.g. PreviewUpstream's pooled ForwardTcp connection),
            // without letting pre-snapshot traffic resume a live snapshot freeze.
            let _ = join_until_idle_waking(inbound, guest, HOSTED_INGRESS_IDLE, || {
                let suspender = Arc::clone(&suspender);
                async move {
                    match suspender.wake_existing_stream(opened_epoch).await {
                        Ok(WakeOutcome::AlreadyRunning { .. } | WakeOutcome::Woke { .. }) => Ok(()),
                        Ok(WakeOutcome::DeferredForSnapshotFreeze) => Err(io::Error::new(
                            io::ErrorKind::WouldBlock,
                            "live snapshot freeze active",
                        )),
                        Err(error) => {
                            eprintln!(
                                "standard runtime: inbound data could not wake the VM: {error}"
                            );
                            Err(io::Error::other(error.to_string()))
                        }
                    }
                }
            })
            .await;
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_fixed_names_and_roots_cross_and_tokens_are_read_whole() {
        let directory = tempfile::tempdir().unwrap();
        let roots = directory.path().join("roots");
        fs::create_dir(&roots).unwrap();
        fs::write(roots.join("ca.crt"), b"-----BEGIN CERTIFICATE-----\n").unwrap();
        fs::create_dir(roots.join("..data")).unwrap();
        let token = directory.path().join("token");
        fs::write(&token, b"eyJh.eyJz.c2ln\n").unwrap();
        let paths = HostedPaths {
            binding_tls_roots: roots,
            coordinator_extra_roots: directory.path().join("absent"),
            binding_token: token,
            sandbox_api_proxy_token: directory.path().join("absent-api-proxy-token"),
            credential_token: directory.path().join("absent-token"),
            egress_token: directory.path().join("absent-egress-token"),
        };
        let settings = read_settings(
            |name| match name {
                "CODEWIRE_POD_UID" => Some("uid".to_owned()),
                _ => None,
            },
            &paths,
            false,
        )
        .unwrap();
        assert_eq!(settings.environment.len(), 2);
        assert_eq!(settings.environment[SHIM_ADDRESS_NAME], "127.0.0.1:17777");
        assert!(
            !settings
                .environment
                .contains_key(codewire_daemon_proto::TAILNET_HOST_TERMINATED_ENV)
        );
        let host_terminated = read_settings(
            |name| match name {
                "CODEWIRE_POD_UID" => Some("uid".to_owned()),
                _ => None,
            },
            &paths,
            true,
        )
        .unwrap();
        assert_eq!(
            host_terminated
                .environment
                .get(codewire_daemon_proto::TAILNET_HOST_TERMINATED_ENV)
                .map(String::as_str),
            Some("true")
        );
        assert_eq!(settings.binding_tls_roots.len(), 1);
        assert!(settings.coordinator_extra_roots.is_empty());
        let tokens = read_tokens(&paths, EgressMode::GuestCarried).unwrap();
        assert_eq!(tokens.binding, "eyJh.eyJz.c2ln");
        assert_eq!(tokens.credential, None);
    }

    /// The egress token crosses in broker mode alone, whole and as the
    /// kubelet last wrote it, and a broker-mode Pod without it does not boot.
    #[test]
    fn only_a_broker_mode_guest_gets_the_egress_token_and_needs_it() {
        let directory = tempfile::tempdir().unwrap();
        let binding = directory.path().join("binding");
        fs::write(&binding, b"eyJh.eyJi.c2ln\n").unwrap();
        let egress = directory.path().join("egress");
        let paths = HostedPaths {
            binding_tls_roots: directory.path().join("absent"),
            coordinator_extra_roots: directory.path().join("absent"),
            binding_token: binding,
            sandbox_api_proxy_token: directory.path().join("absent-api-proxy-token"),
            credential_token: directory.path().join("absent-token"),
            egress_token: egress.clone(),
        };
        assert!(matches!(
            read_tokens(&paths, EgressMode::Broker),
            Err(PodRuntimeError::Setting("the egress token"))
        ));
        fs::write(&egress, b"eyJh.eyJl.c2ln\n").unwrap();
        assert_eq!(
            read_tokens(&paths, EgressMode::Broker)
                .unwrap()
                .egress
                .as_deref(),
            Some("eyJh.eyJl.c2ln")
        );
        assert_eq!(
            read_tokens(&paths, EgressMode::GuestCarried)
                .unwrap()
                .egress,
            None
        );
        // Confidential SEV-SNP Pods mount neither binding_token nor
        // credential_token on the host container; read_confidential_tokens
        // succeeds with those files absent and sends only the egress token.
        let conf_paths = HostedPaths {
            binding_tls_roots: directory.path().join("absent"),
            coordinator_extra_roots: directory.path().join("absent"),
            binding_token: directory.path().join("absent-binding"),
            sandbox_api_proxy_token: directory.path().join("absent-api-proxy-token"),
            credential_token: directory.path().join("absent-credential"),
            egress_token: egress.clone(),
        };
        let conf_tokens = read_confidential_tokens(&conf_paths, EgressMode::Broker).unwrap();
        assert!(conf_tokens.binding.is_empty());
        assert!(conf_tokens.credential.is_none());
        assert_eq!(conf_tokens.egress.as_deref(), Some("eyJh.eyJl.c2ln"));
        // A rotation is seen as a change, so the refresh resends all three.
        let first = read_tokens(&paths, EgressMode::Broker).unwrap();
        fs::write(&egress, b"eyJh.eyJm.c2ln\n").unwrap();
        assert_ne!(read_tokens(&paths, EgressMode::Broker).unwrap(), first);
    }

    #[test]
    fn the_pod_publishes_exactly_its_two_ports_each_to_its_own_ingress() {
        assert_eq!(
            PUBLISHED_PORTS.map(|(published, _)| published),
            [7_777, codewire_daemon_proto::WORKSPACE_SSH_PORT]
        );
        assert_ne!(PUBLISHED_PORTS[0].1, PUBLISHED_PORTS[1].1);
    }

    #[test]
    fn confidential_pods_publish_only_daemon_port_and_omit_ssh() {
        assert_eq!(
            CONFIDENTIAL_PUBLISHED_PORTS,
            [(7_777, HOSTED_DAEMON_INGRESS_VSOCK_PORT)]
        );
        assert!(
            !CONFIDENTIAL_PUBLISHED_PORTS
                .iter()
                .any(|(published, ingress)| {
                    *published == codewire_daemon_proto::WORKSPACE_SSH_PORT
                        || *ingress == HOSTED_SSH_INGRESS_VSOCK_PORT
                })
        );
    }

    #[test]
    fn published_port_bound_notify_skips_daemon_wake_port_and_keeps_ssh_port() {
        let notify = Arc::new(tokio::sync::Notify::new());
        assert!(
            bound_notify_for_published_port(7_777, Some(&notify)).is_none(),
            "port 7777 receives claim wake knocks before the guest binds and must not wake pod_tailnet"
        );
        let ssh_notify = bound_notify_for_published_port(
            codewire_daemon_proto::WORKSPACE_SSH_PORT,
            Some(&notify),
        )
        .expect("port 2222 must still notify host tailnet as fallback for older guests");
        assert!(Arc::ptr_eq(&ssh_notify, &notify));
        assert!(
            bound_notify_for_published_port(codewire_daemon_proto::WORKSPACE_SSH_PORT, None)
                .is_none()
        );
    }

    #[test]
    fn a_peer_on_the_pods_own_address_is_refused() {
        assert!(parse_platform_peers("127.0.0.1:443").is_err());
        let own = interface_addresses().unwrap();
        if let Some(address) = own.iter().find(|address| !address.is_loopback()) {
            assert!(parse_platform_peers(&format!("{address}:443")).is_err());
        }
        assert!(parse_platform_peers("binding:443").is_err());
        assert_eq!(
            parse_platform_peers("192.0.2.10:443,192.0.2.11:8443")
                .unwrap()
                .len(),
            2
        );
        assert!(parse_platform_peers("").unwrap().is_empty());
    }

    #[tokio::test]
    async fn send_settings_retries_without_inline_pubkey_on_legacy_guest_early_eof() {
        let mut env = BTreeMap::new();
        env.insert("CODEWIRE_POD_UID".to_owned(), "pod-1".to_owned());
        env.insert(
            codewire_daemon_proto::INLINE_BINDING_PUBKEY_ENV.to_owned(),
            "b".repeat(64),
        );
        let settings = HostedSettings {
            environment: env,
            binding_tls_roots: BTreeMap::new(),
            coordinator_extra_roots: BTreeMap::new(),
            preboot_without_tokens: false,
            volume_mounts: Vec::new(),
        };
        let mut attempts = Vec::new();
        send_settings_with_retry(
            settings,
            Duration::from_secs(1),
            Duration::from_millis(1),
            |message| {
                let has_pubkey = match message {
                    HostedMessage::Settings(s) => s
                        .environment
                        .contains_key(codewire_daemon_proto::INLINE_BINDING_PUBKEY_ENV),
                    other => panic!("unexpected message: {other:?}"),
                };
                attempts.push(has_pubkey);
                let attempt_number = attempts.len();
                async move {
                    if attempt_number == 1 {
                        // First attempt simulates vsock listener not bound yet.
                        Err(crate::runner::HostedSendError::Connect(
                            crate::hybrid_vsock::HybridVsockError::InvalidAcknowledgement,
                        ))
                    } else if has_pubkey {
                        // Older initramfs rejects CODEWIRE_INLINE_BINDING_PUBKEY and closes stream.
                        Err(crate::runner::HostedSendError::Io(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "early eof",
                        )))
                    } else {
                        Ok(())
                    }
                }
            },
        )
        .await
        .expect("send_settings must retry connect and strip inline pubkey on early eof");
        assert_eq!(attempts, vec![true, true, false]);
    }

    #[tokio::test]
    async fn preboot_settings_falls_back_to_pre_handover_only_when_vm_stays_running() {
        let mut env = BTreeMap::new();
        env.insert("CODEWIRE_POD_UID".to_owned(), "standby-1".to_owned());
        env.insert(
            codewire_daemon_proto::PREBOOT_STANDBY_ENV.to_owned(),
            "true".to_owned(),
        );
        env.insert(
            codewire_daemon_proto::INLINE_BINDING_PUBKEY_ENV.to_owned(),
            "c".repeat(64),
        );
        let settings = HostedSettings {
            environment: env,
            binding_tls_roots: BTreeMap::new(),
            coordinator_extra_roots: BTreeMap::new(),
            preboot_without_tokens: true,
            volume_mounts: Vec::new(),
        };

        // Pre-#8441 guest rejects both pubkey and preboot_without_tokens with early eof.
        let mut seen = Vec::new();
        let res = send_settings_with_retry(
            settings.clone(),
            Duration::from_secs(1),
            Duration::from_millis(1),
            |message| {
                let HostedMessage::Settings(s) = message else {
                    panic!("expected Settings");
                };
                seen.push((
                    s.preboot_without_tokens,
                    s.environment
                        .contains_key(codewire_daemon_proto::INLINE_BINDING_PUBKEY_ENV),
                ));
                async {
                    Err(crate::runner::HostedSendError::Io(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "early eof",
                    )))
                }
            },
        )
        .await;
        assert_eq!(seen, vec![(true, true), (true, false)]);
        assert_eq!(
            classify_preboot_settings_result(res, || Ok(crate::runner::ExitClass::StillRunning))
                .expect("still-running legacy guest must fall back to pre-handover standby"),
            PrebootSettingsOutcome::UnsupportedByGuest
        );

        // If the VM crashed/exited during the exchange, never classify as fallback.
        let crashed_res = Err(PodRuntimeError::Hosted(crate::runner::HostedSendError::Io(
            io::Error::new(io::ErrorKind::UnexpectedEof, "early eof"),
        )));
        assert!(
            classify_preboot_settings_result(crashed_res, || Ok(
                crate::runner::ExitClass::GuestShutdown
            ))
            .is_err()
        );

        // Timeout is not treated as an unsupported-guest fallback.
        let timeout_res = Err(PodRuntimeError::Hosted(
            crate::runner::HostedSendError::Timeout,
        ));
        assert!(
            classify_preboot_settings_result(timeout_res, || {
                Ok(crate::runner::ExitClass::StillRunning)
            })
            .is_err()
        );
    }

    #[tokio::test]
    async fn send_settings_with_retry_uses_fast_initial_backoff_before_cap() {
        let mut settings = HostedSettings {
            environment: BTreeMap::new(),
            binding_tls_roots: BTreeMap::new(),
            coordinator_extra_roots: BTreeMap::new(),
            preboot_without_tokens: false,
            volume_mounts: Vec::new(),
        };
        settings
            .environment
            .insert("CODEWIRE_POD_UID".to_owned(), "pod-1".to_owned());

        let mut attempts = 0usize;
        let started = std::time::Instant::now();
        send_settings_with_retry(
            settings,
            Duration::from_secs(2),
            Duration::from_millis(50),
            |_message| {
                attempts += 1;
                let attempt = attempts;
                async move {
                    if attempt < 4 {
                        Err(crate::runner::HostedSendError::Connect(
                            crate::hybrid_vsock::HybridVsockError::InvalidAcknowledgement,
                        ))
                    } else {
                        Ok(())
                    }
                }
            },
        )
        .await
        .expect("succeeds on fourth attempt");
        let elapsed = started.elapsed();
        assert_eq!(attempts, 4);
        // 3 retries with 2ms -> 4ms -> 8ms backoff (~14ms total), well under
        // 3 * 50ms = 150ms fixed retry delay.
        assert!(
            elapsed < Duration::from_millis(100),
            "expected fast initial backoff (<100ms), got {elapsed:?}"
        );
    }

    #[tokio::test]
    async fn send_tokens_with_ack_strips_target_state_disk_bytes_before_inline_binding() {
        let tokens = HostedTokens {
            binding: "bind-tok".to_owned(),
            credential: Some("bind-tok".to_owned()),
            egress: Some("egress-tok".to_owned()),
            inline_binding: None,
            target_state_disk_bytes: Some(132 * 1024 * 1024 * 1024),
        };
        let mut seen_targets = Vec::new();
        let ack = send_tokens_with_ack_inner(
            tokens,
            |msg| {
                let target = match msg {
                    HostedMessage::Tokens(t) => t.target_state_disk_bytes,
                    _ => None,
                };
                seen_targets.push(target);
                async move {
                    if target.is_some() {
                        Err(crate::runner::HostedSendError::Io(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "older initramfs rejected target_state_disk_bytes",
                        )))
                    } else {
                        Ok(TokensAck {
                            inline_bound: true,
                            ..TokensAck::default()
                        })
                    }
                }
            },
            |_msg| async {
                unreachable!(
                    "plain fallback should not run when stripping target_state_disk_bytes succeeds"
                )
            },
        )
        .await
        .expect("fallback stripping target_state_disk_bytes should succeed");

        assert_eq!(seen_targets, vec![Some(132 * 1024 * 1024 * 1024), None]);
        assert!(ack.inline_bound);
        assert!(!ack.state_filesystem_resized);
    }
}
