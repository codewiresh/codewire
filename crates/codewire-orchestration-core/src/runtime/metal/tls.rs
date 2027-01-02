//! TLS/mTLS client configuration and bounded readiness polling for
//! [`super::MetalDriver`] (#8109).

use std::future::Future;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use anyhow::{Context as _, anyhow, bail};
use codewire_metal_types::types::{VmPhase, VmRecord};
use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;

/// Optional PEM CA certificate path used to verify `https://` `cw-metal-worker`
/// endpoints.
pub const CW_METAL_TLS_CA_CERT_PATH_ENV: &str = "CW_METAL_TLS_CA_CERT_PATH";
/// Optional PEM client certificate path for mTLS authentication to
/// `cw-metal-worker`. Must be paired with `CW_METAL_TLS_CLIENT_KEY_PATH`.
pub const CW_METAL_TLS_CLIENT_CERT_PATH_ENV: &str = "CW_METAL_TLS_CLIENT_CERT_PATH";
/// Optional PEM client private key path for mTLS authentication to
/// `cw-metal-worker`. Must be paired with `CW_METAL_TLS_CLIENT_CERT_PATH`.
pub const CW_METAL_TLS_CLIENT_KEY_PATH_ENV: &str = "CW_METAL_TLS_CLIENT_KEY_PATH";
/// Optional non-wildcard role DNS SAN verified when connecting to dynamically
/// discovered `cw-metal-worker` Pod IP endpoints (e.g.
/// `cw-metal-worker.prod.svc.cluster.local`, #9048).
pub const CW_METAL_TLS_SERVER_NAME_ENV: &str = "CW_METAL_TLS_SERVER_NAME";

const READY_POLL_INITIAL: Duration = Duration::from_millis(10);
const READY_POLL_MAX: Duration = Duration::from_millis(100);
const HTTP2_KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(20);
const HTTP2_KEEP_ALIVE_TIMEOUT: Duration = Duration::from_secs(10);
// Bulk H2 lanes match the 16 MiB / 32 MiB HTTP/2 receive windows configured on
// `cw-metal-worker`, `codewire-daemon`, and `codewire-server-core` so bulk
// transfers (`cw cp`) over multiplexed H2 vsock tunnels never stall on hyper's
// default 64 KiB stream window (#8109).
const HTTP2_INITIAL_STREAM_WINDOW_BYTES: u32 = 16 * 1024 * 1024;
const HTTP2_INITIAL_CONNECTION_WINDOW_BYTES: u32 = 32 * 1024 * 1024;
// Dedicated low-latency interactive H2 lane (capacity watch + exec/terminal)
// uses smaller bounded windows so interactive traffic stays isolated from bulk
// transfers with minimal per-connection memory.
const INTERACTIVE_HTTP2_INITIAL_STREAM_WINDOW_BYTES: u32 = 2 * 1024 * 1024;
const INTERACTIVE_HTTP2_INITIAL_CONNECTION_WINDOW_BYTES: u32 = 4 * 1024 * 1024;
const HTTP2_MAX_FRAME_SIZE_BYTES: u32 = 256 * 1024;

/// Optional TLS/mTLS material for `MetalDriver` -> `cw-metal-worker` calls.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MetalTlsConfig {
    pub ca_cert_path: Option<PathBuf>,
    pub client_cert_path: Option<PathBuf>,
    pub client_key_path: Option<PathBuf>,
    /// Optional non-wildcard role DNS SAN verified for IP-literal worker
    /// endpoints (such as `EndpointSlice` Pod IPs backed by a single-DaemonSet
    /// shared certificate, #9048).
    pub server_dns_name: Option<String>,
}

impl MetalTlsConfig {
    /// Parse optional TLS/mTLS paths from environment variables.
    ///
    /// Fails closed when only one half of the client certificate/key pair is
    /// provided or when `CW_METAL_TLS_SERVER_NAME` is malformed / wildcard.
    pub fn from_env_lookup<F>(get: &F) -> anyhow::Result<Option<Self>>
    where
        F: Fn(&str) -> Option<String>,
    {
        let ca_cert_path = non_empty_path(get(CW_METAL_TLS_CA_CERT_PATH_ENV));
        let client_cert_path = non_empty_path(get(CW_METAL_TLS_CLIENT_CERT_PATH_ENV));
        let client_key_path = non_empty_path(get(CW_METAL_TLS_CLIENT_KEY_PATH_ENV));
        let server_dns_name = get(CW_METAL_TLS_SERVER_NAME_ENV)
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty());

        if let Some(ref dns_name) = server_dns_name {
            codewire_tls::validate_role_server_dns_name(dns_name).map_err(|_| {
                anyhow!(
                    "{CW_METAL_TLS_SERVER_NAME_ENV}: invalid non-wildcard DNS server name {dns_name:?}"
                )
            })?;
            anyhow::ensure!(
                ca_cert_path.is_some(),
                "{CW_METAL_TLS_CA_CERT_PATH_ENV} must be set when {CW_METAL_TLS_SERVER_NAME_ENV} is configured"
            );
        }

        match (&client_cert_path, &client_key_path) {
            (Some(_), None) => bail!(
                "{CW_METAL_TLS_CLIENT_KEY_PATH_ENV} must be set when {CW_METAL_TLS_CLIENT_CERT_PATH_ENV} is configured"
            ),
            (None, Some(_)) => bail!(
                "{CW_METAL_TLS_CLIENT_CERT_PATH_ENV} must be set when {CW_METAL_TLS_CLIENT_KEY_PATH_ENV} is configured"
            ),
            _ => {}
        }

        if ca_cert_path.is_none()
            && client_cert_path.is_none()
            && client_key_path.is_none()
            && server_dns_name.is_none()
        {
            return Ok(None);
        }

        Ok(Some(Self {
            ca_cert_path,
            client_cert_path,
            client_key_path,
            server_dns_name,
        }))
    }
}

fn non_empty_path(raw: Option<String>) -> Option<PathBuf> {
    raw.map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

/// In-memory snapshot of mounted TLS/mTLS PEM files loaded once for atomic
/// client pool construction and change detection.
pub(super) struct LoadedMetalTlsMaterial {
    ca_pem: Option<Vec<u8>>,
    client_cert_pem: Option<Vec<u8>>,
    client_key_pem: Option<Zeroizing<Vec<u8>>>,
    server_dns_name: Option<String>,
    digest: [u8; 32],
}

impl LoadedMetalTlsMaterial {
    /// Read configured CA and client identity PEM files from disk and compute
    /// a content digest for rotation detection.
    pub(super) fn load(tls: &MetalTlsConfig) -> anyhow::Result<Self> {
        let ca_pem = match &tls.ca_cert_path {
            Some(ca_path) => Some(
                std::fs::read(ca_path)
                    .with_context(|| format!("read {CW_METAL_TLS_CA_CERT_PATH_ENV} {ca_path:?}"))?,
            ),
            None => None,
        };
        let (client_cert_pem, client_key_pem) = match (&tls.client_cert_path, &tls.client_key_path)
        {
            (Some(cert_path), Some(key_path)) => {
                let cert_pem = std::fs::read(cert_path).with_context(|| {
                    format!("read {CW_METAL_TLS_CLIENT_CERT_PATH_ENV} {cert_path:?}")
                })?;
                let key_pem = Zeroizing::new(std::fs::read(key_path).with_context(|| {
                    format!("read {CW_METAL_TLS_CLIENT_KEY_PATH_ENV} {key_path:?}")
                })?);
                (Some(cert_pem), Some(key_pem))
            }
            (Some(_), None) | (None, Some(_)) => bail!(
                "both {CW_METAL_TLS_CLIENT_CERT_PATH_ENV} and {CW_METAL_TLS_CLIENT_KEY_PATH_ENV} must be set for mTLS"
            ),
            (None, None) => (None, None),
        };
        let server_dns_name = tls
            .server_dns_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        if let Some(ref dns_name) = server_dns_name {
            codewire_tls::validate_role_server_dns_name(dns_name).map_err(|_| {
                anyhow!(
                    "{CW_METAL_TLS_SERVER_NAME_ENV}: invalid non-wildcard DNS server name {dns_name:?}"
                )
            })?;
            anyhow::ensure!(
                ca_pem.is_some(),
                "{CW_METAL_TLS_CA_CERT_PATH_ENV} must be set when {CW_METAL_TLS_SERVER_NAME_ENV} is configured"
            );
        }

        let mut hasher = Sha256::new();
        hash_opt_bytes(&mut hasher, ca_pem.as_deref());
        hash_opt_bytes(&mut hasher, client_cert_pem.as_deref());
        hash_opt_bytes(&mut hasher, client_key_pem.as_ref().map(|k| k.as_slice()));
        hash_opt_bytes(&mut hasher, server_dns_name.as_deref().map(str::as_bytes));
        let digest: [u8; 32] = hasher.finalize().into();

        Ok(Self {
            ca_pem,
            client_cert_pem,
            client_key_pem,
            server_dns_name,
            digest,
        })
    }

    pub(super) fn digest(&self) -> [u8; 32] {
        self.digest
    }
}

fn hash_opt_bytes(hasher: &mut Sha256, bytes: Option<&[u8]>) {
    match bytes {
        Some(data) => {
            hasher.update([1_u8]);
            hasher.update((data.len() as u64).to_le_bytes());
            hasher.update(data);
        }
        None => hasher.update([0_u8]),
    }
}

/// Build the `reqwest::Client` used by `MetalDriver`, applying any configured
/// CA root certificate and mTLS client identity. Fails closed on missing files
/// or invalid PEM material.
#[cfg(test)]
pub(super) fn build_metal_http_client(
    timeout: Duration,
    tls: Option<&MetalTlsConfig>,
) -> anyhow::Result<reqwest::Client> {
    let material = tls.map(LoadedMetalTlsMaterial::load).transpose()?;
    build_metal_http_client_from_material(timeout, material.as_ref())
}

/// Build the control-plane `reqwest::Client` from preloaded TLS material.
pub(super) fn build_metal_http_client_from_material(
    timeout: Duration,
    tls: Option<&LoadedMetalTlsMaterial>,
) -> anyhow::Result<reqwest::Client> {
    build_metal_http_client_inner(
        Some(timeout),
        timeout,
        HttpProtocolMode::Auto,
        Http2WindowProfile::Interactive,
        tls,
    )
}

/// Build an HTTP/2-pooled `reqwest::Client` for the dedicated low-latency
/// interactive lane (capacity watch + interactive exec/terminal tunnels).
pub(super) fn build_metal_interactive_h2_http_client_from_material(
    connect_timeout: Duration,
    http2_prior_knowledge: bool,
    tls: Option<&LoadedMetalTlsMaterial>,
) -> anyhow::Result<reqwest::Client> {
    let mode = if http2_prior_knowledge {
        HttpProtocolMode::Http2PriorKnowledge
    } else {
        HttpProtocolMode::Auto
    };
    build_metal_http_client_inner(
        None,
        connect_timeout,
        mode,
        Http2WindowProfile::Interactive,
        tls,
    )
}

/// Build an HTTP/2-pooled `reqwest::Client` for one bulk data lane (`cw cp`,
/// daemon file/port-forward streams, and SSH tunnels) with large H2 windows
/// and no whole-request body timeout.
pub(super) fn build_metal_bulk_h2_http_client_from_material(
    connect_timeout: Duration,
    http2_prior_knowledge: bool,
    tls: Option<&LoadedMetalTlsMaterial>,
) -> anyhow::Result<reqwest::Client> {
    let mode = if http2_prior_knowledge {
        HttpProtocolMode::Http2PriorKnowledge
    } else {
        HttpProtocolMode::Auto
    };
    build_metal_http_client_inner(None, connect_timeout, mode, Http2WindowProfile::Bulk, tls)
}

/// Build an HTTP/1.1-only `reqwest::Client` for legacy `Upgrade` stream
/// tunnels (`GET /v1/vms/{vm_id}/connect/{target}`) used only as a rolling-
/// upgrade fallback when talking to an older worker without H2 tunnels.
pub(super) fn build_metal_tunnel_http_client_from_material(
    connect_timeout: Duration,
    tls: Option<&LoadedMetalTlsMaterial>,
) -> anyhow::Result<reqwest::Client> {
    build_metal_http_client_inner(
        None,
        connect_timeout,
        HttpProtocolMode::Http1Only,
        Http2WindowProfile::Bulk,
        tls,
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HttpProtocolMode {
    Auto,
    Http1Only,
    Http2PriorKnowledge,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Http2WindowProfile {
    Interactive,
    Bulk,
}

fn build_metal_http_client_inner(
    request_timeout: Option<Duration>,
    connect_timeout: Duration,
    protocol_mode: HttpProtocolMode,
    window_profile: Http2WindowProfile,
    tls: Option<&LoadedMetalTlsMaterial>,
) -> anyhow::Result<reqwest::Client> {
    let (stream_window, conn_window) = match window_profile {
        Http2WindowProfile::Interactive => (
            INTERACTIVE_HTTP2_INITIAL_STREAM_WINDOW_BYTES,
            INTERACTIVE_HTTP2_INITIAL_CONNECTION_WINDOW_BYTES,
        ),
        Http2WindowProfile::Bulk => (
            HTTP2_INITIAL_STREAM_WINDOW_BYTES,
            HTTP2_INITIAL_CONNECTION_WINDOW_BYTES,
        ),
    };
    let mut builder = reqwest::Client::builder()
        .connect_timeout(connect_timeout)
        .tcp_nodelay(true);
    if let Some(timeout) = request_timeout {
        builder = builder.timeout(timeout);
    }
    match protocol_mode {
        HttpProtocolMode::Auto => {
            builder = builder
                .http2_adaptive_window(false)
                .http2_initial_stream_window_size(Some(stream_window))
                .http2_initial_connection_window_size(Some(conn_window))
                .http2_max_frame_size(Some(HTTP2_MAX_FRAME_SIZE_BYTES))
                .http2_keep_alive_interval(Some(HTTP2_KEEP_ALIVE_INTERVAL))
                .http2_keep_alive_timeout(HTTP2_KEEP_ALIVE_TIMEOUT)
                .http2_keep_alive_while_idle(true);
        }
        HttpProtocolMode::Http1Only => {
            builder = builder.http1_only();
        }
        HttpProtocolMode::Http2PriorKnowledge => {
            builder = builder
                .http2_prior_knowledge()
                .http2_adaptive_window(false)
                .http2_initial_stream_window_size(Some(stream_window))
                .http2_initial_connection_window_size(Some(conn_window))
                .http2_max_frame_size(Some(HTTP2_MAX_FRAME_SIZE_BYTES))
                .http2_keep_alive_interval(Some(HTTP2_KEEP_ALIVE_INTERVAL))
                .http2_keep_alive_timeout(HTTP2_KEEP_ALIVE_TIMEOUT)
                .http2_keep_alive_while_idle(true);
        }
    }
    if let Some(tls) = tls {
        if let Some(server_dns_name) = tls.server_dns_name.as_deref() {
            let ca_pem = tls.ca_pem.as_deref().ok_or_else(|| {
                anyhow!(
                    "{CW_METAL_TLS_CA_CERT_PATH_ENV} is required when {CW_METAL_TLS_SERVER_NAME_ENV} is configured"
                )
            })?;
            let client_identity = match (&tls.client_cert_pem, &tls.client_key_pem) {
                (Some(cert), Some(key)) => Some((cert.as_slice(), key.as_slice())),
                _ => None,
            };
            let alpn: &[&[u8]] = match protocol_mode {
                HttpProtocolMode::Http1Only => &[b"http/1.1"],
                HttpProtocolMode::Auto | HttpProtocolMode::Http2PriorKnowledge => {
                    &[b"h2", b"http/1.1"]
                }
            };
            let rustls_cfg = codewire_tls::role_scoped_mtls_client_config(
                ca_pem,
                client_identity,
                server_dns_name,
                alpn,
            )
            .with_context(|| {
                format!("configure role-scoped MetalDriver TLS for {server_dns_name:?}")
            })?;
            builder = builder.use_preconfigured_tls(rustls_cfg);
        } else {
            if let Some(ca_pem) = &tls.ca_pem {
                let certs = reqwest::Certificate::from_pem_bundle(ca_pem)
                    .with_context(|| format!("parse PEM in {CW_METAL_TLS_CA_CERT_PATH_ENV}"))?;
                anyhow::ensure!(
                    !certs.is_empty(),
                    "{CW_METAL_TLS_CA_CERT_PATH_ENV} contains no certificates"
                );
                // Disable public WebPKI root certificates when an internal CA is
                // pinned so only the private cluster CA can authenticate workers.
                builder = builder.tls_built_in_root_certs(false);
                for cert in certs {
                    builder = builder.add_root_certificate(cert);
                }
            }
            if let (Some(cert_pem), Some(key_pem)) = (&tls.client_cert_pem, &tls.client_key_pem) {
                let mut combined =
                    Zeroizing::new(Vec::with_capacity(cert_pem.len() + key_pem.len() + 1));
                combined.extend_from_slice(cert_pem);
                if !combined.ends_with(b"\n") {
                    combined.push(b'\n');
                }
                combined.extend_from_slice(key_pem);
                let identity = reqwest::Identity::from_pem(&combined)
                    .context("parse mTLS client identity PEM")?;
                builder = builder.identity(identity);
            }
        }
    }
    builder.build().context("build MetalDriver HTTP client")
}

/// Poll a `cw-metal-worker` VM until it reaches [`VmPhase::Running`] or fails
/// fast on absence / terminal phase / timeout.
pub(super) async fn poll_vm_ready<F, Fut>(
    vm_id: &str,
    timeout: Duration,
    mut fetch: F,
) -> anyhow::Result<VmRecord>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = anyhow::Result<Option<VmRecord>>>,
{
    let deadline = Instant::now() + timeout;
    let mut backoff = READY_POLL_INITIAL;

    loop {
        let Some(rec) = fetch().await? else {
            bail!("metal VM {vm_id} not found while waiting for readiness");
        };
        match rec.phase {
            VmPhase::Running => return Ok(rec),
            VmPhase::Stopped | VmPhase::Fenced | VmPhase::Terminated => {
                bail!(
                    "metal VM {vm_id} entered terminal phase {} while waiting for readiness",
                    rec.phase.as_str()
                );
            }
            VmPhase::Creating | VmPhase::Paused | VmPhase::Snapshotting | VmPhase::Migrating => {
                let now = Instant::now();
                if now >= deadline {
                    return Err(anyhow!(
                        "timed out waiting for metal VM {vm_id} to become ready (last phase: {})",
                        rec.phase.as_str()
                    ));
                }
                let remaining = deadline.saturating_duration_since(now);
                tokio::time::sleep(backoff.min(remaining)).await;
                backoff = (backoff * 2).min(READY_POLL_MAX);
            }
        }
    }
}

/// Verifies that a running `metal-v2` VM's guest daemon has completed
/// `BindWorkspace` (recording its SSH host key) and serves SSH+SFTP over the
/// vsock SSH tunnel. Confidential VMs disable the host SSH tunnel and pass
/// once `Running`.
pub(super) async fn check_metal_ssh_ready<F, Fut>(
    environment_id: &str,
    record: &VmRecord,
    host_keys: &dyn crate::sandbox::host_keys::HostKeyStore,
    open_ssh_tunnel: F,
) -> anyhow::Result<()>
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = anyhow::Result<crate::runtime::RuntimeStream>>,
{
    anyhow::ensure!(
        record.phase == VmPhase::Running,
        "metal VM {environment_id} is not ready (phase={})",
        record.phase.as_str()
    );
    if record.confidential {
        return Ok(());
    }
    // Fail fast before opening a vsock tunnel when the newly booted guest
    // has not yet completed `BindWorkspace` and recorded its SSH host key.
    let pinned = crate::sandbox::sidecar::PinnedHostKey::current(environment_id, host_keys)
        .await
        .map_err(|e| anyhow!("sidecar readiness host key: {e}"))?;
    let stream = open_ssh_tunnel().await?;
    crate::sandbox::sidecar::check_sidecar_ready_on_stream_with_key(stream, pinned).await
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::net::Ipv4Addr;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use codewire_metal_worker::types::VmResources;

    use super::*;

    fn sample_record(phase: VmPhase) -> VmRecord {
        VmRecord {
            vm_id: "sandbox-env-poll".into(),
            environment_id: "env-poll".into(),
            organization_id: "org-metal".into(),
            claim_uid: "uid-poll".into(),
            incarnation_uid: None,
            operation_generation: 1,
            node_name: "metal-node-a".into(),
            uid: 60_000,
            gid: 60_000,
            cgroup_path: "/sys/fs/cgroup/cw/vm".into(),
            netns_name: "cw-vm".into(),
            resources: VmResources {
                vcpus: 2,
                memory_mib: 2_048,
                disk_gib: 20,
            },
            burst_vcpus: None,
            guest_ip: "100.96.0.10".into(),
            worker_ip: None,
            daemon_addr: "100.96.0.10:8080".into(),
            ssh_addr: "100.96.0.10:2222".into(),
            phase,
            shared_memory_disabled: true,
            pagemap_verified: true,
            image_digest: None,
            image_ref: None,
            virtual_ip: Ipv4Addr::new(100, 96, 0, 10),
            tenant_vni: 100,
            migration_epoch: 1,
            created_at: time::OffsetDateTime::now_utc(),
            stopped_at: None,
            inline_bound: false,
            inline_interception: None,
            host_public_key_openssh: None,
            defaults_generation: None,
            daemon_ready: false,
            restore_generation: None,
            confidential: false,
            dedicated_cpu: false,
            nested_kvm: false,
            vmm_backend: Default::default(),
            desired_resources: None,
            transport_zone: None,
            direct_udp_endpoint: None,
        }
    }

    #[test]
    fn tls_config_defaults_to_none_and_rejects_half_mtls_pair() {
        assert_eq!(
            MetalTlsConfig::from_env_lookup(&|_| None).expect("empty"),
            None
        );

        let cert_only: HashMap<&str, String> = [(
            CW_METAL_TLS_CLIENT_CERT_PATH_ENV,
            "/etc/tls/client.crt".into(),
        )]
        .into();
        let err = MetalTlsConfig::from_env_lookup(&|k| cert_only.get(k).cloned())
            .expect_err("client cert without key must fail closed");
        assert!(err.to_string().contains(CW_METAL_TLS_CLIENT_KEY_PATH_ENV));

        let key_only: HashMap<&str, String> = [(
            CW_METAL_TLS_CLIENT_KEY_PATH_ENV,
            "/etc/tls/client.key".into(),
        )]
        .into();
        let err = MetalTlsConfig::from_env_lookup(&|k| key_only.get(k).cloned())
            .expect_err("client key without cert must fail closed");
        assert!(err.to_string().contains(CW_METAL_TLS_CLIENT_CERT_PATH_ENV));

        let full: HashMap<&str, String> = [
            (CW_METAL_TLS_CA_CERT_PATH_ENV, "/etc/tls/ca.crt".into()),
            (
                CW_METAL_TLS_CLIENT_CERT_PATH_ENV,
                "/etc/tls/client.crt".into(),
            ),
            (
                CW_METAL_TLS_CLIENT_KEY_PATH_ENV,
                "/etc/tls/client.key".into(),
            ),
        ]
        .into();
        let parsed = MetalTlsConfig::from_env_lookup(&|k| full.get(k).cloned())
            .expect("full mTLS config")
            .expect("some tls config");
        assert_eq!(parsed.ca_cert_path, Some(PathBuf::from("/etc/tls/ca.crt")));
        assert_eq!(
            parsed.client_cert_path,
            Some(PathBuf::from("/etc/tls/client.crt"))
        );
        assert_eq!(
            parsed.client_key_path,
            Some(PathBuf::from("/etc/tls/client.key"))
        );
    }

    #[test]
    fn build_http_client_fails_closed_on_missing_ca_file() {
        let tls = MetalTlsConfig {
            ca_cert_path: Some(PathBuf::from("/nonexistent/codewire-metal-ca.pem")),
            client_cert_path: None,
            client_key_path: None,
            server_dns_name: None,
        };
        let err = build_metal_http_client(Duration::from_secs(5), Some(&tls))
            .expect_err("missing CA cert must fail closed");
        assert!(err.to_string().contains(CW_METAL_TLS_CA_CERT_PATH_ENV));
    }

    #[tokio::test]
    async fn poll_vm_ready_waits_through_creating_and_fails_fast_on_terminal() {
        let attempts = Arc::new(AtomicUsize::new(0));
        let attempts_clone = Arc::clone(&attempts);
        let rec = poll_vm_ready("sandbox-env-poll", Duration::from_secs(2), move || {
            let n = attempts_clone.fetch_add(1, Ordering::SeqCst);
            async move {
                if n < 2 {
                    Ok(Some(sample_record(VmPhase::Creating)))
                } else {
                    Ok(Some(sample_record(VmPhase::Running)))
                }
            }
        })
        .await
        .expect("should reach Running after Creating");
        assert_eq!(rec.phase, VmPhase::Running);
        assert_eq!(attempts.load(Ordering::SeqCst), 3);

        // Terminal phase fails immediately without waiting for timeout.
        let err = poll_vm_ready("sandbox-env-poll", Duration::from_secs(10), || async {
            Ok(Some(sample_record(VmPhase::Terminated)))
        })
        .await
        .expect_err("terminal phase must fail fast");
        assert!(err.to_string().contains("terminal phase"));

        // Absent VM fails immediately.
        let err = poll_vm_ready("sandbox-env-poll", Duration::from_secs(10), || async {
            Ok(None)
        })
        .await
        .expect_err("absent VM must fail fast");
        assert!(err.to_string().contains("not found"));

        // Stuck Creating times out cleanly.
        let err = poll_vm_ready("sandbox-env-poll", Duration::from_millis(80), || async {
            Ok(Some(sample_record(VmPhase::Creating)))
        })
        .await
        .expect_err("stuck Creating must time out");
        assert!(err.to_string().contains("timed out"));
    }

    struct StaticHostKey(Option<String>);

    #[async_trait::async_trait]
    impl crate::sandbox::host_keys::HostKeyStore for StaticHostKey {
        async fn current_host_key(
            &self,
            _environment_id: &str,
        ) -> Result<Option<(i64, String)>, sqlx::Error> {
            Ok(self.0.clone().map(|key| (1, key)))
        }
    }

    #[tokio::test]
    async fn check_metal_ssh_ready_gates_on_phase_host_key_and_tunnel() {
        let tunnel_calls = Arc::new(AtomicUsize::new(0));

        // 1. Creating VM fails before reading host key or opening tunnel.
        let calls = Arc::clone(&tunnel_calls);
        let err = check_metal_ssh_ready(
            "env-poll",
            &sample_record(VmPhase::Creating),
            &StaticHostKey(None),
            move || {
                calls.fetch_add(1, Ordering::SeqCst);
                async { anyhow::bail!("should not dial") }
            },
        )
        .await
        .expect_err("Creating VM must not be ssh_ready");
        assert!(err.to_string().contains("not ready"));
        assert_eq!(tunnel_calls.load(Ordering::SeqCst), 0);

        // 2. Running non-confidential VM without a recorded host key fails fast
        //    before opening the vsock SSH tunnel (prevents premature 6ms
        //    access_ready before guest BindWorkspace completes, #8109).
        let calls = Arc::clone(&tunnel_calls);
        let err = check_metal_ssh_ready(
            "env-poll",
            &sample_record(VmPhase::Running),
            &StaticHostKey(None),
            move || {
                calls.fetch_add(1, Ordering::SeqCst);
                async { anyhow::bail!("should not dial before host key") }
            },
        )
        .await
        .expect_err("Running VM without recorded host key must not be ssh_ready");
        assert!(err.to_string().contains("sidecar readiness host key"));
        assert_eq!(tunnel_calls.load(Ordering::SeqCst), 0);

        // 3. Running non-confidential VM with a recorded host key dials the SSH
        //    tunnel and propagates tunnel refusal when guest SSH is not up yet.
        let key = russh::keys::PrivateKey::from(
            russh::keys::ssh_key::private::Ed25519Keypair::from_seed(&[7_u8; 32]),
        );
        let openssh = key.public_key().to_openssh().expect("openssh");
        let calls = Arc::clone(&tunnel_calls);
        let err = check_metal_ssh_ready(
            "env-poll",
            &sample_record(VmPhase::Running),
            &StaticHostKey(Some(openssh)),
            move || {
                calls.fetch_add(1, Ordering::SeqCst);
                async { anyhow::bail!("vsock ssh refused") }
            },
        )
        .await
        .expect_err("refused SSH tunnel must fail ssh_ready");
        assert!(err.to_string().contains("vsock ssh refused"));
        assert_eq!(tunnel_calls.load(Ordering::SeqCst), 1);

        // 4. Confidential Running VM passes without opening the disabled host
        //    SSH tunnel.
        let mut confidential = sample_record(VmPhase::Running);
        confidential.confidential = true;
        let calls = Arc::clone(&tunnel_calls);
        check_metal_ssh_ready("env-poll", &confidential, &StaticHostKey(None), move || {
            calls.fetch_add(1, Ordering::SeqCst);
            async { anyhow::bail!("confidential VM must not dial host SSH tunnel") }
        })
        .await
        .expect("confidential Running VM passes ssh_ready");
        assert_eq!(tunnel_calls.load(Ordering::SeqCst), 1);
    }
}
