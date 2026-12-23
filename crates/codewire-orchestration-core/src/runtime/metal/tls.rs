//! TLS/mTLS client configuration and bounded readiness polling for
//! [`super::MetalDriver`] (#8109).

use std::future::Future;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use anyhow::{Context as _, anyhow, bail};
use codewire_metal_worker::types::{VmPhase, VmRecord};

/// Optional PEM CA certificate path used to verify `https://` `cw-metal-worker`
/// endpoints.
pub const CW_METAL_TLS_CA_CERT_PATH_ENV: &str = "CW_METAL_TLS_CA_CERT_PATH";
/// Optional PEM client certificate path for mTLS authentication to
/// `cw-metal-worker`. Must be paired with `CW_METAL_TLS_CLIENT_KEY_PATH`.
pub const CW_METAL_TLS_CLIENT_CERT_PATH_ENV: &str = "CW_METAL_TLS_CLIENT_CERT_PATH";
/// Optional PEM client private key path for mTLS authentication to
/// `cw-metal-worker`. Must be paired with `CW_METAL_TLS_CLIENT_CERT_PATH`.
pub const CW_METAL_TLS_CLIENT_KEY_PATH_ENV: &str = "CW_METAL_TLS_CLIENT_KEY_PATH";

const READY_POLL_INITIAL: Duration = Duration::from_millis(50);
const READY_POLL_MAX: Duration = Duration::from_millis(250);

/// Optional TLS/mTLS material for `MetalDriver` -> `cw-metal-worker` calls.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MetalTlsConfig {
    pub ca_cert_path: Option<PathBuf>,
    pub client_cert_path: Option<PathBuf>,
    pub client_key_path: Option<PathBuf>,
}

impl MetalTlsConfig {
    /// Parse optional TLS/mTLS paths from environment variables.
    ///
    /// Fails closed when only one half of the client certificate/key pair is
    /// provided.
    pub fn from_env_lookup<F>(get: &F) -> anyhow::Result<Option<Self>>
    where
        F: Fn(&str) -> Option<String>,
    {
        let ca_cert_path = non_empty_path(get(CW_METAL_TLS_CA_CERT_PATH_ENV));
        let client_cert_path = non_empty_path(get(CW_METAL_TLS_CLIENT_CERT_PATH_ENV));
        let client_key_path = non_empty_path(get(CW_METAL_TLS_CLIENT_KEY_PATH_ENV));

        match (&client_cert_path, &client_key_path) {
            (Some(_), None) => bail!(
                "{CW_METAL_TLS_CLIENT_KEY_PATH_ENV} must be set when {CW_METAL_TLS_CLIENT_CERT_PATH_ENV} is configured"
            ),
            (None, Some(_)) => bail!(
                "{CW_METAL_TLS_CLIENT_CERT_PATH_ENV} must be set when {CW_METAL_TLS_CLIENT_KEY_PATH_ENV} is configured"
            ),
            _ => {}
        }

        if ca_cert_path.is_none() && client_cert_path.is_none() && client_key_path.is_none() {
            return Ok(None);
        }

        Ok(Some(Self {
            ca_cert_path,
            client_cert_path,
            client_key_path,
        }))
    }
}

fn non_empty_path(raw: Option<String>) -> Option<PathBuf> {
    raw.map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

/// Build the `reqwest::Client` used by `MetalDriver`, applying any configured
/// CA root certificate and mTLS client identity. Fails closed on missing files
/// or invalid PEM material.
pub(super) fn build_metal_http_client(
    timeout: Duration,
    tls: Option<&MetalTlsConfig>,
) -> anyhow::Result<reqwest::Client> {
    build_metal_http_client_inner(Some(timeout), timeout, false, tls)
}

/// Build an HTTP/1.1-only `reqwest::Client` for long-lived `Upgrade` stream
/// tunnels (`daemon_stream` and `ssh_stream`) with bounded connect timeout and
/// no whole-request body timeout.
pub(super) fn build_metal_tunnel_http_client(
    connect_timeout: Duration,
    tls: Option<&MetalTlsConfig>,
) -> anyhow::Result<reqwest::Client> {
    build_metal_http_client_inner(None, connect_timeout, true, tls)
}

fn build_metal_http_client_inner(
    request_timeout: Option<Duration>,
    connect_timeout: Duration,
    http1_only: bool,
    tls: Option<&MetalTlsConfig>,
) -> anyhow::Result<reqwest::Client> {
    let mut builder = reqwest::Client::builder().connect_timeout(connect_timeout);
    if let Some(timeout) = request_timeout {
        builder = builder.timeout(timeout);
    }
    if http1_only {
        builder = builder.http1_only();
    }
    if let Some(tls) = tls {
        if let Some(ca_path) = &tls.ca_cert_path {
            let ca_pem = std::fs::read(ca_path)
                .with_context(|| format!("read {CW_METAL_TLS_CA_CERT_PATH_ENV} {:?}", ca_path))?;
            let certs = reqwest::Certificate::from_pem_bundle(&ca_pem).with_context(|| {
                format!("parse PEM in {CW_METAL_TLS_CA_CERT_PATH_ENV} {:?}", ca_path)
            })?;
            anyhow::ensure!(
                !certs.is_empty(),
                "{CW_METAL_TLS_CA_CERT_PATH_ENV} {:?} contains no certificates",
                ca_path
            );
            // Disable public WebPKI root certificates when an internal CA is
            // pinned so only the private cluster CA can authenticate workers.
            builder = builder.tls_built_in_root_certs(false);
            for cert in certs {
                builder = builder.add_root_certificate(cert);
            }
        }
        match (&tls.client_cert_path, &tls.client_key_path) {
            (Some(cert_path), Some(key_path)) => {
                let mut combined = std::fs::read(cert_path).with_context(|| {
                    format!("read {CW_METAL_TLS_CLIENT_CERT_PATH_ENV} {:?}", cert_path)
                })?;
                if !combined.ends_with(b"\n") {
                    combined.push(b'\n');
                }
                let key_pem = std::fs::read(key_path).with_context(|| {
                    format!("read {CW_METAL_TLS_CLIENT_KEY_PATH_ENV} {:?}", key_path)
                })?;
                combined.extend_from_slice(&key_pem);
                let identity = reqwest::Identity::from_pem(&combined).with_context(|| {
                    format!(
                        "parse mTLS client identity from {:?} and {:?}",
                        cert_path, key_path
                    )
                })?;
                builder = builder.identity(identity);
            }
            (Some(_), None) | (None, Some(_)) => bail!(
                "both {CW_METAL_TLS_CLIENT_CERT_PATH_ENV} and {CW_METAL_TLS_CLIENT_KEY_PATH_ENV} must be set for mTLS"
            ),
            (None, None) => {}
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
            VmPhase::Creating | VmPhase::Paused | VmPhase::Migrating => {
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
            host_public_key_openssh: None,
            restore_generation: None,
            confidential: false,
            desired_resources: None,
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
}
