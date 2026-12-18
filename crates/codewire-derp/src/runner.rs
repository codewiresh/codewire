use std::env;
use std::net::{IpAddr, SocketAddr};

use std::sync::Arc;

use crate::{
    Certificates, DEFAULT_MESH_TLS_PORT, HttpKeyVerifier, MeshKey, MeshPeer, MeshTlsFiles,
    MeshTlsServer, PublicCertificate, RELOAD_INTERVAL, Relay, Reload, parse_mesh_peers,
    serve_mesh_discovery, serve_mesh_discovery_tls, serve_mesh_tls_reloading, serve_plain,
    serve_stun, serve_tls, tls_config,
};
use codewire_tailnet::derp::NodePrivate;
use rand::rngs::OsRng;
use tokio::net::{TcpListener, UdpSocket};

/// Run the standalone DERP listener assembly on the caller's Tokio runtime.
/// The retained cw role uses the identical configuration and shutdown path.
pub async fn run_from_env() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let plain_addr = plain_listen_addr()?;
    let tls_addr = tls_listen_addr()?;
    let stun_addr = stun_listen_addr()?;
    let mesh_tls_addr = mesh_tls_listen_addr()?;
    if plain_addr.is_none() && tls_addr.is_none() && stun_addr.is_none() && mesh_tls_addr.is_none()
    {
        return Err("no DERP HTTP, TLS, mTLS mesh, or STUN listeners enabled".into());
    }

    let mesh_key = mesh_key()?;
    let mesh_tls_files = mesh_tls_files()?;
    let mesh_peers = mesh_peers(
        mesh_tls_addr
            .map(|addr| addr.port())
            .unwrap_or(DEFAULT_MESH_TLS_PORT),
    )?;
    validate_mesh_tls_settings(
        mesh_key.is_some(),
        mesh_tls_addr.is_some(),
        mesh_tls_files.is_some(),
        !mesh_peers.is_empty(),
    )?;

    let relay = match mesh_key {
        Some(mesh_key) => Relay::new_with_mesh_key(NodePrivate::generate(&mut OsRng), mesh_key),
        None => Relay::new(NodePrivate::generate(&mut OsRng)),
    };
    let relay = if mesh_tls_addr.is_some() {
        relay.with_mesh_mtls_only()
    } else {
        relay
    };
    let relay = match client_verifier()? {
        Some(verifier) => {
            tracing::info!("codewire derp serves only clients a coordinator registered");
            relay.with_client_verifier(Arc::new(verifier))
        }
        None => relay,
    };
    let relay = relay.with_trust_proxy_headers(trust_proxy_headers());
    let relay = match optional_positive_usize("DERP_MAX_CONNECTIONS_PER_IP")? {
        Some(limit) => relay.with_max_connections_per_ip(limit),
        None => relay,
    };
    let relay = match optional_positive_usize("DERP_MAX_PRE_AUTH_PER_IP")? {
        Some(limit) => relay.with_max_pre_auth_per_ip(limit),
        None => relay,
    };
    let mut tasks = tokio::task::JoinSet::new();

    if let Some(addr) = mesh_tls_addr {
        let files = mesh_tls_files
            .as_ref()
            .ok_or("DERP_MESH_TLS_* files required for mTLS mesh listener")?;
        let mesh_server = Arc::new(MeshTlsServer::new(files.clone())?);
        let listener = TcpListener::bind(addr).await?;
        let relay = relay.clone();
        tracing::info!(
            listen_addr = %addr,
            public_key = ?relay.public_key(),
            "codewire derp mTLS mesh listener started"
        );
        tasks.spawn(reload_mesh_tls_server(mesh_server.clone()));
        tasks.spawn(serve_mesh_tls_reloading(listener, relay, mesh_server));
    }

    if !mesh_peers.is_empty() {
        let files = mesh_tls_files
            .clone()
            .ok_or("DERP_MESH_TLS_* files required for DERP_MESH_PEERS")?;
        let relay = relay.clone();
        let self_ip = self_ip()?;
        tracing::info!(
            peer_count = mesh_peers.len(),
            "codewire derp mTLS mesh discovery started"
        );
        tasks.spawn(serve_mesh_discovery_tls(relay, mesh_peers, files, self_ip));
    } else if let (Some(_), Some(hostname)) = (mesh_key, mesh_hostname()?) {
        let relay = relay.clone();
        let self_ip = self_ip()?;
        tracing::info!(%hostname, "codewire derp mesh discovery started");
        tasks.spawn(serve_mesh_discovery(relay, hostname, 8080, self_ip));
    }

    if let Some(addr) = plain_addr {
        let listener = TcpListener::bind(addr).await?;
        let relay = relay.clone();
        tracing::info!(listen_addr = %addr, public_key = ?relay.public_key(), "codewire derp http listener started");
        tasks.spawn(serve_plain(listener, relay));
    }

    if let Some(addr) = tls_addr {
        let listener = TcpListener::bind(addr).await?;
        let (tls_config, certificates) = tls_config(&tls_hosts()?, public_certificate()?)?;
        if let Some(hostname) = certificates.public_hostname() {
            tracing::info!(%hostname, "codewire derp tls serves a public certificate for its public name");
            log_reload(&certificates, certificates.reload());
            tasks.spawn(reload_certificates(certificates.clone()));
        }
        let relay = relay.clone();
        tracing::info!(listen_addr = %addr, public_key = ?relay.public_key(), "codewire derp tls listener started");
        tasks.spawn(serve_tls(listener, relay, tls_config));
    }

    if let Some(addr) = stun_addr {
        let socket = UdpSocket::bind(addr).await?;
        tracing::info!(listen_addr = %addr, "codewire derp stun listener started");
        tasks.spawn(serve_stun(socket));
    }

    tokio::select! {
        result = tasks.join_next() => {
            if let Some(result) = result {
                result??;
            }
        }
        signal = shutdown_signal() => {
            signal?;
            tracing::info!("codewire derp shutdown signal received");
        }
    }
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
    Ok(())
}

fn plain_listen_addr() -> Result<Option<SocketAddr>, Box<dyn std::error::Error + Send + Sync>> {
    if let Ok(raw) = env::var("LISTEN_ADDR") {
        return Ok(Some(raw.parse()?));
    }

    let port = env::var("PORT").unwrap_or_else(|_| "8080".to_string());
    if port.is_empty() || port == "-1" {
        return Ok(None);
    }
    Ok(Some(format!("0.0.0.0:{port}").parse()?))
}

fn tls_listen_addr() -> Result<Option<SocketAddr>, Box<dyn std::error::Error + Send + Sync>> {
    if let Ok(raw) = env::var("TLS_LISTEN_ADDR") {
        return Ok(Some(raw.parse()?));
    }

    let Ok(port) = env::var("TLS_PORT") else {
        return Ok(None);
    };
    if port.is_empty() || port == "-1" {
        return Ok(None);
    }
    Ok(Some(format!("0.0.0.0:{port}").parse()?))
}

fn stun_listen_addr() -> Result<Option<SocketAddr>, Box<dyn std::error::Error + Send + Sync>> {
    if let Ok(raw) = env::var("STUN_LISTEN_ADDR") {
        if raw.is_empty() || raw == "-1" {
            return Ok(None);
        }
        return Ok(Some(raw.parse()?));
    }

    let port = env::var("STUN_PORT").unwrap_or_else(|_| "3478".to_string());
    if port.is_empty() || port == "-1" {
        return Ok(None);
    }
    Ok(Some(format!("0.0.0.0:{port}").parse()?))
}

/// The public certificate's three settings, all or none (#4000). None set
/// leaves the listener exactly as before: self-signed for `TLS_HOSTS` only.
fn public_certificate()
-> Result<Option<PublicCertificate>, Box<dyn std::error::Error + Send + Sync>> {
    public_certificate_from(|name| env::var(name).ok())
}

fn public_certificate_from(
    get: impl Fn(&str) -> Option<String>,
) -> Result<Option<PublicCertificate>, Box<dyn std::error::Error + Send + Sync>> {
    let setting = |name: &str| get(name).filter(|value| !value.trim().is_empty());
    match (
        setting("TLS_PUBLIC_HOSTNAME"),
        setting("TLS_PUBLIC_CERT_FILE"),
        setting("TLS_PUBLIC_KEY_FILE"),
    ) {
        (None, None, None) => Ok(None),
        (Some(hostname), Some(cert_file), Some(key_file)) => Ok(Some(PublicCertificate {
            hostname: hostname.trim().to_owned(),
            cert_file: cert_file.into(),
            key_file: key_file.into(),
        })),
        _ => Err("TLS_PUBLIC_HOSTNAME, TLS_PUBLIC_CERT_FILE and TLS_PUBLIC_KEY_FILE are set together or not at all".into()),
    }
}

/// Reads the public certificate's files again every [`RELOAD_INTERVAL`], so a
/// renewal is served without a restart.
async fn reload_certificates(certificates: Arc<Certificates>) -> crate::Result<()> {
    loop {
        tokio::time::sleep(RELOAD_INTERVAL).await;
        log_reload(&certificates, certificates.reload());
    }
}

/// Re-reads the mTLS DERP mesh CA bundle, certificate, and key every
/// [`RELOAD_INTERVAL`] so rotations take effect without restarting the relay.
async fn reload_mesh_tls_server(server: Arc<MeshTlsServer>) -> crate::Result<()> {
    loop {
        tokio::time::sleep(RELOAD_INTERVAL).await;
        if let Err(err) = server.reload() {
            tracing::warn!(error = %err, "codewire derp mTLS mesh certificate reload failed; keeping previous config");
        }
    }
}

/// The warning a failed read of the public certificate logs. infra's alert
/// matches this exact text, so a test pins it (#4000).
const PUBLIC_CERTIFICATE_NOT_LOADED: &str =
    "codewire derp tls public certificate not loaded; the previous one stays";

fn log_reload(certificates: &Certificates, outcome: Reload) {
    let hostname = certificates.public_hostname().unwrap_or_default();
    match outcome {
        Reload::Loaded => tracing::info!(%hostname, "codewire derp tls public certificate loaded"),
        Reload::Failed(error) => {
            tracing::warn!(%hostname, %error, "{PUBLIC_CERTIFICATE_NOT_LOADED}")
        }
        Reload::NotConfigured | Reload::Unchanged => {}
    }
}

fn trust_proxy_headers() -> bool {
    matches!(
        env::var("DERP_TRUST_PROXY_HEADERS")
            .ok()
            .as_deref()
            .map(str::trim),
        Some("1" | "true" | "TRUE" | "yes")
    )
}

fn optional_positive_usize(
    name: &str,
) -> Result<Option<usize>, Box<dyn std::error::Error + Send + Sync>> {
    let Ok(raw) = env::var(name) else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let value: usize = trimmed
        .parse()
        .map_err(|err| format!("{name} must be a positive integer: {err}"))?;
    if value == 0 {
        return Err(format!("{name} must be greater than zero").into());
    }
    Ok(Some(value))
}

fn tls_hosts() -> Result<Vec<String>, Box<dyn std::error::Error + Send + Sync>> {
    Ok(env::var("TLS_HOSTS")
        .unwrap_or_else(|_| "127.0.0.1,localhost".to_string())
        .split(',')
        .map(str::trim)
        .filter(|host| !host.is_empty())
        .map(ToOwned::to_owned)
        .collect())
}

fn mesh_key() -> Result<Option<MeshKey>, Box<dyn std::error::Error + Send + Sync>> {
    let Ok(raw) = env::var("DERP_MESH_KEY") else {
        return Ok(None);
    };
    if raw.trim().is_empty() {
        return Ok(None);
    }
    Ok(Some(MeshKey::parse(&raw)?))
}

/// `DERP_VERIFY_CLIENT_URLS`: comma-separated `http://host:port` coordinator
/// lookup listeners (#2844). Unset or empty serves every client, as a local
/// or self-hosted relay does.
fn client_verifier() -> Result<Option<HttpKeyVerifier>, Box<dyn std::error::Error + Send + Sync>> {
    let Ok(raw) = env::var("DERP_VERIFY_CLIENT_URLS") else {
        return Ok(None);
    };
    if raw.trim().is_empty() {
        return Ok(None);
    }
    Ok(Some(HttpKeyVerifier::parse(&raw)?))
}

fn mesh_hostname() -> Result<Option<String>, Box<dyn std::error::Error + Send + Sync>> {
    let Ok(raw) = env::var("DERP_MESH_HOSTNAME") else {
        return Ok(None);
    };
    let host = raw.trim();
    if host.is_empty() {
        return Ok(None);
    }
    Ok(Some(host.to_string()))
}

fn mesh_tls_listen_addr() -> Result<Option<SocketAddr>, Box<dyn std::error::Error + Send + Sync>> {
    mesh_tls_listen_addr_from(|name| env::var(name).ok())
}

fn mesh_tls_listen_addr_from(
    get: impl Fn(&str) -> Option<String>,
) -> Result<Option<SocketAddr>, Box<dyn std::error::Error + Send + Sync>> {
    if let Some(raw) = get("DERP_MESH_TLS_LISTEN_ADDR") {
        let raw = raw.trim();
        if raw.is_empty() || raw == "-1" {
            return Ok(None);
        }
        return Ok(Some(raw.parse()?));
    }
    let Some(port) = get("DERP_MESH_TLS_PORT") else {
        return Ok(None);
    };
    let port = port.trim();
    if port.is_empty() || port == "-1" {
        return Ok(None);
    }
    Ok(Some(format!("0.0.0.0:{port}").parse()?))
}

fn mesh_tls_files() -> Result<Option<MeshTlsFiles>, Box<dyn std::error::Error + Send + Sync>> {
    mesh_tls_files_from(|name| env::var(name).ok())
}

fn mesh_tls_files_from(
    get: impl Fn(&str) -> Option<String>,
) -> Result<Option<MeshTlsFiles>, Box<dyn std::error::Error + Send + Sync>> {
    let setting = |name: &str| get(name).filter(|value| !value.trim().is_empty());
    match (
        setting("DERP_MESH_TLS_CA_FILE"),
        setting("DERP_MESH_TLS_CERT_FILE"),
        setting("DERP_MESH_TLS_KEY_FILE"),
    ) {
        (None, None, None) => Ok(None),
        (Some(ca_file), Some(cert_file), Some(key_file)) => Ok(Some(MeshTlsFiles {
            ca_file: ca_file.trim().into(),
            cert_file: cert_file.trim().into(),
            key_file: key_file.trim().into(),
        })),
        _ => Err(
            "DERP_MESH_TLS_CA_FILE, DERP_MESH_TLS_CERT_FILE and DERP_MESH_TLS_KEY_FILE are set together or not at all"
                .into(),
        ),
    }
}

fn mesh_peers(
    default_port: u16,
) -> Result<Vec<MeshPeer>, Box<dyn std::error::Error + Send + Sync>> {
    mesh_peers_from(|name| env::var(name).ok(), default_port)
}

fn mesh_peers_from(
    get: impl Fn(&str) -> Option<String>,
    default_port: u16,
) -> Result<Vec<MeshPeer>, Box<dyn std::error::Error + Send + Sync>> {
    let Some(raw) = get("DERP_MESH_PEERS") else {
        return Ok(Vec::new());
    };
    if raw.trim().is_empty() {
        return Ok(Vec::new());
    }
    Ok(parse_mesh_peers(&raw, default_port)?)
}

fn validate_mesh_tls_settings(
    has_mesh_key: bool,
    has_mesh_tls_listener: bool,
    has_mesh_tls_files: bool,
    has_mesh_peers: bool,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    if (has_mesh_tls_listener || has_mesh_peers) && !has_mesh_key {
        return Err("DERP_MESH_KEY is required when mTLS DERP mesh is configured".into());
    }
    if (has_mesh_tls_listener || has_mesh_peers) && !has_mesh_tls_files {
        return Err(
            "DERP_MESH_TLS_CA_FILE, DERP_MESH_TLS_CERT_FILE and DERP_MESH_TLS_KEY_FILE are required when mTLS DERP mesh is configured"
                .into(),
        );
    }
    Ok(())
}

fn self_ip() -> Result<Option<IpAddr>, Box<dyn std::error::Error + Send + Sync>> {
    let Ok(raw) = env::var("MY_POD_IP") else {
        return Ok(None);
    };
    let raw = raw.trim();
    if raw.is_empty() {
        return Ok(None);
    }
    Ok(Some(raw.parse()?))
}

#[cfg(unix)]
async fn shutdown_signal() -> std::io::Result<()> {
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    tokio::select! {
        result = tokio::signal::ctrl_c() => result,
        _ = term.recv() => Ok(()),
    }
}

#[cfg(not(unix))]
async fn shutdown_signal() -> std::io::Result<()> {
    tokio::signal::ctrl_c().await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings(values: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let values: Vec<(String, String)> = values
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        move |name| {
            values
                .iter()
                .find(|(k, _)| k == name)
                .map(|(_, v)| v.clone())
        }
    }

    #[test]
    fn the_failed_load_warning_keeps_the_text_infra_alerts_on() {
        assert_eq!(
            PUBLIC_CERTIFICATE_NOT_LOADED,
            "codewire derp tls public certificate not loaded; the previous one stays"
        );
    }

    #[test]
    fn the_public_certificate_is_configured_by_all_three_settings_or_none() {
        assert_eq!(public_certificate_from(settings(&[])).unwrap(), None);
        assert_eq!(
            public_certificate_from(settings(&[
                ("TLS_PUBLIC_HOSTNAME", " "),
                ("TLS_PUBLIC_CERT_FILE", "")
            ]))
            .unwrap(),
            None
        );
        assert_eq!(
            public_certificate_from(settings(&[
                ("TLS_PUBLIC_HOSTNAME", "derp.example.test"),
                ("TLS_PUBLIC_CERT_FILE", "/tls/tls.crt"),
                ("TLS_PUBLIC_KEY_FILE", "/tls/tls.key"),
            ]))
            .unwrap(),
            Some(PublicCertificate {
                hostname: "derp.example.test".to_owned(),
                cert_file: "/tls/tls.crt".into(),
                key_file: "/tls/tls.key".into(),
            })
        );
        for partial in [
            &[("TLS_PUBLIC_HOSTNAME", "derp.example.test")][..],
            &[
                ("TLS_PUBLIC_CERT_FILE", "/tls/tls.crt"),
                ("TLS_PUBLIC_KEY_FILE", "/tls/tls.key"),
            ][..],
            &[
                ("TLS_PUBLIC_HOSTNAME", "derp.example.test"),
                ("TLS_PUBLIC_KEY_FILE", "/tls/tls.key"),
            ][..],
        ] {
            assert!(
                public_certificate_from(settings(partial)).is_err(),
                "{partial:?}"
            );
        }
    }

    #[test]
    fn mesh_tls_settings_require_all_files_and_mesh_key() {
        assert_eq!(mesh_tls_files_from(settings(&[])).unwrap(), None);
        assert_eq!(
            mesh_tls_files_from(settings(&[
                ("DERP_MESH_TLS_CA_FILE", "/mesh/ca.crt"),
                ("DERP_MESH_TLS_CERT_FILE", "/mesh/tls.crt"),
                ("DERP_MESH_TLS_KEY_FILE", "/mesh/tls.key"),
            ]))
            .unwrap(),
            Some(MeshTlsFiles {
                ca_file: "/mesh/ca.crt".into(),
                cert_file: "/mesh/tls.crt".into(),
                key_file: "/mesh/tls.key".into(),
            })
        );
        for partial in [
            &[("DERP_MESH_TLS_CA_FILE", "/mesh/ca.crt")][..],
            &[
                ("DERP_MESH_TLS_CA_FILE", "/mesh/ca.crt"),
                ("DERP_MESH_TLS_CERT_FILE", "/mesh/tls.crt"),
            ][..],
        ] {
            assert!(
                mesh_tls_files_from(settings(partial)).is_err(),
                "{partial:?}"
            );
        }

        assert!(validate_mesh_tls_settings(false, false, false, false).is_ok());
        assert!(validate_mesh_tls_settings(true, true, true, true).is_ok());
        assert!(validate_mesh_tls_settings(false, true, true, false).is_err());
        assert!(validate_mesh_tls_settings(false, false, true, true).is_err());
        assert!(validate_mesh_tls_settings(true, true, false, false).is_err());
        assert!(validate_mesh_tls_settings(true, false, false, true).is_err());
    }

    #[test]
    fn mesh_peers_parses_multiple_hosts_and_ports() {
        let peers = mesh_peers_from(
            settings(&[(
                "DERP_MESH_PEERS",
                "derp-eu.internal:8444, derp-us.internal, [::1]:9444, derp-eu.internal:8444",
            )]),
            DEFAULT_MESH_TLS_PORT,
        )
        .unwrap();
        assert_eq!(
            peers,
            vec![
                MeshPeer {
                    host: "derp-eu.internal".into(),
                    port: 8444,
                },
                MeshPeer {
                    host: "derp-us.internal".into(),
                    port: 8444,
                },
                MeshPeer {
                    host: "::1".into(),
                    port: 9444,
                },
            ]
        );
        assert!(
            mesh_peers_from(settings(&[("DERP_MESH_PEERS", "derp-us.internal:0")]), 8444).is_err()
        );
    }
}
