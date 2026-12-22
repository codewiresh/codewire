//! Standalone SEV-SNP Trustee custody daemon entrypoint.
//!
//! Runs inside the read-only SEV-SNP Trustee VM alongside KBS, AS, and RVPS.
//! Binds the external API on the configured Tailnet address and the internal
//! unwrap API strictly on `127.0.0.1`.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::Context as _;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use codewire_trustee_custody::auth::ScopedJwtVerifier;
use codewire_trustee_custody::peer_sync::{PeerSyncError, SnpVcekVerifier, UpgradeTrustPolicy};
use codewire_trustee_custody::sealing::{
    SealingKeyRequest, read_sealed_blob, seal_tmwk, unseal_tmwk, validate_measurement_hex,
    write_sealed_blob,
};
use codewire_trustee_custody::server::{CustodyState, external_router, loopback_internal_router};
use codewire_trustee_custody::tmwk::Tmwk;
use codewire_trustee_custody::vcek::OfflineStoreVcekVerifier;
use codewire_vmm_guest_probe::confidential::sev_guest::{SNP_REPORT_LEN, SnpAttestationReport};

/// Placeholder verifier that refuses peer join until an AMD VCEK trust bundle
/// is explicitly wired in the SEV-SNP Trustee VM image.
struct FailClosedVcekVerifier;

impl SnpVcekVerifier for FailClosedVcekVerifier {
    fn verify_vcek_signature(
        &self,
        _raw_report: &[u8; SNP_REPORT_LEN],
        _parsed: &SnpAttestationReport,
    ) -> Result<(), PeerSyncError> {
        Err(PeerSyncError::VcekVerificationFailed(
            "AMD VCEK verifier bundle not configured".to_owned(),
        ))
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .json()
        .init();

    let measurement_hex = std::env::var("TRUSTEE_LOCAL_MEASUREMENT_HEX")
        .context("TRUSTEE_LOCAL_MEASUREMENT_HEX is required")?;
    validate_measurement_hex(&measurement_hex)?;

    let pubkey_b64 = std::env::var("TRUSTEE_ORCHESTRATION_JWT_PUBKEY_B64")
        .context("TRUSTEE_ORCHESTRATION_JWT_PUBKEY_B64 is required")?;
    let pubkey_bytes: [u8; 32] = STANDARD
        .decode(pubkey_b64.trim())
        .context("invalid TRUSTEE_ORCHESTRATION_JWT_PUBKEY_B64")?
        .try_into()
        .map_err(|_| anyhow::anyhow!("orchestration JWT public key must be 32 bytes"))?;

    let issuer =
        std::env::var("TRUSTEE_JWT_ISSUER").unwrap_or_else(|_| "CodewireOrchestration".to_owned());
    let audience = std::env::var("TRUSTEE_JWT_AUDIENCE").unwrap_or_else(|_| "KBS".to_owned());
    let jwt_verifier = Arc::new(ScopedJwtVerifier::new(pubkey_bytes, issuer, audience)?);

    let initial_tmwk = load_or_genesis_tmwk(&measurement_hex)?;
    let vcek_verifier: Arc<dyn SnpVcekVerifier> = match std::env::var("TRUSTEE_VCEK_STORE_DIR") {
        Ok(dir) if !dir.trim().is_empty() => {
            let store = OfflineStoreVcekVerifier::from_dir(std::path::Path::new(dir.trim()))
                .with_context(|| {
                    format!("failed to load AMD VCEK trust store from {}", dir.trim())
                })?;
            tracing::info!(
                vcek_count = store.vcek_count(),
                store_dir = %dir.trim(),
                "loaded offline AMD VCEK trust store"
            );
            Arc::new(store)
        }
        _ => {
            tracing::warn!("TRUSTEE_VCEK_STORE_DIR not set; RA-TLS peer join will fail closed");
            Arc::new(FailClosedVcekVerifier)
        }
    };
    let state = Arc::new(CustodyState::new(
        measurement_hex,
        initial_tmwk,
        jwt_verifier,
        vcek_verifier,
        UpgradeTrustPolicy {
            maintainer_pubkeys: BTreeMap::new(),
            threshold: 0,
        },
    ));

    let external_addr: SocketAddr = std::env::var("TRUSTEE_CUSTODY_LISTEN_ADDR")
        .unwrap_or_else(|_| "127.0.0.1:8443".to_owned())
        .parse()
        .context("invalid TRUSTEE_CUSTODY_LISTEN_ADDR")?;
    let internal_addr: SocketAddr = std::env::var("TRUSTEE_CUSTODY_INTERNAL_ADDR")
        .unwrap_or_else(|_| "127.0.0.1:8444".to_owned())
        .parse()
        .context("invalid TRUSTEE_CUSTODY_INTERNAL_ADDR")?;
    anyhow::ensure!(
        internal_addr.ip().is_loopback(),
        "TRUSTEE_CUSTODY_INTERNAL_ADDR must bind strictly to loopback"
    );

    let ext_listener = tokio::net::TcpListener::bind(external_addr).await?;
    let int_listener = tokio::net::TcpListener::bind(internal_addr).await?;
    tracing::info!(%external_addr, %internal_addr, "codewire-trustee-custody listening");

    tokio::try_join!(
        axum::serve(ext_listener, external_router(state.clone())),
        axum::serve(int_listener, loopback_internal_router(state)),
    )?;
    Ok(())
}

#[cfg(target_os = "linux")]
fn load_or_genesis_tmwk(measurement_hex: &str) -> anyhow::Result<Option<Tmwk>> {
    let Ok(sealed_path) = std::env::var("TRUSTEE_SEALED_TMWK_PATH") else {
        // Witness mode (AWS EC2 SEV-SNP): TMWK stays in RAM only and joins via RA-TLS.
        return Ok(None);
    };
    let path = PathBuf::from(sealed_path);
    let sealer = codewire_trustee_custody::sealing::SevSnpMsgKeyReqSealer::default();
    if path.exists() {
        let blob = read_sealed_blob(&path)?;
        let tmwk = unseal_tmwk(&sealer, measurement_hex, &blob)?;
        return Ok(Some(tmwk));
    }
    if std::env::var("TRUSTEE_ALLOW_GENESIS").as_deref() == Ok("true") {
        let tmwk = Tmwk::generate(1);
        let blob = seal_tmwk(
            &sealer,
            measurement_hex,
            &tmwk,
            SealingKeyRequest::default(),
        )?;
        write_sealed_blob(&path, &blob)?;
        return Ok(Some(tmwk));
    }
    Ok(None)
}

#[cfg(not(target_os = "linux"))]
fn load_or_genesis_tmwk(_measurement_hex: &str) -> anyhow::Result<Option<Tmwk>> {
    Ok(None)
}
