//! Post-quantum hybrid TLS key exchange (`X25519MLKEM768`, IANA `0x11ec`,
//! `draft-ietf-tls-ecdhe-mlkem`) on top of the workspace's single `ring`-backed
//! `rustls` crypto provider.
//!
//! Keeping `rustls` strictly on `ring` (never enabling `rustls/aws_lc_rs`)
//! avoids feature-unification panics in `rustls::crypto::CryptoProvider`
//! auto-detection across the workspace while still negotiating NIST FIPS 203
//! ML-KEM-768 + X25519 hybrid key exchange first on every TLS 1.3 handshake.

use std::sync::Arc;

use ml_kem::kem::{Decapsulate, KeyExport};
use ml_kem::{B32, Ciphertext, DecapsulationKey, EncapsulationKey, Key, MlKem768, Seed};
use rustls::crypto::ring::kx_group::X25519;
use rustls::crypto::{
    ActiveKeyExchange, CompletedKeyExchange, CryptoProvider, SharedSecret, SupportedKxGroup,
};
use rustls::{Error, NamedGroup, PeerMisbehaved};

const MLKEM768_EK_LEN: usize = 1184;
const MLKEM768_CT_LEN: usize = 1088;
const X25519_PUB_LEN: usize = 32;

/// Pure-Rust `X25519MLKEM768` hybrid key exchange group (`0x11ec`).
///
/// Wire concatenation follows `draft-ietf-tls-ecdhe-mlkem`:
/// - Client share: `ML-KEM-768 encapsulation_key (1184 B) || X25519 pub (32 B)`
/// - Server share: `ML-KEM-768 ciphertext (1088 B) || X25519 pub (32 B)`
/// - Shared secret: `ML-KEM-768 shared_secret (32 B) || X25519 shared_secret (32 B)`
#[derive(Debug)]
pub struct X25519MlKem768;

impl SupportedKxGroup for X25519MlKem768 {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let mut seed_bytes = [0u8; 64];
        rustls::crypto::ring::default_provider()
            .secure_random
            .fill(&mut seed_bytes)
            .map_err(|_| Error::General("CSPRNG failure generating ML-KEM-768 seed".to_owned()))?;
        let dk = DecapsulationKey::<MlKem768>::from_seed(Seed::from(seed_bytes));
        let ek_bytes = dk.encapsulation_key().to_bytes();

        let x25519 = X25519.start()?;
        let mut combined_pub = Vec::with_capacity(MLKEM768_EK_LEN + X25519_PUB_LEN);
        combined_pub.extend_from_slice(ek_bytes.as_slice());
        combined_pub.extend_from_slice(x25519.pub_key());

        Ok(Box::new(ActiveX25519MlKem768 {
            dk,
            x25519,
            combined_pub,
        }))
    }

    fn start_and_complete(&self, client_share: &[u8]) -> Result<CompletedKeyExchange, Error> {
        if client_share.len() != MLKEM768_EK_LEN + X25519_PUB_LEN {
            return Err(PeerMisbehaved::InvalidKeyShare.into());
        }
        let (ek_slice, x25519_peer) = client_share.split_at(MLKEM768_EK_LEN);
        let ek_arr: Key<EncapsulationKey<MlKem768>> = ek_slice
            .try_into()
            .map_err(|_| Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare))?;
        let ek = EncapsulationKey::<MlKem768>::new(&ek_arr)
            .map_err(|_| Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare))?;

        let mut m_bytes = [0u8; 32];
        rustls::crypto::ring::default_provider()
            .secure_random
            .fill(&mut m_bytes)
            .map_err(|_| Error::General("CSPRNG failure encapsulating ML-KEM-768".to_owned()))?;
        let (ct, mlkem_ss) = ek.encapsulate_deterministic(&B32::from(m_bytes));

        let x25519_done = X25519.start_and_complete(x25519_peer)?;

        let mut server_share = Vec::with_capacity(MLKEM768_CT_LEN + X25519_PUB_LEN);
        server_share.extend_from_slice(ct.as_slice());
        server_share.extend_from_slice(&x25519_done.pub_key);

        let mut combined_secret = Vec::with_capacity(64);
        combined_secret.extend_from_slice(mlkem_ss.as_slice());
        combined_secret.extend_from_slice(x25519_done.secret.secret_bytes());

        Ok(CompletedKeyExchange {
            group: self.name(),
            pub_key: server_share,
            secret: SharedSecret::from(combined_secret.as_slice()),
        })
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }

    fn fips(&self) -> bool {
        false
    }
}

struct ActiveX25519MlKem768 {
    dk: DecapsulationKey<MlKem768>,
    x25519: Box<dyn ActiveKeyExchange>,
    combined_pub: Vec<u8>,
}

impl ActiveKeyExchange for ActiveX25519MlKem768 {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, Error> {
        if peer_pub_key.len() != MLKEM768_CT_LEN + X25519_PUB_LEN {
            return Err(PeerMisbehaved::InvalidKeyShare.into());
        }
        let (ct_slice, x25519_peer) = peer_pub_key.split_at(MLKEM768_CT_LEN);
        let ct: Ciphertext<MlKem768> = ct_slice
            .try_into()
            .map_err(|_| Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare))?;
        let mlkem_ss = self.dk.decapsulate(&ct);
        let x25519_ss = self.x25519.complete(x25519_peer)?;

        let mut combined = Vec::with_capacity(64);
        combined.extend_from_slice(mlkem_ss.as_slice());
        combined.extend_from_slice(x25519_ss.secret_bytes());
        Ok(SharedSecret::from(combined.as_slice()))
    }

    fn pub_key(&self) -> &[u8] {
        &self.combined_pub
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }
}

/// Returns a `ring`-backed `rustls` `CryptoProvider` with `X25519MLKEM768`
/// placed first in `kx_groups`.
pub fn pq_crypto_provider() -> CryptoProvider {
    let mut provider = rustls::crypto::ring::default_provider();
    let mut kx_groups: Vec<&'static dyn SupportedKxGroup> =
        Vec::with_capacity(provider.kx_groups.len() + 1);
    kx_groups.push(&X25519MlKem768);
    kx_groups.extend(provider.kx_groups);
    provider.kx_groups = kx_groups;
    provider
}

/// Builds a `rustls::ClientConfig` preferring `X25519MLKEM768` first with
/// `webpki-roots` trust anchors. When `tls13_only` is true, TLS 1.2 is
/// disabled so connections cannot downgrade off TLS 1.3.
pub fn pq_client_config(tls13_only: bool) -> Result<rustls::ClientConfig, Error> {
    let provider = Arc::new(pq_crypto_provider());
    let mut root_store = rustls::RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let builder = if tls13_only {
        rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])?
    } else {
        rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
    };
    Ok(builder
        .with_root_certificates(root_store)
        .with_no_client_auth())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pq_provider_places_x25519mlkem768_first() {
        let provider = pq_crypto_provider();
        assert_eq!(
            provider.kx_groups.first().map(|g| g.name()),
            Some(NamedGroup::X25519MLKEM768)
        );
        assert!(pq_client_config(true).is_ok());
        assert!(pq_client_config(false).is_ok());
    }

    #[test]
    fn x25519mlkem768_roundtrip_derives_identical_64_byte_secret() {
        let client = X25519MlKem768.start().expect("client start");
        assert_eq!(client.group(), NamedGroup::X25519MLKEM768);
        assert_eq!(client.pub_key().len(), MLKEM768_EK_LEN + X25519_PUB_LEN);

        let server = X25519MlKem768
            .start_and_complete(client.pub_key())
            .expect("server encapsulate");
        assert_eq!(server.group, NamedGroup::X25519MLKEM768);
        assert_eq!(server.pub_key.len(), MLKEM768_CT_LEN + X25519_PUB_LEN);
        assert_eq!(server.secret.secret_bytes().len(), 64);

        let client_secret = client
            .complete(&server.pub_key)
            .expect("client decapsulate");
        assert_eq!(client_secret.secret_bytes(), server.secret.secret_bytes());
    }

    #[test]
    fn x25519mlkem768_rejects_truncated_peer_shares() {
        assert!(X25519MlKem768.start_and_complete(&[0u8; 32]).is_err());
        let client = X25519MlKem768.start().expect("client start");
        assert!(client.complete(&[0u8; 32]).is_err());
    }
}
