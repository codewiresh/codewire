//! Authenticated envelopes for persisted OIDC Ed25519 signing seeds.
//!
//! Version 1 encrypts the 32-byte seed locally under a file-mounted KEK
//! keyring with `(kid, public_key)` bound into AEAD AAD. Version 2 wraps the
//! 32-byte seed through OpenBao Transit using a non-exportable, derived
//! AES-256-GCM96 key with `(kid, public_key)` bound into the derivation
//! context.

use std::fmt;
use std::path::Path;
use std::sync::Arc;

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use codewire_protected_store::openbao_workload_identity::KubernetesOpenBaoWorkloadIdentity;
use codewire_server_core::kek::{KekKeyring, KekKeyringError};
use ed25519_dalek::SigningKey as Ed25519SigningKey;
use rand::RngCore;
use zeroize::Zeroizing;

mod transit;
pub use transit::{
    DEFAULT_TRANSIT_KEY, FORMAT_V2, OpenBaoTransitSigningClient, OpenBaoTransitSigningConfig,
    TransitEnvelopeClient,
};

/// Local AES-GCM database envelope format.
pub const FORMAT_V1: i16 = 1;
const NONCE_LEN: usize = 12;
const SEED_LEN: usize = 32;
const AAD_DOMAIN_V1: &[u8] = b"codewire/idp/ed25519-seed-envelope/v1\0";

/// A value-blind error. Its display form is deliberately restricted to the
/// failure class and non-secret row/envelope identifiers.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct EnvelopeError {
    class: &'static str,
    kid: Option<String>,
    kek_id: Option<String>,
    format: Option<i16>,
}

impl EnvelopeError {
    pub(crate) fn keyring(class: &'static str, kek_id: Option<&str>) -> Self {
        Self {
            class,
            kid: None,
            kek_id: kek_id.map(str::to_owned),
            format: None,
        }
    }

    pub(crate) fn envelope(class: &'static str, kid: &str, kek_id: &str, format: i16) -> Self {
        Self {
            class,
            kid: Some(kid.to_owned()),
            kek_id: Some(kek_id.to_owned()),
            format: Some(format),
        }
    }

    pub fn failure_class(&self) -> &'static str {
        self.class
    }

    /// Whether this error reflects a transient OpenBao connectivity or
    /// workload-identity blip where a recently cached signer may be served
    /// during the grace window.
    pub fn is_transient_unavailable(&self) -> bool {
        matches!(
            self.class,
            "openbao-workload-identity-unavailable"
                | "openbao-auth-unavailable"
                | "openbao-decrypt-unavailable"
        )
    }
}

impl fmt::Display for EnvelopeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "jwk-envelope failure_class={}", self.class)?;
        if let Some(kid) = &self.kid {
            write!(f, " kid={kid:?}")?;
        }
        if let Some(kek_id) = &self.kek_id {
            write!(f, " kek_id={kek_id:?}")?;
        }
        if let Some(format) = self.format {
            write!(f, " format={format}")?;
        }
        Ok(())
    }
}

impl std::error::Error for EnvelopeError {}

/// The complete persisted representation of one encrypted signing seed.
#[derive(Clone, Eq, PartialEq)]
pub struct JwkEnvelope {
    pub ciphertext: Vec<u8>,
    pub nonce: Vec<u8>,
    pub kek_id: String,
    pub format: i16,
}

impl fmt::Debug for JwkEnvelope {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("JwkEnvelope")
            .field("ciphertext", &"[REDACTED]")
            .field("ciphertext_len", &self.ciphertext.len())
            .field("nonce", &"[REDACTED]")
            .field("nonce_len", &self.nonce.len())
            .field("kek_id", &self.kek_id)
            .field("format", &self.format)
            .finish()
    }
}

/// A versioned, in-memory KEK keyring loaded from the idp-only Secret mount.
#[derive(Clone)]
pub struct SigningKekKeyring {
    inner: KekKeyring,
}

impl SigningKekKeyring {
    /// Load the keyring selected by `IDP_SIGNING_KEK_DIR` and
    /// `IDP_SIGNING_ACTIVE_KEK_ID`.
    pub fn from_env() -> Result<Self, EnvelopeError> {
        let dir = std::env::var("IDP_SIGNING_KEK_DIR")
            .map_err(|_| EnvelopeError::keyring("missing-keyring-directory", None))?;
        let active_id = std::env::var("IDP_SIGNING_ACTIVE_KEK_ID")
            .map_err(|_| EnvelopeError::keyring("missing-active-kek-id", None))?;
        Self::load(Path::new(&dir), &active_id)
    }

    /// Strictly load all versioned KEK files from a Kubernetes-compatible
    /// directory. Kubernetes's dot-prefixed atomic-writer entries are ignored;
    /// every other entry must be a canonical `vN` key file.
    pub fn load(dir: &Path, active_id: &str) -> Result<Self, EnvelopeError> {
        let inner = KekKeyring::load(dir, active_id).map_err(Self::keyring_error)?;
        Ok(Self { inner })
    }

    pub fn active_id(&self) -> &str {
        self.inner.active_id()
    }

    /// Encrypt a seed under the active KEK with a fresh 96-bit nonce.
    pub fn encrypt(
        &self,
        kid: &str,
        public_key: &[u8],
        seed: &[u8],
    ) -> Result<JwkEnvelope, EnvelopeError> {
        let format = FORMAT_V1;
        let error = |class| Self::row_error(class, kid, self.active_id(), format);
        let public: [u8; SEED_LEN] = public_key
            .try_into()
            .map_err(|_| error("invalid-public-key-length"))?;
        let seed: [u8; SEED_LEN] = seed.try_into().map_err(|_| error("invalid-seed-length"))?;
        if Ed25519SigningKey::from_bytes(&seed)
            .verifying_key()
            .to_bytes()
            != public
        {
            return Err(error("derived-public-mismatch"));
        }
        let key = self
            .inner
            .key(self.active_id())
            .ok_or_else(|| error("active-kek-not-found"))?;
        let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| error("invalid-kek-length"))?;
        let mut nonce = [0u8; NONCE_LEN];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        let aad = aad_v1(kid, &public);
        let ciphertext = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &seed,
                    aad: &aad,
                },
            )
            .map_err(|_| error("encryption-failed"))?;
        Ok(JwkEnvelope {
            ciphertext,
            nonce: nonce.to_vec(),
            kek_id: self.active_id().to_owned(),
            format,
        })
    }

    /// Decrypt and authenticate an envelope, then derive and compare the
    /// Ed25519 public key before returning the seed.
    pub fn decrypt(
        &self,
        kid: &str,
        public_key: &[u8],
        envelope: &JwkEnvelope,
    ) -> Result<[u8; 32], EnvelopeError> {
        let error = |class| Self::row_error(class, kid, &envelope.kek_id, envelope.format);
        if envelope.format != FORMAT_V1 {
            return Err(error("unknown-envelope-format"));
        }
        let public: [u8; SEED_LEN] = public_key
            .try_into()
            .map_err(|_| error("invalid-public-key-length"))?;
        let nonce: [u8; NONCE_LEN] = envelope
            .nonce
            .as_slice()
            .try_into()
            .map_err(|_| error("invalid-nonce-length"))?;
        if envelope.ciphertext.len() != SEED_LEN + 16 {
            return Err(error("invalid-ciphertext-length"));
        }
        let key = self
            .inner
            .key(&envelope.kek_id)
            .ok_or_else(|| error("unknown-kek-id"))?;
        let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| error("invalid-kek-length"))?;
        let aad = aad_v1(kid, &public);
        let plaintext = cipher
            .decrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &envelope.ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| error("authentication-failed"))?;
        let seed: [u8; SEED_LEN] = plaintext
            .as_slice()
            .try_into()
            .map_err(|_| error("invalid-plaintext-length"))?;
        if Ed25519SigningKey::from_bytes(&seed)
            .verifying_key()
            .to_bytes()
            != public
        {
            return Err(error("derived-public-mismatch"));
        }
        Ok(seed)
    }

    fn row_error(class: &'static str, kid: &str, kek_id: &str, format: i16) -> EnvelopeError {
        EnvelopeError::envelope(class, kid, kek_id, format)
    }

    fn keyring_error(error: KekKeyringError) -> EnvelopeError {
        EnvelopeError::keyring(error.failure_class(), error.kek_id())
    }
}

/// Active signing-key envelope backend: either the legacy file-mounted local
/// keyring (`FORMAT_V1`) or OpenBao Transit (`FORMAT_V2`) with optional
/// dual-read fallback to a legacy local keyring during zero-downtime migration.
#[derive(Clone)]
pub enum SigningKeyEnvelopeProvider {
    Local(SigningKekKeyring),
    Transit {
        transit: Arc<dyn TransitEnvelopeClient>,
        legacy: Option<SigningKekKeyring>,
    },
}

impl From<SigningKekKeyring> for SigningKeyEnvelopeProvider {
    fn from(keyring: SigningKekKeyring) -> Self {
        Self::Local(keyring)
    }
}

impl SigningKeyEnvelopeProvider {
    /// Load the configured signing-key envelope backend from environment
    /// variables. When any `IDP_SIGNING_BAO_*` variable is present, Transit
    /// mode is selected (failing closed if incomplete) and `IDP_SIGNING_KEK_DIR`
    /// is loaded as an optional dual-read fallback for `FORMAT_V1` rows.
    pub async fn from_env() -> Result<Self, EnvelopeError> {
        if OpenBaoTransitSigningConfig::env_requested() {
            let config = OpenBaoTransitSigningConfig::from_env()?;
            let kube_client = kube::Client::try_default()
                .await
                .map_err(|_| EnvelopeError::keyring("openbao-kube-client-unavailable", None))?;
            let identity = KubernetesOpenBaoWorkloadIdentity::from_env(
                kube_client,
                "IDP_SIGNING_BAO_AUDIENCE",
            )
            .map_err(|error| EnvelopeError::keyring(error.failure_class(), None))?;
            let transit = Arc::new(OpenBaoTransitSigningClient::new(
                config,
                Arc::new(identity),
            )?);
            let legacy = if std::env::var("IDP_SIGNING_KEK_DIR")
                .ok()
                .is_some_and(|value| !value.trim().is_empty())
            {
                Some(SigningKekKeyring::from_env()?)
            } else {
                None
            };
            Ok(Self::Transit { transit, legacy })
        } else {
            Ok(Self::Local(SigningKekKeyring::from_env()?))
        }
    }

    pub fn transit(
        transit: Arc<dyn TransitEnvelopeClient>,
        legacy: Option<SigningKekKeyring>,
    ) -> Self {
        Self::Transit { transit, legacy }
    }

    pub fn active_id(&self) -> &str {
        match self {
            Self::Local(keyring) => keyring.active_id(),
            Self::Transit { .. } => "transit",
        }
    }

    pub fn is_transit(&self) -> bool {
        matches!(self, Self::Transit { .. })
    }

    pub async fn verify_authority(&self) -> Result<(), EnvelopeError> {
        match self {
            Self::Local(_) => Ok(()),
            Self::Transit { transit, .. } => transit.verify_authority().await,
        }
    }

    pub async fn encrypt(
        &self,
        kid: &str,
        public_key: &[u8],
        seed: &[u8],
    ) -> Result<JwkEnvelope, EnvelopeError> {
        match self {
            Self::Local(keyring) => keyring.encrypt(kid, public_key, seed),
            Self::Transit { transit, .. } => {
                let error = |class| EnvelopeError::envelope(class, kid, "transit", FORMAT_V2);
                let public: [u8; SEED_LEN] = public_key
                    .try_into()
                    .map_err(|_| error("invalid-public-key-length"))?;
                let seed: [u8; SEED_LEN] =
                    seed.try_into().map_err(|_| error("invalid-seed-length"))?;
                if Ed25519SigningKey::from_bytes(&seed)
                    .verifying_key()
                    .to_bytes()
                    != public
                {
                    return Err(error("derived-public-mismatch"));
                }
                let context_b64 = transit::transit_context_b64(kid, &public);
                let ciphertext = transit.encrypt(&seed, &context_b64).await?;
                let version = transit::parse_transit_version(&ciphertext)
                    .ok_or_else(|| error("invalid-openbao-ciphertext"))?;
                Ok(JwkEnvelope {
                    ciphertext: ciphertext.into_bytes(),
                    nonce: Vec::new(),
                    kek_id: transit::transit_kek_id(version),
                    format: FORMAT_V2,
                })
            }
        }
    }

    pub async fn decrypt(
        &self,
        kid: &str,
        public_key: &[u8],
        envelope: &JwkEnvelope,
    ) -> Result<Zeroizing<[u8; 32]>, EnvelopeError> {
        let error = |class| EnvelopeError::envelope(class, kid, &envelope.kek_id, envelope.format);
        match envelope.format {
            FORMAT_V1 => {
                let keyring = match self {
                    Self::Local(keyring) => keyring,
                    Self::Transit {
                        legacy: Some(keyring),
                        ..
                    } => keyring,
                    Self::Transit { legacy: None, .. } => {
                        return Err(error("legacy-keyring-not-configured"));
                    }
                };
                keyring
                    .decrypt(kid, public_key, envelope)
                    .map(Zeroizing::new)
            }
            FORMAT_V2 => {
                let transit = match self {
                    Self::Transit { transit, .. } => transit,
                    Self::Local(_) => return Err(error("transit-not-configured")),
                };
                let public: [u8; SEED_LEN] = public_key
                    .try_into()
                    .map_err(|_| error("invalid-public-key-length"))?;
                if !envelope.nonce.is_empty() {
                    return Err(error("invalid-nonce-length"));
                }
                let ciphertext = std::str::from_utf8(&envelope.ciphertext)
                    .map_err(|_| error("invalid-openbao-ciphertext"))?;
                let version = transit::parse_transit_version(ciphertext)
                    .ok_or_else(|| error("invalid-openbao-ciphertext"))?;
                if envelope.kek_id != transit::transit_kek_id(version) {
                    return Err(error("openbao-version-mismatch"));
                }
                let context_b64 = transit::transit_context_b64(kid, &public);
                let seed = transit.decrypt(ciphertext, &context_b64).await?;
                if Ed25519SigningKey::from_bytes(&seed)
                    .verifying_key()
                    .to_bytes()
                    != public
                {
                    return Err(error("derived-public-mismatch"));
                }
                Ok(seed)
            }
            _ => Err(error("unknown-envelope-format")),
        }
    }

    /// Authenticate and rewrap an envelope under the active backend/version.
    /// Returns `Ok(None)` when the row is already wrapped under the active
    /// backend and key version.
    pub async fn rewrap(
        &self,
        kid: &str,
        public_key: &[u8],
        envelope: &JwkEnvelope,
    ) -> Result<Option<JwkEnvelope>, EnvelopeError> {
        let seed = self.decrypt(kid, public_key, envelope).await?;
        match self {
            Self::Local(keyring) => {
                if envelope.format == FORMAT_V1 && envelope.kek_id == keyring.active_id() {
                    return Ok(None);
                }
                keyring.encrypt(kid, public_key, seed.as_ref()).map(Some)
            }
            Self::Transit { transit, .. } => match envelope.format {
                FORMAT_V1 => self.encrypt(kid, public_key, seed.as_ref()).await.map(Some),
                FORMAT_V2 => {
                    let error =
                        |class| EnvelopeError::envelope(class, kid, &envelope.kek_id, FORMAT_V2);
                    let public: [u8; SEED_LEN] = public_key
                        .try_into()
                        .map_err(|_| error("invalid-public-key-length"))?;
                    let ciphertext = std::str::from_utf8(&envelope.ciphertext)
                        .map_err(|_| error("invalid-openbao-ciphertext"))?;
                    let context_b64 = transit::transit_context_b64(kid, &public);
                    let rewrapped = transit.rewrap(ciphertext, &context_b64).await?;
                    let new_version = transit::parse_transit_version(&rewrapped)
                        .ok_or_else(|| error("invalid-openbao-ciphertext"))?;
                    let new_kek_id = transit::transit_kek_id(new_version);
                    if new_kek_id == envelope.kek_id {
                        return Ok(None);
                    }
                    Ok(Some(JwkEnvelope {
                        ciphertext: rewrapped.into_bytes(),
                        nonce: Vec::new(),
                        kek_id: new_kek_id,
                        format: FORMAT_V2,
                    }))
                }
                _ => Err(EnvelopeError::envelope(
                    "unknown-envelope-format",
                    kid,
                    &envelope.kek_id,
                    envelope.format,
                )),
            },
        }
    }
}

fn aad_v1(kid: &str, public_key: &[u8; 32]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(AAD_DOMAIN_V1.len() + 8 + kid.len() + public_key.len());
    aad.extend_from_slice(AAD_DOMAIN_V1);
    aad.extend_from_slice(&(kid.len() as u64).to_be_bytes());
    aad.extend_from_slice(kid.as_bytes());
    aad.extend_from_slice(public_key);
    aad
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;

    fn make_keyring(hex: &str) -> (SigningKekKeyring, std::path::PathBuf) {
        static SEQUENCE: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "codewire-idp-kek-test-{}-{}",
            std::process::id(),
            SEQUENCE.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&dir).unwrap();
        fs::write(dir.join("v1"), hex).unwrap();
        let keyring = SigningKekKeyring::load(&dir, "v1").unwrap();
        (keyring, dir)
    }

    fn fixture() -> ([u8; 32], [u8; 32]) {
        let seed = [7u8; 32];
        let public = Ed25519SigningKey::from_bytes(&seed)
            .verifying_key()
            .to_bytes();
        (seed, public)
    }

    #[test]
    fn envelope_debug_redacts_ciphertext_and_nonce() {
        let envelope = JwkEnvelope {
            ciphertext: b"ciphertext-secret-marker".to_vec(),
            nonce: b"nonce-marker".to_vec(),
            kek_id: "v1".into(),
            format: FORMAT_V1,
        };

        let diagnostic = format!("{envelope:?}");
        assert!(!diagnostic.contains("ciphertext-secret-marker"));
        assert!(!diagnostic.contains("nonce-marker"));
        assert!(diagnostic.contains("ciphertext_len: 24"));
        assert!(diagnostic.contains("nonce_len: 12"));
        assert!(diagnostic.contains("[REDACTED]"));
    }

    #[test]
    fn v1_round_trip_uses_fresh_random_nonces() {
        let (keyring, dir) =
            make_keyring("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
        let (seed, public) = fixture();
        let first = keyring.encrypt("codewire-1", &public, &seed).unwrap();
        let second = keyring.encrypt("codewire-1", &public, &seed).unwrap();
        assert_ne!(first.nonce, second.nonce);
        assert_ne!(first.ciphertext, second.ciphertext);
        assert_eq!(
            keyring.decrypt("codewire-1", &public, &first).unwrap(),
            seed
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn rejects_every_authenticated_or_structural_corruption_class() {
        let (keyring, dir) =
            make_keyring("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
        let (seed, public) = fixture();
        let envelope = keyring.encrypt("codewire-2", &public, &seed).unwrap();

        let mut wrong_format = envelope.clone();
        wrong_format.format = 2;
        assert!(
            keyring
                .decrypt("codewire-2", &public, &wrong_format)
                .is_err()
        );

        let mut wrong_id = envelope.clone();
        wrong_id.kek_id = "v2".into();
        assert!(keyring.decrypt("codewire-2", &public, &wrong_id).is_err());

        let mut wrong_nonce = envelope.clone();
        wrong_nonce.nonce[0] ^= 1;
        assert!(
            keyring
                .decrypt("codewire-2", &public, &wrong_nonce)
                .is_err()
        );
        wrong_nonce.nonce.pop();
        assert!(
            keyring
                .decrypt("codewire-2", &public, &wrong_nonce)
                .is_err()
        );

        let mut wrong_ciphertext = envelope.clone();
        wrong_ciphertext.ciphertext[0] ^= 1;
        assert!(
            keyring
                .decrypt("codewire-2", &public, &wrong_ciphertext)
                .is_err()
        );
        wrong_ciphertext.ciphertext.pop();
        assert!(
            keyring
                .decrypt("codewire-2", &public, &wrong_ciphertext)
                .is_err()
        );

        let other_public = Ed25519SigningKey::from_bytes(&[8u8; 32])
            .verifying_key()
            .to_bytes();
        assert!(
            keyring
                .decrypt("codewire-2", &other_public, &envelope)
                .is_err()
        );
        assert!(
            keyring
                .decrypt("codewire-other", &public, &envelope)
                .is_err()
        );

        let (wrong_keyring, wrong_dir) =
            make_keyring("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
        assert!(
            wrong_keyring
                .decrypt("codewire-2", &public, &envelope)
                .is_err()
        );
        fs::remove_dir_all(dir).unwrap();
        fs::remove_dir_all(wrong_dir).unwrap();
    }

    #[test]
    fn strict_keyring_parser_is_value_blind() {
        for (name, value) in [
            ("short", "00"),
            (
                "uppercase",
                "000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F",
            ),
            (
                "newline",
                "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f\n",
            ),
        ] {
            static SEQUENCE: AtomicU64 = AtomicU64::new(1000);
            let dir = std::env::temp_dir().join(format!(
                "codewire-idp-kek-invalid-{name}-{}-{}",
                std::process::id(),
                SEQUENCE.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&dir).unwrap();
            fs::write(dir.join("v1"), value).unwrap();
            let error = match SigningKekKeyring::load(&dir, "v1") {
                Ok(_) => panic!("invalid key file unexpectedly loaded"),
                Err(error) => error,
            };
            let rendered = error.to_string();
            assert!(rendered.contains("failure_class=key-file-format"));
            assert!(!rendered.contains(value));
            fs::remove_dir_all(dir).unwrap();
        }
    }

    struct FakeTransit {
        version: std::sync::atomic::AtomicU32,
        decrypt_calls: AtomicU64,
        fail_decrypt_class: std::sync::Mutex<Option<&'static str>>,
    }

    impl FakeTransit {
        fn new(version: u32) -> Self {
            Self {
                version: std::sync::atomic::AtomicU32::new(version),
                decrypt_calls: AtomicU64::new(0),
                fail_decrypt_class: std::sync::Mutex::new(None),
            }
        }
    }

    #[async_trait::async_trait]
    impl TransitEnvelopeClient for FakeTransit {
        async fn verify_authority(&self) -> Result<(), EnvelopeError> {
            Ok(())
        }

        async fn encrypt(
            &self,
            plaintext: &[u8; 32],
            context_b64: &str,
        ) -> Result<String, EnvelopeError> {
            use base64::Engine as _;
            let v = self.version.load(Ordering::Relaxed);
            let mut combined = Vec::from(plaintext.as_slice());
            combined.extend_from_slice(context_b64.as_bytes());
            Ok(format!(
                "vault:v{v}:{}",
                base64::engine::general_purpose::STANDARD.encode(combined)
            ))
        }

        async fn decrypt(
            &self,
            ciphertext: &str,
            context_b64: &str,
        ) -> Result<Zeroizing<[u8; 32]>, EnvelopeError> {
            use base64::Engine as _;
            self.decrypt_calls.fetch_add(1, Ordering::Relaxed);
            if let Some(class) = *self.fail_decrypt_class.lock().unwrap() {
                return Err(EnvelopeError::keyring(class, None));
            }
            let payload = ciphertext
                .split_once(':')
                .and_then(|(_, rest)| rest.split_once(':'))
                .map(|(_, body)| body)
                .ok_or_else(|| EnvelopeError::keyring("invalid-openbao-ciphertext", None))?;
            let decoded = base64::engine::general_purpose::STANDARD
                .decode(payload)
                .map_err(|_| EnvelopeError::keyring("openbao-decrypt-rejected", None))?;
            if decoded.len() < 32 || &decoded[32..] != context_b64.as_bytes() {
                return Err(EnvelopeError::keyring("openbao-decrypt-rejected", None));
            }
            let seed: [u8; 32] = decoded[..32].try_into().unwrap();
            Ok(Zeroizing::new(seed))
        }

        async fn rewrap(
            &self,
            ciphertext: &str,
            context_b64: &str,
        ) -> Result<String, EnvelopeError> {
            let seed = self.decrypt(ciphertext, context_b64).await?;
            self.encrypt(&seed, context_b64).await
        }
    }

    #[tokio::test]
    async fn transit_v2_round_trip_dual_read_and_rewrap() {
        let (legacy, dir) =
            make_keyring("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
        let (seed, public) = fixture();
        let v1_envelope = legacy.encrypt("codewire-10", &public, &seed).unwrap();

        let fake = Arc::new(FakeTransit::new(1));
        let provider = SigningKeyEnvelopeProvider::transit(fake.clone(), Some(legacy));

        // Dual-read: existing V1 row decrypts cleanly via legacy keyring.
        let unwrapped_v1 = provider
            .decrypt("codewire-10", &public, &v1_envelope)
            .await
            .unwrap();
        assert_eq!(*unwrapped_v1, seed);
        assert_eq!(fake.decrypt_calls.load(Ordering::Relaxed), 0);

        // Migration rewrap: V1 -> V2 (transit:v1).
        let v2_envelope = provider
            .rewrap("codewire-10", &public, &v1_envelope)
            .await
            .unwrap()
            .expect("v1 row must rewrap to v2");
        assert_eq!(v2_envelope.format, FORMAT_V2);
        assert_eq!(v2_envelope.kek_id, "transit:v1");
        assert!(v2_envelope.nonce.is_empty());

        // V2 decrypts cleanly and enforces context binding.
        let unwrapped_v2 = provider
            .decrypt("codewire-10", &public, &v2_envelope)
            .await
            .unwrap();
        assert_eq!(*unwrapped_v2, seed);
        assert!(
            provider
                .decrypt("codewire-other", &public, &v2_envelope)
                .await
                .is_err()
        );

        // Rewrap at latest version is a no-op; after key rotation it upgrades to transit:v2.
        assert!(
            provider
                .rewrap("codewire-10", &public, &v2_envelope)
                .await
                .unwrap()
                .is_none()
        );
        fake.version.store(2, Ordering::Relaxed);
        let v2_rotated = provider
            .rewrap("codewire-10", &public, &v2_envelope)
            .await
            .unwrap()
            .expect("v2 row must upgrade after key rotation");
        assert_eq!(v2_rotated.kek_id, "transit:v2");

        // Pure Transit mode without legacy keyring rejects V1 rows fail-closed.
        let pure_transit = SigningKeyEnvelopeProvider::transit(fake, None);
        let err = pure_transit
            .decrypt("codewire-10", &public, &v1_envelope)
            .await
            .unwrap_err();
        assert_eq!(err.failure_class(), "legacy-keyring-not-configured");

        // Structural rejections on V2 envelopes.
        let mut with_nonce = v2_envelope.clone();
        with_nonce.nonce = vec![1; 12];
        assert!(
            pure_transit
                .decrypt("codewire-10", &public, &with_nonce)
                .await
                .is_err()
        );
        let mut wrong_version = v2_envelope.clone();
        wrong_version.kek_id = "transit:v9".into();
        assert!(
            pure_transit
                .decrypt("codewire-10", &public, &wrong_version)
                .await
                .is_err()
        );

        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn transit_config_rejects_insecure_origins_and_invalid_segments() {
        let valid = OpenBaoTransitSigningConfig::new(
            "https://openbao.example.test".parse().unwrap(),
            "k8s-dev".into(),
            "codewire-idp-role".into(),
            "codewire-idp-dev".into(),
            DEFAULT_TRANSIT_KEY.into(),
            "cluster-123".into(),
        );
        assert!(valid.is_ok());
        assert!(
            OpenBaoTransitSigningConfig::new(
                "http://openbao.example.test".parse().unwrap(),
                "k8s-dev".into(),
                "codewire-idp-role".into(),
                "codewire-idp-dev".into(),
                DEFAULT_TRANSIT_KEY.into(),
                "cluster-123".into(),
            )
            .is_err()
        );
        assert!(
            OpenBaoTransitSigningConfig::new(
                "http://127.0.0.1:8200".parse().unwrap(),
                "k8s-dev".into(),
                "codewire-idp-role".into(),
                "codewire-idp-dev".into(),
                DEFAULT_TRANSIT_KEY.into(),
                "cluster-123".into(),
            )
            .is_ok()
        );
        assert!(
            OpenBaoTransitSigningConfig::new(
                "https://openbao.example.test".parse().unwrap(),
                "../bad".into(),
                "codewire-idp-role".into(),
                "codewire-idp-dev".into(),
                DEFAULT_TRANSIT_KEY.into(),
                "cluster-123".into(),
            )
            .is_err()
        );
    }
}
