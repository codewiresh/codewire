//! Per-migration 256-bit pre-shared stream key shared between orchestration and
//! `cw-metal-worker`.

use rand::{RngCore as _, rngs::OsRng};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::WorkerError;
use crate::migration::{decode_hex, encode_hex};

/// Per-migration 256-bit pre-shared stream key, zeroized on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct MigrationStreamKey {
    bytes: [u8; 32],
}

impl std::fmt::Debug for MigrationStreamKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MigrationStreamKey([REDACTED])")
    }
}

impl MigrationStreamKey {
    /// Generate a fresh random 256-bit migration stream key from the OS CSPRNG.
    pub fn generate() -> Self {
        let mut bytes = [0u8; 32];
        OsRng.fill_bytes(&mut bytes);
        Self { bytes }
    }

    /// Construct a key from raw 32-byte material.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self { bytes }
    }

    /// Borrow the raw 32-byte key material.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.bytes
    }

    /// Decode a 64-character hex string into a [`MigrationStreamKey`].
    pub fn from_hex(hex_str: &str) -> Result<Self, WorkerError> {
        let mut decoded = decode_hex(hex_str.trim()).map_err(|err| {
            WorkerError::InvalidRequest(format!("invalid migration stream_key_hex: {err}"))
        })?;
        if decoded.len() != 32 {
            decoded.zeroize();
            return Err(WorkerError::InvalidRequest(
                "migration stream_key_hex must be exactly 32 bytes (64 hex chars)".into(),
            ));
        }
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(&decoded);
        decoded.zeroize();
        Ok(Self { bytes })
    }

    /// Encode this key as lowercase hex for authenticated control-plane RPCs.
    pub fn to_hex(&self) -> String {
        encode_hex(&self.bytes)
    }
}
