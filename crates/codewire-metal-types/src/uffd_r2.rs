//! Wire types for cold R2 AEAD snapshot upload and wake.

use serde::{Deserialize, Serialize};

use crate::uffd::ChunkManifest;

/// Cold R2 AEAD chunk wake configuration embedded in `LaunchMode::UffdLazyWake`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct R2WakeSource {
    /// Internal R2/S3 HTTP gateway URL (`http://<host>[:<port>][/<prefix>]`).
    pub r2_gateway_url: String,
    /// Bucket/key prefix under which tenant chunks are stored.
    pub key_prefix: String,
    /// Pinned sparse [`ChunkManifest`] describing every non-zero chunk.
    pub manifest: ChunkManifest,
    /// 64-character hex-encoded AES-256-GCM DEK (redacted in `Debug`).
    pub dek_hex: String,
}

impl std::fmt::Debug for R2WakeSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("R2WakeSource")
            .field("r2_gateway_url", &self.r2_gateway_url)
            .field("key_prefix", &self.key_prefix)
            .field("manifest_snapshot_id", &self.manifest.snapshot_id)
            .field("dek_hex", &"[REDACTED]")
            .finish()
    }
}

/// Request body for `POST /v1/snapshots/{snapshot_id}/upload-r2`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UploadSnapshotR2Request {
    pub r2_gateway_url: String,
    pub key_prefix: String,
    /// 64-character hex-encoded AES-256-GCM DEK (redacted in `Debug`).
    pub dek_hex: String,
}

impl std::fmt::Debug for UploadSnapshotR2Request {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UploadSnapshotR2Request")
            .field("r2_gateway_url", &self.r2_gateway_url)
            .field("key_prefix", &self.key_prefix)
            .field("dek_hex", &"[REDACTED]")
            .finish()
    }
}

/// Receipt returned by `POST /v1/snapshots/{snapshot_id}/upload-r2`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UploadSnapshotR2Response {
    pub snapshot_id: String,
    pub organization_id: String,
    pub key_prefix: String,
    pub uploaded_chunks: usize,
    pub total_ciphertext_bytes: u64,
    pub manifest: ChunkManifest,
}
