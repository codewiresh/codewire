//! Shared EROFS per-layer cache constants, flattening planner, and
//! authenticated Phase-1 guest-to-host opaque `.erofs` upload framing
//! (`For #8109`, Wave 1B 3b).
//!
//! The bare-metal host never parses OCI tar/gzip streams or mounts `.erofs`
//! blobs. The disposable Phase-1 KVM Pull VM converts each OCI layer (or
//! flattened upper-layer group when an image exceeds [`MAX_EROFS_LAYER_DISKS`])
//! into an uncompressed read-only `.erofs` image and streams the opaque bytes
//! to the host over an authenticated hybrid-vsock channel.

use std::ops::Range;

use hmac::{Hmac, Mac as _};
use sha2::{Digest as _, Sha256};
use thiserror::Error;
use uuid::Uuid;

use crate::Sha256Value;

type HmacSha256 = Hmac<Sha256>;

/// Maximum direct read-only `virtio-blk` EROFS layer disks attached to a
/// Phase-2 guest. Deep OCI images with more than 8 layers flatten upper layers
/// inside the Phase-1 KVM Pull VM so the guest never mounts more than 8 layers.
pub const MAX_EROFS_LAYER_DISKS: usize = 8;

/// Virtio-blk serials for EROFS layer disks (`CWLAYER0`..`CWLAYER7`).
pub const EROFS_LAYER_DISK_SERIALS: [&str; MAX_EROFS_LAYER_DISKS] = [
    "CWLAYER0", "CWLAYER1", "CWLAYER2", "CWLAYER3", "CWLAYER4", "CWLAYER5", "CWLAYER6", "CWLAYER7",
];

/// Cloud Hypervisor `--disk id=...` identifiers for EROFS layer disks.
pub const EROFS_LAYER_DISK_IDS: [&str; MAX_EROFS_LAYER_DISKS] = [
    "cw-layer-0",
    "cw-layer-1",
    "cw-layer-2",
    "cw-layer-3",
    "cw-layer-4",
    "cw-layer-5",
    "cw-layer-6",
    "cw-layer-7",
];

/// Writable tmpfs parent directory inside the Phase-2 guest where EROFS layer
/// disks are mounted read-only (`/run/codewire/erofs-layers/0`..`7`).
pub const EROFS_LAYER_MOUNT_ROOT: &str = "/run/codewire/erofs-layers";

/// Hybrid-vsock port on which the host listens (`<vsock.sock>_7787`) during a
/// Phase-1 OCI pull to receive opaque `.erofs` layer blobs and the final
/// ordered layer-key manifest from the guest.
pub const GUEST_EROFS_UPLOAD_VSOCK_PORT: u32 = 7_787;

/// Maximum number of already-cached layer digest hints passed from host to
/// Phase-1 guest in `HostedOciPull`.
pub const MAX_CACHED_EROFS_LAYERS_HINT: usize = 256;

/// EROFS block size (4 KiB). Every valid `.erofs` image size is a positive
/// multiple of this value.
pub const EROFS_BLOCK_SIZE: u64 = 4096;

/// Wire magic for an opaque `.erofs` layer blob upload frame.
pub const EROFS_UPLOAD_LAYER_MAGIC: [u8; 8] = *b"CWEROFS1";
/// Wire magic for the final ordered layer-key manifest frame.
pub const EROFS_UPLOAD_MANIFEST_MAGIC: [u8; 8] = *b"CWEROFSM";
/// Wire acknowledgement returned by the host after sealing a frame.
pub const EROFS_UPLOAD_ACK_OK: &[u8; 3] = b"OK\n";
/// Wire error reply returned by the host if a frame is rejected.
pub const EROFS_UPLOAD_ACK_ERR: &[u8; 4] = b"ERR\n";

/// Fixed byte length of a layer upload header:
/// `magic (8) + key_hex (64) + size_bytes (8) + hmac (32) = 112`.
pub const EROFS_LAYER_HEADER_LEN: usize = 8 + 64 + 8 + 32;

const EROFS_LAYER_KEY_DOMAIN: &[u8] = b"codewire-erofs-layer-v2\0";
const EROFS_UPLOAD_KEY_DOMAIN: &[u8] = b"codewire-erofs-upload-key-v1\0";
const EROFS_UPLOAD_LAYER_MAC_DOMAIN: &[u8] = b"codewire-erofs-upload-layer-v1\0";
const EROFS_UPLOAD_MANIFEST_MAC_DOMAIN: &[u8] = b"codewire-erofs-upload-manifest-v1\0";

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ErofsProtocolError {
    #[error("invalid EROFS upload key")]
    InvalidKey,
    #[error("invalid EROFS upload frame magic")]
    InvalidMagic,
    #[error("invalid EROFS layer digest")]
    InvalidDigest,
    #[error("invalid EROFS layer size")]
    InvalidSize,
    #[error("invalid EROFS layer count")]
    InvalidLayerCount,
    #[error("EROFS upload frame HMAC verification failed")]
    InvalidMac,
}

/// Returns the virtio-blk serial (`CWLAYER0`..`CWLAYER7`) for `index`.
pub fn erofs_layer_disk_serial(index: usize) -> Option<&'static str> {
    EROFS_LAYER_DISK_SERIALS.get(index).copied()
}

/// Returns the Cloud Hypervisor disk id (`cw-layer-0`..`cw-layer-7`) for `index`.
pub fn erofs_layer_disk_id(index: usize) -> Option<&'static str> {
    EROFS_LAYER_DISK_IDS.get(index).copied()
}

/// Returns true if `value` is a valid 64-character lowercase hex SHA-256 digest.
pub fn is_valid_layer_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Deterministic content-addressed cache key for an `.erofs` blob built from
/// one OCI layer diff-ID or a flattened upper-layer group of diff-IDs.
///
/// `preserve_lower_whiteouts` MUST be included in the key because base layers
/// (`group_idx == 0`, `false`) strip OCI whiteout entries while upper layers
/// (`group_idx > 0`, `true`) emit overlayfs whiteout markers. Omitting it
/// allows a base-layer pull to collide with and poison an upper layer's cache
/// entry, resurrecting deleted files from lower layers.
pub fn erofs_layer_cache_key(
    diff_ids: &[Sha256Value],
    preserve_lower_whiteouts: bool,
) -> Sha256Value {
    let mut hasher = Sha256::new();
    hasher.update(EROFS_LAYER_KEY_DOMAIN);
    hasher.update([u8::from(preserve_lower_whiteouts)]);
    let count = u32::try_from(diff_ids.len()).unwrap_or(u32::MAX);
    hasher.update(count.to_le_bytes());
    for diff_id in diff_ids {
        hasher.update(diff_id.as_bytes());
    }
    Sha256Value::from_bytes(hasher.finalize().into())
}

/// Partition `layer_count` OCI layers (bottom-to-top, `0..layer_count`) into
/// at most `max_layers` contiguous EROFS layer groups.
///
/// When `layer_count <= max_layers`, each layer gets its own 1-element group so
/// every layer is cached independently. When `layer_count > max_layers`, the
/// bottom `max_layers - 1` base layers stay individual (maximizing cross-image
/// cache hits on OS/runtime base layers) and the upper layers
/// `(max_layers - 1)..layer_count` are flattened into one group inside Phase 1.
pub fn plan_erofs_layer_groups(layer_count: usize, max_layers: usize) -> Vec<Range<usize>> {
    if layer_count == 0 || max_layers == 0 {
        return Vec::new();
    }
    if layer_count <= max_layers {
        return (0..layer_count).map(|i| i..(i + 1)).collect();
    }
    let individual = max_layers - 1;
    let mut groups = Vec::with_capacity(max_layers);
    for i in 0..individual {
        groups.push(i..(i + 1));
    }
    groups.push(individual..layer_count);
    groups
}

/// Session-scoped HMAC key authenticating opaque `.erofs` layer uploads from a
/// disposable Phase-1 KVM Pull VM to its host supervisor.
#[derive(Clone)]
pub struct ErofsUploadKey([u8; 32]);

impl Drop for ErofsUploadKey {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.0);
    }
}

impl ErofsUploadKey {
    pub fn derive(token: &str, vm_id: Uuid, generation: u64) -> Result<Self, ErofsProtocolError> {
        if token.is_empty() || vm_id.is_nil() || generation == 0 {
            return Err(ErofsProtocolError::InvalidKey);
        }
        let mut mac = HmacSha256::new_from_slice(token.as_bytes())
            .map_err(|_| ErofsProtocolError::InvalidKey)?;
        mac.update(EROFS_UPLOAD_KEY_DOMAIN);
        mac.update(vm_id.as_bytes());
        mac.update(&generation.to_le_bytes());
        Ok(Self(mac.finalize().into_bytes().into()))
    }

    pub fn to_hex(&self) -> String {
        let mut out = String::with_capacity(64);
        for byte in self.0 {
            use std::fmt::Write as _;
            let _ = write!(out, "{byte:02x}");
        }
        out
    }

    pub fn from_hex(hex: &str) -> Result<Self, ErofsProtocolError> {
        if !is_valid_layer_digest(hex) {
            return Err(ErofsProtocolError::InvalidKey);
        }
        let mut bytes = [0_u8; 32];
        let (pairs, _) = hex.as_bytes().as_chunks::<2>();
        for (slot, pair) in bytes.iter_mut().zip(pairs) {
            let text = std::str::from_utf8(pair).map_err(|_| ErofsProtocolError::InvalidKey)?;
            *slot = u8::from_str_radix(text, 16).map_err(|_| ErofsProtocolError::InvalidKey)?;
        }
        Ok(Self(bytes))
    }

    pub fn encode_layer_header(
        &self,
        key_hex: &str,
        size_bytes: u64,
    ) -> Result<[u8; EROFS_LAYER_HEADER_LEN], ErofsProtocolError> {
        if !is_valid_layer_digest(key_hex) {
            return Err(ErofsProtocolError::InvalidDigest);
        }
        if size_bytes == 0 || !size_bytes.is_multiple_of(EROFS_BLOCK_SIZE) {
            return Err(ErofsProtocolError::InvalidSize);
        }
        let mut buf = [0_u8; EROFS_LAYER_HEADER_LEN];
        buf[0..8].copy_from_slice(&EROFS_UPLOAD_LAYER_MAGIC);
        buf[8..72].copy_from_slice(key_hex.as_bytes());
        buf[72..80].copy_from_slice(&size_bytes.to_le_bytes());
        let tag = self.layer_mac(&buf[0..80]);
        buf[80..112].copy_from_slice(&tag);
        Ok(buf)
    }

    pub fn verify_layer_header(
        &self,
        header: &[u8; EROFS_LAYER_HEADER_LEN],
        max_layer_bytes: u64,
    ) -> Result<(String, u64), ErofsProtocolError> {
        if header[0..8] != EROFS_UPLOAD_LAYER_MAGIC {
            return Err(ErofsProtocolError::InvalidMagic);
        }
        let mut mac = HmacSha256::new_from_slice(&self.0).expect("HMAC accepts any key length");
        mac.update(EROFS_UPLOAD_LAYER_MAC_DOMAIN);
        mac.update(&header[0..80]);
        mac.verify_slice(&header[80..112])
            .map_err(|_| ErofsProtocolError::InvalidMac)?;

        let key_hex =
            std::str::from_utf8(&header[8..72]).map_err(|_| ErofsProtocolError::InvalidDigest)?;
        if !is_valid_layer_digest(key_hex) {
            return Err(ErofsProtocolError::InvalidDigest);
        }
        let size_bytes = u64::from_le_bytes(header[72..80].try_into().expect("8 bytes"));
        if size_bytes == 0
            || size_bytes > max_layer_bytes
            || !size_bytes.is_multiple_of(EROFS_BLOCK_SIZE)
        {
            return Err(ErofsProtocolError::InvalidSize);
        }
        Ok((key_hex.to_owned(), size_bytes))
    }

    pub fn encode_manifest_frame(
        &self,
        layer_keys: &[String],
    ) -> Result<Vec<u8>, ErofsProtocolError> {
        if layer_keys.is_empty() || layer_keys.len() > MAX_EROFS_LAYER_DISKS {
            return Err(ErofsProtocolError::InvalidLayerCount);
        }
        for key in layer_keys {
            if !is_valid_layer_digest(key) {
                return Err(ErofsProtocolError::InvalidDigest);
            }
        }
        let body_len = 8 + 1 + layer_keys.len() * 64;
        let mut out = Vec::with_capacity(body_len + 32);
        out.extend_from_slice(&EROFS_UPLOAD_MANIFEST_MAGIC);
        out.push(u8::try_from(layer_keys.len()).expect("layer_keys <= MAX_EROFS_LAYER_DISKS"));
        for key in layer_keys {
            out.extend_from_slice(key.as_bytes());
        }
        let mut mac = HmacSha256::new_from_slice(&self.0).expect("HMAC accepts any key length");
        mac.update(EROFS_UPLOAD_MANIFEST_MAC_DOMAIN);
        mac.update(&out);
        out.extend_from_slice(&mac.finalize().into_bytes());
        Ok(out)
    }

    pub fn verify_manifest_frame(
        &self,
        count: u8,
        body_and_mac: &[u8],
    ) -> Result<Vec<String>, ErofsProtocolError> {
        let count_usize = usize::from(count);
        if count_usize == 0 || count_usize > MAX_EROFS_LAYER_DISKS {
            return Err(ErofsProtocolError::InvalidLayerCount);
        }
        let keys_len = count_usize * 64;
        if body_and_mac.len() != keys_len + 32 {
            return Err(ErofsProtocolError::InvalidLayerCount);
        }
        let mut mac = HmacSha256::new_from_slice(&self.0).expect("HMAC accepts any key length");
        mac.update(EROFS_UPLOAD_MANIFEST_MAC_DOMAIN);
        mac.update(&EROFS_UPLOAD_MANIFEST_MAGIC);
        mac.update(&[count]);
        mac.update(&body_and_mac[..keys_len]);
        mac.verify_slice(&body_and_mac[keys_len..])
            .map_err(|_| ErofsProtocolError::InvalidMac)?;

        let mut keys = Vec::with_capacity(count_usize);
        let (chunks, _) = body_and_mac[..keys_len].as_chunks::<64>();
        for chunk in chunks {
            let key = std::str::from_utf8(chunk).map_err(|_| ErofsProtocolError::InvalidDigest)?;
            if !is_valid_layer_digest(key) {
                return Err(ErofsProtocolError::InvalidDigest);
            }
            keys.push(key.to_owned());
        }
        Ok(keys)
    }

    fn layer_mac(&self, prefix: &[u8]) -> [u8; 32] {
        let mut mac = HmacSha256::new_from_slice(&self.0).expect("HMAC accepts any key length");
        mac.update(EROFS_UPLOAD_LAYER_MAC_DOMAIN);
        mac.update(prefix);
        mac.finalize().into_bytes().into()
    }
}

/// Stream an opaque sealed `.erofs` file to `stream` framed with an
/// authenticated [`EROFS_UPLOAD_LAYER_MAGIC`] header and wait for
/// [`EROFS_UPLOAD_ACK_OK`].
#[cfg(target_os = "linux")]
pub async fn send_erofs_layer_stream<S>(
    stream: &mut S,
    key: &ErofsUploadKey,
    layer_key_hex: &str,
    path: &std::path::Path,
) -> std::io::Result<u64>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let file = tokio::fs::File::open(path).await?;
    let size_bytes = file.metadata().await?.len();
    let header = key
        .encode_layer_header(layer_key_hex, size_bytes)
        .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidInput, err))?;
    stream.write_all(&header).await?;
    let mut reader = tokio::io::BufReader::with_capacity(256 * 1024, file);
    let copied = tokio::io::copy_buf(&mut reader, stream).await?;
    if copied != size_bytes {
        return Err(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "EROFS layer file size changed during upload",
        ));
    }
    stream.flush().await?;
    let mut ack = [0_u8; 3];
    stream.read_exact(&mut ack).await?;
    if &ack != EROFS_UPLOAD_ACK_OK {
        return Err(std::io::Error::other("host rejected EROFS layer upload"));
    }
    Ok(size_bytes)
}

/// Send the final ordered list of `<= 8` EROFS layer keys to `stream` framed
/// with [`EROFS_UPLOAD_MANIFEST_MAGIC`] and wait for [`EROFS_UPLOAD_ACK_OK`].
#[cfg(target_os = "linux")]
pub async fn send_erofs_manifest_stream<S>(
    stream: &mut S,
    key: &ErofsUploadKey,
    layer_keys: &[String],
) -> std::io::Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let frame = key
        .encode_manifest_frame(layer_keys)
        .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidInput, err))?;
    stream.write_all(&frame).await?;
    stream.flush().await?;
    let mut ack = [0_u8; 3];
    stream.read_exact(&mut ack).await?;
    if &ack != EROFS_UPLOAD_ACK_OK {
        return Err(std::io::Error::other("host rejected EROFS layer manifest"));
    }
    Ok(())
}

/// Connect to the host supervisor over `AF_VSOCK` (`VMADDR_CID_HOST`, `port`)
/// and upload one opaque `.erofs` layer blob.
#[cfg(target_os = "linux")]
pub async fn send_erofs_layer_vsock(
    port: u32,
    key: &ErofsUploadKey,
    layer_key_hex: &str,
    path: &std::path::Path,
) -> std::io::Result<u64> {
    let mut stream = tokio_vsock::VsockStream::connect(tokio_vsock::VsockAddr::new(
        tokio_vsock::VMADDR_CID_HOST,
        port,
    ))
    .await?;
    send_erofs_layer_stream(&mut stream, key, layer_key_hex, path).await
}

/// Connect to the host supervisor over `AF_VSOCK` (`VMADDR_CID_HOST`, `port`)
/// and send the ordered EROFS layer manifest.
#[cfg(target_os = "linux")]
pub async fn send_erofs_manifest_vsock(
    port: u32,
    key: &ErofsUploadKey,
    layer_keys: &[String],
) -> std::io::Result<()> {
    let mut stream = tokio_vsock::VsockStream::connect(tokio_vsock::VsockAddr::new(
        tokio_vsock::VMADDR_CID_HOST,
        port,
    ))
    .await?;
    send_erofs_manifest_stream(&mut stream, key, layer_keys).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn planner_keeps_up_to_8_layers_individual_and_flattens_upper_layers() {
        assert!(plan_erofs_layer_groups(0, MAX_EROFS_LAYER_DISKS).is_empty());
        assert_eq!(
            plan_erofs_layer_groups(3, MAX_EROFS_LAYER_DISKS),
            vec![0..1, 1..2, 2..3]
        );
        assert_eq!(
            plan_erofs_layer_groups(8, MAX_EROFS_LAYER_DISKS),
            vec![0..1, 1..2, 2..3, 3..4, 4..5, 5..6, 6..7, 7..8]
        );
        assert_eq!(
            plan_erofs_layer_groups(12, MAX_EROFS_LAYER_DISKS),
            vec![0..1, 1..2, 2..3, 3..4, 4..5, 5..6, 6..7, 7..12]
        );
        assert_eq!(plan_erofs_layer_groups(5, 1), vec![0..5]);
    }

    #[test]
    fn layer_cache_key_binds_order_count_and_whiteout_mode() {
        let a = Sha256Value::calculate(b"layer-a");
        let b = Sha256Value::calculate(b"layer-b");
        assert_eq!(
            erofs_layer_cache_key(&[a], false),
            erofs_layer_cache_key(&[a], false)
        );
        assert_ne!(
            erofs_layer_cache_key(&[a], false),
            erofs_layer_cache_key(&[b], false)
        );
        assert_ne!(
            erofs_layer_cache_key(&[a, b], true),
            erofs_layer_cache_key(&[b, a], true)
        );
        assert_ne!(
            erofs_layer_cache_key(&[a], false),
            erofs_layer_cache_key(&[a, b], false)
        );
        // Negative-security invariant: identical diff_ids in base-layer
        // (whiteout-stripping) vs upper-layer (whiteout-preserving) mode MUST
        // produce distinct cache keys so a base pull can never poison an upper
        // layer and resurrect deleted files.
        assert_ne!(
            erofs_layer_cache_key(&[a], false),
            erofs_layer_cache_key(&[a], true)
        );
        assert_ne!(
            erofs_layer_cache_key(&[a, b], false),
            erofs_layer_cache_key(&[a, b], true)
        );
    }

    #[test]
    fn upload_key_roundtrips_layer_and_manifest_frames() {
        let key = ErofsUploadKey::derive("pull-token-1234567890", Uuid::new_v4(), 1).unwrap();
        let hex = key.to_hex();
        let restored = ErofsUploadKey::from_hex(&hex).unwrap();

        let digest = erofs_layer_cache_key(&[Sha256Value::calculate(b"l0")], false).to_string();
        let mut header = restored.encode_layer_header(&digest, 8192).unwrap();
        let (parsed_digest, parsed_size) = key.verify_layer_header(&header, 1024 * 1024).unwrap();
        assert_eq!(parsed_digest, digest);
        assert_eq!(parsed_size, 8192);

        // Tampering with size fails MAC.
        header[72] ^= 0xff;
        assert_eq!(
            key.verify_layer_header(&header, 1024 * 1024),
            Err(ErofsProtocolError::InvalidMac)
        );

        let keys = vec![
            digest.clone(),
            erofs_layer_cache_key(&[Sha256Value::calculate(b"l1")], true).to_string(),
        ];
        let frame = restored.encode_manifest_frame(&keys).unwrap();
        assert_eq!(&frame[..8], &EROFS_UPLOAD_MANIFEST_MAGIC);
        let parsed = key.verify_manifest_frame(frame[8], &frame[9..]).unwrap();
        assert_eq!(parsed, keys);
    }
}
