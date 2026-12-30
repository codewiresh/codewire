//! Host-side content-addressed per-layer `.erofs` cache and authenticated
//! Phase-1 vsock upload receiver (`For #8109`, Wave 1B 3b).
//!
//! Security boundary:
//! - The host NEVER parses or mounts any `.erofs` file or OCI tar stream.
//! - Each `<digest>.erofs` blob is treated strictly as an opaque, read-only,
//!   4 KiB-aligned raw block file sealed to `0400`/`0444` and shared zero-copy
//!   into Phase-2 guests via `virtio-blk` (`readonly=on,direct=off`, host page
//!   cache).

use std::cmp::Reverse;
use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io;
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use codewire_vmm_guest_probe::erofs_layer::{
    EROFS_BLOCK_SIZE, EROFS_LAYER_HEADER_LEN, EROFS_UPLOAD_ACK_ERR, EROFS_UPLOAD_ACK_OK,
    EROFS_UPLOAD_LAYER_MAGIC, EROFS_UPLOAD_MANIFEST_MAGIC, ErofsUploadKey,
    MAX_CACHED_EROFS_LAYERS_HINT, MAX_EROFS_LAYER_DISKS, is_valid_layer_digest,
};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::oneshot;
use uuid::Uuid;

use crate::host::path::set_socket_private;
use crate::image_disk::ImageDiskError;

/// Subdirectory inside a Phase-1 staging output directory holding newly built
/// opaque `<digest>.erofs` blobs ready for host cache promotion.
pub const STAGED_EROFS_LAYERS_DIR: &str = "erofs-layers";

/// Default maximum number of `.erofs` layer blobs retained in the shared
/// host cache before unreferenced LRU blobs are evicted.
pub const DEFAULT_MAX_EROFS_CACHE_ENTRIES: usize = MAX_CACHED_EROFS_LAYERS_HINT;

/// Hard upper bound on configurable `.erofs` cache entry count.
pub const MAX_EROFS_CACHE_ENTRIES_CAP: usize = 1024;

/// Default maximum total bytes retained in the shared host `.erofs` layer
/// cache (32 GiB) before unreferenced LRU blobs are evicted.
pub const DEFAULT_MAX_EROFS_CACHE_BYTES: u64 = 32 * 1024 * 1024 * 1024;

/// Summary returned by [`evict_erofs_layer_cache`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ErofsEvictionStats {
    pub evicted_entries: usize,
    pub evicted_bytes: u64,
    pub retained_entries: usize,
    pub retained_bytes: u64,
}

struct CachedErofsEntry {
    digest: String,
    path: PathBuf,
    size_bytes: u64,
    mtime: SystemTime,
}

fn scan_cached_erofs_entries(cache_dir: &Path) -> Vec<CachedErofsEntry> {
    let Ok(entries) = fs::read_dir(cache_dir) else {
        return Vec::new();
    };
    let mut found = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        let Some(digest) = name_str.strip_suffix(".erofs") else {
            continue;
        };
        if !is_valid_layer_digest(digest) {
            continue;
        }
        let path = entry.path();
        if let Ok((size_bytes, mtime)) = admit_erofs_layer_file_meta(&path) {
            found.push(CachedErofsEntry {
                digest: digest.to_owned(),
                path,
                size_bytes,
                mtime,
            });
        }
    }
    found
}

/// List up to `limit` valid cached `<digest>.erofs` layer keys in `cache_dir`,
/// prioritizing the most-recently-used entries by mtime so hot shared base
/// layers stay in the Phase-1 hint set even when the cache holds more than
/// `limit` entries. Never follows symlinks or parses file contents.
pub fn list_cached_erofs_layers(cache_dir: &Path, limit: usize) -> Vec<String> {
    if limit == 0 {
        return Vec::new();
    }
    let mut entries = scan_cached_erofs_entries(cache_dir);
    entries.sort_by(|a, b| {
        Reverse(a.mtime)
            .cmp(&Reverse(b.mtime))
            .then_with(|| a.digest.cmp(&b.digest))
    });
    entries.truncate(limit);
    let mut keys: Vec<String> = entries.into_iter().map(|e| e.digest).collect();
    keys.sort();
    keys
}

/// Best-effort mtime refresh on an admitted opaque `.erofs` layer file without
/// following symlinks or opening for write. Keeps hot shared base layers at
/// the front of the LRU across cross-image hits.
pub fn touch_erofs_layer_file(path: &Path) {
    let Ok(file) = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
    else {
        return;
    };
    if let Ok(meta) = file.metadata()
        && meta.file_type().is_file()
    {
        // Best-effort: fails with EPERM when called by a non-owner UID.
        let _ = file.set_modified(SystemTime::now());
    }
}

fn admit_erofs_layer_file_meta(path: &Path) -> Result<(u64, SystemTime), ImageDiskError> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(ImageDiskError::InvalidRecord(
            "EROFS layer is not a regular file".to_owned(),
        ));
    }
    let mode = meta.permissions().mode() & 0o777;
    if mode & 0o222 != 0 {
        return Err(ImageDiskError::InvalidRecord(
            "EROFS layer must be read-only".to_owned(),
        ));
    }
    let len = meta.len();
    if len == 0 || !len.is_multiple_of(EROFS_BLOCK_SIZE) {
        return Err(ImageDiskError::InvalidRecord(
            "EROFS layer size must be a positive multiple of 4096 bytes".to_owned(),
        ));
    }
    let mtime = meta.modified().unwrap_or(UNIX_EPOCH);
    Ok((len, mtime))
}

/// Admit an opaque read-only `.erofs` layer file without parsing it.
/// Fails closed on symlinks, non-regular files, writable permissions, empty
/// files, or non-4 KiB-aligned sizes.
pub fn admit_erofs_layer_file(path: &Path) -> Result<u64, ImageDiskError> {
    admit_erofs_layer_file_meta(path).map(|(len, _)| len)
}

/// Resolve and admit the ordered `<= 8` `.erofs` layer disk paths for a custom
/// OCI image from `cache_dir`, refreshing mtime on each hit for LRU ordering.
pub fn admit_erofs_layer_disks(
    cache_dir: &Path,
    layer_keys: &[String],
) -> Result<Vec<PathBuf>, ImageDiskError> {
    if layer_keys.len() > MAX_EROFS_LAYER_DISKS {
        return Err(ImageDiskError::InvalidRecord(
            "too many EROFS layer disks".to_owned(),
        ));
    }
    let mut paths = Vec::with_capacity(layer_keys.len());
    for key in layer_keys {
        if !is_valid_layer_digest(key) {
            return Err(ImageDiskError::InvalidDigest(key.clone()));
        }
        let path = cache_dir.join(format!("{key}.erofs"));
        admit_erofs_layer_file(&path)?;
        touch_erofs_layer_file(&path);
        paths.push(path);
    }
    Ok(paths)
}

/// Enforce entry-count and byte-budget bounds on `cache_dir` by evicting the
/// oldest-mtime unreferenced `.erofs` layer blobs first.
///
/// Layer digests in `protected_keys` (referenced by currently cached OCI
/// images) are never evicted even when total cache size exceeds the limits.
/// Unreferenced blobs are kept warm while within `(max_entries, max_bytes)` so
/// shared base layers continue serving cross-image hits after image eviction.
/// Never follows symlinks or parses `.erofs` contents.
pub fn evict_erofs_layer_cache(
    cache_dir: &Path,
    protected_keys: &BTreeSet<String>,
    max_entries: usize,
    max_bytes: u64,
) -> ErofsEvictionStats {
    let entries = scan_cached_erofs_entries(cache_dir);
    let mut total_entries = entries.len();
    let mut total_bytes: u64 = entries
        .iter()
        .fold(0_u64, |acc, e| acc.saturating_add(e.size_bytes));

    let mut evictable: Vec<CachedErofsEntry> = entries
        .into_iter()
        .filter(|e| !protected_keys.contains(&e.digest))
        .collect();
    evictable.sort_by(|a, b| a.mtime.cmp(&b.mtime).then_with(|| a.digest.cmp(&b.digest)));

    let mut evicted_entries = 0_usize;
    let mut evicted_bytes = 0_u64;
    for entry in evictable {
        if total_entries <= max_entries && total_bytes <= max_bytes {
            break;
        }
        match fs::remove_file(&entry.path) {
            Ok(()) => {
                total_entries = total_entries.saturating_sub(1);
                total_bytes = total_bytes.saturating_sub(entry.size_bytes);
                evicted_entries += 1;
                evicted_bytes = evicted_bytes.saturating_add(entry.size_bytes);
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                total_entries = total_entries.saturating_sub(1);
                total_bytes = total_bytes.saturating_sub(entry.size_bytes);
            }
            Err(_) => {}
        }
    }

    ErofsEvictionStats {
        evicted_entries,
        evicted_bytes,
        retained_entries: total_entries,
        retained_bytes: total_bytes,
    }
}

/// Evict oldest-mtime unreferenced `.erofs` layer blobs from `cache_dir` until
/// at least `target_reclaim_bytes` have been unlinked or no unreferenced blobs
/// remain.
///
/// Layer digests in `protected_keys` (referenced by currently cached OCI images
/// or in-flight pulls) are never evicted. Never follows symlinks or parses
/// `.erofs` contents.
pub fn evict_erofs_layer_cache_bytes(
    cache_dir: &Path,
    protected_keys: &BTreeSet<String>,
    target_reclaim_bytes: u64,
) -> ErofsEvictionStats {
    let entries = scan_cached_erofs_entries(cache_dir);
    let mut total_entries = entries.len();
    let mut total_bytes: u64 = entries
        .iter()
        .fold(0_u64, |acc, e| acc.saturating_add(e.size_bytes));
    if target_reclaim_bytes == 0 {
        return ErofsEvictionStats {
            evicted_entries: 0,
            evicted_bytes: 0,
            retained_entries: total_entries,
            retained_bytes: total_bytes,
        };
    }

    let mut evictable: Vec<CachedErofsEntry> = entries
        .into_iter()
        .filter(|e| !protected_keys.contains(&e.digest))
        .collect();
    evictable.sort_by(|a, b| a.mtime.cmp(&b.mtime).then_with(|| a.digest.cmp(&b.digest)));

    let mut evicted_entries = 0_usize;
    let mut evicted_bytes = 0_u64;
    for entry in evictable {
        if evicted_bytes >= target_reclaim_bytes {
            break;
        }
        match fs::remove_file(&entry.path) {
            Ok(()) => {
                total_entries = total_entries.saturating_sub(1);
                total_bytes = total_bytes.saturating_sub(entry.size_bytes);
                evicted_entries += 1;
                evicted_bytes = evicted_bytes.saturating_add(entry.size_bytes);
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                total_entries = total_entries.saturating_sub(1);
                total_bytes = total_bytes.saturating_sub(entry.size_bytes);
            }
            Err(_) => {}
        }
    }

    ErofsEvictionStats {
        evicted_entries,
        evicted_bytes,
        retained_entries: total_entries,
        retained_bytes: total_bytes,
    }
}

/// Background host-side receiver for opaque `.erofs` layer blobs uploaded by a
/// disposable Phase-1 KVM Pull VM over Cloud Hypervisor hybrid-vsock
/// (`<vsock.sock>_7787`).
pub struct ErofsUploadReceiver {
    shutdown_tx: Option<oneshot::Sender<()>>,
    task: Option<tokio::task::JoinHandle<io::Result<Option<Vec<String>>>>>,
    socket_path: PathBuf,
}

impl ErofsUploadReceiver {
    pub fn bind(
        socket_path: PathBuf,
        key: ErofsUploadKey,
        staging_dir: PathBuf,
        pre_cached_keys: BTreeSet<String>,
        allowed_upload_keys: Option<BTreeSet<String>>,
        max_layer_bytes: u64,
    ) -> io::Result<Self> {
        fs::create_dir_all(&staging_dir)?;
        fs::set_permissions(&staging_dir, fs::Permissions::from_mode(0o700))?;
        let _ = fs::remove_file(&socket_path);
        let listener = UnixListener::bind(&socket_path)?;
        set_socket_private(&socket_path).map_err(|err| io::Error::other(err.to_string()))?;

        let (shutdown_tx, mut shutdown_rx) = oneshot::channel();
        let task = tokio::spawn(async move {
            let mut uploaded_keys: BTreeSet<String> = BTreeSet::new();
            let mut total_uploaded_bytes: u64 = 0;
            let mut manifest: Option<Vec<String>> = None;
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => break,
                    accepted = listener.accept() => {
                        let (stream, _) = match accepted {
                            Ok(pair) => pair,
                            Err(err) => return Err(err),
                        };
                        if let Some(received_manifest) = handle_upload_connection(
                            stream,
                            &key,
                            &staging_dir,
                            &pre_cached_keys,
                            allowed_upload_keys.as_ref(),
                            &mut uploaded_keys,
                            &mut total_uploaded_bytes,
                            max_layer_bytes,
                        ).await? {
                            manifest = Some(received_manifest);
                        }
                    }
                }
            }
            Ok(manifest)
        });

        Ok(Self {
            shutdown_tx: Some(shutdown_tx),
            task: Some(task),
            socket_path,
        })
    }

    pub async fn finish(mut self) -> io::Result<Option<Vec<String>>> {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        let result = match self.task.take() {
            Some(task) => task.await.map_err(|err| {
                io::Error::other(format!("EROFS upload receiver task failed: {err}"))
            })?,
            None => Ok(None),
        };
        let _ = fs::remove_file(&self.socket_path);
        result
    }
}

impl Drop for ErofsUploadReceiver {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(task) = self.task.take() {
            task.abort();
        }
        let _ = fs::remove_file(&self.socket_path);
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_upload_connection(
    mut stream: UnixStream,
    key: &ErofsUploadKey,
    staging_dir: &Path,
    pre_cached_keys: &BTreeSet<String>,
    allowed_upload_keys: Option<&BTreeSet<String>>,
    uploaded_keys: &mut BTreeSet<String>,
    total_uploaded_bytes: &mut u64,
    max_layer_bytes: u64,
) -> io::Result<Option<Vec<String>>> {
    let mut magic = [0_u8; 8];
    if let Err(err) = stream.read_exact(&mut magic).await {
        if err.kind() == io::ErrorKind::UnexpectedEof {
            return Ok(None);
        }
        return Err(err);
    }

    if magic == EROFS_UPLOAD_LAYER_MAGIC {
        let mut header = [0_u8; EROFS_LAYER_HEADER_LEN];
        header[0..8].copy_from_slice(&magic);
        stream.read_exact(&mut header[8..]).await?;
        let (digest, size_bytes) = match key.verify_layer_header(&header, max_layer_bytes) {
            Ok(parsed) => parsed,
            Err(_) => {
                let _ = stream.write_all(EROFS_UPLOAD_ACK_ERR).await;
                return Ok(None);
            }
        };

        // Reject any guest-declared layer key outside the host-precomputed
        // allowlist before touching disk so a compromised Phase-1 VM cannot
        // stage arbitrary digests for shared cache promotion.
        if let Some(allowed) = allowed_upload_keys
            && !allowed.contains(&digest)
        {
            let _ = stream.write_all(EROFS_UPLOAD_ACK_ERR).await;
            return Ok(None);
        }

        // Defense-in-depth: cap both distinct uploaded layer count (<= 8) and
        // cumulative uploaded bytes across the entire pull session before
        // writing anything to disk.
        let is_new_key = !uploaded_keys.contains(&digest);
        if is_new_key && uploaded_keys.len() >= MAX_EROFS_LAYER_DISKS {
            let _ = stream.write_all(EROFS_UPLOAD_ACK_ERR).await;
            return Ok(None);
        }
        let Some(next_total_bytes) = total_uploaded_bytes
            .checked_add(size_bytes)
            .filter(|total| *total <= max_layer_bytes)
        else {
            let _ = stream.write_all(EROFS_UPLOAD_ACK_ERR).await;
            return Ok(None);
        };

        let tmp_path = staging_dir.join(format!(".tmp-{digest}-{}", Uuid::new_v4()));
        let write_result = async {
            let mut file = tokio::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(&tmp_path)
                .await?;
            let mut limited = (&mut stream).take(size_bytes);
            let copied = tokio::io::copy(&mut limited, &mut file).await?;
            if copied != size_bytes {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated EROFS layer upload",
                ));
            }
            file.sync_all().await?;
            drop(file);
            fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o400))?;
            let final_path = staging_dir.join(format!("{digest}.erofs"));
            fs::rename(&tmp_path, &final_path)?;
            Ok::<(), io::Error>(())
        }
        .await;

        if write_result.is_err() {
            let _ = fs::remove_file(&tmp_path);
            let _ = stream.write_all(EROFS_UPLOAD_ACK_ERR).await;
            return write_result.map(|()| None);
        }

        uploaded_keys.insert(digest);
        *total_uploaded_bytes = next_total_bytes;
        stream.write_all(EROFS_UPLOAD_ACK_OK).await?;
        stream.flush().await?;
        return Ok(None);
    }

    if magic == EROFS_UPLOAD_MANIFEST_MAGIC {
        let mut count_buf = [0_u8; 1];
        stream.read_exact(&mut count_buf).await?;
        let count = count_buf[0];
        if count == 0 || usize::from(count) > MAX_EROFS_LAYER_DISKS {
            let _ = stream.write_all(EROFS_UPLOAD_ACK_ERR).await;
            return Ok(None);
        }
        let mut body = vec![0_u8; usize::from(count) * 64 + 32];
        stream.read_exact(&mut body).await?;
        let keys = match key.verify_manifest_frame(count, &body) {
            Ok(keys) => keys,
            Err(_) => {
                let _ = stream.write_all(EROFS_UPLOAD_ACK_ERR).await;
                return Ok(None);
            }
        };
        // Every layer referenced in the manifest must either have been
        // pre-cached on the host or uploaded in this session.
        if !keys
            .iter()
            .all(|k| pre_cached_keys.contains(k) || uploaded_keys.contains(k))
        {
            let _ = stream.write_all(EROFS_UPLOAD_ACK_ERR).await;
            return Ok(None);
        }
        stream.write_all(EROFS_UPLOAD_ACK_OK).await?;
        stream.flush().await?;
        return Ok(Some(keys));
    }

    let _ = stream.write_all(EROFS_UPLOAD_ACK_ERR).await;
    Ok(None)
}

#[cfg(test)]
mod tests {
    use codewire_vmm_guest_probe::Sha256Value;
    use codewire_vmm_guest_probe::erofs_layer::{
        erofs_layer_cache_key, send_erofs_layer_stream, send_erofs_manifest_stream,
    };

    use super::*;

    #[tokio::test]
    async fn receiver_seals_opaque_erofs_layers_and_manifest_without_parsing() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("vsock.sock_7787");
        let staging = dir.path().join("staging");
        let key = ErofsUploadKey::derive("test-token-1234567890", Uuid::new_v4(), 1).unwrap();

        let pre_cached =
            erofs_layer_cache_key(&[Sha256Value::calculate(b"base")], false).to_string();
        let uploaded = erofs_layer_cache_key(&[Sha256Value::calculate(b"app")], true).to_string();

        let receiver = ErofsUploadReceiver::bind(
            sock.clone(),
            key.clone(),
            staging.clone(),
            BTreeSet::from([pre_cached.clone()]),
            Some(BTreeSet::from([uploaded.clone()])),
            16 * 1024 * 1024,
        )
        .unwrap();

        // Create an opaque 8192-byte blob (host must not parse its contents).
        let src_blob = dir.path().join("opaque.erofs");
        fs::write(&src_blob, vec![0x5a_u8; 8192]).unwrap();

        let mut s1 = UnixStream::connect(&sock).await.unwrap();
        let sent = send_erofs_layer_stream(&mut s1, &key, &uploaded, &src_blob)
            .await
            .unwrap();
        assert_eq!(sent, 8192);

        let mut s2 = UnixStream::connect(&sock).await.unwrap();
        send_erofs_manifest_stream(&mut s2, &key, &[pre_cached.clone(), uploaded.clone()])
            .await
            .unwrap();

        let manifest = receiver.finish().await.unwrap().unwrap();
        assert_eq!(manifest, vec![pre_cached, uploaded.clone()]);

        let sealed_path = staging.join(format!("{uploaded}.erofs"));
        assert_eq!(admit_erofs_layer_file(&sealed_path).unwrap(), 8192);
        assert_eq!(
            fs::metadata(&sealed_path).unwrap().permissions().mode() & 0o777,
            0o400
        );
    }

    #[tokio::test]
    async fn receiver_rejects_uploads_exceeding_max_layer_count_and_cumulative_budget() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("vsock-cap.sock_7787");
        let staging = dir.path().join("staging-cap");
        let key = ErofsUploadKey::derive("cap-token-1234567890", Uuid::new_v4(), 1).unwrap();
        // Allow exactly 8 * 4096 bytes so we can test count cap first.
        let receiver = ErofsUploadReceiver::bind(
            sock.clone(),
            key.clone(),
            staging.clone(),
            BTreeSet::new(),
            None,
            (MAX_EROFS_LAYER_DISKS as u64) * 4096,
        )
        .unwrap();

        let src_blob = dir.path().join("one-block.erofs");
        fs::write(&src_blob, vec![0x33_u8; 4096]).unwrap();

        for idx in 0..MAX_EROFS_LAYER_DISKS {
            let digest = erofs_layer_cache_key(
                &[Sha256Value::calculate(format!("l{idx}").as_bytes())],
                idx > 0,
            )
            .to_string();
            let mut s = UnixStream::connect(&sock).await.unwrap();
            send_erofs_layer_stream(&mut s, &key, &digest, &src_blob)
                .await
                .unwrap();
        }

        // A 9th distinct layer must be rejected and never written to staging.
        let ninth = erofs_layer_cache_key(&[Sha256Value::calculate(b"l9")], true).to_string();
        let mut s9 = UnixStream::connect(&sock).await.unwrap();
        assert!(
            send_erofs_layer_stream(&mut s9, &key, &ninth, &src_blob)
                .await
                .is_err()
        );
        assert!(!staging.join(format!("{ninth}.erofs")).exists());
        let _ = receiver.finish().await.unwrap();

        // Cumulative byte budget: two 8192-byte layers exceed a 12288-byte cap.
        let sock2 = dir.path().join("vsock-bytes.sock_7787");
        let staging2 = dir.path().join("staging-bytes");
        let receiver2 = ErofsUploadReceiver::bind(
            sock2.clone(),
            key.clone(),
            staging2.clone(),
            BTreeSet::new(),
            None,
            12_288,
        )
        .unwrap();
        let two_blocks = dir.path().join("two-blocks.erofs");
        fs::write(&two_blocks, vec![0x44_u8; 8192]).unwrap();

        let d1 = erofs_layer_cache_key(&[Sha256Value::calculate(b"b1")], false).to_string();
        let d2 = erofs_layer_cache_key(&[Sha256Value::calculate(b"b2")], true).to_string();
        let mut sb1 = UnixStream::connect(&sock2).await.unwrap();
        send_erofs_layer_stream(&mut sb1, &key, &d1, &two_blocks)
            .await
            .unwrap();
        let mut sb2 = UnixStream::connect(&sock2).await.unwrap();
        assert!(
            send_erofs_layer_stream(&mut sb2, &key, &d2, &two_blocks)
                .await
                .is_err()
        );
        assert!(!staging2.join(format!("{d2}.erofs")).exists());
        let _ = receiver2.finish().await.unwrap();
    }

    #[tokio::test]
    async fn receiver_rejects_unplanned_guest_declared_layer_keys() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("vsock-allowlist.sock_7787");
        let staging = dir.path().join("staging-allowlist");
        let key = ErofsUploadKey::derive("allowlist-token-12345", Uuid::new_v4(), 1).unwrap();

        let planned =
            erofs_layer_cache_key(&[Sha256Value::calculate(b"planned")], true).to_string();
        let forged =
            erofs_layer_cache_key(&[Sha256Value::calculate(b"victim-base")], false).to_string();

        let receiver = ErofsUploadReceiver::bind(
            sock.clone(),
            key.clone(),
            staging.clone(),
            BTreeSet::new(),
            Some(BTreeSet::from([planned.clone()])),
            16 * 1024 * 1024,
        )
        .unwrap();

        let src_blob = dir.path().join("forged.erofs");
        fs::write(&src_blob, vec![0x99_u8; 4096]).unwrap();

        // A compromised Phase-1 VM attempting to upload a forged digest outside
        // the host-precomputed allowlist must be rejected and never written.
        let mut s_forged = UnixStream::connect(&sock).await.unwrap();
        assert!(
            send_erofs_layer_stream(&mut s_forged, &key, &forged, &src_blob)
                .await
                .is_err()
        );
        assert!(!staging.join(format!("{forged}.erofs")).exists());

        // Planned digest still succeeds.
        let mut s_ok = UnixStream::connect(&sock).await.unwrap();
        send_erofs_layer_stream(&mut s_ok, &key, &planned, &src_blob)
            .await
            .unwrap();
        assert!(staging.join(format!("{planned}.erofs")).exists());
        let _ = receiver.finish().await.unwrap();
    }

    fn write_sealed_opaque_layer(dir: &Path, label: &str, blocks: usize, age_secs: u64) -> String {
        let digest =
            erofs_layer_cache_key(&[Sha256Value::calculate(label.as_bytes())], false).to_string();
        let path = dir.join(format!("{digest}.erofs"));
        // Opaque non-EROFS bytes prove the host never parses `.erofs` contents.
        fs::write(&path, vec![0x5a_u8; blocks * 4096]).unwrap();
        let ts = SystemTime::now() - std::time::Duration::from_secs(age_secs);
        fs::File::open(&path).unwrap().set_modified(ts).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o444)).unwrap();
        digest
    }

    #[test]
    fn list_cached_erofs_layers_ranks_mru_ignores_invalid_entries_and_touch_promotes() {
        let dir = tempfile::tempdir().unwrap();
        let cache = dir.path().join("erofs-layer-cache");
        fs::create_dir_all(&cache).unwrap();

        let oldest = write_sealed_opaque_layer(&cache, "oldest", 1, 500);
        let d2 = write_sealed_opaque_layer(&cache, "d2", 1, 400);
        let d3 = write_sealed_opaque_layer(&cache, "d3", 1, 300);
        let d4 = write_sealed_opaque_layer(&cache, "d4", 1, 200);
        let newest = write_sealed_opaque_layer(&cache, "newest", 1, 100);

        // Invalid entries must be ignored fail-closed without parsing.
        let bad_writable = cache.join(format!("{}.erofs", "1".repeat(64)));
        fs::write(&bad_writable, vec![0x11_u8; 4096]).unwrap();
        fs::set_permissions(&bad_writable, fs::Permissions::from_mode(0o644)).unwrap();
        let bad_unaligned = cache.join(format!("{}.erofs", "2".repeat(64)));
        fs::write(&bad_unaligned, vec![0x22_u8; 1024]).unwrap();
        fs::set_permissions(&bad_unaligned, fs::Permissions::from_mode(0o444)).unwrap();
        let bad_symlink = cache.join(format!("{}.erofs", "3".repeat(64)));
        std::os::unix::fs::symlink(cache.join(format!("{newest}.erofs")), &bad_symlink).unwrap();
        fs::write(cache.join("not-a-digest.erofs"), vec![0x33_u8; 4096]).unwrap();

        let top3 = list_cached_erofs_layers(&cache, 3);
        let mut expected = vec![d3.clone(), d4.clone(), newest.clone()];
        expected.sort();
        assert_eq!(top3, expected);
        assert!(!top3.contains(&oldest));
        assert!(!top3.contains(&d2));

        // Admitting the oldest layer refreshes its mtime so it promotes into the top 3.
        let admitted = admit_erofs_layer_disks(&cache, std::slice::from_ref(&oldest)).unwrap();
        assert_eq!(admitted, vec![cache.join(format!("{oldest}.erofs"))]);
        let top3_after = list_cached_erofs_layers(&cache, 3);
        assert!(top3_after.contains(&oldest));
        assert!(top3_after.contains(&newest));
        assert!(top3_after.contains(&d4));
        assert!(!top3_after.contains(&d3));

        // More than MAX_EROFS_LAYER_DISKS is rejected fail-closed.
        let nine = vec![newest; MAX_EROFS_LAYER_DISKS + 1];
        assert!(admit_erofs_layer_disks(&cache, &nine).is_err());
    }

    #[test]
    fn evict_erofs_layer_cache_enforces_entry_and_byte_bounds_and_protects_referenced() {
        let dir = tempfile::tempdir().unwrap();
        let cache = dir.path().join("erofs-layer-cache");
        fs::create_dir_all(&cache).unwrap();

        let k_oldest_protected = write_sealed_opaque_layer(&cache, "prot", 2, 500); // 8 KiB
        let k_old_orphan = write_sealed_opaque_layer(&cache, "orphan-old", 2, 400); // 8 KiB
        let k_mid_orphan = write_sealed_opaque_layer(&cache, "orphan-mid", 2, 300); // 8 KiB
        let k_new_orphan = write_sealed_opaque_layer(&cache, "orphan-new", 2, 100); // 8 KiB

        let protected = BTreeSet::from([k_oldest_protected.clone()]);

        // Within both bounds: nothing evicted (unreferenced layers stay warm).
        let noop = evict_erofs_layer_cache(&cache, &protected, 4, 32 * 1024);
        assert_eq!(noop.evicted_entries, 0);
        assert_eq!(noop.retained_entries, 4);
        assert_eq!(noop.retained_bytes, 32 * 1024);

        // Entry cap = 3 evicts the oldest *unreferenced* blob, keeping protected oldest.
        let by_entries = evict_erofs_layer_cache(&cache, &protected, 3, 64 * 1024);
        assert_eq!(by_entries.evicted_entries, 1);
        assert_eq!(by_entries.evicted_bytes, 8192);
        assert_eq!(by_entries.retained_entries, 3);
        assert!(cache.join(format!("{k_oldest_protected}.erofs")).is_file());
        assert!(!cache.join(format!("{k_old_orphan}.erofs")).exists());
        assert!(cache.join(format!("{k_mid_orphan}.erofs")).is_file());
        assert!(cache.join(format!("{k_new_orphan}.erofs")).is_file());

        // Byte cap = 16 KiB evicts the next oldest unreferenced blob (`k_mid_orphan`).
        let by_bytes = evict_erofs_layer_cache(&cache, &protected, 10, 16 * 1024);
        assert_eq!(by_bytes.evicted_entries, 1);
        assert_eq!(by_bytes.evicted_bytes, 8192);
        assert_eq!(by_bytes.retained_entries, 2);
        assert_eq!(by_bytes.retained_bytes, 16 * 1024);
        assert!(!cache.join(format!("{k_mid_orphan}.erofs")).exists());
        assert!(cache.join(format!("{k_oldest_protected}.erofs")).is_file());
        assert!(cache.join(format!("{k_new_orphan}.erofs")).is_file());

        // Even with cap = 0, protected referenced layers are never evicted.
        let zero_cap = evict_erofs_layer_cache(&cache, &protected, 0, 0);
        assert_eq!(zero_cap.evicted_entries, 1);
        assert_eq!(zero_cap.retained_entries, 1);
        assert!(cache.join(format!("{k_oldest_protected}.erofs")).is_file());
        assert!(!cache.join(format!("{k_new_orphan}.erofs")).exists());
    }

    #[test]
    fn evict_erofs_layer_cache_bytes_reclaims_oldest_unreferenced_up_to_target() {
        let dir = tempfile::tempdir().unwrap();
        let cache = dir.path().join("erofs-layer-cache");
        fs::create_dir_all(&cache).unwrap();

        let k_prot = write_sealed_opaque_layer(&cache, "prot-bytes", 2, 500); // 8 KiB
        let k_old = write_sealed_opaque_layer(&cache, "old-bytes", 2, 400); // 8 KiB
        let k_mid = write_sealed_opaque_layer(&cache, "mid-bytes", 2, 300); // 8 KiB
        let k_new = write_sealed_opaque_layer(&cache, "new-bytes", 2, 100); // 8 KiB
        let protected = BTreeSet::from([k_prot.clone()]);

        // Reclaim 10 KiB: evicts k_old (8 KiB) + k_mid (8 KiB) = 16 KiB, preserving k_prot and k_new.
        let stats = evict_erofs_layer_cache_bytes(&cache, &protected, 10 * 1024);
        assert_eq!(stats.evicted_entries, 2);
        assert_eq!(stats.evicted_bytes, 16 * 1024);
        assert_eq!(stats.retained_entries, 2);
        assert!(cache.join(format!("{k_prot}.erofs")).is_file());
        assert!(!cache.join(format!("{k_old}.erofs")).exists());
        assert!(!cache.join(format!("{k_mid}.erofs")).exists());
        assert!(cache.join(format!("{k_new}.erofs")).is_file());
    }
}
