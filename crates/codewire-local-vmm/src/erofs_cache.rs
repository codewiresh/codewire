//! Host-side content-addressed per-layer `.erofs` cache and authenticated
//! Phase-1 vsock upload receiver (`For #8109`, Wave 1B 3b).
//!
//! Security boundary:
//! - The host NEVER parses or mounts any `.erofs` file or OCI tar stream.
//! - Each `<digest>.erofs` blob is treated strictly as an opaque, read-only,
//!   4 KiB-aligned raw block file sealed to `0400`/`0444` and shared zero-copy
//!   into Phase-2 guests via `virtio-blk` (`readonly=on,direct=off`, host page
//!   cache).

use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io;
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

use codewire_vmm_guest_probe::erofs_layer::{
    EROFS_BLOCK_SIZE, EROFS_LAYER_HEADER_LEN, EROFS_UPLOAD_ACK_ERR, EROFS_UPLOAD_ACK_OK,
    EROFS_UPLOAD_LAYER_MAGIC, EROFS_UPLOAD_MANIFEST_MAGIC, ErofsUploadKey, MAX_EROFS_LAYER_DISKS,
    is_valid_layer_digest,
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

/// List up to `limit` valid cached `<digest>.erofs` layer keys in `cache_dir`.
/// Never follows symlinks or parses file contents.
pub fn list_cached_erofs_layers(cache_dir: &Path, limit: usize) -> Vec<String> {
    let Ok(entries) = fs::read_dir(cache_dir) else {
        return Vec::new();
    };
    let mut keys = Vec::new();
    for entry in entries.flatten() {
        if keys.len() >= limit {
            break;
        }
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
        if admit_erofs_layer_file(&path).is_ok() {
            keys.push(digest.to_owned());
        }
    }
    keys.sort();
    keys
}

/// Admit an opaque read-only `.erofs` layer file without parsing it.
/// Fails closed on symlinks, non-regular files, writable permissions, empty
/// files, or non-4 KiB-aligned sizes.
pub fn admit_erofs_layer_file(path: &Path) -> Result<u64, ImageDiskError> {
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
    Ok(len)
}

/// Resolve and admit the ordered `<= 8` `.erofs` layer disk paths for a custom
/// OCI image from `cache_dir`.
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
        paths.push(path);
    }
    Ok(paths)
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

async fn handle_upload_connection(
    mut stream: UnixStream,
    key: &ErofsUploadKey,
    staging_dir: &Path,
    pre_cached_keys: &BTreeSet<String>,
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

        let pre_cached = erofs_layer_cache_key(&[Sha256Value::calculate(b"base")]).to_string();
        let uploaded = erofs_layer_cache_key(&[Sha256Value::calculate(b"app")]).to_string();

        let receiver = ErofsUploadReceiver::bind(
            sock.clone(),
            key.clone(),
            staging.clone(),
            BTreeSet::from([pre_cached.clone()]),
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
            (MAX_EROFS_LAYER_DISKS as u64) * 4096,
        )
        .unwrap();

        let src_blob = dir.path().join("one-block.erofs");
        fs::write(&src_blob, vec![0x33_u8; 4096]).unwrap();

        for idx in 0..MAX_EROFS_LAYER_DISKS {
            let digest =
                erofs_layer_cache_key(&[Sha256Value::calculate(format!("l{idx}").as_bytes())])
                    .to_string();
            let mut s = UnixStream::connect(&sock).await.unwrap();
            send_erofs_layer_stream(&mut s, &key, &digest, &src_blob)
                .await
                .unwrap();
        }

        // A 9th distinct layer must be rejected and never written to staging.
        let ninth = erofs_layer_cache_key(&[Sha256Value::calculate(b"l9")]).to_string();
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
            12_288,
        )
        .unwrap();
        let two_blocks = dir.path().join("two-blocks.erofs");
        fs::write(&two_blocks, vec![0x44_u8; 8192]).unwrap();

        let d1 = erofs_layer_cache_key(&[Sha256Value::calculate(b"b1")]).to_string();
        let d2 = erofs_layer_cache_key(&[Sha256Value::calculate(b"b2")]).to_string();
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
}
