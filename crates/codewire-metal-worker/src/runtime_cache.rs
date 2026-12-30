//! Content-addressed runtime artifact staging under
//! `<state_root>/runtime-cache/<sha256>/` (#8109).
//!
//! Moving `cloud-hypervisor`, guest kernels, `stage0.igvm`, and helper
//! binaries out of a Pod-local `emptyDir` into content-addressed directories
//! on the shared node `state_root` ensures running VMs never lose their
//! backing binaries or firmware images when `cw-metal-worker` restarts.
//! Entries are garbage-collected only when unreferenced by every live VM and
//! the active worker release.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{self, Read as _, Write as _};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Component, Path, PathBuf};

use sha2::{Digest as _, Sha256};

use crate::error::WorkerError;

/// Subdirectory under `<state_root>` holding content-addressed runtime bundles.
pub const RUNTIME_CACHE_DIR_NAME: &str = "runtime-cache";

const STAGING_PREFIX: &str = ".staging-";
const DIGEST_HEX_LEN: usize = 64;
const COPY_BUF_BYTES: usize = 64 * 1024;

/// A sealed content-addressed runtime artifact bundle under
/// `<state_root>/runtime-cache/<sha256>/`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StagedRuntimeArtifacts {
    pub sha256: String,
    pub dir: PathBuf,
}

impl StagedRuntimeArtifacts {
    /// Resolve a relative artifact path (e.g. `cloud-hypervisor`, `vmlinux`,
    /// `stage0.igvm`) inside this staged bundle, refusing traversal or
    /// absolute paths.
    pub fn resolve(&self, relative_path: &Path) -> Result<PathBuf, WorkerError> {
        validate_relative_artifact_path(relative_path)?;
        Ok(self.dir.join(relative_path))
    }
}

/// Summary of one [`RuntimeArtifactCache::gc_unreferenced`] sweep.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RuntimeCacheGcReport {
    pub retained: usize,
    pub removed: usize,
    pub removed_staging: usize,
    pub removed_digests: Vec<String>,
}

/// Manages content-addressed runtime artifact staging and reference-aware GC
/// under `<state_root>/runtime-cache/<sha256>/`.
#[derive(Clone, Debug)]
pub struct RuntimeArtifactCache {
    cache_root: PathBuf,
}

impl RuntimeArtifactCache {
    /// Create a cache handle rooted at `<state_root>/runtime-cache`.
    pub fn new(state_root: impl AsRef<Path>) -> Self {
        Self {
            cache_root: state_root.as_ref().join(RUNTIME_CACHE_DIR_NAME),
        }
    }

    /// Return `<state_root>/runtime-cache`.
    pub fn cache_root(&self) -> &Path {
        &self.cache_root
    }

    /// Return `<state_root>/runtime-cache/<sha256>` after validating `sha256`
    /// is a 64-character lowercase hex digest.
    pub fn bundle_dir(&self, sha256: &str) -> Result<PathBuf, WorkerError> {
        if !is_valid_sha256_hex(sha256) {
            return Err(WorkerError::InvalidRequest(format!(
                "invalid runtime artifact sha256 digest {sha256:?}"
            )));
        }
        Ok(self.cache_root.join(sha256))
    }

    /// Stage all regular files from `source_dir` into
    /// `<state_root>/runtime-cache/<sha256>/` atomically.
    ///
    /// Symlinks, FIFOs, sockets, device nodes, and hardlinked files (`nlink != 1`)
    /// inside `source_dir` are rejected fail-closed so an untrusted staging
    /// source cannot smuggle host files into the shared runtime cache.
    pub fn stage_from_dir(&self, source_dir: &Path) -> Result<StagedRuntimeArtifacts, WorkerError> {
        let mut entries = BTreeMap::new();
        collect_source_files(source_dir, Path::new(""), &mut entries)?;
        if entries.is_empty() {
            return Err(WorkerError::InvalidRequest(format!(
                "runtime artifact source directory {} contains no regular files",
                source_dir.display()
            )));
        }
        let pairs: Vec<(PathBuf, PathBuf)> = entries.into_iter().collect();
        self.stage_files(&pairs)
    }

    /// Stage an explicit set of `(relative_name, source_path)` regular files
    /// into `<state_root>/runtime-cache/<sha256>/` atomically.
    pub fn stage_files(
        &self,
        files: &[(PathBuf, PathBuf)],
    ) -> Result<StagedRuntimeArtifacts, WorkerError> {
        if files.is_empty() {
            return Err(WorkerError::InvalidRequest(
                "runtime artifact bundle must contain at least one file".into(),
            ));
        }
        let mut ordered = BTreeMap::new();
        for (rel, src) in files {
            validate_relative_artifact_path(rel)?;
            if ordered.insert(rel.clone(), src.clone()).is_some() {
                return Err(WorkerError::InvalidRequest(format!(
                    "duplicate runtime artifact entry {}",
                    rel.display()
                )));
            }
        }

        let digest = compute_bundle_digest(&ordered)?;
        ensure_cache_root(&self.cache_root)?;

        let final_dir = self.cache_root.join(&digest);
        if is_existing_real_dir(&final_dir)? {
            return Ok(StagedRuntimeArtifacts {
                sha256: digest,
                dir: final_dir,
            });
        }

        let staging_dir = self
            .cache_root
            .join(format!("{STAGING_PREFIX}{digest}-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&staging_dir).map_err(|err| {
            WorkerError::Vmm(format!(
                "create runtime-cache staging dir {}: {err}",
                staging_dir.display()
            ))
        })?;

        let stage_res = (|| -> Result<(), WorkerError> {
            for (rel, src) in &ordered {
                let dst = staging_dir.join(rel);
                if let Some(parent) = dst.parent()
                    && parent != staging_dir
                {
                    fs::create_dir_all(parent).map_err(|err| {
                        WorkerError::Vmm(format!(
                            "create runtime-cache parent {}: {err}",
                            parent.display()
                        ))
                    })?;
                }
                copy_and_seal_artifact(src, &dst)?;
            }
            seal_bundle_tree(&staging_dir)?;
            sync_dir(&staging_dir)?;
            Ok(())
        })();

        if let Err(err) = stage_res {
            // Best-effort cleanup of incomplete staging directory on error.
            let _ = remove_sealed_tree(&staging_dir);
            return Err(err);
        }

        match fs::rename(&staging_dir, &final_dir) {
            Ok(()) => {
                sync_dir(&self.cache_root)?;
                Ok(StagedRuntimeArtifacts {
                    sha256: digest,
                    dir: final_dir,
                })
            }
            Err(_err) if is_existing_real_dir(&final_dir).unwrap_or(false) => {
                // Another worker concurrently staged the exact same content hash.
                let _ = remove_sealed_tree(&staging_dir);
                Ok(StagedRuntimeArtifacts {
                    sha256: digest,
                    dir: final_dir,
                })
            }
            Err(err) => {
                let _ = remove_sealed_tree(&staging_dir);
                Err(WorkerError::Vmm(format!(
                    "atomically publish runtime-cache bundle {}: {err}",
                    final_dir.display()
                )))
            }
        }
    }

    /// Garbage-collect unreferenced runtime artifact bundles and stale
    /// `.staging-*` directories under `<state_root>/runtime-cache/`.
    ///
    /// Any `<sha256>` directory present in `referenced_digests` is strictly
    /// retained so running VMs never lose backing binaries or firmware images.
    pub fn gc_unreferenced(
        &self,
        referenced_digests: &BTreeSet<String>,
    ) -> Result<RuntimeCacheGcReport, WorkerError> {
        let entries = match fs::read_dir(&self.cache_root) {
            Ok(entries) => entries,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                return Ok(RuntimeCacheGcReport::default());
            }
            Err(err) => {
                return Err(WorkerError::Vmm(format!(
                    "read runtime-cache {}: {err}",
                    self.cache_root.display()
                )));
            }
        };

        let mut report = RuntimeCacheGcReport::default();
        for entry in entries {
            let entry = entry.map_err(|err| {
                WorkerError::Vmm(format!(
                    "iterate runtime-cache {}: {err}",
                    self.cache_root.display()
                ))
            })?;
            let path = entry.path();
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            if name_str.starts_with(STAGING_PREFIX) {
                remove_sealed_tree(&path).map_err(|err| {
                    WorkerError::Vmm(format!(
                        "remove stale runtime-cache staging dir {}: {err}",
                        path.display()
                    ))
                })?;
                report.removed_staging += 1;
                continue;
            }
            if !is_valid_sha256_hex(name_str) {
                continue;
            }
            if referenced_digests.contains(name_str) {
                report.retained += 1;
                continue;
            }
            remove_sealed_tree(&path).map_err(|err| {
                WorkerError::Vmm(format!(
                    "remove unreferenced runtime-cache bundle {}: {err}",
                    path.display()
                ))
            })?;
            report.removed += 1;
            report.removed_digests.push(name_str.to_owned());
        }
        report.removed_digests.sort();
        Ok(report)
    }
}

/// Returns `true` when `digest` is a 64-character lowercase hexadecimal SHA-256 string.
pub fn is_valid_sha256_hex(digest: &str) -> bool {
    digest.len() == DIGEST_HEX_LEN
        && digest
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn validate_relative_artifact_path(path: &Path) -> Result<(), WorkerError> {
    if path.as_os_str().is_empty() || path.is_absolute() {
        return Err(WorkerError::InvalidRequest(format!(
            "runtime artifact path {} must be a non-empty relative path",
            path.display()
        )));
    }
    let mut saw_normal = false;
    for comp in path.components() {
        match comp {
            Component::Normal(_) => saw_normal = true,
            Component::CurDir
            | Component::ParentDir
            | Component::RootDir
            | Component::Prefix(_) => {
                return Err(WorkerError::InvalidRequest(format!(
                    "runtime artifact path {} contains disallowed component",
                    path.display()
                )));
            }
        }
    }
    if !saw_normal {
        return Err(WorkerError::InvalidRequest(format!(
            "runtime artifact path {} must name a file",
            path.display()
        )));
    }
    Ok(())
}

fn collect_source_files(
    base_dir: &Path,
    rel_prefix: &Path,
    out: &mut BTreeMap<PathBuf, PathBuf>,
) -> Result<(), WorkerError> {
    let dir_path = if rel_prefix.as_os_str().is_empty() {
        base_dir.to_path_buf()
    } else {
        base_dir.join(rel_prefix)
    };
    #[cfg(target_os = "linux")]
    let _pinned = crate::fs_guard::open_dir_no_follow(&dir_path).map_err(|err| {
        WorkerError::Vmm(format!(
            "open runtime artifact source dir {} without following symlinks: {err}",
            dir_path.display()
        ))
    })?;

    for entry in fs::read_dir(&dir_path).map_err(|err| {
        WorkerError::Vmm(format!(
            "read runtime artifact source dir {}: {err}",
            dir_path.display()
        ))
    })? {
        let entry = entry.map_err(|err| {
            WorkerError::Vmm(format!(
                "iterate runtime artifact source dir {}: {err}",
                dir_path.display()
            ))
        })?;
        let name = entry.file_name();
        let full = dir_path.join(&name);
        let rel = if rel_prefix.as_os_str().is_empty() {
            PathBuf::from(&name)
        } else {
            rel_prefix.join(&name)
        };
        let meta = fs::symlink_metadata(&full).map_err(|err| {
            WorkerError::Vmm(format!("stat runtime artifact {}: {err}", full.display()))
        })?;
        if meta.file_type().is_symlink() {
            return Err(WorkerError::InvalidRequest(format!(
                "refusing symlink runtime artifact {}",
                full.display()
            )));
        }
        if meta.file_type().is_dir() {
            collect_source_files(base_dir, &rel, out)?;
        } else if meta.file_type().is_file() {
            validate_relative_artifact_path(&rel)?;
            out.insert(rel, full);
        } else {
            return Err(WorkerError::InvalidRequest(format!(
                "refusing non-regular runtime artifact {}",
                full.display()
            )));
        }
    }
    Ok(())
}

fn compute_bundle_digest(ordered: &BTreeMap<PathBuf, PathBuf>) -> Result<String, WorkerError> {
    let mut bundle_hasher = Sha256::new();
    let mut buf = vec![0_u8; COPY_BUF_BYTES];
    for (rel, src) in ordered {
        let (mut file, mode, len) = open_source_artifact(src)?;
        let mut file_hasher = Sha256::new();
        loop {
            let n = file.read(&mut buf).map_err(|err| {
                WorkerError::Vmm(format!("read runtime artifact {}: {err}", src.display()))
            })?;
            if n == 0 {
                break;
            }
            file_hasher.update(&buf[..n]);
        }
        let file_digest = file_hasher.finalize();
        let is_exec: u8 = u8::from((mode & 0o111) != 0);
        let rel_str = rel.to_str().ok_or_else(|| {
            WorkerError::InvalidRequest(format!(
                "runtime artifact path {} must be valid UTF-8",
                rel.display()
            ))
        })?;
        bundle_hasher.update((rel_str.len() as u64).to_le_bytes());
        bundle_hasher.update(rel_str.as_bytes());
        bundle_hasher.update([is_exec]);
        bundle_hasher.update(len.to_le_bytes());
        bundle_hasher.update(file_digest);
    }
    Ok(hex_encode(&bundle_hasher.finalize()))
}

fn open_source_artifact(path: &Path) -> Result<(File, u32, u64), WorkerError> {
    #[cfg(target_os = "linux")]
    let file =
        crate::fs_guard::open_regular_no_follow(path, libc::O_RDONLY, false).map_err(|err| {
            WorkerError::Vmm(format!(
                "open runtime artifact {} without following symlinks: {err}",
                path.display()
            ))
        })?;
    #[cfg(not(target_os = "linux"))]
    let file = {
        let meta = fs::symlink_metadata(path).map_err(|err| {
            WorkerError::Vmm(format!("stat runtime artifact {}: {err}", path.display()))
        })?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(WorkerError::InvalidRequest(format!(
                "refusing symlink or non-regular runtime artifact {}",
                path.display()
            )));
        }
        File::open(path).map_err(|err| {
            WorkerError::Vmm(format!("open runtime artifact {}: {err}", path.display()))
        })?
    };
    let meta = file.metadata().map_err(|err| {
        WorkerError::Vmm(format!("fstat runtime artifact {}: {err}", path.display()))
    })?;
    Ok((file, meta.permissions().mode(), meta.len()))
}

fn copy_and_seal_artifact(src: &Path, dst: &Path) -> Result<(), WorkerError> {
    let (mut src_file, src_mode, _) = open_source_artifact(src)?;
    let target_mode = if (src_mode & 0o111) != 0 {
        0o555
    } else {
        0o444
    };
    #[cfg(target_os = "linux")]
    let mut dst_file =
        crate::fs_guard::open_create_regular_no_follow(dst, 0o600, true).map_err(|err| {
            WorkerError::Vmm(format!(
                "create staged runtime artifact {}: {err}",
                dst.display()
            ))
        })?;
    #[cfg(not(target_os = "linux"))]
    let mut dst_file = File::create(dst).map_err(|err| {
        WorkerError::Vmm(format!(
            "create staged runtime artifact {}: {err}",
            dst.display()
        ))
    })?;

    let mut buf = vec![0_u8; COPY_BUF_BYTES];
    loop {
        let n = src_file.read(&mut buf).map_err(|err| {
            WorkerError::Vmm(format!("read runtime artifact {}: {err}", src.display()))
        })?;
        if n == 0 {
            break;
        }
        dst_file.write_all(&buf[..n]).map_err(|err| {
            WorkerError::Vmm(format!(
                "write staged runtime artifact {}: {err}",
                dst.display()
            ))
        })?;
    }
    dst_file.sync_all().map_err(|err| {
        WorkerError::Vmm(format!(
            "fsync staged runtime artifact {}: {err}",
            dst.display()
        ))
    })?;
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd as _;
        crate::fs_guard::fchown_if_root(dst_file.as_raw_fd(), 0, 0).map_err(|err| {
            WorkerError::Vmm(format!(
                "fchown staged runtime artifact {}: {err}",
                dst.display()
            ))
        })?;
        crate::fs_guard::fchmod_fd(dst_file.as_raw_fd(), target_mode).map_err(|err| {
            WorkerError::Vmm(format!(
                "fchmod staged runtime artifact {}: {err}",
                dst.display()
            ))
        })?;
    }
    #[cfg(not(target_os = "linux"))]
    {
        fs::set_permissions(dst, fs::Permissions::from_mode(target_mode)).map_err(|err| {
            WorkerError::Vmm(format!(
                "chmod staged runtime artifact {}: {err}",
                dst.display()
            ))
        })?;
    }
    Ok(())
}

fn ensure_cache_root(cache_root: &Path) -> Result<(), WorkerError> {
    fs::create_dir_all(cache_root).map_err(|err| {
        WorkerError::Vmm(format!(
            "create runtime-cache root {}: {err}",
            cache_root.display()
        ))
    })?;
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd as _;
        let fd = crate::fs_guard::open_dir_no_follow(cache_root).map_err(|err| {
            WorkerError::Vmm(format!(
                "open runtime-cache root {} without following symlinks: {err}",
                cache_root.display()
            ))
        })?;
        crate::fs_guard::fchown_if_root(fd.as_raw_fd(), 0, 0).map_err(|err| {
            WorkerError::Vmm(format!(
                "fchown runtime-cache root {}: {err}",
                cache_root.display()
            ))
        })?;
        crate::fs_guard::fchmod_fd(fd.as_raw_fd(), 0o755).map_err(|err| {
            WorkerError::Vmm(format!(
                "fchmod runtime-cache root {}: {err}",
                cache_root.display()
            ))
        })?;
    }
    #[cfg(not(target_os = "linux"))]
    {
        fs::set_permissions(cache_root, fs::Permissions::from_mode(0o755)).map_err(|err| {
            WorkerError::Vmm(format!(
                "chmod runtime-cache root {}: {err}",
                cache_root.display()
            ))
        })?;
    }
    Ok(())
}

fn seal_bundle_tree(dir: &Path) -> Result<(), WorkerError> {
    for entry in fs::read_dir(dir).map_err(|err| {
        WorkerError::Vmm(format!("read runtime-cache dir {}: {err}", dir.display()))
    })? {
        let entry = entry.map_err(|err| {
            WorkerError::Vmm(format!(
                "iterate runtime-cache dir {}: {err}",
                dir.display()
            ))
        })?;
        let path = entry.path();
        if entry
            .file_type()
            .map_err(|err| WorkerError::Vmm(format!("stat {}: {err}", path.display())))?
            .is_dir()
        {
            seal_bundle_tree(&path)?;
        }
    }
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd as _;
        let fd = crate::fs_guard::open_dir_no_follow(dir).map_err(|err| {
            WorkerError::Vmm(format!("open runtime-cache dir {}: {err}", dir.display()))
        })?;
        crate::fs_guard::fchown_if_root(fd.as_raw_fd(), 0, 0).map_err(|err| {
            WorkerError::Vmm(format!("fchown runtime-cache dir {}: {err}", dir.display()))
        })?;
        // 0o555 keeps unprivileged VMMs able to traverse and execute/read while
        // preventing any writes inside a published content-addressed bundle.
        crate::fs_guard::fchmod_fd(fd.as_raw_fd(), 0o555).map_err(|err| {
            WorkerError::Vmm(format!("fchmod runtime-cache dir {}: {err}", dir.display()))
        })?;
    }
    #[cfg(not(target_os = "linux"))]
    {
        fs::set_permissions(dir, fs::Permissions::from_mode(0o555)).map_err(|err| {
            WorkerError::Vmm(format!("chmod runtime-cache dir {}: {err}", dir.display()))
        })?;
    }
    Ok(())
}

fn is_existing_real_dir(path: &Path) -> Result<bool, WorkerError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(WorkerError::Vmm(format!(
                    "refusing symlink at runtime-cache entry {}",
                    path.display()
                )));
            }
            Ok(meta.file_type().is_dir())
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(WorkerError::Vmm(format!(
            "stat runtime-cache entry {}: {err}",
            path.display()
        ))),
    }
}

fn remove_sealed_tree(path: &Path) -> io::Result<()> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(err),
    };
    if meta.file_type().is_dir() {
        make_dirs_writable(path)?;
        fs::remove_dir_all(path)
    } else {
        fs::remove_file(path)
    }
}

fn make_dirs_writable(dir: &Path) -> io::Result<()> {
    fs::set_permissions(dir, fs::Permissions::from_mode(0o755))?;
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if fs::symlink_metadata(&path)?.file_type().is_dir() {
            make_dirs_writable(&path)?;
        }
    }
    Ok(())
}

fn sync_dir(dir: &Path) -> Result<(), WorkerError> {
    let file = File::open(dir)
        .map_err(|err| WorkerError::Vmm(format!("open dir {} for fsync: {err}", dir.display())))?;
    file.sync_all()
        .map_err(|err| WorkerError::Vmm(format!("fsync dir {}: {err}", dir.display())))
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stages_content_addressed_bundle_and_retains_referenced_entries_during_gc() {
        let tmp = tempfile::tempdir().unwrap();
        let state_root = tmp.path().join("state");
        let src_v1 = tmp.path().join("src-v1");
        let src_v2 = tmp.path().join("src-v2");
        fs::create_dir_all(&src_v1).unwrap();
        fs::create_dir_all(&src_v2).unwrap();

        let ch_v1 = src_v1.join("cloud-hypervisor");
        fs::write(&ch_v1, b"#!/bin/sh\necho ch-v1\n").unwrap();
        fs::set_permissions(&ch_v1, fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(src_v1.join("vmlinux"), b"kernel-v1-bytes").unwrap();
        fs::write(src_v1.join("stage0.igvm"), b"igvm-v1-bytes").unwrap();

        let ch_v2 = src_v2.join("cloud-hypervisor");
        fs::write(&ch_v2, b"#!/bin/sh\necho ch-v2\n").unwrap();
        fs::set_permissions(&ch_v2, fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(src_v2.join("vmlinux"), b"kernel-v2-bytes").unwrap();
        fs::write(src_v2.join("stage0.igvm"), b"igvm-v2-bytes").unwrap();

        let cache = RuntimeArtifactCache::new(&state_root);
        let staged_v1 = cache.stage_from_dir(&src_v1).unwrap();
        let staged_v1_again = cache.stage_from_dir(&src_v1).unwrap();
        assert_eq!(staged_v1, staged_v1_again);
        assert!(is_valid_sha256_hex(&staged_v1.sha256));
        assert_eq!(
            staged_v1.dir,
            state_root.join("runtime-cache").join(&staged_v1.sha256)
        );

        let staged_v2 = cache.stage_from_dir(&src_v2).unwrap();
        assert_ne!(staged_v1.sha256, staged_v2.sha256);

        // Verify executable vs read-only permissions on staged artifacts.
        let ch_mode = fs::metadata(staged_v1.resolve(Path::new("cloud-hypervisor")).unwrap())
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(ch_mode, 0o555);
        let kernel_mode = fs::metadata(staged_v1.resolve(Path::new("vmlinux")).unwrap())
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(kernel_mode, 0o444);

        // Plant a leftover partial staging dir to ensure GC cleans it up.
        let stale_staging = state_root
            .join("runtime-cache")
            .join(".staging-deadbeef-incomplete");
        fs::create_dir_all(&stale_staging).unwrap();
        fs::write(stale_staging.join("partial"), b"partial").unwrap();

        // Simulate a live VM still referencing v1 while worker upgrades to v2:
        // both v1 and v2 are retained; stale staging dir is removed.
        let mut live_refs = BTreeSet::new();
        live_refs.insert(staged_v1.sha256.clone());
        live_refs.insert(staged_v2.sha256.clone());
        let report = cache.gc_unreferenced(&live_refs).unwrap();
        assert_eq!(report.retained, 2);
        assert_eq!(report.removed, 0);
        assert_eq!(report.removed_staging, 1);
        assert!(staged_v1.dir.is_dir());
        assert!(staged_v2.dir.is_dir());
        assert!(!stale_staging.exists());

        // Once all v1 VMs exit, GC removes v1 while keeping v2 intact.
        live_refs.remove(&staged_v1.sha256);
        let report = cache.gc_unreferenced(&live_refs).unwrap();
        assert_eq!(report.retained, 1);
        assert_eq!(report.removed, 1);
        assert_eq!(report.removed_digests, vec![staged_v1.sha256.clone()]);
        assert!(!staged_v1.dir.exists());
        assert!(staged_v2.dir.is_dir());
        assert_eq!(
            fs::read(staged_v2.resolve(Path::new("vmlinux")).unwrap()).unwrap(),
            b"kernel-v2-bytes"
        );
    }

    #[test]
    fn refuses_symlink_artifacts_and_traversal_paths() {
        let tmp = tempfile::tempdir().unwrap();
        let state_root = tmp.path().join("state");
        let src = tmp.path().join("src");
        fs::create_dir_all(&src).unwrap();
        let outside = tmp.path().join("outside-secret");
        fs::write(&outside, b"secret").unwrap();
        std::os::unix::fs::symlink(&outside, src.join("vmlinux")).unwrap();

        let cache = RuntimeArtifactCache::new(&state_root);
        let err = cache
            .stage_from_dir(&src)
            .expect_err("symlink source must be rejected");
        assert!(err.to_string().contains("symlink"), "unexpected err: {err}");

        assert!(cache.bundle_dir("../escape").is_err());
        assert!(cache.bundle_dir("not-hex").is_err());
    }
}
