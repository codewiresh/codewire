//! Shared hostPath cache for published workspace image disks under
//! `<state_root>/workspace-image-cache/<image_disk_id>-<build_id>/` (#8109).
//!
//! In split-Pod mode (`cw-metal-worker` RollingUpdate + `cw-metal-vmm-holder`
//! OnDelete), `/image` is a Pod-local OCI `image:` volume mount. When a release
//! rebuilds `workspace-disk` with a new `build_id`, `cw-metal-worker` restarts
//! with the new `/image` and `CW_METAL_IMAGE_DISK_BUILD_ID`, while
//! `cw-metal-vmm-holder` stays running on the previous `/image` mount so live
//! customer VMs are not interrupted. Staging the active published workspace
//! image disk into `<state_root>/workspace-image-cache/<id>-<build>/` (`0555`
//! dir, `0444` files, `root:root`, atomic temp dir + fsync + rename) lets
//! supervisors spawned inside `cw-metal-vmm-holder` (including pre-v2 holders
//! without `RuntimeCacheExec`) admit the new workspace disk immediately while
//! keeping prior builds intact for running adopted VMs.

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{self, Read as _};
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use codewire_local_vmm::image_disk::{admit_published, valid_build_id};

use crate::error::WorkerError;

/// Subdirectory under `<state_root>` holding staged published workspace disks.
pub const WORKSPACE_IMAGE_CACHE_DIR_NAME: &str = "workspace-image-cache";

/// Default number of unreferenced prior workspace-disk builds retained for fast
/// rollback once no live adopted VM references them.
pub const DEFAULT_WORKSPACE_IMAGE_CACHE_MAX_UNREFERENCED: usize = 1;

/// Upper bound for `CW_METAL_WORKSPACE_IMAGE_CACHE_MAX_UNREFERENCED`.
pub const MAX_WORKSPACE_IMAGE_CACHE_MAX_UNREFERENCED: usize = 4;

/// Optional environment variable configuring how many unreferenced prior
/// workspace-disk builds startup GC retains.
pub const CW_METAL_WORKSPACE_IMAGE_CACHE_MAX_UNREFERENCED_ENV: &str =
    "CW_METAL_WORKSPACE_IMAGE_CACHE_MAX_UNREFERENCED";

const STAGING_PREFIX: &str = ".staging-";
const IMAGE_RAW_NAME: &str = "image.raw";
const RECORD_JSON_NAME: &str = "record.json";
const CONFIG_JSON_NAME: &str = "config.json";
const INDEX_JSON_NAME: &str = "index.json";
const MAX_METADATA_FILE_BYTES: u64 = 1024 * 1024;

/// A sealed published workspace image disk staged under
/// `<state_root>/workspace-image-cache/<image_disk_id>-<build_id>/`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StagedWorkspaceImage {
    pub image_disk_id: String,
    pub build_id: String,
    pub dir: PathBuf,
    pub reused_existing: bool,
}

/// Summary of one `workspace-image-cache` garbage-collection sweep.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WorkspaceImageGcReport {
    pub retained: usize,
    pub removed: usize,
    pub removed_staging: usize,
    pub removed_entries: Vec<String>,
    pub skipped_unknown_live_build_ids: bool,
}

/// Manages content-addressed staging and fail-closed GC of published workspace
/// image disks under `<state_root>/workspace-image-cache/`.
#[derive(Clone, Debug)]
pub struct WorkspaceImageCache {
    cache_root: PathBuf,
}

impl WorkspaceImageCache {
    /// Create a cache handle rooted at `<state_root>/workspace-image-cache`.
    pub fn new(state_root: impl AsRef<Path>) -> Self {
        Self {
            cache_root: state_root.as_ref().join(WORKSPACE_IMAGE_CACHE_DIR_NAME),
        }
    }

    /// Return `<state_root>/workspace-image-cache`.
    pub fn cache_root(&self) -> &Path {
        &self.cache_root
    }

    /// Return `<state_root>/workspace-image-cache/<image_disk_id>-<build_id>`
    /// after validating both hex identifiers.
    pub fn entry_dir(&self, image_disk_id: &str, build_id: &str) -> Result<PathBuf, WorkerError> {
        validate_entry_ids(image_disk_id, build_id)?;
        Ok(self.cache_root.join(format!("{image_disk_id}-{build_id}")))
    }

    /// Stage a published workspace image disk (`image.raw`, `record.json`,
    /// `config.json`, optional `index.json`) from `source_dir` into
    /// `<state_root>/workspace-image-cache/<image_disk_id>-<build_id>/`.
    ///
    /// Reuses an existing sealed directory in `O(1)` when `admit_published`,
    /// file modes/link counts, and metadata bytes (`record.json`,
    /// `config.json`, optional `index.json`) already match `source_dir`.
    pub fn stage_published(
        &self,
        source_dir: &Path,
        image_disk_id: &str,
        build_id: &str,
    ) -> Result<StagedWorkspaceImage, WorkerError> {
        validate_entry_ids(image_disk_id, build_id)?;

        // Admit the source directory first so a misconfigured Pod `/image`
        // volume fails closed before touching shared hostPath state.
        let admitted_src = admit_published(source_dir, image_disk_id, build_id).map_err(|err| {
            WorkerError::Vmm(format!(
                "admit source published workspace disk {}: {err}",
                source_dir.display()
            ))
        })?;
        let src_record_bytes = read_regular_bounded(&source_dir.join(RECORD_JSON_NAME))?;
        let src_config_bytes = read_regular_bounded(&source_dir.join(CONFIG_JSON_NAME))?;
        let src_index_bytes = read_optional_regular_bounded(&source_dir.join(INDEX_JSON_NAME))?;

        ensure_cache_root(&self.cache_root)?;
        let final_dir = self.entry_dir(image_disk_id, build_id)?;

        if source_dir == final_dir {
            verify_sealed_entry(
                &final_dir,
                image_disk_id,
                build_id,
                admitted_src.record.disk_bytes,
                &src_record_bytes,
                &src_config_bytes,
                src_index_bytes.as_deref(),
            )?;
            return Ok(StagedWorkspaceImage {
                image_disk_id: image_disk_id.to_owned(),
                build_id: build_id.to_owned(),
                dir: final_dir,
                reused_existing: true,
            });
        }

        if is_existing_real_dir(&final_dir)? {
            if verify_sealed_entry(
                &final_dir,
                image_disk_id,
                build_id,
                admitted_src.record.disk_bytes,
                &src_record_bytes,
                &src_config_bytes,
                src_index_bytes.as_deref(),
            )
            .is_ok()
            {
                return Ok(StagedWorkspaceImage {
                    image_disk_id: image_disk_id.to_owned(),
                    build_id: build_id.to_owned(),
                    dir: final_dir,
                    reused_existing: true,
                });
            }
            tracing::warn!(
                path = %final_dir.display(),
                image_disk_id,
                build_id,
                "existing staged workspace-image-cache entry failed verification; re-staging cleanly"
            );
            remove_sealed_tree(&final_dir).map_err(|err| {
                WorkerError::Vmm(format!(
                    "remove invalid staged workspace-image-cache entry {}: {err}",
                    final_dir.display()
                ))
            })?;
        }

        let staging_dir = self.cache_root.join(format!(
            "{STAGING_PREFIX}{image_disk_id}-{build_id}-{}",
            uuid::Uuid::new_v4()
        ));
        fs::create_dir(&staging_dir).map_err(|err| {
            WorkerError::Vmm(format!(
                "create workspace-image-cache staging dir {}: {err}",
                staging_dir.display()
            ))
        })?;

        let stage_res = (|| -> Result<(), WorkerError> {
            copy_and_seal_regular(
                &source_dir.join(RECORD_JSON_NAME),
                &staging_dir.join(RECORD_JSON_NAME),
                u64::try_from(src_record_bytes.len()).unwrap_or(u64::MAX),
            )?;
            copy_and_seal_regular(
                &source_dir.join(CONFIG_JSON_NAME),
                &staging_dir.join(CONFIG_JSON_NAME),
                u64::try_from(src_config_bytes.len()).unwrap_or(u64::MAX),
            )?;
            if let Some(ref index_bytes) = src_index_bytes {
                copy_and_seal_regular(
                    &source_dir.join(INDEX_JSON_NAME),
                    &staging_dir.join(INDEX_JSON_NAME),
                    u64::try_from(index_bytes.len()).unwrap_or(u64::MAX),
                )?;
            }
            copy_and_seal_regular(
                &source_dir.join(IMAGE_RAW_NAME),
                &staging_dir.join(IMAGE_RAW_NAME),
                admitted_src.record.disk_bytes,
            )?;

            admit_published(&staging_dir, image_disk_id, build_id).map_err(|err| {
                WorkerError::Vmm(format!(
                    "verify staged published workspace disk {}: {err}",
                    staging_dir.display()
                ))
            })?;
            seal_dir_read_only(&staging_dir)?;
            sync_dir(&staging_dir)?;
            Ok(())
        })();

        if let Err(err) = stage_res {
            let _ = remove_sealed_tree(&staging_dir);
            return Err(err);
        }

        match fs::rename(&staging_dir, &final_dir) {
            Ok(()) => {
                sync_dir(&self.cache_root)?;
                Ok(StagedWorkspaceImage {
                    image_disk_id: image_disk_id.to_owned(),
                    build_id: build_id.to_owned(),
                    dir: final_dir,
                    reused_existing: false,
                })
            }
            Err(_err) if is_existing_real_dir(&final_dir).unwrap_or(false) => {
                let _ = remove_sealed_tree(&staging_dir);
                verify_sealed_entry(
                    &final_dir,
                    image_disk_id,
                    build_id,
                    admitted_src.record.disk_bytes,
                    &src_record_bytes,
                    &src_config_bytes,
                    src_index_bytes.as_deref(),
                )?;
                Ok(StagedWorkspaceImage {
                    image_disk_id: image_disk_id.to_owned(),
                    build_id: build_id.to_owned(),
                    dir: final_dir,
                    reused_existing: true,
                })
            }
            Err(err) => {
                let _ = remove_sealed_tree(&staging_dir);
                Err(WorkerError::Vmm(format!(
                    "atomically publish workspace-image-cache entry {}: {err}",
                    final_dir.display()
                )))
            }
        }
    }

    /// Garbage-collect unreferenced workspace-image-cache entries and stale
    /// `.staging-*` directories.
    ///
    /// Every entry whose `build_id` appears in `protected_build_ids` is
    /// strictly retained. When `has_unknown_live_workload_build_ids` is `true`
    /// (for example a live VM reported by an older holder without a valid
    /// `image_disk_build_id`), all published entries are retained fail-closed
    /// and only stale `.staging-*` directories are cleaned up.
    pub fn gc_unreferenced(
        &self,
        protected_build_ids: &BTreeSet<String>,
        max_unreferenced_retain: usize,
        has_unknown_live_workload_build_ids: bool,
    ) -> Result<WorkspaceImageGcReport, WorkerError> {
        let entries = match fs::read_dir(&self.cache_root) {
            Ok(entries) => entries,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                return Ok(WorkspaceImageGcReport::default());
            }
            Err(err) => {
                return Err(WorkerError::Vmm(format!(
                    "read workspace-image-cache {}: {err}",
                    self.cache_root.display()
                )));
            }
        };

        let mut report = WorkspaceImageGcReport {
            skipped_unknown_live_build_ids: has_unknown_live_workload_build_ids,
            ..WorkspaceImageGcReport::default()
        };
        let mut unreferenced: Vec<(SystemTime, String, PathBuf)> = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|err| {
                WorkerError::Vmm(format!(
                    "iterate workspace-image-cache {}: {err}",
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
                        "remove stale workspace-image-cache staging dir {}: {err}",
                        path.display()
                    ))
                })?;
                report.removed_staging += 1;
                continue;
            }
            let Some((_disk_id, build_id)) = parse_entry_name(name_str) else {
                continue;
            };
            if has_unknown_live_workload_build_ids || protected_build_ids.contains(build_id) {
                report.retained += 1;
                continue;
            }
            let mtime = fs::symlink_metadata(&path)
                .and_then(|meta| meta.modified())
                .unwrap_or(SystemTime::UNIX_EPOCH);
            unreferenced.push((mtime, name_str.to_owned(), path));
        }

        // Most-recently-modified first: retain `max_unreferenced_retain`, evict tail.
        unreferenced.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
        for (idx, (_mtime, name, path)) in unreferenced.into_iter().enumerate() {
            if idx < max_unreferenced_retain {
                report.retained += 1;
                continue;
            }
            remove_sealed_tree(&path).map_err(|err| {
                WorkerError::Vmm(format!(
                    "remove unreferenced workspace-image-cache entry {}: {err}",
                    path.display()
                ))
            })?;
            report.removed += 1;
            report.removed_entries.push(name);
        }
        report.removed_entries.sort();
        Ok(report)
    }
}

/// Read the LRU retention count for unreferenced `workspace-image-cache`
/// entries from `CW_METAL_WORKSPACE_IMAGE_CACHE_MAX_UNREFERENCED`.
pub fn max_unreferenced_from_env() -> usize {
    std::env::var(CW_METAL_WORKSPACE_IMAGE_CACHE_MAX_UNREFERENCED_ENV)
        .ok()
        .and_then(|raw| raw.trim().parse::<usize>().ok())
        .unwrap_or(DEFAULT_WORKSPACE_IMAGE_CACHE_MAX_UNREFERENCED)
        .min(MAX_WORKSPACE_IMAGE_CACHE_MAX_UNREFERENCED)
}

/// Run fail-closed startup GC for `<state_root>/workspace-image-cache/` after
/// holder adoption. If the holder `AdoptInventory` query failed, skips GC
/// without deleting any entry.
pub fn run_startup_workspace_image_cache_gc(
    holder_inventory: Result<codewire_metal_holder::protocol::AdoptInventoryResponse, WorkerError>,
    cache: &WorkspaceImageCache,
    active_build_id: &str,
    max_unreferenced: usize,
) -> Result<WorkspaceImageGcReport, WorkerError> {
    let inventory = holder_inventory?;
    let mut protected = BTreeSet::new();
    if valid_build_id(active_build_id) {
        protected.insert(active_build_id.to_owned());
    }
    let mut has_unknown_live_workload_build_ids = false;
    for vm in inventory.vms {
        match vm.image_disk_build_id {
            Some(build_id) if valid_build_id(&build_id) => {
                protected.insert(build_id);
            }
            Some(_) | None => {
                // Claimed warm-pool customer workloads keep `VmRole::Standby`
                // in `cw-metal-holder` (no promote RPC), so any live inventory
                // VM missing or carrying an invalid `image_disk_build_id` must
                // fail closed and retain all staged builds.
                has_unknown_live_workload_build_ids = true;
            }
        }
    }
    let report = cache.gc_unreferenced(
        &protected,
        max_unreferenced,
        has_unknown_live_workload_build_ids,
    )?;
    tracing::info!(
        retained = report.retained,
        removed = report.removed,
        removed_staging = report.removed_staging,
        skipped_unknown_live_build_ids = report.skipped_unknown_live_build_ids,
        max_unreferenced,
        "completed startup workspace-image-cache GC"
    );
    Ok(report)
}

fn validate_entry_ids(image_disk_id: &str, build_id: &str) -> Result<(), WorkerError> {
    if !is_valid_sha256_hex(image_disk_id) {
        return Err(WorkerError::InvalidRequest(format!(
            "invalid workspace image_disk_id {image_disk_id:?}"
        )));
    }
    if !valid_build_id(build_id) {
        return Err(WorkerError::InvalidRequest(format!(
            "invalid workspace image_disk_build_id {build_id:?}"
        )));
    }
    Ok(())
}

fn parse_entry_name(name: &str) -> Option<(&str, &str)> {
    let (disk_id, build_id) = name.split_once('-')?;
    (is_valid_sha256_hex(disk_id) && valid_build_id(build_id)).then_some((disk_id, build_id))
}

fn is_valid_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn verify_sealed_entry(
    entry_dir: &Path,
    image_disk_id: &str,
    build_id: &str,
    expected_disk_bytes: u64,
    expected_record: &[u8],
    expected_config: &[u8],
    expected_index: Option<&[u8]>,
) -> Result<(), WorkerError> {
    #[cfg(target_os = "linux")]
    let dir_meta = {
        let fd = crate::fs_guard::open_dir_no_follow(entry_dir).map_err(|err| {
            WorkerError::Vmm(format!(
                "open staged workspace-image-cache dir {} without following symlinks: {err}",
                entry_dir.display()
            ))
        })?;
        let dir_file = File::from(fd);
        dir_file.metadata().map_err(|err| {
            WorkerError::Vmm(format!(
                "fstat staged workspace-image-cache dir {}: {err}",
                entry_dir.display()
            ))
        })?
    };
    #[cfg(not(target_os = "linux"))]
    let dir_meta = {
        let meta = fs::symlink_metadata(entry_dir).map_err(|err| {
            WorkerError::Vmm(format!(
                "stat staged workspace-image-cache dir {}: {err}",
                entry_dir.display()
            ))
        })?;
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return Err(WorkerError::Vmm(format!(
                "refusing non-directory or symlink workspace-image-cache entry {}",
                entry_dir.display()
            )));
        }
        meta
    };
    let dir_mode = dir_meta.permissions().mode() & 0o7777;
    if dir_mode != 0o555 {
        return Err(WorkerError::Vmm(format!(
            "refusing workspace-image-cache dir {} with unexpected mode {:04o}",
            entry_dir.display(),
            dir_mode
        )));
    }
    #[cfg(target_os = "linux")]
    if !sealed_owner_is_valid(crate::fs_guard::is_effective_root(), dir_meta.uid()) {
        return Err(WorkerError::Vmm(format!(
            "refusing non-root-owned workspace-image-cache dir {} (uid={})",
            entry_dir.display(),
            dir_meta.uid()
        )));
    }

    let mut expected_names = BTreeSet::from([
        IMAGE_RAW_NAME.to_owned(),
        RECORD_JSON_NAME.to_owned(),
        CONFIG_JSON_NAME.to_owned(),
    ]);
    if expected_index.is_some() {
        expected_names.insert(INDEX_JSON_NAME.to_owned());
    }
    let mut actual_names = BTreeSet::new();
    for entry in fs::read_dir(entry_dir).map_err(|err| {
        WorkerError::Vmm(format!(
            "read staged workspace-image-cache dir {}: {err}",
            entry_dir.display()
        ))
    })? {
        let entry = entry.map_err(|err| {
            WorkerError::Vmm(format!(
                "iterate staged workspace-image-cache dir {}: {err}",
                entry_dir.display()
            ))
        })?;
        let Some(name) = entry.file_name().to_str().map(ToOwned::to_owned) else {
            return Err(WorkerError::Vmm(format!(
                "non-UTF-8 entry inside staged workspace-image-cache dir {}",
                entry_dir.display()
            )));
        };
        actual_names.insert(name);
    }
    if actual_names != expected_names {
        return Err(WorkerError::Vmm(format!(
            "unexpected entries in staged workspace-image-cache dir {}",
            entry_dir.display()
        )));
    }

    let admitted = admit_published(entry_dir, image_disk_id, build_id).map_err(|err| {
        WorkerError::Vmm(format!(
            "admit staged workspace-image-cache entry {}: {err}",
            entry_dir.display()
        ))
    })?;
    if admitted.record.disk_bytes != expected_disk_bytes {
        return Err(WorkerError::Vmm(format!(
            "staged workspace-image-cache disk_bytes mismatch in {}",
            entry_dir.display()
        )));
    }

    verify_sealed_regular_file(&entry_dir.join(IMAGE_RAW_NAME), expected_disk_bytes)?;
    verify_sealed_regular_file(
        &entry_dir.join(RECORD_JSON_NAME),
        u64::try_from(expected_record.len()).unwrap_or(u64::MAX),
    )?;
    verify_sealed_regular_file(
        &entry_dir.join(CONFIG_JSON_NAME),
        u64::try_from(expected_config.len()).unwrap_or(u64::MAX),
    )?;
    if read_regular_bounded(&entry_dir.join(RECORD_JSON_NAME))? != expected_record {
        return Err(WorkerError::Vmm(format!(
            "staged record.json content mismatch in {}",
            entry_dir.display()
        )));
    }
    if read_regular_bounded(&entry_dir.join(CONFIG_JSON_NAME))? != expected_config {
        return Err(WorkerError::Vmm(format!(
            "staged config.json content mismatch in {}",
            entry_dir.display()
        )));
    }
    if let Some(expected_index) = expected_index {
        verify_sealed_regular_file(
            &entry_dir.join(INDEX_JSON_NAME),
            u64::try_from(expected_index.len()).unwrap_or(u64::MAX),
        )?;
        if read_regular_bounded(&entry_dir.join(INDEX_JSON_NAME))? != expected_index {
            return Err(WorkerError::Vmm(format!(
                "staged index.json content mismatch in {}",
                entry_dir.display()
            )));
        }
    }
    Ok(())
}

fn verify_sealed_regular_file(path: &Path, expected_len: u64) -> Result<(), WorkerError> {
    let file = open_regular_ro(path, true)?;
    let meta = file
        .metadata()
        .map_err(|err| WorkerError::Vmm(format!("fstat staged file {}: {err}", path.display())))?;
    let mode = meta.permissions().mode() & 0o7777;
    if mode != 0o444 {
        return Err(WorkerError::Vmm(format!(
            "staged file {} has unexpected mode {:04o}",
            path.display(),
            mode
        )));
    }
    #[cfg(target_os = "linux")]
    if !sealed_owner_is_valid(crate::fs_guard::is_effective_root(), meta.uid()) {
        return Err(WorkerError::Vmm(format!(
            "staged file {} has non-root owner uid={}",
            path.display(),
            meta.uid()
        )));
    }
    if meta.len() != expected_len {
        return Err(WorkerError::Vmm(format!(
            "staged file {} length {} != expected {expected_len}",
            path.display(),
            meta.len()
        )));
    }
    if meta.nlink() != 1 {
        return Err(WorkerError::Vmm(format!(
            "staged file {} has unexpected link count {}",
            path.display(),
            meta.nlink()
        )));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn sealed_owner_is_valid(is_root: bool, uid: u32) -> bool {
    !is_root || uid == 0
}

fn open_regular_ro(path: &Path, require_single_link: bool) -> Result<File, WorkerError> {
    #[cfg(target_os = "linux")]
    {
        crate::fs_guard::open_regular_no_follow(path, libc::O_RDONLY, require_single_link).map_err(
            |err| {
                WorkerError::Vmm(format!(
                    "open workspace disk file {} without following symlinks: {err}",
                    path.display()
                ))
            },
        )
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = require_single_link;
        let meta = fs::symlink_metadata(path).map_err(|err| {
            WorkerError::Vmm(format!(
                "stat workspace disk file {}: {err}",
                path.display()
            ))
        })?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(WorkerError::Vmm(format!(
                "refusing symlink or non-regular workspace disk file {}",
                path.display()
            )));
        }
        File::open(path).map_err(|err| {
            WorkerError::Vmm(format!(
                "open workspace disk file {}: {err}",
                path.display()
            ))
        })
    }
}

fn read_regular_bounded(path: &Path) -> Result<Vec<u8>, WorkerError> {
    // Source OCI volume files may share a hardlink inside containerd image
    // layers, so allow `nlink >= 1` when reading source metadata.
    let file = open_regular_ro(path, false)?;
    let mut bytes = Vec::new();
    file.take(MAX_METADATA_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|err| {
            WorkerError::Vmm(format!("read workspace metadata {}: {err}", path.display()))
        })?;
    if bytes.is_empty() || u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_METADATA_FILE_BYTES
    {
        return Err(WorkerError::Vmm(format!(
            "workspace metadata {} size out of bounds",
            path.display()
        )));
    }
    Ok(bytes)
}

fn read_optional_regular_bounded(path: &Path) -> Result<Option<Vec<u8>>, WorkerError> {
    match fs::symlink_metadata(path) {
        Ok(_) => read_regular_bounded(path).map(Some),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(WorkerError::Vmm(format!(
            "stat optional workspace metadata {}: {err}",
            path.display()
        ))),
    }
}

fn copy_and_seal_regular(src: &Path, dst: &Path, expected_len: u64) -> Result<(), WorkerError> {
    let mut src_file = open_regular_ro(src, false)?;
    #[cfg(target_os = "linux")]
    let mut dst_file =
        crate::fs_guard::open_create_regular_no_follow(dst, 0o600, true).map_err(|err| {
            WorkerError::Vmm(format!(
                "create staged workspace disk file {}: {err}",
                dst.display()
            ))
        })?;
    #[cfg(not(target_os = "linux"))]
    let mut dst_file = File::create(dst).map_err(|err| {
        WorkerError::Vmm(format!(
            "create staged workspace disk file {}: {err}",
            dst.display()
        ))
    })?;

    // `io::copy` between two `std::fs::File`s uses Linux `copy_file_range(2)`.
    let copied = io::copy(&mut src_file, &mut dst_file).map_err(|err| {
        WorkerError::Vmm(format!(
            "copy workspace disk file {} -> {}: {err}",
            src.display(),
            dst.display()
        ))
    })?;
    if copied != expected_len {
        return Err(WorkerError::Vmm(format!(
            "copied {copied} bytes for {}, expected {expected_len}",
            dst.display()
        )));
    }
    dst_file.sync_all().map_err(|err| {
        WorkerError::Vmm(format!(
            "fsync staged workspace disk file {}: {err}",
            dst.display()
        ))
    })?;
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd as _;
        crate::fs_guard::fchown_if_root(dst_file.as_raw_fd(), 0, 0).map_err(|err| {
            WorkerError::Vmm(format!(
                "fchown staged workspace disk file {}: {err}",
                dst.display()
            ))
        })?;
        crate::fs_guard::fchmod_fd(dst_file.as_raw_fd(), 0o444).map_err(|err| {
            WorkerError::Vmm(format!(
                "fchmod staged workspace disk file {}: {err}",
                dst.display()
            ))
        })?;
    }
    #[cfg(not(target_os = "linux"))]
    {
        fs::set_permissions(dst, fs::Permissions::from_mode(0o444)).map_err(|err| {
            WorkerError::Vmm(format!(
                "chmod staged workspace disk file {}: {err}",
                dst.display()
            ))
        })?;
    }
    Ok(())
}

fn ensure_cache_root(cache_root: &Path) -> Result<(), WorkerError> {
    fs::create_dir_all(cache_root).map_err(|err| {
        WorkerError::Vmm(format!(
            "create workspace-image-cache root {}: {err}",
            cache_root.display()
        ))
    })?;
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd as _;
        let fd = crate::fs_guard::open_dir_no_follow(cache_root).map_err(|err| {
            WorkerError::Vmm(format!(
                "open workspace-image-cache root {} without following symlinks: {err}",
                cache_root.display()
            ))
        })?;
        crate::fs_guard::fchown_if_root(fd.as_raw_fd(), 0, 0).map_err(|err| {
            WorkerError::Vmm(format!(
                "fchown workspace-image-cache root {}: {err}",
                cache_root.display()
            ))
        })?;
        crate::fs_guard::fchmod_fd(fd.as_raw_fd(), 0o755).map_err(|err| {
            WorkerError::Vmm(format!(
                "fchmod workspace-image-cache root {}: {err}",
                cache_root.display()
            ))
        })?;
    }
    #[cfg(not(target_os = "linux"))]
    {
        fs::set_permissions(cache_root, fs::Permissions::from_mode(0o755)).map_err(|err| {
            WorkerError::Vmm(format!(
                "chmod workspace-image-cache root {}: {err}",
                cache_root.display()
            ))
        })?;
    }
    Ok(())
}

fn seal_dir_read_only(dir: &Path) -> Result<(), WorkerError> {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd as _;
        let fd = crate::fs_guard::open_dir_no_follow(dir).map_err(|err| {
            WorkerError::Vmm(format!(
                "open workspace-image-cache dir {}: {err}",
                dir.display()
            ))
        })?;
        crate::fs_guard::fchown_if_root(fd.as_raw_fd(), 0, 0).map_err(|err| {
            WorkerError::Vmm(format!(
                "fchown workspace-image-cache dir {}: {err}",
                dir.display()
            ))
        })?;
        crate::fs_guard::fchmod_fd(fd.as_raw_fd(), 0o555).map_err(|err| {
            WorkerError::Vmm(format!(
                "fchmod workspace-image-cache dir {}: {err}",
                dir.display()
            ))
        })?;
    }
    #[cfg(not(target_os = "linux"))]
    {
        fs::set_permissions(dir, fs::Permissions::from_mode(0o555)).map_err(|err| {
            WorkerError::Vmm(format!(
                "chmod workspace-image-cache dir {}: {err}",
                dir.display()
            ))
        })?;
    }
    Ok(())
}

fn is_existing_real_dir(path: &Path) -> Result<bool, WorkerError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(WorkerError::Vmm(format!(
                    "refusing symlink at workspace-image-cache entry {}",
                    path.display()
                )));
            }
            Ok(meta.file_type().is_dir())
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(WorkerError::Vmm(format!(
            "stat workspace-image-cache entry {}: {err}",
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
        fs::set_permissions(path, fs::Permissions::from_mode(0o755))?;
        fs::remove_dir_all(path)
    } else {
        fs::remove_file(path)
    }
}

fn sync_dir(dir: &Path) -> Result<(), WorkerError> {
    let file = File::open(dir)
        .map_err(|err| WorkerError::Vmm(format!("open dir {} for fsync: {err}", dir.display())))?;
    file.sync_all()
        .map_err(|err| WorkerError::Vmm(format!("fsync dir {}: {err}", dir.display())))
}
