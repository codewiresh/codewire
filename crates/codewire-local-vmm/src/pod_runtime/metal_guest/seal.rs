//! Seal-time verification and immutable handle validation for golden snapshot
//! bundles (#8841).
//!
//! Verifies `manifest.json`, `vmm/config.json` SHA-256, `vmm/state.json`
//! SHA-256 + exact byte length, and `vmm/memory-ranges` exact byte length once
//! at snapshot seal or first worker load time, returning a
//! [`SealedGoldenSnapshotHandle`] pinned to `(dev, ino, size)` for each file.
//! Subsequent warm golden restores validate the handle in `O(1)` via `lstat`
//! without re-hashing `state.json`, failing closed on any tamper, inode swap,
//! symlink substitution, or permission widening.

use std::fs::{self, File, OpenOptions};
use std::io::Read as _;
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::path::Path;

use sha2::{Digest as _, Sha256};

use super::{
    GOLDEN_MANIFEST_FILE, GOLDEN_SNAPSHOT_SCHEMA_VERSION, GoldenSnapshotManifest, PodRuntimeError,
};

/// Pinned inode identity of a sealed read-only snapshot file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SealedFileIdentity {
    pub dev: u64,
    pub ino: u64,
    pub size: u64,
}

/// Immutable handle proving a golden snapshot bundle passed full digest,
/// size, regular-file, and read-only mode verification at seal or load time.
#[derive(Debug, Clone)]
pub struct SealedGoldenSnapshotHandle {
    manifest: GoldenSnapshotManifest,
    manifest_file: SealedFileIdentity,
    config_file: SealedFileIdentity,
    state_file: SealedFileIdentity,
    memory_ranges_file: SealedFileIdentity,
}

impl SealedGoldenSnapshotHandle {
    /// Verified manifest captured when the bundle was sealed or first loaded.
    pub fn manifest(&self) -> &GoldenSnapshotManifest {
        &self.manifest
    }

    /// Re-validate in `O(1)` that every sealed file in `bundle_dir` is still
    /// the exact same non-writable regular inode pinned at seal/load time.
    /// Never follows symlinks and fails closed on any tamper or mode widening.
    pub fn validate_unchanged(&self, bundle_dir: &Path) -> Result<(), PodRuntimeError> {
        let vmm_dir = bundle_dir.join("vmm");
        validate_pinned_file(
            &bundle_dir.join(GOLDEN_MANIFEST_FILE),
            self.manifest_file,
            false,
            "sealed golden manifest.json changed on disk",
        )?;
        validate_pinned_file(
            &vmm_dir.join("config.json"),
            self.config_file,
            false,
            "sealed golden config.json changed on disk",
        )?;
        validate_pinned_file(
            &vmm_dir.join("state.json"),
            self.state_file,
            false,
            "sealed golden state.json changed on disk",
        )?;
        validate_pinned_file(
            &vmm_dir.join("memory-ranges"),
            self.memory_ranges_file,
            true,
            "sealed golden memory-ranges changed on disk",
        )?;
        Ok(())
    }
}

fn open_sealed_regular_file(
    path: &Path,
    allow_shared_hardlinks: bool,
    err_label: &'static str,
) -> Result<(File, SealedFileIdentity), PodRuntimeError> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(PodRuntimeError::Setting(err_label));
    }
    if meta.permissions().mode() & 0o222 != 0 {
        return Err(PodRuntimeError::Setting(
            "golden snapshot file is writable; refusing unsealed bundle",
        ));
    }
    if !allow_shared_hardlinks && meta.nlink() != 1 {
        return Err(PodRuntimeError::Setting(
            "golden snapshot metadata file has unexpected hardlink count",
        ));
    }
    Ok((
        file,
        SealedFileIdentity {
            dev: meta.dev(),
            ino: meta.ino(),
            size: meta.len(),
        },
    ))
}

fn validate_pinned_file(
    path: &Path,
    expected: SealedFileIdentity,
    allow_shared_hardlinks: bool,
    err_label: &'static str,
) -> Result<(), PodRuntimeError> {
    let meta = fs::symlink_metadata(path)?;
    if !meta.file_type().is_file() {
        return Err(PodRuntimeError::Setting(err_label));
    }
    if meta.permissions().mode() & 0o222 != 0 {
        return Err(PodRuntimeError::Setting(
            "sealed golden snapshot file became writable",
        ));
    }
    if !allow_shared_hardlinks && meta.nlink() != 1 {
        return Err(PodRuntimeError::Setting(
            "sealed golden snapshot metadata file gained hardlinks",
        ));
    }
    if meta.dev() != expected.dev || meta.ino() != expected.ino || meta.len() != expected.size {
        return Err(PodRuntimeError::Setting(err_label));
    }
    Ok(())
}

/// Verify a sealed golden snapshot bundle once at seal or first load time:
/// enforces `O_NOFOLLOW`, regular-file type, read-only permissions, `nlink == 1`
/// on metadata files (allowing `0o444` RO hardlinks on `memory-ranges`),
/// `config.json` and `state.json` SHA-256 digests, `state.json` exact byte
/// length, and `memory-ranges` exact byte length.
pub fn verify_sealed_golden_snapshot_handle(
    bundle_dir: &Path,
) -> Result<SealedGoldenSnapshotHandle, PodRuntimeError> {
    let (mut manifest_f, manifest_id) = open_sealed_regular_file(
        &bundle_dir.join(GOLDEN_MANIFEST_FILE),
        false,
        "golden snapshot manifest.json is not a regular file",
    )?;
    let mut manifest_bytes = Vec::new();
    manifest_f.read_to_end(&mut manifest_bytes)?;
    let manifest: GoldenSnapshotManifest = serde_json::from_slice(&manifest_bytes)
        .map_err(|_| PodRuntimeError::Setting("decode golden snapshot manifest"))?;
    if manifest.schema_version != GOLDEN_SNAPSHOT_SCHEMA_VERSION {
        return Err(PodRuntimeError::Setting(
            "unsupported golden snapshot schema version",
        ));
    }

    let vmm_dir = bundle_dir.join("vmm");
    let (mut config_f, config_id) = open_sealed_regular_file(
        &vmm_dir.join("config.json"),
        false,
        "golden snapshot config.json is not a regular file",
    )?;
    let mut config_bytes = Vec::new();
    config_f.read_to_end(&mut config_bytes)?;
    if format!("{:x}", Sha256::digest(&config_bytes)) != manifest.config_sha256 {
        return Err(PodRuntimeError::Setting(
            "golden snapshot config.json SHA-256 mismatch at seal time",
        ));
    }

    let (mut state_f, state_id) = open_sealed_regular_file(
        &vmm_dir.join("state.json"),
        false,
        "golden snapshot state.json is not a regular file",
    )?;
    let mut state_bytes = Vec::new();
    state_f.read_to_end(&mut state_bytes)?;
    if format!("{:x}", Sha256::digest(&state_bytes)) != manifest.state_sha256 {
        return Err(PodRuntimeError::Setting(
            "golden snapshot state.json SHA-256 mismatch at seal time",
        ));
    }
    let Some(expected_state_bytes) = manifest.state_bytes else {
        return Err(PodRuntimeError::Setting(
            "golden snapshot manifest missing state_bytes at seal time",
        ));
    };
    if u64::try_from(state_bytes.len()).ok() != Some(expected_state_bytes) {
        return Err(PodRuntimeError::Setting(
            "golden snapshot state.json size mismatch at seal time",
        ));
    }

    let (_mem_f, memory_ranges_id) = open_sealed_regular_file(
        &vmm_dir.join("memory-ranges"),
        true,
        "golden snapshot memory-ranges is not a regular file",
    )?;
    if memory_ranges_id.size != manifest.memory_bytes {
        return Err(PodRuntimeError::Setting(
            "golden snapshot memory-ranges size mismatch at seal time",
        ));
    }

    Ok(SealedGoldenSnapshotHandle {
        manifest,
        manifest_file: manifest_id,
        config_file: config_id,
        state_file: state_id,
        memory_ranges_file: memory_ranges_id,
    })
}

/// Verify a golden snapshot bundle's `manifest.json`, `vmm/config.json`
/// SHA-256, `vmm/state.json` SHA-256 + byte length, and `vmm/memory-ranges`
/// byte length once at seal time (#8841).
pub fn verify_sealed_golden_snapshot_bundle(
    bundle_dir: &Path,
) -> Result<GoldenSnapshotManifest, PodRuntimeError> {
    verify_sealed_golden_snapshot_handle(bundle_dir).map(|handle| handle.manifest)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

    use super::*;

    fn write_valid_sealed_bundle(root: &Path) -> GoldenSnapshotManifest {
        fs::create_dir_all(root.join("vmm")).unwrap();
        fs::create_dir_all(root.join("disks")).unwrap();
        let config_bytes = b"{\"cpus\":1}";
        let state_bytes = b"{\"vcpus\":1,\"sealed\":true}";
        let memory_bytes = vec![0xab_u8; 4096];
        let manifest = GoldenSnapshotManifest {
            schema_version: GOLDEN_SNAPSHOT_SCHEMA_VERSION,
            key: "a".repeat(64),
            vcpus: 1,
            memory_mib: 1024,
            disk_gib: 20,
            workspace_image: "registry.example.test/codewire/workspace:dev".to_owned(),
            checkpoint_id: uuid::Uuid::new_v4(),
            source_environment_id: uuid::Uuid::new_v4(),
            source_generation: 1,
            config_sha256: format!("{:x}", Sha256::digest(config_bytes)),
            state_sha256: format!("{:x}", Sha256::digest(state_bytes)),
            memory_bytes: u64::try_from(memory_bytes.len()).unwrap(),
            setup_disk_bytes: None,
            vmm_sha256: "e".repeat(64),
            unified_disk: true,
            cw_runtime_catalog_generation: None,
            daemon_vsock_port: 7777,
            image_disk: None,
            prebooted_claim_uid: None,
            dm_thin_backed: false,
            state_bytes: Some(u64::try_from(state_bytes.len()).unwrap()),
        };
        fs::write(
            root.join(GOLDEN_MANIFEST_FILE),
            serde_json::to_vec(&manifest).unwrap(),
        )
        .unwrap();
        fs::write(root.join("vmm/config.json"), config_bytes).unwrap();
        fs::write(root.join("vmm/state.json"), state_bytes).unwrap();
        fs::write(root.join("vmm/memory-ranges"), &memory_bytes).unwrap();
        fs::write(root.join("disks/state.raw"), b"disk").unwrap();

        fs::set_permissions(
            root.join(GOLDEN_MANIFEST_FILE),
            fs::Permissions::from_mode(0o400),
        )
        .unwrap();
        fs::set_permissions(
            root.join("vmm/config.json"),
            fs::Permissions::from_mode(0o400),
        )
        .unwrap();
        fs::set_permissions(
            root.join("vmm/state.json"),
            fs::Permissions::from_mode(0o400),
        )
        .unwrap();
        fs::set_permissions(
            root.join("vmm/memory-ranges"),
            fs::Permissions::from_mode(0o444),
        )
        .unwrap();
        manifest
    }

    #[test]
    fn seal_handle_verifies_once_and_fails_closed_on_tamper_swap_or_mode_widening() {
        let dir = tempfile::tempdir().unwrap();
        let bundle = dir.path().join("golden");
        let manifest = write_valid_sealed_bundle(&bundle);

        let handle = verify_sealed_golden_snapshot_handle(&bundle).expect("valid sealed bundle");
        assert_eq!(handle.manifest().key, manifest.key);
        handle
            .validate_unchanged(&bundle)
            .expect("unchanged bundle validates in O(1)");

        // Sharing `memory-ranges` via 0o444 RO hardlink preserves handle validity.
        let shared_link = dir.path().join("vm-memory-ranges");
        fs::hard_link(bundle.join("vmm/memory-ranges"), &shared_link).unwrap();
        handle
            .validate_unchanged(&bundle)
            .expect("0o444 RO hardlink on memory-ranges must remain valid");

        // Widening state.json to writable fails closed immediately.
        fs::set_permissions(
            bundle.join("vmm/state.json"),
            fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        assert!(handle.validate_unchanged(&bundle).is_err());
        assert!(verify_sealed_golden_snapshot_handle(&bundle).is_err());
        fs::set_permissions(
            bundle.join("vmm/state.json"),
            fs::Permissions::from_mode(0o400),
        )
        .unwrap();
        handle.validate_unchanged(&bundle).unwrap();

        // Replacing state.json with a new inode of identical size fails closed.
        let replacement = dir.path().join("replacement-state.json");
        let same_len = vec![b'X'; usize::try_from(manifest.state_bytes.unwrap()).unwrap()];
        fs::write(&replacement, &same_len).unwrap();
        fs::set_permissions(&replacement, fs::Permissions::from_mode(0o400)).unwrap();
        fs::rename(&replacement, bundle.join("vmm/state.json")).unwrap();
        assert!(
            handle.validate_unchanged(&bundle).is_err(),
            "inode swap with identical byte length must fail closed"
        );
        assert!(
            verify_sealed_golden_snapshot_handle(&bundle).is_err(),
            "re-verification of swapped state.json must fail SHA-256"
        );
    }

    #[test]
    fn seal_handle_rejects_symlinks_and_missing_state_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let bundle = dir.path().join("golden-sym");
        let _ = write_valid_sealed_bundle(&bundle);
        let outside = dir.path().join("outside-state");
        fs::write(&outside, b"{\"vcpus\":1,\"sealed\":true}").unwrap();
        fs::set_permissions(&outside, fs::Permissions::from_mode(0o400)).unwrap();
        fs::remove_file(bundle.join("vmm/state.json")).unwrap();
        symlink(&outside, bundle.join("vmm/state.json")).unwrap();
        assert!(
            verify_sealed_golden_snapshot_handle(&bundle).is_err(),
            "symlinked state.json must fail closed"
        );

        let bundle_no_len = dir.path().join("golden-no-len");
        let mut manifest = write_valid_sealed_bundle(&bundle_no_len);
        manifest.state_bytes = None;
        fs::set_permissions(
            bundle_no_len.join(GOLDEN_MANIFEST_FILE),
            fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        fs::write(
            bundle_no_len.join(GOLDEN_MANIFEST_FILE),
            serde_json::to_vec(&manifest).unwrap(),
        )
        .unwrap();
        fs::set_permissions(
            bundle_no_len.join(GOLDEN_MANIFEST_FILE),
            fs::Permissions::from_mode(0o400),
        )
        .unwrap();
        assert!(
            verify_sealed_golden_snapshot_handle(&bundle_no_len).is_err(),
            "manifest missing state_bytes must fail closed at seal time"
        );
    }
}
