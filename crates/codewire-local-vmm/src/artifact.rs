use std::fmt;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Component, Path, PathBuf};
#[cfg(target_os = "linux")]
use std::process::Stdio;
#[cfg(target_os = "linux")]
use std::time::Duration;

use codewire_cw_release::sha256::Sha256;
#[cfg(test)]
use codewire_vmm_guest_probe::canonical_guest_root_newc;
use codewire_vmm_guest_probe::canonical_guest_root_newc_with_cw;
#[cfg(test)]
use codewire_vmm_guest_probe::canonical_newc;
use codewire_vmm_guest_probe::cw_runtime::CW_RUNTIME_PROVENANCE_ENTRY;
pub use codewire_vmm_guest_probe::cw_runtime::{
    CW_RUNTIME_ELF_MACHINE, CW_RUNTIME_ROOT, CW_RUNTIME_TARGET, CwRuntimeCatalog,
    CwRuntimeProvenance, validate_static_cw,
};
use serde::{Deserialize, Serialize};
#[cfg(target_os = "linux")]
use tokio::io::AsyncReadExt;

use crate::host::path::{FileIdentity, PathError, PrivateRoot};

#[cfg(target_os = "linux")]
mod igvm;

pub const ARTIFACT_LOCK_SCHEMA_VERSION: u32 = 1;
#[cfg(target_os = "linux")]
pub const CLOUD_HYPERVISOR_RELEASE: &str = "v55.0";
#[cfg(target_os = "linux")]
pub const VIRTIOFSD_RELEASE: &str = "v1.14.0";
#[cfg(target_os = "linux")]
const VERSION_OUTPUT_LIMIT: u64 = 4096;
#[cfg(target_os = "linux")]
const VERSION_TIMEOUT: Duration = Duration::from_secs(2);
const ARTIFACT_LOCK_LIMIT: u64 = 1024 * 1024;
const INITRAMFS_LIMIT: u64 = 512 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactArchitecture {
    X86_64,
    Aarch64,
}

impl ArtifactArchitecture {
    pub fn host() -> Result<Self, ArtifactError> {
        match std::env::consts::ARCH {
            "x86_64" => Ok(Self::X86_64),
            "aarch64" => Ok(Self::Aarch64),
            architecture => Err(ArtifactError::UnsupportedArchitecture(
                architecture.to_owned(),
            )),
        }
    }

    fn elf_machine(self) -> u16 {
        match self {
            Self::X86_64 => 62,
            Self::Aarch64 => 183,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactSpec {
    pub path: PathBuf,
    pub size: u64,
    pub sha256: String,
    pub architecture: ArtifactArchitecture,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutableArtifactSpec {
    #[serde(flatten)]
    pub artifact: ArtifactSpec,
    pub version: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactLock {
    pub schema_version: u32,
    #[cfg(target_os = "linux")]
    pub cloud_hypervisor: ExecutableArtifactSpec,
    #[cfg(target_os = "linux")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub virtiofsd: Option<ExecutableArtifactSpec>,
    /// Optional pure-Rust `wirevm` VMM executable staged alongside Cloud
    /// Hypervisor for per-VM opt-in (`vmm = "wirevm"`). Omitted when absent.
    #[cfg(target_os = "linux")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wirevm: Option<ExecutableArtifactSpec>,
    /// The signed Virtualization.framework helper. Its SHA-256 pins the exact
    /// signed bytes, so admission checks only its arm64 Mach-O header.
    #[cfg(target_os = "macos")]
    pub vz_runner: ArtifactSpec,
    /// The ext4 tools that format, check and resize this runtime's disks. A
    /// stock Mac has none, so the runtime ships its own pinned build.
    #[cfg(target_os = "macos")]
    pub e2fsprogs: E2fsprogsSpec,
    /// The git that checks out and bundles workspace repositories. A stock
    /// Mac has only a stub that asks for the Xcode Command Line Tools.
    #[cfg(target_os = "macos")]
    pub git: GitSpec,
    pub kernel: ArtifactSpec,
    pub initramfs: ArtifactSpec,
    /// Optional IGVM firmware image (`stage0.igvm`) used by confidential
    /// AMD SEV-SNP guests. Omitted when absent; explicit `null` is rejected.
    #[cfg(target_os = "linux")]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present_artifact_spec"
    )]
    pub igvm: Option<ArtifactSpec>,
}

#[cfg(target_os = "linux")]
fn present_artifact_spec<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<ArtifactSpec>, D::Error> {
    ArtifactSpec::deserialize(deserializer).map(Some)
}

/// Pinned e2fsprogs programs (arm64 Mach-O, linked only to libSystem) and the
/// mke2fs configuration every format uses.
#[cfg(target_os = "macos")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct E2fsprogsSpec {
    pub mkfs_ext4: ArtifactSpec,
    pub e2fsck: ArtifactSpec,
    pub resize2fs: ArtifactSpec,
    pub debugfs: ArtifactSpec,
    /// Lists each block group's free blocks and inodes for a disk snapshot's
    /// sign-in scrub (#4654). A runtime packed before it shipped has none, and
    /// its lock, so its generation, is unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dumpe2fs: Option<ArtifactSpec>,
    pub mke2fs_conf: ArtifactSpec,
}

/// Pinned git (arm64 Mach-O, linked only to stock system libraries) and the
/// HTTPS remote helper it runs from the same directory (`GIT_EXEC_PATH`).
#[cfg(target_os = "macos")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GitSpec {
    pub git: ArtifactSpec,
    pub git_remote_https: ArtifactSpec,
}

/// The admitted git of a macOS runtime.
#[cfg(target_os = "macos")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdmittedGit {
    pub git: AdmittedArtifact,
    pub git_remote_https: AdmittedArtifact,
}

/// The admitted e2fsprogs of a macOS runtime.
#[cfg(target_os = "macos")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdmittedE2fsprogs {
    pub mkfs_ext4: AdmittedArtifact,
    pub e2fsck: AdmittedArtifact,
    pub resize2fs: AdmittedArtifact,
    pub debugfs: AdmittedArtifact,
    pub dumpe2fs: Option<AdmittedArtifact>,
    pub mke2fs_conf: AdmittedArtifact,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdmittedArtifact {
    root: PathBuf,
    relative_path: PathBuf,
    path: PathBuf,
    identity: FileIdentity,
    ctime: (i64, i64),
    mtime: (i64, i64),
    size: u64,
    sha256: String,
    executable: bool,
    guest_seed_abi_verified: bool,
    #[serde(default)]
    guest_checkpoint_abi_verified: bool,
}

impl fmt::Debug for AdmittedArtifact {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AdmittedArtifact")
            .field("path", &self.path)
            .field("identity", &self.identity)
            .field("size", &self.size)
            .field("sha256", &self.sha256)
            .finish()
    }
}

impl AdmittedArtifact {
    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn size(&self) -> u64 {
        self.size
    }

    pub fn sha256(&self) -> &str {
        &self.sha256
    }

    pub fn identity(&self) -> &FileIdentity {
        &self.identity
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn matches_spec(&self, root: &Path, spec: &ArtifactSpec, executable: bool) -> bool {
        self.root == root
            && self.relative_path == spec.path
            && self.path == root.join(&spec.path)
            && self.size == spec.size
            && self.sha256 == spec.sha256
            && self.executable == executable
    }

    /// Re-open beneath the private dirfd and verify identity before a spawn.
    /// When `FileIdentity` (dev/ino/size/uid/mode/links) plus `(ctime, mtime)`
    /// match the metadata captured at SHA-256 admission time, avoids re-hashing
    /// ~100+ MiB of unchanged read-only artifacts on every launch (matching
    /// `CwRuntimeAttachment::revalidate`). Any timestamp or metadata change
    /// falls back to a full SHA-256 check and rejects mismatches.
    pub fn revalidate(&self) -> Result<(), ArtifactError> {
        use std::os::unix::fs::MetadataExt as _;

        let file = self.open_exact()?;
        let metadata = file.metadata().map_err(|source| {
            ArtifactError::ConfinedPath(PathError::Io {
                path: self.path.clone(),
                source,
            })
        })?;
        if (metadata.ctime(), metadata.ctime_nsec()) == self.ctime
            && (metadata.mtime(), metadata.mtime_nsec()) == self.mtime
        {
            return Ok(());
        }
        if sha256_file(&file, &self.path)? != self.sha256 {
            return Err(ArtifactError::IdentityChanged(self.path.clone()));
        }
        Ok(())
    }

    pub(crate) fn open_exact(&self) -> Result<File, ArtifactError> {
        let root = PrivateRoot::open(&self.root).map_err(ArtifactError::ConfinedPath)?;
        let opened = root
            .open_regular(
                &self.relative_path,
                false,
                Some(self.size),
                self.executable,
                Some(if self.executable { 0o500 } else { 0o400 }),
            )
            .map_err(ArtifactError::ConfinedPath)?;
        if opened.identity() != &self.identity {
            return Err(ArtifactError::IdentityChanged(self.path.clone()));
        }
        Ok(opened.into_file())
    }

    #[cfg(test)]
    pub(crate) fn for_test(path: impl Into<PathBuf>) -> Self {
        let path = path.into();
        Self {
            root: path.parent().unwrap_or(Path::new("/")).to_owned(),
            relative_path: path
                .file_name()
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("artifact")),
            path,
            identity: FileIdentity {
                device: 0,
                inode: 0,
                size: 1,
                uid: 0,
                mode: 0o100600,
                links: 1,
                pin: Default::default(),
            },
            ctime: (0, 0),
            mtime: (0, 0),
            size: 1,
            sha256: "a".repeat(64),
            executable: false,
            guest_seed_abi_verified: false,
            guest_checkpoint_abi_verified: false,
        }
    }

    #[cfg(test)]
    pub(crate) fn admit_test_file(root: &PrivateRoot, name: &str, bytes: &[u8]) -> Self {
        use std::os::unix::fs::PermissionsExt as _;

        let path = root.path().join(name);
        std::fs::write(&path, bytes).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o400)).unwrap();
        let digest = format!("{:x}", Sha256::digest(bytes));
        let spec = ArtifactSpec {
            path: PathBuf::from(name),
            sha256: digest,
            size: u64::try_from(bytes.len()).unwrap(),
            architecture: ArtifactArchitecture::host().unwrap(),
        };
        admit_one(root, &spec, false).unwrap()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdmittedArtifacts {
    #[cfg(target_os = "linux")]
    pub cloud_hypervisor: AdmittedArtifact,
    #[cfg(target_os = "linux")]
    pub virtiofsd: Option<AdmittedArtifact>,
    #[cfg(target_os = "linux")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wirevm: Option<AdmittedArtifact>,
    #[cfg(target_os = "macos")]
    pub vz_runner: AdmittedArtifact,
    #[cfg(target_os = "macos")]
    pub e2fsprogs: AdmittedE2fsprogs,
    #[cfg(target_os = "macos")]
    pub git: AdmittedGit,
    pub kernel: AdmittedArtifact,
    pub initramfs: AdmittedArtifact,
    #[cfg(target_os = "linux")]
    pub igvm: Option<AdmittedArtifact>,
}

impl AdmittedArtifacts {
    pub fn revalidate(&self) -> Result<(), ArtifactError> {
        for executable in self.executables() {
            executable.revalidate()?;
        }
        for file in self.data_files() {
            file.revalidate()?;
        }
        Ok(())
    }

    /// Returns true iff every admitted artifact matches the exact `root`,
    /// relative path, size, SHA-256, and executable bit declared in `lock`.
    #[cfg(target_os = "linux")]
    pub(crate) fn matches_lock(&self, root: &Path, lock: &ArtifactLock) -> bool {
        let virtiofsd_ok = match (&self.virtiofsd, &lock.virtiofsd) {
            (Some(a), Some(s)) => a.matches_spec(root, &s.artifact, true),
            (None, None) => true,
            _ => false,
        };
        let wirevm_ok = match (&self.wirevm, &lock.wirevm) {
            (Some(a), Some(s)) => a.matches_spec(root, &s.artifact, true),
            (None, None) => true,
            _ => false,
        };
        let igvm_ok = match (&self.igvm, &lock.igvm) {
            (Some(a), Some(s)) => a.matches_spec(root, s, false),
            (None, None) => true,
            _ => false,
        };
        self.cloud_hypervisor
            .matches_spec(root, &lock.cloud_hypervisor.artifact, true)
            && virtiofsd_ok
            && wirevm_ok
            && self.kernel.matches_spec(root, &lock.kernel, false)
            && self.initramfs.matches_spec(root, &lock.initramfs, false)
            && igvm_ok
    }

    /// Returns a copy of these admitted artifacts with the staged `wirevm`
    /// binary selected as the VMM executable. Fails closed when `wirevm` is
    /// not staged in `artifacts.lock`.
    #[cfg(target_os = "linux")]
    pub fn with_wirevm_selected(&self) -> Result<Self, ArtifactError> {
        let wirevm = self
            .wirevm
            .clone()
            .ok_or(ArtifactError::MissingWirevmArtifact)?;
        let mut selected = self.clone();
        selected.cloud_hypervisor = wirevm;
        Ok(selected)
    }

    /// Returns `true` when [`Self::with_wirevm_selected`] selected the staged
    /// `wirevm` binary as the active VMM executable.
    #[cfg(target_os = "linux")]
    pub fn is_wirevm_selected(&self) -> bool {
        self.wirevm
            .as_ref()
            .is_some_and(|wirevm| wirevm.path() == self.cloud_hypervisor.path())
    }

    /// The admitted data files, in the order of `ArtifactLock::data_files`.
    pub(crate) fn data_files(&self) -> Vec<&AdmittedArtifact> {
        let mut files = vec![&self.kernel, &self.initramfs];
        #[cfg(target_os = "linux")]
        files.extend(&self.igvm);
        #[cfg(target_os = "macos")]
        files.push(&self.e2fsprogs.mke2fs_conf);
        files
    }

    /// The admitted executables, in the order of `ArtifactLock::executables`.
    pub(crate) fn executables(&self) -> Vec<&AdmittedArtifact> {
        #[cfg(target_os = "linux")]
        {
            let mut executables = vec![&self.cloud_hypervisor];
            executables.extend(&self.virtiofsd);
            executables.extend(&self.wirevm);
            executables
        }
        #[cfg(target_os = "macos")]
        {
            let tools = &self.e2fsprogs;
            let mut executables = vec![
                &self.vz_runner,
                &tools.mkfs_ext4,
                &tools.e2fsck,
                &tools.resize2fs,
                &tools.debugfs,
            ];
            executables.extend(&tools.dumpe2fs);
            executables.extend([&self.git.git, &self.git.git_remote_https]);
            executables
        }
    }

    /// Test artifacts whose host VMM executable is `vmm`, with no other helper.
    #[cfg(test)]
    pub(crate) fn for_test(
        vmm: AdmittedArtifact,
        kernel: AdmittedArtifact,
        initramfs: AdmittedArtifact,
    ) -> Self {
        Self {
            #[cfg(target_os = "linux")]
            cloud_hypervisor: vmm,
            #[cfg(target_os = "linux")]
            virtiofsd: None,
            #[cfg(target_os = "linux")]
            wirevm: None,
            #[cfg(target_os = "macos")]
            vz_runner: vmm,
            #[cfg(target_os = "macos")]
            e2fsprogs: AdmittedE2fsprogs {
                mkfs_ext4: AdmittedArtifact::for_test("/unused/mkfs.ext4"),
                e2fsck: AdmittedArtifact::for_test("/unused/e2fsck"),
                resize2fs: AdmittedArtifact::for_test("/unused/resize2fs"),
                debugfs: AdmittedArtifact::for_test("/unused/debugfs"),
                dumpe2fs: Some(AdmittedArtifact::for_test("/unused/dumpe2fs")),
                mke2fs_conf: AdmittedArtifact::for_test("/unused/mke2fs.conf"),
            },
            #[cfg(target_os = "macos")]
            git: AdmittedGit {
                git: AdmittedArtifact::for_test("/unused/git"),
                git_remote_https: AdmittedArtifact::for_test("/unused/git-remote-https"),
            },
            kernel,
            initramfs,
            #[cfg(target_os = "linux")]
            igvm: None,
        }
    }

    pub(crate) fn read_guest_busybox(&self) -> Result<Vec<u8>, ArtifactError> {
        read_canonical_initramfs_entry(&self.initramfs, b"bin/busybox")
    }

    pub(crate) fn require_current_guest_seed_abi(&self) -> Result<(), ArtifactError> {
        require_initramfs_guest_seed_abi(&self.initramfs)
    }

    /// What the guest init declares in its one ABI marker, such as
    /// `seed=13;cw_catalog=1;net=2`, for telling a person which runtime an
    /// environment moved from and to. An init without exactly one marker, or
    /// with one that is not printable ASCII, is unsupported.
    pub(crate) fn guest_runtime_abi(&self) -> Result<String, ArtifactError> {
        declared_guest_abi(&self.initramfs)
    }

    /// The guest init binds `workspace.vm_only` paths (#vm_only); an older one
    /// would refuse such a plan only at boot.
    pub(crate) fn require_vm_only_guest(&self) -> Result<(), ArtifactError> {
        let caps = cached_initramfs_capabilities(&self.initramfs)?;
        if !caps.vm_only {
            return Err(ArtifactError::GuestVmOnlyUnsupported(
                self.initramfs.path().to_owned(),
            ));
        }
        Ok(())
    }

    /// The guest init mounts a direct share at /workspace itself (#4025); an
    /// older one would refuse such a plan only at boot.
    pub(crate) fn require_workspace_root_share_guest(&self) -> Result<(), ArtifactError> {
        let caps = cached_initramfs_capabilities(&self.initramfs)?;
        if !caps.workspace_root_share {
            return Err(ArtifactError::GuestWorkspaceRootShareUnsupported(
                self.initramfs.path().to_owned(),
            ));
        }
        Ok(())
    }

    /// The guest init answers the VM checkpoint hook (#3046 R4): only a boot
    /// of such a guest is checkpointed, and its checkpoints restored.
    pub(crate) fn require_guest_checkpoint_abi(&self) -> Result<(), ArtifactError> {
        if self.initramfs.guest_checkpoint_abi_verified {
            self.initramfs.revalidate()?;
            return Ok(());
        }
        let caps = cached_initramfs_capabilities(&self.initramfs)?;
        if !caps.guest_checkpoint {
            return Err(ArtifactError::GuestCheckpointUnsupported(
                self.initramfs.path().to_owned(),
            ));
        }
        Ok(())
    }

    /// Whether the guest init also accepts the hook's ABI 2, whose `Thaw`
    /// steps the guest's clock (#4654): its marker appears exactly once. More
    /// than once is not an init this cw understands.
    #[cfg(target_os = "macos")]
    pub(crate) fn guest_checkpoint_thaw_clock(&self) -> Result<bool, ArtifactError> {
        let caps = cached_initramfs_capabilities(&self.initramfs)?;
        caps.guest_checkpoint_thaw_clock.map_err(|()| {
            ArtifactError::GuestCheckpointUnsupported(self.initramfs.path().to_owned())
        })
    }

    pub(crate) fn require_live_cw_runtime_publisher(&self) -> Result<(), ArtifactError> {
        let caps = cached_initramfs_capabilities(&self.initramfs)?;
        if !caps.live_cw_runtime_publisher {
            return Err(ArtifactError::GuestLiveRuntimeUnsupported(
                self.initramfs.path().to_owned(),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ArtifactError {
    #[error(
        "retained guest has no trusted live cw publisher; it cannot be retrofitted without an explicit later boot: {0}"
    )]
    GuestLiveRuntimeUnsupported(PathBuf),
    #[error(
        "retained boot assets do not support the current startup protocol; explicitly upgrade the environment boot assets before starting or updating cw: {0}"
    )]
    GuestSeedProtocolUnsupported(PathBuf),
    #[error(
        "this environment's guest has no VM checkpoint hook; restart it once with this cw's runtime to enable VM checkpoints: {0}"
    )]
    GuestCheckpointUnsupported(PathBuf),
    #[error(
        "this local VM runtime cannot keep codewire.yaml workspace.vm_only folders on the VM's disk; reinstall it with `cw setup --local --replace`, or set `workspace: {{vm_only: []}}`: {0}"
    )]
    GuestVmOnlyUnsupported(PathBuf),
    #[error(
        "this local VM runtime cannot mount a folder live at /workspace itself; reinstall it with `cw setup --local --replace`, or mount the folder below /workspace: {0}"
    )]
    GuestWorkspaceRootShareUnsupported(PathBuf),
    #[error("read artifact lock {path}: {source}")]
    ReadLock { path: PathBuf, source: io::Error },
    #[error("decode artifact lock {path}: {source}")]
    DecodeLock {
        path: PathBuf,
        source: serde_json::Error,
    },
    #[error("encode canonical artifact lock: {0}")]
    EncodeLock(serde_json::Error),
    #[error("artifact lock is empty or exceeds the 1 MiB admission limit: {0}")]
    InvalidLockSize(PathBuf),
    #[error("artifact lock schema {0} is unsupported")]
    UnsupportedSchema(u32),
    #[error("unsupported host architecture {0}")]
    UnsupportedArchitecture(String),
    #[error("artifact architecture does not match this host")]
    ArchitectureMismatch,
    #[error("artifact path must be a non-empty relative path without traversal: {0}")]
    InvalidRelativePath(PathBuf),
    #[error("artifact path contains characters unsafe for Cloud Hypervisor parameters: {0}")]
    UnsafePath(PathBuf),
    #[error("artifact SHA-256 must be exactly 64 lowercase hexadecimal characters")]
    InvalidDigest,
    #[error(transparent)]
    ConfinedPath(PathError),
    #[error("inspect artifact {path}: {source}")]
    Inspect { path: PathBuf, source: io::Error },
    #[error("artifact identity or content changed after admission: {0}")]
    IdentityChanged(PathBuf),
    #[error("artifact digest differs from its lock entry: {0}")]
    DigestMismatch(PathBuf),
    #[error("artifact has an invalid or wrong-architecture ELF header: {0}")]
    InvalidElf(PathBuf),
    #[error("artifact is not a thin arm64 Mach-O executable: {0}")]
    InvalidMachO(PathBuf),
    #[error("kernel artifact has an invalid or wrong-architecture image header: {0}")]
    InvalidKernel(PathBuf),
    #[error("initramfs is not an exact canonical Codewire guest-root newc archive: {0}")]
    InvalidInitramfs(PathBuf),
    #[cfg(target_os = "linux")]
    #[error("IGVM firmware artifact has an invalid fixed header or file size: {0}")]
    InvalidIgvm(PathBuf),
    #[cfg(target_os = "linux")]
    #[error("Cloud Hypervisor lock must pin release {expected}")]
    WrongCloudHypervisorRelease { expected: &'static str },
    #[cfg(target_os = "linux")]
    #[error("virtiofsd lock must pin release {expected}")]
    WrongVirtiofsdRelease { expected: &'static str },
    #[cfg(target_os = "linux")]
    #[error("wirevm lock version must be a valid vMAJOR.MINOR[.PATCH] release")]
    InvalidWirevmRelease,
    #[cfg(target_os = "linux")]
    #[error("wirevm VMM backend requested, but no wirevm binary is staged in artifacts.lock")]
    MissingWirevmArtifact,
    #[error("artifact admission worker panicked")]
    AdmissionWorker,
    #[cfg(target_os = "linux")]
    #[error("runtime executable version probe failed")]
    VersionProbe,
    #[cfg(target_os = "linux")]
    #[error("runtime executable reported an unexpected version")]
    VersionMismatch,
}

impl ArtifactLock {
    pub(crate) fn canonical_json(&self) -> Result<Vec<u8>, ArtifactError> {
        serde_json::to_vec(self).map_err(ArtifactError::EncodeLock)
    }

    pub(crate) fn generation(&self) -> Result<String, ArtifactError> {
        Ok(format!("{:x}", Sha256::digest(self.canonical_json()?)))
    }

    /// The executable entries in publication order.
    pub(crate) fn executables(&self) -> Vec<&ArtifactSpec> {
        #[cfg(target_os = "linux")]
        {
            let mut executables = vec![&self.cloud_hypervisor.artifact];
            executables.extend(self.virtiofsd.iter().map(|spec| &spec.artifact));
            executables.extend(self.wirevm.iter().map(|spec| &spec.artifact));
            executables
        }
        #[cfg(target_os = "macos")]
        {
            let tools = &self.e2fsprogs;
            let mut executables = vec![
                &self.vz_runner,
                &tools.mkfs_ext4,
                &tools.e2fsck,
                &tools.resize2fs,
                &tools.debugfs,
            ];
            executables.extend(&tools.dumpe2fs);
            executables.extend([&self.git.git, &self.git.git_remote_https]);
            executables
        }
    }

    /// The non-executable entries in publication order.
    pub(crate) fn data_files(&self) -> Vec<&ArtifactSpec> {
        let mut files = vec![&self.kernel, &self.initramfs];
        #[cfg(target_os = "linux")]
        files.extend(&self.igvm);
        #[cfg(target_os = "macos")]
        files.push(&self.e2fsprogs.mke2fs_conf);
        files
    }

    pub(crate) fn data_files_mut(&mut self) -> Vec<&mut ArtifactSpec> {
        let mut files = vec![&mut self.kernel, &mut self.initramfs];
        #[cfg(target_os = "linux")]
        files.extend(&mut self.igvm);
        #[cfg(target_os = "macos")]
        files.push(&mut self.e2fsprogs.mke2fs_conf);
        files
    }

    /// A test lock whose host VMM executable is `vmm`, with no other helper.
    #[cfg(test)]
    pub(crate) fn for_test(
        vmm: ArtifactSpec,
        kernel: ArtifactSpec,
        initramfs: ArtifactSpec,
    ) -> Self {
        Self {
            schema_version: ARTIFACT_LOCK_SCHEMA_VERSION,
            #[cfg(target_os = "linux")]
            cloud_hypervisor: ExecutableArtifactSpec {
                artifact: vmm,
                version: CLOUD_HYPERVISOR_RELEASE.to_owned(),
            },
            #[cfg(target_os = "linux")]
            virtiofsd: None,
            #[cfg(target_os = "linux")]
            wirevm: None,
            // The test tools are installed copies of the VMM bytes, and the
            // configuration a copy of the initramfs, under their own names.
            #[cfg(target_os = "macos")]
            e2fsprogs: E2fsprogsSpec {
                mkfs_ext4: ArtifactSpec {
                    path: PathBuf::from("mkfs.ext4"),
                    ..vmm.clone()
                },
                e2fsck: ArtifactSpec {
                    path: PathBuf::from("e2fsck"),
                    ..vmm.clone()
                },
                resize2fs: ArtifactSpec {
                    path: PathBuf::from("resize2fs"),
                    ..vmm.clone()
                },
                debugfs: ArtifactSpec {
                    path: PathBuf::from("debugfs"),
                    ..vmm.clone()
                },
                dumpe2fs: Some(ArtifactSpec {
                    path: PathBuf::from("dumpe2fs"),
                    ..vmm.clone()
                }),
                mke2fs_conf: ArtifactSpec {
                    path: PathBuf::from("mke2fs.conf"),
                    ..initramfs.clone()
                },
            },
            #[cfg(target_os = "macos")]
            git: GitSpec {
                git: ArtifactSpec {
                    path: PathBuf::from("git"),
                    ..vmm.clone()
                },
                git_remote_https: ArtifactSpec {
                    path: PathBuf::from("git-remote-https"),
                    ..vmm.clone()
                },
            },
            #[cfg(target_os = "macos")]
            vz_runner: vmm,
            kernel,
            initramfs,
            #[cfg(target_os = "linux")]
            igvm: None,
        }
    }

    /// The host VMM executable entry.
    #[cfg(test)]
    pub(crate) fn vmm(&self) -> &ArtifactSpec {
        self.executables()[0]
    }

    pub(crate) fn executables_mut(&mut self) -> Vec<&mut ArtifactSpec> {
        #[cfg(target_os = "linux")]
        {
            let mut executables = vec![&mut self.cloud_hypervisor.artifact];
            executables.extend(self.virtiofsd.iter_mut().map(|spec| &mut spec.artifact));
            executables.extend(self.wirevm.iter_mut().map(|spec| &mut spec.artifact));
            executables
        }
        #[cfg(target_os = "macos")]
        {
            let tools = &mut self.e2fsprogs;
            let mut executables = vec![
                &mut self.vz_runner,
                &mut tools.mkfs_ext4,
                &mut tools.e2fsck,
                &mut tools.resize2fs,
                &mut tools.debugfs,
            ];
            executables.extend(&mut tools.dumpe2fs);
            executables.extend([&mut self.git.git, &mut self.git.git_remote_https]);
            executables
        }
    }

    /// Validates structural metadata for a retained generation manifest already
    /// committed to the private runtime-artifact store. Historical executable
    /// releases are accepted here so upgrades do not block garbage collection,
    /// deletion, or opening of existing VMs; staging new runtime sources still
    /// enforces the current pinned release in [`Self::validate_metadata`].
    pub(crate) fn validate_retained_metadata(&self) -> Result<ArtifactArchitecture, ArtifactError> {
        if self.schema_version != ARTIFACT_LOCK_SCHEMA_VERSION {
            return Err(ArtifactError::UnsupportedSchema(self.schema_version));
        }
        let architecture = ArtifactArchitecture::host()?;
        for spec in self.executables().into_iter().chain(self.data_files()) {
            validate_spec(spec, architecture)?;
        }
        #[cfg(target_os = "linux")]
        if self
            .virtiofsd
            .as_ref()
            .is_some_and(|virtiofsd| !valid_release_version(&virtiofsd.version))
        {
            return Err(ArtifactError::WrongVirtiofsdRelease {
                expected: VIRTIOFSD_RELEASE,
            });
        }
        #[cfg(target_os = "linux")]
        if self
            .wirevm
            .as_ref()
            .is_some_and(|wirevm| !valid_release_version(&wirevm.version))
        {
            return Err(ArtifactError::InvalidWirevmRelease);
        }
        #[cfg(target_os = "linux")]
        if !valid_release_version(&self.cloud_hypervisor.version) {
            return Err(ArtifactError::WrongCloudHypervisorRelease {
                expected: CLOUD_HYPERVISOR_RELEASE,
            });
        }
        Ok(architecture)
    }

    pub(crate) fn validate_metadata(&self) -> Result<ArtifactArchitecture, ArtifactError> {
        let architecture = self.validate_retained_metadata()?;
        #[cfg(target_os = "linux")]
        if self
            .virtiofsd
            .as_ref()
            .is_some_and(|virtiofsd| virtiofsd.version != VIRTIOFSD_RELEASE)
        {
            return Err(ArtifactError::WrongVirtiofsdRelease {
                expected: VIRTIOFSD_RELEASE,
            });
        }
        #[cfg(target_os = "linux")]
        if self.cloud_hypervisor.version != CLOUD_HYPERVISOR_RELEASE {
            return Err(ArtifactError::WrongCloudHypervisorRelease {
                expected: CLOUD_HYPERVISOR_RELEASE,
            });
        }
        Ok(architecture)
    }

    pub fn read(path: &Path) -> Result<Self, ArtifactError> {
        let parent_path = path
            .parent()
            .ok_or_else(|| ArtifactError::InvalidRelativePath(path.to_owned()))?;
        let file_name = path
            .file_name()
            .map(Path::new)
            .ok_or_else(|| ArtifactError::InvalidRelativePath(path.to_owned()))?;
        let parent = PrivateRoot::open(parent_path).map_err(ArtifactError::ConfinedPath)?;
        let opened = parent
            .open_regular(file_name, false, None, false, Some(0o400))
            .map_err(ArtifactError::ConfinedPath)?;
        if opened.identity().size == 0 || opened.identity().size > ARTIFACT_LOCK_LIMIT {
            return Err(ArtifactError::InvalidLockSize(path.to_owned()));
        }
        let mut bytes = Vec::with_capacity(opened.identity().size as usize);
        opened
            .file()
            .take(ARTIFACT_LOCK_LIMIT + 1)
            .read_to_end(&mut bytes)
            .map_err(|source| ArtifactError::ReadLock {
                path: path.to_owned(),
                source,
            })?;
        if bytes.is_empty() || bytes.len() as u64 > ARTIFACT_LOCK_LIMIT {
            return Err(ArtifactError::InvalidLockSize(path.to_owned()));
        }
        serde_json::from_slice(&bytes).map_err(|source| ArtifactError::DecodeLock {
            path: path.to_owned(),
            source,
        })
    }

    pub async fn admit(&self, root_path: &Path) -> Result<AdmittedArtifacts, ArtifactError> {
        let architecture = self.validate_metadata()?;
        self.admit_with_architecture(root_path, architecture).await
    }

    pub(crate) async fn admit_retained(
        &self,
        root_path: &Path,
    ) -> Result<AdmittedArtifacts, ArtifactError> {
        let architecture = self.validate_retained_metadata()?;
        self.admit_with_architecture(root_path, architecture).await
    }

    async fn admit_with_architecture(
        &self,
        root_path: &Path,
        architecture: ArtifactArchitecture,
    ) -> Result<AdmittedArtifacts, ArtifactError> {
        type CacheKey = (PathBuf, Vec<u8>);
        type CacheMap = std::collections::HashMap<CacheKey, AdmittedArtifacts>;
        static CACHE: std::sync::OnceLock<std::sync::Mutex<CacheMap>> = std::sync::OnceLock::new();
        let cache = CACHE.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()));
        let cache_key = serde_json::to_vec(self)
            .ok()
            .map(|lock_bytes| (root_path.to_path_buf(), lock_bytes));
        if let Some(key) = &cache_key {
            let cached = {
                let guard = cache
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                guard.get(key).cloned()
            };
            if let Some(admitted) = cached {
                if admitted.revalidate().is_ok() {
                    return Ok(admitted);
                }
                let mut guard = cache
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                guard.remove(key);
            }
        }
        let admitted = self.admit_uncached(root_path, architecture).await?;
        if let Some(key) = cache_key {
            let mut guard = cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if guard.len() >= 16 {
                guard.clear();
            }
            guard.insert(key, admitted.clone());
        }
        Ok(admitted)
    }

    async fn admit_uncached(
        &self,
        root_path: &Path,
        architecture: ArtifactArchitecture,
    ) -> Result<AdmittedArtifacts, ArtifactError> {
        let root = PrivateRoot::open(root_path).map_err(ArtifactError::ConfinedPath)?;
        #[cfg(target_os = "linux")]
        {
            // Hash and structurally validate all Linux runtime artifacts in
            // parallel across cores so per-VM runner startup avoids serializing
            // ~100+ MiB of SHA-256 reads on one thread.
            let (cloud_hypervisor, virtiofsd, wirevm, kernel, initramfs, igvm) =
                std::thread::scope(|scope| {
                    let ch_task = scope.spawn(|| {
                        let artifact = admit_one(&root, &self.cloud_hypervisor.artifact, true)?;
                        with_opened(&root, &artifact, |file| {
                            validate_elf(file, artifact.path(), architecture)
                        })?;
                        Ok::<_, ArtifactError>(artifact)
                    });
                    let virtiofsd_task = scope.spawn(|| {
                        if let Some(spec) = &self.virtiofsd {
                            let artifact = admit_one(&root, &spec.artifact, true)?;
                            with_opened(&root, &artifact, |file| {
                                validate_elf(file, artifact.path(), architecture)
                            })?;
                            Ok::<_, ArtifactError>(Some(artifact))
                        } else {
                            Ok(None)
                        }
                    });
                    let wirevm_task = scope.spawn(|| {
                        if let Some(spec) = &self.wirevm {
                            let artifact = admit_one(&root, &spec.artifact, true)?;
                            with_opened(&root, &artifact, |file| {
                                validate_elf(file, artifact.path(), architecture)
                            })?;
                            Ok::<_, ArtifactError>(Some(artifact))
                        } else {
                            Ok(None)
                        }
                    });
                    let kernel_task = scope.spawn(|| {
                        let artifact = admit_one(&root, &self.kernel, false)?;
                        with_opened(&root, &artifact, |file| {
                            validate_kernel(file, artifact.path(), architecture)
                        })?;
                        Ok::<_, ArtifactError>(artifact)
                    });
                    let initramfs_task =
                        scope.spawn(|| admit_initramfs(&root, &self.initramfs, architecture));
                    let igvm_task = scope.spawn(|| {
                        if let Some(spec) = &self.igvm {
                            let artifact = admit_one(&root, spec, false)?;
                            with_opened(&root, &artifact, |file| {
                                igvm::validate_igvm(file, artifact.path())
                            })?;
                            Ok::<_, ArtifactError>(Some(artifact))
                        } else {
                            Ok(None)
                        }
                    });

                    let cloud_hypervisor = ch_task
                        .join()
                        .map_err(|_| ArtifactError::AdmissionWorker)??;
                    let virtiofsd = virtiofsd_task
                        .join()
                        .map_err(|_| ArtifactError::AdmissionWorker)??;
                    let wirevm = wirevm_task
                        .join()
                        .map_err(|_| ArtifactError::AdmissionWorker)??;
                    let kernel = kernel_task
                        .join()
                        .map_err(|_| ArtifactError::AdmissionWorker)??;
                    let initramfs = initramfs_task
                        .join()
                        .map_err(|_| ArtifactError::AdmissionWorker)??;
                    let igvm = igvm_task
                        .join()
                        .map_err(|_| ArtifactError::AdmissionWorker)??;
                    Ok::<_, ArtifactError>((
                        cloud_hypervisor,
                        virtiofsd,
                        wirevm,
                        kernel,
                        initramfs,
                        igvm,
                    ))
                })?;

            let ch_ver = verify_cloud_hypervisor_release(
                cloud_hypervisor.path(),
                &self.cloud_hypervisor.version,
            );
            let vfs_ver = async {
                if let (Some(spec), Some(artifact)) = (&self.virtiofsd, &virtiofsd) {
                    verify_virtiofsd_release(artifact.path(), &spec.version).await?;
                }
                Ok::<(), ArtifactError>(())
            };
            let wirevm_ver = async {
                if let (Some(spec), Some(artifact)) = (&self.wirevm, &wirevm) {
                    verify_wirevm_release(artifact.path(), &spec.version).await?;
                }
                Ok::<(), ArtifactError>(())
            };
            tokio::try_join!(ch_ver, vfs_ver, wirevm_ver)?;

            Ok(AdmittedArtifacts {
                cloud_hypervisor,
                virtiofsd,
                wirevm,
                kernel,
                initramfs,
                igvm,
            })
        }
        #[cfg(target_os = "macos")]
        {
            // Hash and structurally validate macOS runtime artifacts in
            // parallel across cores so admission avoids serializing reads on
            // one thread.
            let (vz_runner, (e2fsprogs, git), kernel, initramfs) = std::thread::scope(|scope| {
                let vz_task = scope.spawn(|| admit_macho(&root, &self.vz_runner));
                let tools_task = scope.spawn(|| self.admit_tools(&root));
                let kernel_task = scope.spawn(|| {
                    let artifact = admit_one(&root, &self.kernel, false)?;
                    with_opened(&root, &artifact, |file| {
                        validate_kernel(file, artifact.path(), architecture)
                    })?;
                    Ok::<_, ArtifactError>(artifact)
                });
                let initramfs_task =
                    scope.spawn(|| admit_initramfs(&root, &self.initramfs, architecture));

                let vz_runner = vz_task
                    .join()
                    .map_err(|_| ArtifactError::AdmissionWorker)??;
                let tools = tools_task
                    .join()
                    .map_err(|_| ArtifactError::AdmissionWorker)??;
                let kernel = kernel_task
                    .join()
                    .map_err(|_| ArtifactError::AdmissionWorker)??;
                let initramfs = initramfs_task
                    .join()
                    .map_err(|_| ArtifactError::AdmissionWorker)??;
                Ok::<_, ArtifactError>((vz_runner, tools, kernel, initramfs))
            })?;

            Ok(AdmittedArtifacts {
                vz_runner,
                e2fsprogs,
                git,
                kernel,
                initramfs,
            })
        }
    }

    /// Admits only a macOS runtime's host tools and makes them the ones this
    /// process uses, so workspace preparation can run them before the VM
    /// inputs are admitted.
    #[cfg(target_os = "macos")]
    pub(crate) fn admit_host_tools(&self, root_path: &Path) -> Result<(), ArtifactError> {
        type CacheKey = (PathBuf, Vec<u8>);
        type CacheMap = std::collections::HashMap<CacheKey, (AdmittedE2fsprogs, AdmittedGit)>;
        static CACHE: std::sync::OnceLock<std::sync::Mutex<CacheMap>> = std::sync::OnceLock::new();
        let cache = CACHE.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()));
        let cache_key = serde_json::to_vec(self)
            .ok()
            .map(|lock_bytes| (root_path.to_path_buf(), lock_bytes));
        if let Some(key) = &cache_key {
            let cached = cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get(key)
                .cloned();
            if let Some((e2fsprogs, git)) = cached {
                let valid = e2fsprogs.mkfs_ext4.revalidate().is_ok()
                    && e2fsprogs.e2fsck.revalidate().is_ok()
                    && e2fsprogs.resize2fs.revalidate().is_ok()
                    && e2fsprogs.debugfs.revalidate().is_ok()
                    && e2fsprogs
                        .dumpe2fs
                        .as_ref()
                        .is_none_or(|artifact| artifact.revalidate().is_ok())
                    && e2fsprogs.mke2fs_conf.revalidate().is_ok()
                    && git.git.revalidate().is_ok()
                    && git.git_remote_https.revalidate().is_ok();
                if valid {
                    return Ok(());
                }
                cache
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .remove(key);
            }
        }
        self.validate_metadata()?;
        let root = PrivateRoot::open(root_path).map_err(ArtifactError::ConfinedPath)?;
        let tools = self.admit_tools(&root)?;
        if let Some(key) = cache_key {
            let mut guard = cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if guard.len() >= 16 {
                guard.clear();
            }
            guard.insert(key, tools);
        }
        Ok(())
    }

    /// The runtime's git and helper directory, admitted against this lock
    /// from the installed runtime immediately before a credential-bearing
    /// process runs it. A path that is not exactly the admitted file is
    /// refused by the caller.
    #[cfg(target_os = "macos")]
    pub fn admit_runtime_git(&self, root_path: &Path) -> Result<(PathBuf, PathBuf), ArtifactError> {
        self.validate_metadata()?;
        let root = PrivateRoot::open(root_path).map_err(ArtifactError::ConfinedPath)?;
        let git = admit_macho(&root, &self.git.git)?;
        let helper = admit_macho(&root, &self.git.git_remote_https)?;
        let helpers = helper
            .path()
            .parent()
            .ok_or_else(|| ArtifactError::InvalidRelativePath(helper.path().to_owned()))?
            .to_owned();
        Ok((git.path().to_owned(), helpers))
    }

    #[cfg(target_os = "macos")]
    fn admit_tools(
        &self,
        root: &PrivateRoot,
    ) -> Result<(AdmittedE2fsprogs, AdmittedGit), ArtifactError> {
        let e2fsprogs = AdmittedE2fsprogs {
            mkfs_ext4: admit_macho(root, &self.e2fsprogs.mkfs_ext4)?,
            e2fsck: admit_macho(root, &self.e2fsprogs.e2fsck)?,
            resize2fs: admit_macho(root, &self.e2fsprogs.resize2fs)?,
            debugfs: admit_macho(root, &self.e2fsprogs.debugfs)?,
            dumpe2fs: self
                .e2fsprogs
                .dumpe2fs
                .as_ref()
                .map(|spec| admit_macho(root, spec))
                .transpose()?,
            mke2fs_conf: admit_one(root, &self.e2fsprogs.mke2fs_conf, false)?,
        };
        let git = AdmittedGit {
            git: admit_macho(root, &self.git.git)?,
            git_remote_https: admit_macho(root, &self.git.git_remote_https)?,
        };
        crate::host::use_runtime_tools(&e2fsprogs, &git);
        Ok((e2fsprogs, git))
    }
}

#[cfg(target_os = "macos")]
fn admit_macho(root: &PrivateRoot, spec: &ArtifactSpec) -> Result<AdmittedArtifact, ArtifactError> {
    let artifact = admit_one(root, spec, true)?;
    with_opened(root, &artifact, |file| {
        validate_arm64_macho(file, artifact.path())
    })?;
    Ok(artifact)
}

fn validate_spec(
    spec: &ArtifactSpec,
    expected_architecture: ArtifactArchitecture,
) -> Result<(), ArtifactError> {
    validate_relative_path(&spec.path)?;
    validate_parameter_path(&spec.path)?;
    if spec.size == 0 {
        return Err(ArtifactError::IdentityChanged(spec.path.clone()));
    }
    if spec.architecture != expected_architecture {
        return Err(ArtifactError::ArchitectureMismatch);
    }
    if spec.sha256.len() != 64
        || !spec
            .sha256
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(ArtifactError::InvalidDigest);
    }
    Ok(())
}

fn validate_relative_path(path: &Path) -> Result<(), ArtifactError> {
    if path.as_os_str().is_empty()
        || path.is_absolute()
        || path
            .components()
            .any(|component| !matches!(component, Component::Normal(_)))
    {
        return Err(ArtifactError::InvalidRelativePath(path.to_owned()));
    }
    Ok(())
}

pub(crate) fn validate_parameter_path(path: &Path) -> Result<(), ArtifactError> {
    let Some(path_text) = path.to_str() else {
        return Err(ArtifactError::UnsafePath(path.to_owned()));
    };
    if path_text
        .bytes()
        .any(|byte| matches!(byte, b',' | b'=' | b'\n' | b'\r' | 0))
    {
        return Err(ArtifactError::UnsafePath(path.to_owned()));
    }
    Ok(())
}

#[derive(Clone, PartialEq, Eq)]
struct InitramfsCapabilities {
    guest_seed_abi_verified: bool,
    declared_guest_abi: Option<String>,
    vm_only: bool,
    workspace_root_share: bool,
    guest_checkpoint: bool,
    #[cfg(target_os = "macos")]
    guest_checkpoint_thaw_clock: Result<bool, ()>,
    live_cw_runtime_publisher: bool,
    image_disk: bool,
    #[cfg(target_os = "linux")]
    inline_state_disk_resize: bool,
}

impl InitramfsCapabilities {
    fn from_init_bytes(init: &[u8]) -> Self {
        let has_single_marker = |marker: &[u8]| {
            init.windows(marker.len())
                .filter(|bytes| *bytes == marker)
                .count()
                == 1
        };
        #[cfg(target_os = "macos")]
        let guest_checkpoint_thaw_clock = {
            let marker = codewire_vmm_guest_probe::GUEST_CHECKPOINT_THAW_CLOCK_MARKER;
            match init
                .windows(marker.len())
                .filter(|bytes| *bytes == marker)
                .count()
            {
                0 => Ok(false),
                1 => Ok(true),
                _ => Err(()),
            }
        };
        let image_disk_marker = b"codewire-local-image-disk-v1\0";
        Self {
            guest_seed_abi_verified: init_matches_current_guest_seed_abi(init),
            declared_guest_abi: parse_declared_guest_abi(init),
            vm_only: has_single_marker(codewire_vmm_guest_probe::VM_ONLY_CAPABILITY_MARKER),
            workspace_root_share: has_single_marker(
                codewire_vmm_guest_probe::WORKSPACE_ROOT_SHARE_CAPABILITY_MARKER,
            ),
            guest_checkpoint: has_single_marker(
                codewire_vmm_guest_probe::GUEST_CHECKPOINT_ABI_MARKER,
            ),
            #[cfg(target_os = "macos")]
            guest_checkpoint_thaw_clock,
            live_cw_runtime_publisher: has_single_marker(
                codewire_vmm_guest_probe::cw_runtime_live::LIVE_RUNTIME_CAPABILITY_MARKER,
            ),
            image_disk: init
                .windows(image_disk_marker.len())
                .any(|bytes| bytes == image_disk_marker),
            #[cfg(target_os = "linux")]
            inline_state_disk_resize: has_single_marker(
                codewire_vmm_guest_probe::INLINE_STATE_DISK_RESIZE_CAPABILITY_MARKER,
            ),
        }
    }
}

type InitramfsCapsKey = (
    PathBuf,
    u64,
    u64,
    u32,
    u32,
    u64,
    (i64, i64),
    (i64, i64),
    u64,
    String,
);

fn initramfs_caps_key(artifact: &AdmittedArtifact) -> InitramfsCapsKey {
    (
        artifact.path.clone(),
        artifact.identity.device,
        artifact.identity.inode,
        artifact.identity.uid,
        artifact.identity.mode,
        artifact.identity.links,
        artifact.ctime,
        artifact.mtime,
        artifact.size,
        artifact.sha256.clone(),
    )
}

fn initramfs_caps_cache()
-> &'static std::sync::Mutex<std::collections::HashMap<InitramfsCapsKey, InitramfsCapabilities>> {
    static CACHE: std::sync::OnceLock<
        std::sync::Mutex<std::collections::HashMap<InitramfsCapsKey, InitramfsCapabilities>>,
    > = std::sync::OnceLock::new();
    CACHE.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

fn record_initramfs_capabilities(artifact: &AdmittedArtifact, caps: InitramfsCapabilities) {
    let mut guard = initramfs_caps_cache()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if guard.len() >= 16 {
        guard.clear();
    }
    guard.insert(initramfs_caps_key(artifact), caps);
}

fn cached_initramfs_capabilities(
    initramfs: &AdmittedArtifact,
) -> Result<InitramfsCapabilities, ArtifactError> {
    initramfs.revalidate()?;
    let key = initramfs_caps_key(initramfs);
    if let Some(caps) = initramfs_caps_cache()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(&key)
        .cloned()
    {
        return Ok(caps);
    }
    let init = read_canonical_initramfs_entry(initramfs, b"init")?;
    let caps = InitramfsCapabilities::from_init_bytes(&init);
    record_initramfs_capabilities(initramfs, caps.clone());
    Ok(caps)
}

fn parse_declared_guest_abi(init: &[u8]) -> Option<String> {
    let prefix = b"\0CWGUESTABI\0";
    let mut markers = init
        .windows(prefix.len())
        .enumerate()
        .filter(|(_, bytes)| *bytes == prefix)
        .map(|(at, _)| at + prefix.len());
    let (Some(start), None) = (markers.next(), markers.next()) else {
        return None;
    };
    let declared = init[start..]
        .split(|byte| *byte == 0)
        .next()
        .filter(|bytes| !bytes.is_empty() && bytes.len() <= 128)
        .filter(|bytes| bytes.iter().all(|byte| byte.is_ascii_graphic()))?;
    String::from_utf8(declared.to_vec()).ok()
}

/// What an initramfs's guest init declares in its one ABI marker, such as
/// `seed=13;cw_catalog=1;net=2`. An init without exactly one marker, or with
/// one that is not printable ASCII, is unsupported.
pub(crate) fn require_initramfs_guest_seed_abi(
    initramfs: &AdmittedArtifact,
) -> Result<(), ArtifactError> {
    if initramfs.guest_seed_abi_verified {
        initramfs.revalidate()?;
        return Ok(());
    }
    let caps = cached_initramfs_capabilities(initramfs)?;
    if !caps.guest_seed_abi_verified {
        return Err(ArtifactError::GuestSeedProtocolUnsupported(
            initramfs.path().to_owned(),
        ));
    }
    Ok(())
}

pub(crate) fn declared_guest_abi(initramfs: &AdmittedArtifact) -> Result<String, ArtifactError> {
    let caps = cached_initramfs_capabilities(initramfs)?;
    caps.declared_guest_abi
        .ok_or_else(|| ArtifactError::GuestSeedProtocolUnsupported(initramfs.path().to_owned()))
}

/// What the installed guest init declares: [`GUEST_RUNTIME_ABI_MARKER`]'s
/// contents.
///
/// [`GUEST_RUNTIME_ABI_MARKER`]: codewire_vmm_guest_probe::GUEST_RUNTIME_ABI_MARKER
// For VM checkpoints.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) fn current_guest_abi() -> &'static str {
    let marker = codewire_vmm_guest_probe::GUEST_RUNTIME_ABI_MARKER;
    std::str::from_utf8(&marker[b"\0CWGUESTABI\0".len()..marker.len() - 1])
        .expect("the guest ABI marker is ASCII")
}

/// Whether an initramfs's guest init embeds the shared image disk domain
/// (`codewire-local-image-disk-v1\0`), which arrived with image build and
/// attachment support (#4646).
pub(crate) fn initramfs_supports_image_disk(
    initramfs: &AdmittedArtifact,
) -> Result<bool, ArtifactError> {
    Ok(cached_initramfs_capabilities(initramfs)?.image_disk)
}

/// Whether an initramfs's guest PID 1 embeds
/// [`INLINE_STATE_DISK_RESIZE_CAPABILITY_MARKER`], proving it accepts
/// `HostedTokens::target_state_disk_bytes` without tripping `deny_unknown_fields`.
///
/// [`INLINE_STATE_DISK_RESIZE_CAPABILITY_MARKER`]: codewire_vmm_guest_probe::INLINE_STATE_DISK_RESIZE_CAPABILITY_MARKER
#[cfg(target_os = "linux")]
pub(crate) fn initramfs_supports_inline_state_disk_resize(
    initramfs: &AdmittedArtifact,
) -> Result<bool, ArtifactError> {
    Ok(cached_initramfs_capabilities(initramfs)?.inline_state_disk_resize)
}

/// One stored data file, admitted alone: no executable is probed.
// For VM checkpoints.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) fn admit_data_file(
    root: &PrivateRoot,
    spec: &ArtifactSpec,
) -> Result<AdmittedArtifact, ArtifactError> {
    type CacheKey = (PathBuf, PathBuf, u64, String);
    type CacheMap = std::collections::HashMap<CacheKey, AdmittedArtifact>;
    static CACHE: std::sync::OnceLock<std::sync::Mutex<CacheMap>> = std::sync::OnceLock::new();
    let cache = CACHE.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()));
    let key = (
        root.path().to_owned(),
        spec.path.clone(),
        spec.size,
        spec.sha256.clone(),
    );
    let cached = cache
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(&key)
        .cloned();
    if let Some(admitted) = cached {
        if admitted.revalidate().is_ok() {
            return Ok(admitted);
        }
        cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&key);
    }
    let admitted = admit_one(root, spec, false)?;
    let mut guard = cache
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if guard.len() >= 16 {
        guard.clear();
    }
    guard.insert(key, admitted.clone());
    Ok(admitted)
}

fn admit_one(
    root: &PrivateRoot,
    spec: &ArtifactSpec,
    executable: bool,
) -> Result<AdmittedArtifact, ArtifactError> {
    use std::os::unix::fs::MetadataExt as _;

    let opened = root
        .open_regular(
            &spec.path,
            false,
            Some(spec.size),
            executable,
            Some(if executable { 0o500 } else { 0o400 }),
        )
        .map_err(ArtifactError::ConfinedPath)?;
    let path = root.path().join(&spec.path);
    if sha256_file(opened.file(), &path)? != spec.sha256 {
        return Err(ArtifactError::DigestMismatch(path));
    }
    let metadata = opened.file().metadata().map_err(|source| {
        ArtifactError::ConfinedPath(PathError::Io {
            path: path.clone(),
            source,
        })
    })?;
    Ok(AdmittedArtifact {
        root: root.path().to_owned(),
        relative_path: spec.path.clone(),
        path,
        identity: opened.identity().clone(),
        ctime: (metadata.ctime(), metadata.ctime_nsec()),
        mtime: (metadata.mtime(), metadata.mtime_nsec()),
        size: spec.size,
        sha256: spec.sha256.clone(),
        executable,
        guest_seed_abi_verified: false,
        guest_checkpoint_abi_verified: false,
    })
}

#[cfg(test)]
pub(crate) fn admit_test_artifact(
    path: &Path,
    executable: bool,
) -> Result<AdmittedArtifact, ArtifactError> {
    let parent_path = path
        .parent()
        .ok_or_else(|| ArtifactError::InvalidRelativePath(path.to_owned()))?;
    let relative = path
        .file_name()
        .map(PathBuf::from)
        .ok_or_else(|| ArtifactError::InvalidRelativePath(path.to_owned()))?;
    let root = PrivateRoot::open(parent_path).map_err(ArtifactError::ConfinedPath)?;
    let opened = root
        .open_regular(
            &relative,
            false,
            None,
            executable,
            Some(if executable { 0o500 } else { 0o400 }),
        )
        .map_err(ArtifactError::ConfinedPath)?;
    let spec = ArtifactSpec {
        path: relative,
        size: opened.identity().size,
        sha256: sha256_file(opened.file(), path)?,
        architecture: ArtifactArchitecture::host()?,
    };
    admit_one(&root, &spec, executable)
}

fn with_opened<T>(
    root: &PrivateRoot,
    artifact: &AdmittedArtifact,
    operation: impl FnOnce(&mut File) -> Result<T, ArtifactError>,
) -> Result<T, ArtifactError> {
    let opened = root
        .open_regular(
            &artifact.relative_path,
            false,
            Some(artifact.size),
            artifact.executable,
            Some(if artifact.executable { 0o500 } else { 0o400 }),
        )
        .map_err(ArtifactError::ConfinedPath)?;
    if opened.identity() != &artifact.identity {
        return Err(ArtifactError::IdentityChanged(artifact.path.clone()));
    }
    let mut file = opened.into_file();
    operation(&mut file)
}

fn sha256_file(file: &File, path: &Path) -> Result<String, ArtifactError> {
    let mut file = file.try_clone().map_err(|source| ArtifactError::Inspect {
        path: path.to_owned(),
        source,
    })?;
    file.seek(SeekFrom::Start(0))
        .map_err(|source| ArtifactError::Inspect {
            path: path.to_owned(),
            source,
        })?;
    let mut digest = Sha256::new();
    let mut buffer = [0_u8; 64 * 1024];
    loop {
        let read = file
            .read(&mut buffer)
            .map_err(|source| ArtifactError::Inspect {
                path: path.to_owned(),
                source,
            })?;
        if read == 0 {
            break;
        }
        digest.update(&buffer[..read]);
    }
    Ok(format!("{:x}", digest.finalize()))
}

#[cfg(target_os = "linux")]
fn validate_elf(
    file: &mut File,
    path: &Path,
    architecture: ArtifactArchitecture,
) -> Result<(), ArtifactError> {
    let bytes = read_prefix(file, path, 64)?;
    if !valid_elf_header(&bytes, architecture) {
        return Err(ArtifactError::InvalidElf(path.to_owned()));
    }
    Ok(())
}

fn valid_elf_header(bytes: &[u8], architecture: ArtifactArchitecture) -> bool {
    bytes.len() >= 20
        && &bytes[..4] == b"\x7fELF"
        && bytes[4] == 2
        && bytes[5] == 1
        && matches!(u16::from_le_bytes([bytes[16], bytes[17]]), 2 | 3)
        && u16::from_le_bytes([bytes[18], bytes[19]]) == architecture.elf_machine()
}

/// A thin 64-bit arm64 Mach-O executable (MH_MAGIC_64, CPU_TYPE_ARM64,
/// MH_EXECUTE). Universal binaries are refused.
#[cfg(target_os = "macos")]
fn validate_arm64_macho(file: &mut File, path: &Path) -> Result<(), ArtifactError> {
    let bytes = read_prefix(file, path, 16)?;
    if !valid_arm64_macho_header(&bytes) {
        return Err(ArtifactError::InvalidMachO(path.to_owned()));
    }
    Ok(())
}

#[cfg(any(target_os = "macos", test))]
fn valid_arm64_macho_header(bytes: &[u8]) -> bool {
    const MH_MAGIC_64: u32 = 0xfeed_facf;
    const CPU_TYPE_ARM64: u32 = 0x0100_000c;
    const MH_EXECUTE: u32 = 2;
    let word = |offset: usize| {
        bytes
            .get(offset..offset + 4)
            .and_then(|value| value.try_into().ok())
            .map(u32::from_le_bytes)
    };
    word(0) == Some(MH_MAGIC_64) && word(4) == Some(CPU_TYPE_ARM64) && word(12) == Some(MH_EXECUTE)
}

fn validate_kernel(
    file: &mut File,
    path: &Path,
    architecture: ArtifactArchitecture,
) -> Result<(), ArtifactError> {
    let bytes = read_prefix(file, path, 0x240)?;
    let valid = match architecture {
        ArtifactArchitecture::X86_64 => {
            bytes.len() >= 0x206
                && bytes[510..512] == [0x55, 0xaa]
                && &bytes[0x202..0x206] == b"HdrS"
        }
        ArtifactArchitecture::Aarch64 => bytes.len() >= 0x3c && &bytes[0x38..0x3c] == b"ARM\x64",
    };
    if !valid {
        return Err(ArtifactError::InvalidKernel(path.to_owned()));
    }
    Ok(())
}

fn init_matches_current_guest_seed_abi(init: &[u8]) -> bool {
    let marker = codewire_vmm_guest_probe::GUEST_RUNTIME_ABI_MARKER;
    let prefix = b"\0CWGUESTABI\0";
    init.windows(marker.len())
        .filter(|bytes| *bytes == marker)
        .count()
        == 1
        && init
            .windows(prefix.len())
            .filter(|bytes| *bytes == prefix)
            .count()
            == 1
}

fn admit_initramfs(
    root: &PrivateRoot,
    spec: &ArtifactSpec,
    architecture: ArtifactArchitecture,
) -> Result<AdmittedArtifact, ArtifactError> {
    use std::os::unix::fs::MetadataExt as _;

    if spec.size > INITRAMFS_LIMIT {
        return Err(ArtifactError::InvalidInitramfs(
            root.path().join(&spec.path),
        ));
    }
    let opened = root
        .open_regular(&spec.path, false, Some(spec.size), false, Some(0o400))
        .map_err(ArtifactError::ConfinedPath)?;
    let path = root.path().join(&spec.path);
    let mut bytes = Vec::with_capacity(usize::try_from(spec.size).unwrap_or(0));
    opened
        .file()
        .take(spec.size.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|source| ArtifactError::Inspect {
            path: path.clone(),
            source,
        })?;
    if bytes.len() as u64 != spec.size || format!("{:x}", Sha256::digest(&bytes)) != spec.sha256 {
        return Err(ArtifactError::DigestMismatch(path));
    }
    let capabilities = validate_initramfs_bytes(&bytes, &path, architecture)?;
    let metadata = opened.file().metadata().map_err(|source| {
        ArtifactError::ConfinedPath(PathError::Io {
            path: path.clone(),
            source,
        })
    })?;
    let admitted = AdmittedArtifact {
        root: root.path().to_owned(),
        relative_path: spec.path.clone(),
        path,
        identity: opened.identity().clone(),
        ctime: (metadata.ctime(), metadata.ctime_nsec()),
        mtime: (metadata.mtime(), metadata.mtime_nsec()),
        size: spec.size,
        sha256: spec.sha256.clone(),
        executable: false,
        guest_seed_abi_verified: capabilities.guest_seed_abi_verified,
        guest_checkpoint_abi_verified: capabilities.guest_checkpoint,
    };
    record_initramfs_capabilities(&admitted, capabilities);
    Ok(admitted)
}

#[cfg(test)]
fn validate_initramfs(
    file: &mut File,
    path: &Path,
    architecture: ArtifactArchitecture,
) -> Result<bool, ArtifactError> {
    if file
        .metadata()
        .map_err(|source| ArtifactError::Inspect {
            path: path.to_owned(),
            source,
        })?
        .len()
        > INITRAMFS_LIMIT
    {
        return Err(ArtifactError::InvalidInitramfs(path.to_owned()));
    }
    file.seek(SeekFrom::Start(0))
        .map_err(|source| ArtifactError::Inspect {
            path: path.to_owned(),
            source,
        })?;
    let mut bytes = Vec::new();
    file.take(INITRAMFS_LIMIT + 1)
        .read_to_end(&mut bytes)
        .map_err(|source| ArtifactError::Inspect {
            path: path.to_owned(),
            source,
        })?;
    validate_initramfs_bytes(&bytes, path, architecture).map(|caps| caps.guest_seed_abi_verified)
}

fn validate_initramfs_bytes(
    bytes: &[u8],
    path: &Path,
    architecture: ArtifactArchitecture,
) -> Result<InitramfsCapabilities, ArtifactError> {
    let Some(init) = find_newc_entry(bytes, b"init") else {
        return Err(ArtifactError::InvalidInitramfs(path.to_owned()));
    };
    if !valid_elf_header(init, architecture) {
        return Err(ArtifactError::InvalidInitramfs(path.to_owned()));
    }
    if bytes.len() as u64 > INITRAMFS_LIMIT {
        return Err(ArtifactError::InvalidInitramfs(path.to_owned()));
    }
    let cw = if let Some(provenance) = find_newc_entry(bytes, CW_RUNTIME_PROVENANCE_ENTRY) {
        let identity = CwRuntimeProvenance::decode(provenance)
            .map_err(|_| ArtifactError::InvalidInitramfs(path.to_owned()))?;
        let payload = find_newc_entry(bytes, identity.archive_entry().as_bytes())
            .ok_or_else(|| ArtifactError::InvalidInitramfs(path.to_owned()))?;
        if architecture != ArtifactArchitecture::X86_64
            || identity.validate_payload(payload).is_err()
        {
            return Err(ArtifactError::InvalidInitramfs(path.to_owned()));
        }
        Some((payload, provenance))
    } else {
        None
    };
    let product_canonical = find_newc_entry(bytes, b"bin/busybox").is_some_and(|busybox| {
        find_newc_entry(bytes, b"sbin/runc").is_some_and(|runc| {
            valid_static_elf_header(busybox, architecture)
                && valid_static_elf_header(runc, architecture)
                && canonical_guest_root_newc_with_cw(init, busybox, runc, cw)
                    .ok()
                    .is_some_and(|canonical| canonical == bytes)
        })
    });
    if !product_canonical {
        return Err(ArtifactError::InvalidInitramfs(path.to_owned()));
    }
    Ok(InitramfsCapabilities::from_init_bytes(init))
}

fn read_canonical_initramfs_entry(
    artifact: &AdmittedArtifact,
    expected: &[u8],
) -> Result<Vec<u8>, ArtifactError> {
    if artifact.size > INITRAMFS_LIMIT {
        return Err(ArtifactError::InvalidInitramfs(artifact.path.clone()));
    }
    let file = artifact.open_exact()?;
    let mut bytes = Vec::new();
    file.take(artifact.size.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|source| ArtifactError::Inspect {
            path: artifact.path.clone(),
            source,
        })?;
    if bytes.len() as u64 != artifact.size
        || format!("{:x}", Sha256::digest(&bytes)) != artifact.sha256
    {
        return Err(ArtifactError::IdentityChanged(artifact.path.clone()));
    }
    find_newc_entry(&bytes, expected)
        .map(ToOwned::to_owned)
        .ok_or_else(|| ArtifactError::InvalidInitramfs(artifact.path.clone()))
}

#[cfg(test)]
fn find_newc_init(archive: &[u8]) -> Option<&[u8]> {
    find_newc_entry(archive, b"init")
}

fn find_newc_entry<'a>(archive: &'a [u8], expected: &[u8]) -> Option<&'a [u8]> {
    let mut offset = 0_usize;
    loop {
        let header_end = offset.checked_add(110)?;
        let header = archive.get(offset..header_end)?;
        if &header[..6] != b"070701" {
            return None;
        }
        let file_size = parse_hex_u32(&header[54..62])? as usize;
        let name_size = parse_hex_u32(&header[94..102])? as usize;
        if name_size == 0 {
            return None;
        }
        let name_start = header_end;
        let name_end = name_start.checked_add(name_size)?;
        let name = archive.get(name_start..name_end)?;
        let data_start = align4(name_end)?;
        let data_end = data_start.checked_add(file_size)?;
        let data = archive.get(data_start..data_end)?;
        if name.strip_suffix(&[0]) == Some(expected) {
            return Some(data);
        }
        if name == b"TRAILER!!!\0" {
            return None;
        }
        offset = align4(data_end)?;
    }
}

fn valid_static_elf_header(bytes: &[u8], architecture: ArtifactArchitecture) -> bool {
    if !valid_elf_header(bytes, architecture) || bytes.len() < 64 {
        return false;
    }
    let Some(program_offset) = bytes
        .get(32..40)
        .and_then(|value| value.try_into().ok())
        .map(u64::from_le_bytes)
        .and_then(|value| usize::try_from(value).ok())
    else {
        return false;
    };
    let Some(entry_size) = bytes
        .get(54..56)
        .and_then(|value| value.try_into().ok())
        .map(u16::from_le_bytes)
        .map(usize::from)
    else {
        return false;
    };
    let Some(entry_count) = bytes
        .get(56..58)
        .and_then(|value| value.try_into().ok())
        .map(u16::from_le_bytes)
        .map(usize::from)
    else {
        return false;
    };
    if entry_count > 1024 || (entry_count > 0 && entry_size < 56) {
        return false;
    }
    for index in 0..entry_count {
        let Some(start) = index
            .checked_mul(entry_size)
            .and_then(|relative| program_offset.checked_add(relative))
        else {
            return false;
        };
        let Some(kind) = bytes
            .get(start..start.saturating_add(4))
            .and_then(|value| value.try_into().ok())
            .map(u32::from_le_bytes)
        else {
            return false;
        };
        if kind == 3 {
            return false;
        }
    }
    true
}

fn parse_hex_u32(bytes: &[u8]) -> Option<u32> {
    std::str::from_utf8(bytes)
        .ok()
        .and_then(|text| u32::from_str_radix(text, 16).ok())
}

fn align4(value: usize) -> Option<usize> {
    value.checked_add(3).map(|value| value & !3)
}

fn read_prefix(file: &mut File, path: &Path, limit: usize) -> Result<Vec<u8>, ArtifactError> {
    file.seek(SeekFrom::Start(0))
        .map_err(|source| ArtifactError::Inspect {
            path: path.to_owned(),
            source,
        })?;
    let mut bytes = vec![0; limit];
    let read = file
        .read(&mut bytes)
        .map_err(|source| ArtifactError::Inspect {
            path: path.to_owned(),
            source,
        })?;
    bytes.truncate(read);
    Ok(bytes)
}

/// Refuses an executable that does not report the pinned Cloud Hypervisor
/// release, [`CLOUD_HYPERVISOR_RELEASE`], exactly.
#[cfg(target_os = "linux")]
pub async fn verify_cloud_hypervisor_version(path: &Path) -> Result<(), ArtifactError> {
    verify_cloud_hypervisor_release(path, CLOUD_HYPERVISOR_RELEASE).await
}

#[cfg(target_os = "linux")]
async fn verify_cloud_hypervisor_release(path: &Path, release: &str) -> Result<(), ArtifactError> {
    verify_executable_version(path, |bytes| {
        expected_cloud_hypervisor_version_output_for(bytes, release)
    })
    .await
}

#[cfg(target_os = "linux")]
async fn verify_virtiofsd_release(path: &Path, release: &str) -> Result<(), ArtifactError> {
    verify_executable_version(path, |bytes| {
        expected_virtiofsd_version_output_for(bytes, release)
    })
    .await
}

#[cfg(target_os = "linux")]
async fn verify_wirevm_release(path: &Path, release: &str) -> Result<(), ArtifactError> {
    verify_executable_version(path, |bytes| {
        expected_wirevm_version_output_for(bytes, release)
    })
    .await
}

#[cfg(target_os = "linux")]
async fn verify_executable_version(
    path: &Path,
    expected: impl FnOnce(&[u8]) -> bool,
) -> Result<(), ArtifactError> {
    let mut command = tokio::process::Command::new(path);
    command
        .arg("--version")
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    let mut child = command.spawn().map_err(|_| ArtifactError::VersionProbe)?;
    let mut stdout = child.stdout.take().ok_or(ArtifactError::VersionProbe)?;
    let probe = async {
        let mut bytes = Vec::new();
        (&mut stdout)
            .take(VERSION_OUTPUT_LIMIT + 1)
            .read_to_end(&mut bytes)
            .await
            .map_err(|_| ArtifactError::VersionProbe)?;
        if bytes.len() as u64 > VERSION_OUTPUT_LIMIT {
            return Err(ArtifactError::VersionMismatch);
        }
        let status = child
            .wait()
            .await
            .map_err(|_| ArtifactError::VersionProbe)?;
        if !status.success() {
            return Err(ArtifactError::VersionProbe);
        }
        if !expected(&bytes) {
            return Err(ArtifactError::VersionMismatch);
        }
        Ok(())
    };
    let result = tokio::time::timeout(VERSION_TIMEOUT, probe)
        .await
        .unwrap_or(Err(ArtifactError::VersionProbe));
    if result.is_err() && !matches!(child.try_wait(), Ok(Some(_))) {
        let _ = child.start_kill();
        let _ = tokio::time::timeout(VERSION_TIMEOUT, child.wait()).await;
    }
    result
}

#[cfg(target_os = "linux")]
fn valid_release_version(version: &str) -> bool {
    let Some(rest) = version.strip_prefix('v') else {
        return false;
    };
    let mut parts = rest.split('.');
    let Some(major) = parts.next() else {
        return false;
    };
    let Some(minor) = parts.next() else {
        return false;
    };
    let patch = parts.next();
    if parts.next().is_some() {
        return false;
    }
    let valid_part = |part: &str| {
        !part.is_empty() && part.len() <= 8 && part.bytes().all(|byte| byte.is_ascii_digit())
    };
    valid_part(major) && valid_part(minor) && patch.is_none_or(valid_part)
}

#[cfg(all(target_os = "linux", test))]
fn expected_virtiofsd_version_output(bytes: &[u8]) -> bool {
    expected_virtiofsd_version_output_for(bytes, VIRTIOFSD_RELEASE)
}

#[cfg(target_os = "linux")]
fn expected_virtiofsd_version_output_for(bytes: &[u8], release: &str) -> bool {
    let Some(semver) = release.strip_prefix('v') else {
        return false;
    };
    let trimmed = bytes.strip_suffix(b"\n").unwrap_or(bytes);
    trimmed.strip_prefix(b"virtiofsd ") == Some(semver.as_bytes())
}

#[cfg(target_os = "linux")]
fn expected_wirevm_version_output_for(bytes: &[u8], release: &str) -> bool {
    let Some(semver) = release.strip_prefix('v') else {
        return false;
    };
    let trimmed = bytes.strip_suffix(b"\n").unwrap_or(bytes);
    trimmed.strip_prefix(b"wirevm ") == Some(semver.as_bytes())
        || trimmed.strip_prefix(b"wirevm ") == Some(release.as_bytes())
}

#[cfg(all(target_os = "linux", test))]
fn expected_cloud_hypervisor_version_output(bytes: &[u8]) -> bool {
    expected_cloud_hypervisor_version_output_for(bytes, CLOUD_HYPERVISOR_RELEASE)
}

#[cfg(target_os = "linux")]
fn expected_cloud_hypervisor_version_output_for(bytes: &[u8], release: &str) -> bool {
    let trimmed = bytes.strip_suffix(b"\n").unwrap_or(bytes);
    let Some(reported) = trimmed.strip_prefix(b"cloud-hypervisor ") else {
        return false;
    };
    let release_bytes = release.as_bytes();
    reported == release_bytes
        || (release.matches('.').count() == 1
            && reported.len() == release_bytes.len() + 2
            && reported.starts_with(release_bytes)
            && reported.ends_with(b".0"))
}

#[cfg(test)]
mod tests;
