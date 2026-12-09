//! Confidential AMD SEV-SNP guest primitives: measured `init_data`,
//! `/dev/sev-guest` attestation reports, Trustee KBS RCAR + JWE key unwrap,
//! and pure-Rust authenticated LUKS2/`dm-integrity`/`dm-crypt` storage.
//!
//! Everything here is pure Rust with zero C build dependencies so the static
//! musl initramfs remains linkable with `rust-lld` alone.

#[cfg(target_os = "linux")]
pub mod dm_ioctl;
pub mod init_data;
pub mod kbs;
pub mod mkfs_ext4;
pub mod sev_guest;
pub mod storage;

/// Virtio-blk serial for the read-only measured `init_data` disk.
pub const INIT_DATA_DISK_SERIAL: &str = "CWINITDT";

/// Virtio-blk serial for the raw confidential workspace Block PVC.
pub const CONFIDENTIAL_WORKSPACE_DISK_SERIAL: &str = "CWCONFWS";
