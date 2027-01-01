//! Shared seed codec, canonical initramfs writer, and Linux guest helpers for
//! the Codewire-owned microVM spike.

// Predates these workspace lints; #4125 tracks removing the allow.
#![allow(clippy::undocumented_unsafe_blocks, clippy::unwrap_used)]

mod checkpoint_protocol;
pub mod confidential;
pub mod hosted_control;
pub mod volumes;
pub mod vsock_auth;

#[cfg(any(target_os = "linux", target_os = "macos"))]
mod direct_share;

/// Codewire-owned persistent Codex home projected into the workspace.
///
/// Provider credentials are never stored here. The directory contains only
/// guest-visible configuration and Codex's own workspace-local state.
pub const CODEX_GUEST_HOME_PATH: &str = codewire_access::CODEX_NATIVE_HOME;
pub mod cw_runtime;
pub mod cw_runtime_live;
#[cfg(target_os = "linux")]
pub mod cw_runtime_publisher;
mod egress_ca;
pub mod erofs_layer;
#[cfg(target_os = "linux")]
pub mod erofs_writer;
pub mod export_capture;
pub mod image_disk;
mod newc;
mod progress;
mod seed;
mod setup;
pub mod setup_log;

#[cfg(any(target_os = "linux", target_os = "macos"))]
mod skill_snapshot;

#[cfg(target_os = "linux")]
pub mod exec_failure;
#[cfg(target_os = "linux")]
pub mod guest;
#[cfg(target_os = "linux")]
pub mod oci_unpack;
#[cfg(target_os = "linux")]
mod rtc_clock;
#[cfg(target_os = "linux")]
mod setup_apply;
#[cfg(target_os = "linux")]
mod setup_archive;
#[cfg(target_os = "linux")]
mod setup_verify;
#[cfg(target_os = "linux")]
pub mod tun;
#[cfg(target_os = "linux")]
mod workload_cgroup;
#[cfg(target_os = "linux")]
mod workspace_plan;
#[cfg(target_os = "linux")]
mod zstd_stream;

pub use checkpoint_protocol::{
    CHECKPOINT_CHALLENGE_LEN, CHECKPOINT_HELLO_LEN, CHECKPOINT_HOST_ENTROPY_LEN,
    CHECKPOINT_REPLY_LEN, CHECKPOINT_REQUEST_LEN, CheckpointAction, CheckpointError,
    CheckpointHello, CheckpointKey, CheckpointReply, CheckpointRequest, CheckpointStatus,
    GUEST_CHECKPOINT_ABI, GUEST_CHECKPOINT_THAW_CLOCK_ABI, GUEST_CHECKPOINT_VSOCK_PORT,
    ResumeReport, resume_transition_allowed,
};
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub use direct_share::{
    DIRECT_SHARE_PLAN_PATH, DIRECT_SHARE_PLAN_RELATIVE_PATH, DirectShareMount, DirectSharePlan,
    DirectSharePlanError, MAX_DIRECT_SHARE_PLAN_BYTES, MAX_DIRECT_SHARES,
    VM_ONLY_CAPABILITY_MARKER, WORKSPACE_ROOT, WORKSPACE_ROOT_SHARE_CAPABILITY_MARKER,
};
/// Referenced by the guest entrypoint and read from the admitted init ELF: a
/// boot whose init lacks it has no checkpoint hook, so it is never
/// checkpointed (#3046 R4). The version is [`GUEST_CHECKPOINT_ABI`].
pub const GUEST_CHECKPOINT_ABI_MARKER: &[u8] = b"\0CWCHECKPOINTABI\0hook=1\0";
/// Beside [`GUEST_CHECKPOINT_ABI_MARKER`] in an init that also accepts
/// requests of [`GUEST_CHECKPOINT_THAW_CLOCK_ABI`], whose `Thaw` steps the
/// guest's clock to the host's (#4654). A host sends that ABI only to a guest
/// whose init carries this.
pub const GUEST_CHECKPOINT_THAW_CLOCK_MARKER: &[u8] = b"\0CWCHECKPOINTABI\0hook=2\0";
pub use codewire_network_session::{
    GUEST_NETWORK_VSOCK_PORT, NETWORK_FRAME_HEADER_LEN, NETWORK_GUEST_ACK_LEN,
    NETWORK_HOST_HELLO_LEN, NETWORK_HOST_READY_LEN, NETWORK_HOST_READY_TIMEOUT_SECONDS,
    NETWORK_KEY_LEN, NetworkDirection, NetworkError, NetworkGuestAck, NetworkHostHello,
    NetworkHostReady, NetworkKey, NetworkRole, NetworkSession, encoded_network_frame_len,
};
pub use egress_ca::{EgressCaCertificate, EgressCaError, MAX_EGRESS_CA_DER_BYTES};
pub use export_capture::{
    DEFAULT_MAX_EXPORT_UNCOMPRESSED_BYTES, ExportCaptureError, ExportCaptureOptions,
    ExportCaptureRequest, ExportCaptureSummary, FRAME_TAG_ERROR, FRAME_TAG_SUMMARY,
    FRAME_TAG_TAR_CHUNK, GUEST_EXPORT_CAPTURE_ABI_MARKER, GUEST_EXPORT_CAPTURE_VSOCK_PORT,
    MAX_EXPORT_ENTRIES, MAX_EXPORT_FRAME_BYTES, MAX_EXPORT_PATH_BYTES, MAX_EXPORT_PATH_DEPTH,
    MAX_EXPORT_REQUEST_BYTES, StripReason, build_scrubbed_tar, classify_home_strip,
    default_include_home, is_sensitive_warning_path, is_ssh_private_key_name, read_frame,
    scan_export_inventory, write_frame,
};
pub use hosted_control::INLINE_STATE_DISK_RESIZE_CAPABILITY_MARKER;
#[cfg(target_os = "linux")]
pub use newc::write_canonical_guest_root_initramfs_with_cw;
pub use newc::{
    NewcError, canonical_guest_root_newc, canonical_guest_root_newc_with_cw, canonical_newc,
    write_canonical_guest_root_initramfs, write_canonical_initramfs,
};
pub use progress::{
    GUEST_PROGRESS_VSOCK_PORT, GuestBootStage, PROGRESS_CHALLENGE_LEN, PROGRESS_FRAME_LEN,
    PROGRESS_REQUEST_LEN, ProgressError, ProgressFrame, ProgressRequest,
};
pub use seed::{
    DOCKER_DISK_SERIAL, GUEST_RUNTIME_ABI_MARKER, MAX_SANDBOX_SERVER_URL_BYTES, PlaceholderSlot,
    ROOT_DISK_SERIAL, SCRATCH_DISK_SERIAL, SEED_DISK_SERIAL, SEED_LEN, STATE_DISK_SERIAL, Seed,
    SeedError, SeedPlaceholders, SetupBinding,
};
pub use setup::{
    GUEST_ABI_VERSION, LayerEncoding, MAX_SETUP_CONFIG_BYTES, MAX_SETUP_LAYER_BYTES,
    MAX_SETUP_LAYERS, MAX_SETUP_PACK_BYTES, MAX_SETUP_PROJECT_BYTES, MAX_SETUP_TOTAL_LAYER_BYTES,
    ROOT_FORMAT_VERSION, SETUP_ALIGNMENT, SETUP_DISK_SERIAL, SETUP_HEADER_LEN, SetupArchitecture,
    SetupBlob, SetupError, SetupHeader, SetupImage, SetupLayer, SetupLayerBlob, SetupObject,
    Sha256Value, oci_root_generation,
};
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub use skill_snapshot::{
    MAX_SKILL_SNAPSHOT_PLAN_BYTES, SKILL_SNAPSHOT_CONTENT_PATH,
    SKILL_SNAPSHOT_CONTENT_RELATIVE_PATH, SKILL_SNAPSHOT_PLAN_PATH,
    SKILL_SNAPSHOT_PLAN_RELATIVE_PATH, SkillProjection, SkillProjectionRoot, SkillSnapshot,
    SkillSnapshotError, SkillSnapshotMode, SkillSnapshotPlan, SkillSnapshotSource,
};
