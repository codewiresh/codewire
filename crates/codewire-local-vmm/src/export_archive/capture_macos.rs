//! macOS Virtualization.framework capture boot placeholder
//! (`docs/journeys/local-vm-export.md`).

use super::{CaptureLocalVmRequest, ExportArchiveError, ExportArchiveManifest};

/// Live capture boot via macOS Virtualization.framework is tracked separately
/// from Linux Cloud Hypervisor capture; dry-run planning and archive upload
/// logic remain shared across both platforms.
pub async fn capture_local_vm_archive(
    _request: &CaptureLocalVmRequest<'_>,
) -> Result<ExportArchiveManifest, ExportArchiveError> {
    Err(ExportArchiveError::UnsupportedPlatform)
}
