//! Phase 1 / custom image-disk lifecycle for `CODEWIRE_IMAGE_SOURCE=oci-pull`
//! `standard` Pods (`docs/dev/STANDARD-ARBITRARY-OCI-IMAGES.md`).

use std::net::{Ipv4Addr, SocketAddrV4};
use std::path::{Path, PathBuf};

use uuid::Uuid;
use zeroize::Zeroizing;

use super::{PodPaths, PodRuntimeError, PodSettings, VmState, read_bounded};
use crate::CloudHypervisorRunner;
use crate::image_disk::{AdmittedCustomImageDisk, admit_custom};
use crate::runner::OciPullRequest;

const MAX_EGRESS_TOKEN_BYTES: u64 = 16 * 1024;

/// Directory on the sandbox volume holding the sealed per-sandbox custom
/// `image.raw` (`0400`) and host-owned `record.json`.
pub(super) fn custom_image_disk_dir(engine_root: &Path) -> PathBuf {
    engine_root.join("image-disks").join("custom")
}

/// Ensures the per-sandbox custom `image.raw` exists and is sealed:
/// - If already sealed on `/state/runtime/image-disks/custom`, reuses it with
///   zero registry network calls (restart / hibernate / crash-loop).
/// - If absent and `CODEWIRE_VM_STATE=existing`, fails closed
///   (`CustomImageDiskMissing`) rather than silently re-pulling.
/// - If absent and `CODEWIRE_VM_STATE=new`, launches the isolated Phase 1
///   pull+unpack VM over `cw-egress` (`StreamPurpose::ImagePull`).
pub(super) async fn ensure_custom_image_disk(
    runner: &CloudHypervisorRunner,
    engine_root: &Path,
    settings: &PodSettings,
    paths: &PodPaths,
    cw_runtime_catalog_generation: &str,
    stop: impl std::future::Future<Output = ()>,
) -> Result<AdmittedCustomImageDisk, PodRuntimeError> {
    let custom_dir = custom_image_disk_dir(engine_root);
    match admit_custom(&custom_dir, None) {
        Ok(admitted) => {
            eprintln!(
                "standard runtime: reusing sealed custom image disk build {} for {}",
                admitted.record.build_id, admitted.record.image_reference
            );
            return Ok(admitted);
        }
        Err(error) if error.is_not_found() => {}
        Err(crate::image_disk::ImageDiskError::Io(error))
            if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(PodRuntimeError::ImageDisk(error)),
    }

    if settings.vm_state == VmState::Existing {
        return Err(PodRuntimeError::CustomImageDiskMissing);
    }

    let request = build_pull_request(
        |name| std::env::var(name).ok(),
        settings,
        paths,
        cw_runtime_catalog_generation,
        custom_dir,
    )?;
    eprintln!(
        "standard runtime: starting Phase 1 isolated OCI pull VM for {}",
        request.image_reference
    );
    let started = std::time::Instant::now();
    let admitted = runner.run_oci_pull_vm(request, stop).await?;
    eprintln!(
        "standard runtime: Phase 1 OCI pull complete in {} ms (build_id={})",
        started.elapsed().as_millis(),
        admitted.record.build_id
    );
    Ok(admitted)
}

pub(super) fn build_pull_request(
    variable: impl Fn(&str) -> Option<String>,
    settings: &PodSettings,
    paths: &PodPaths,
    cw_runtime_catalog_generation: &str,
    target_directory: PathBuf,
) -> Result<OciPullRequest, PodRuntimeError> {
    let pod_uid: Uuid = variable(codewire_daemon_proto::WORKSPACE_POD_UID_ENV)
        .and_then(|raw| raw.trim().parse().ok())
        .filter(|uid: &Uuid| !uid.is_nil())
        .ok_or(PodRuntimeError::Setting(
            codewire_daemon_proto::WORKSPACE_POD_UID_ENV,
        ))?;
    let egress_stream_addr: SocketAddrV4 = variable(codewire_daemon_proto::EGRESS_STREAM_ADDR_ENV)
        .and_then(|raw| raw.trim().parse().ok())
        .ok_or(PodRuntimeError::Setting(
            codewire_daemon_proto::EGRESS_STREAM_ADDR_ENV,
        ))?;
    if !settings.platform_peers.contains(&egress_stream_addr) {
        return Err(PodRuntimeError::Setting(
            codewire_daemon_proto::EGRESS_STREAM_ADDR_ENV,
        ));
    }
    let cluster_dns_ip: Option<Ipv4Addr> =
        variable(codewire_daemon_proto::CLUSTER_DNS_IP_ENV).and_then(|raw| raw.trim().parse().ok());
    let token_bytes = read_bounded(&paths.hosted.egress_token, MAX_EGRESS_TOKEN_BYTES)
        .map_err(|_| PodRuntimeError::Setting("the egress token"))?;
    let egress_token = Zeroizing::new(
        String::from_utf8(token_bytes)
            .map_err(|_| PodRuntimeError::Setting("the egress token"))?
            .trim_end()
            .to_owned(),
    );
    if egress_token.is_empty() {
        return Err(PodRuntimeError::Setting("the egress token"));
    }
    Ok(OciPullRequest {
        image_reference: settings.workspace_image.clone(),
        pod_uid,
        egress_stream_addr,
        cluster_dns_ip,
        egress_token,
        cw_runtime_catalog_generation: cw_runtime_catalog_generation.to_owned(),
        vcpus: settings.vcpus,
        memory_mib: settings.memory_mib,
        target_directory,
    })
}
