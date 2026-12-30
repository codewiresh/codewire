//! Phase 1 / custom image-disk lifecycle for `CODEWIRE_IMAGE_SOURCE=oci-pull`
//! `standard` Pods (`docs/dev/STANDARD-ARBITRARY-OCI-IMAGES.md`).

use std::fs::File;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::path::{Path, PathBuf};

use codewire_project::ProjectSpec;
use uuid::Uuid;
use zeroize::Zeroizing;

use super::{
    AdmittedImage, PodPaths, PodRuntimeError, PodSettings, VmState, build_id_bytes, read_bounded,
};
use crate::CloudHypervisorRunner;
use crate::image_disk::{AdmittedCustomImageDisk, ImageDiskError, admit_custom};
use crate::oci::RegistryReference;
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
    let oci_mirror_addr: Option<SocketAddrV4> =
        variable(codewire_daemon_proto::POD_RUNTIME_OCI_MIRROR_ADDR_ENV)
            .map(|raw| raw.trim().to_owned())
            .filter(|raw| !raw.is_empty())
            .map(|raw| {
                codewire_egress_policy::platform_peer(&raw).map_err(|_| {
                    PodRuntimeError::Setting(codewire_daemon_proto::POD_RUNTIME_OCI_MIRROR_ADDR_ENV)
                })
            })
            .transpose()?;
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
        oci_mirror_addr,
        egress_token,
        cw_runtime_catalog_generation: cw_runtime_catalog_generation.to_owned(),
        vcpus: settings.vcpus,
        memory_mib: settings.memory_mib,
        target_directory,
        network_worker_executable: None,
        erofs_enabled: false,
        erofs_cached_layers: Vec::new(),
        erofs_allowed_upload_keys: Some(Vec::new()),
    })
}

/// Validates a sealed custom `image.raw` against `settings.workspace_image`
/// (normalized OCI registry reference equality) so a cached or restored volume
/// can never boot a different image than the Pod requested.
pub(super) fn admit_custom_image(
    settings: &PodSettings,
    disk: AdmittedCustomImageDisk,
) -> Result<AdmittedImage, PodRuntimeError> {
    if !custom_image_references_match(&disk.record.image_reference, &settings.workspace_image) {
        return Err(PodRuntimeError::ImageDisk(ImageDiskError::InvalidRecord(
            disk.record.build_id,
        )));
    }
    let build_id = build_id_bytes(&disk.record.build_id)
        .ok_or(PodRuntimeError::Setting("CODEWIRE_IMAGE_DISK_BUILD_ID"))?;
    let project_json = ProjectSpec {
        image: settings.workspace_image.clone(),
        ..ProjectSpec::default()
    }
    .canonical_json()
    .map_err(|_| PodRuntimeError::Setting("CODEWIRE_WORKSPACE_IMAGE"))?;
    Ok(AdmittedImage::Custom {
        directory: disk.directory,
        build_id_hex: disk.record.build_id,
        build_id,
        project_json,
    })
}

/// Flushes the sealed custom image directory and its ancestors so a subsequent
/// storage snapshot sees every inode and directory entry durably on disk.
pub(super) fn sync_custom_image_disk(engine_root: &Path) -> Result<(), PodRuntimeError> {
    let custom_dir = custom_image_disk_dir(engine_root);
    for dir in [custom_dir.as_path(), engine_root] {
        File::open(dir)?.sync_all()?;
    }
    Ok(())
}

fn custom_image_references_match(recorded: &str, requested: &str) -> bool {
    if recorded == requested {
        return true;
    }
    match (
        RegistryReference::parse_normalized(recorded),
        RegistryReference::parse_normalized(requested),
    ) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::image_disk::CustomImageDiskRecord;
    use crate::supervisor_metadata::legacy::{FileIdentity, InodePin};

    fn sample_oci_settings(image: &str, pull_only: bool) -> PodSettings {
        PodSettings {
            vcpus: 2,
            memory_mib: 2048,
            state_disk_bytes: 20 * 1024 * 1024 * 1024,
            root_disk_bytes: super::super::DEFAULT_ROOT_DISK_BYTES,
            docker_disk_bytes: None,
            workspace_image: image.to_owned(),
            image_source: super::super::PodImageSource::OciPull,
            platform_peers: Vec::new(),
            udp_peers: Vec::new(),
            vm_state: VmState::New,
            egress_mode: super::super::EgressMode::Broker,
            workspace_init: codewire_vmm_guest_probe::hosted_control::HostedWorkspaceInit::Auto,
            restore_generation: None,
            runtime_image_digest: None,
            oci_pull_only: pull_only,
            workspace_block_device: None,
            migration_generation: None,
            migration_listen_port: codewire_daemon_proto::POD_RUNTIME_MIGRATION_PORT,
            migration_peer_cert_sha256: None,
        }
    }

    fn sample_custom_disk(image_reference: &str) -> AdmittedCustomImageDisk {
        AdmittedCustomImageDisk {
            directory: PathBuf::from("/state/runtime/image-disks/custom"),
            path: PathBuf::from("/state/runtime/image-disks/custom/image.raw"),
            identity: FileIdentity {
                device: 1,
                inode: 2,
                size: 4096,
                uid: 0,
                mode: 0o100600,
                links: 1,
                pin: InodePin::default(),
            },
            record: CustomImageDiskRecord {
                format_version: 1,
                build_id: "a".repeat(32),
                image_reference: image_reference.to_owned(),
                disk_bytes: 4096,
                erofs_layers: Vec::new(),
            },
        }
    }

    #[test]
    fn admit_custom_image_matches_normalized_references_and_refuses_mismatches() {
        let settings = sample_oci_settings("ubuntu:24.04", false);
        assert!(
            admit_custom_image(
                &settings,
                sample_custom_disk("docker.io/library/ubuntu:24.04")
            )
            .is_ok()
        );
        assert!(admit_custom_image(&settings, sample_custom_disk("ubuntu:24.04")).is_ok());
        assert!(
            admit_custom_image(&settings, sample_custom_disk("alpine:3.20")).is_err(),
            "mismatched cached image reference must fail closed"
        );
    }

    #[test]
    fn oci_pull_only_setting_requires_oci_pull_new_without_restore() {
        let base_env = |extra: &[(&str, &str)]| {
            let mut map = std::collections::BTreeMap::from([
                ("CODEWIRE_VM_VCPUS", "2"),
                ("CODEWIRE_VM_MEMORY_MIB", "2048"),
                ("CODEWIRE_VM_STATE_DISK_MIB", "20480"),
                ("CODEWIRE_WORKSPACE_IMAGE", "ubuntu:24.04"),
                ("CODEWIRE_IMAGE_SOURCE", "oci-pull"),
                ("CODEWIRE_VM_STATE", "new"),
                ("CODEWIRE_VM_EGRESS_MODE", "broker"),
                ("CODEWIRE_WORKSPACE_INIT", "auto"),
            ]);
            for &(k, v) in extra {
                map.insert(k, v);
            }
            PodSettings::from_environment(move |k| map.get(k).map(|v| (*v).to_owned()))
        };

        let enabled = base_env(&[("CODEWIRE_OCI_PULL_ONLY", "true")]).unwrap();
        assert!(enabled.oci_pull_only);

        let disabled = base_env(&[]).unwrap();
        assert!(!disabled.oci_pull_only);

        assert!(
            base_env(&[
                ("CODEWIRE_OCI_PULL_ONLY", "true"),
                ("CODEWIRE_VM_STATE", "existing")
            ])
            .is_err()
        );
        assert!(
            base_env(&[
                ("CODEWIRE_OCI_PULL_ONLY", "true"),
                ("CODEWIRE_VM_RESTORE_GENERATION", "1")
            ])
            .is_err()
        );
        assert!(base_env(&[("CODEWIRE_OCI_PULL_ONLY", "yes")]).is_err());
    }
}
