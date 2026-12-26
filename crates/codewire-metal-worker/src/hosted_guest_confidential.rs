//! Confidential AMD SEV-SNP hosted-guest supervisor helpers for
//! `cw-metal-worker` (#8399).
//!
//! Keeps confidential supervisor boot, IGVM firmware resolution, and
//! fail-closed launch spec construction isolated from the standard warm-pool /
//! golden-snapshot / hibernate paths in `hosted_guest.rs`.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::anyhow;
use codewire_local_vmm::artifact::ArtifactLock;
use codewire_local_vmm::pod_runtime::metal_guest::{
    MetalHostedConfidentialSpec, MetalHostedGuestConfig, boot_metal_hosted_confidential_vm,
};

use crate::confidential::{
    ConfidentialVmmSpec, decode_init_data_disk, stage_raw_init_data_toml,
    validate_sev_snp_resources,
};
use crate::error::WorkerError;
use crate::hosted_guest::{HostedSupervisorReply, write_supervisor_reply};
use crate::types::LaunchMode;
use crate::vmm::VmmLaunchSpec;

/// Admitted IGVM firmware artifact resolved from `<runtime_root>/artifacts.lock`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdmittedIgvmArtifact {
    pub path: PathBuf,
    pub sha256: String,
}

/// Resolve the node's admitted IGVM firmware path and lockfile SHA-256 digest
/// (`stage0.igvm`) from `<runtime_root>/artifacts.lock`.
///
/// Fails closed to `None` when `artifacts.lock` is missing or unreadable, when
/// no `igvm` entry is declared, when the relative path contains traversal
/// components, when the target file is missing/symlinked/escapes
/// `<runtime_root>/artifacts`, or when the declared SHA-256 is malformed.
pub fn resolve_admitted_igvm_artifact(runtime_root: &Path) -> Option<AdmittedIgvmArtifact> {
    let lock_path = runtime_root.join("artifacts.lock");
    let lock = ArtifactLock::read(&lock_path).ok()?;
    let igvm_spec = lock.igvm.as_ref()?;
    if igvm_spec.path.is_absolute()
        || igvm_spec.path.components().any(|c| {
            matches!(
                c,
                std::path::Component::ParentDir
                    | std::path::Component::CurDir
                    | std::path::Component::RootDir
                    | std::path::Component::Prefix(_)
            )
        })
    {
        return None;
    }
    let artifacts_root = runtime_root.join("artifacts");
    let candidate = artifacts_root.join(&igvm_spec.path);
    let meta = fs::symlink_metadata(&candidate).ok()?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return None;
    }
    let canon_root = fs::canonicalize(&artifacts_root).ok()?;
    let canon_candidate = fs::canonicalize(&candidate).ok()?;
    if !canon_candidate.starts_with(&canon_root) || canon_candidate == canon_root {
        return None;
    }
    if !crate::confidential::is_valid_host_data_hex(&igvm_spec.sha256) {
        return None;
    }
    Some(AdmittedIgvmArtifact {
        path: candidate,
        sha256: igvm_spec.sha256.clone(),
    })
}

/// Resolve the node's admitted IGVM firmware path (`stage0.igvm`) from
/// `<runtime_root>/artifacts.lock`.
pub fn resolve_admitted_igvm_path(runtime_root: &Path) -> Option<PathBuf> {
    resolve_admitted_igvm_artifact(runtime_root).map(|art| art.path)
}

/// Validate confidential launch invariants and stage `<engine_root>/init_data.toml`
/// (`0400`, owned by `(uid, gid)`) from the verified `CWINITD1` disk image.
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_confidential_supervisor_spec(
    engine_root: &Path,
    spec: &VmmLaunchSpec,
    conf: &ConfidentialVmmSpec,
    claim_uid: &str,
    daemon_token: &str,
    egress_token: &str,
    uid: u32,
    gid: u32,
) -> Result<MetalHostedConfidentialSpec, WorkerError> {
    if !matches!(spec.launch_mode, LaunchMode::ColdBoot) {
        return Err(WorkerError::InvalidRequest(
            "confidential SEV-SNP hosted-guest launch requires ColdBoot".into(),
        ));
    }
    if spec
        .image_ref
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty())
    {
        return Err(WorkerError::InvalidRequest(
            "host-side OCI pull is forbidden for confidential SEV-SNP hosted-guest launch".into(),
        ));
    }
    if spec.inline_binding.is_some() {
        return Err(WorkerError::InvalidRequest(
            "host-relayed inline workspace binding is forbidden for confidential SEV-SNP hosted-guest launch".into(),
        ));
    }
    if spec.restore_generation.is_some() {
        return Err(WorkerError::InvalidRequest(
            "VM hibernate restore is forbidden for confidential SEV-SNP hosted-guest launch".into(),
        ));
    }
    validate_sev_snp_resources(spec.resources).map_err(WorkerError::InvalidRequest)?;

    let raw_init_data = decode_init_data_disk(&conf.init_data_disk_path, &conf.host_data_hex)?;
    let init_data_path =
        stage_raw_init_data_toml(engine_root, &raw_init_data, &conf.host_data_hex, uid, gid)?;

    Ok(MetalHostedConfidentialSpec {
        engine_root: engine_root.to_path_buf(),
        vm_id: spec.vm_id.clone(),
        claim_uid: claim_uid.to_owned(),
        vcpus: spec.resources.vcpus,
        memory_mib: spec.resources.memory_mib,
        disk_gib: spec.resources.disk_gib,
        daemon_token: daemon_token.to_owned(),
        egress_token: egress_token.to_owned(),
        init_data_path,
        host_data_hex: conf.host_data_hex.clone(),
        workspace_block_device: None,
    })
}

/// Run the unprivileged per-VM confidential SEV-SNP supervisor loop.
///
/// Boots the confidential guest, reports [`HostedSupervisorReply::Ready`], and
/// waits strictly for `SIGTERM`, `SIGINT`, VMM exit, or network-worker exit
/// (no pause, wake, hibernate, or snapshot commands are accepted).
pub(crate) async fn run_confidential_supervisor(
    config: MetalHostedGuestConfig,
    spec: MetalHostedConfidentialSpec,
    mut sigterm: tokio::signal::unix::Signal,
    mut sigint: tokio::signal::unix::Signal,
) -> anyhow::Result<()> {
    let mut vm = match boot_metal_hosted_confidential_vm(&config, &spec).await {
        Ok(vm) => vm,
        Err(err) => {
            let _ = write_supervisor_reply(&HostedSupervisorReply::Error {
                message: err.to_string(),
            });
            return Err(anyhow!(err));
        }
    };

    write_supervisor_reply(&HostedSupervisorReply::Ready {
        pid: vm.pid(),
        api_socket: vm.api_socket().to_path_buf(),
        vsock_socket: vm.vsock_socket().to_path_buf(),
        tokens_ack: codewire_vmm_guest_probe::hosted_control::TokensAck::default(),
    })?;

    let mut tick = tokio::time::interval(Duration::from_millis(250));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = sigterm.recv() => break,
            _ = sigint.recv() => break,
            _ = tick.tick() => {
                if vm.try_wait_vmm().ok().flatten().is_some()
                    || vm.network_worker_exited().unwrap_or(false)
                {
                    break;
                }
            }
        }
    }

    let _ = vm.stop().await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;

    use super::*;
    use crate::confidential::{ConfidentialLaunchSpec, stage_init_data_disk};
    use crate::types::VmResources;
    use crate::uid_pool::UidSlot;

    fn sample_vmm_launch_spec(dir: &Path, conf: ConfidentialVmmSpec) -> VmmLaunchSpec {
        let uid = crate::fs_guard::current_euid();
        VmmLaunchSpec {
            vm_id: "sandbox-conf-1".into(),
            resources: VmResources {
                vcpus: 2,
                memory_mib: 2048,
                disk_gib: 20,
            },
            launch_mode: LaunchMode::ColdBoot,
            uid_slot: UidSlot {
                uid,
                gid: uid,
                slot_index: 0,
            },
            vm_state_dir: dir.to_path_buf(),
            kernel_path: dir.join("vmlinux"),
            disk_path: dir.join("rootfs.raw"),
            snapshot_dir: None,
            netns_path: None,
            cgroup_path: None,
            image_ref: None,
            restore_generation: None,
            inline_binding: None,
            confidential: Some(conf),
            nested_kvm: false,
            extra_volumes: Vec::new(),
        }
    }

    #[test]
    fn build_confidential_supervisor_spec_stages_verified_init_data_and_refuses_violations() {
        let dir = tempfile::tempdir().expect("tempdir");
        let state_dir = dir.path().join("state");
        let engine_root = dir.path().join("engine");
        fs::create_dir_all(&state_dir).expect("state dir");
        fs::create_dir_all(&engine_root).expect("engine root");

        let toml = "version = \"0.1.0\"\nalgorithm = \"sha256\"\n[data]\nk = \"v\"\n";
        let launch = ConfidentialLaunchSpec::from_init_data(toml.into(), None).expect("spec");
        let uid = crate::fs_guard::current_euid();
        let disk_path = stage_init_data_disk(&state_dir, &launch, uid, uid).expect("stage disk");
        let conf = ConfidentialVmmSpec {
            igvm_path: dir.path().join("stage0.igvm"),
            host_data_hex: launch.host_data_hex.clone(),
            init_data_disk_path: disk_path,
        };

        let spec = sample_vmm_launch_spec(&state_dir, conf.clone());
        let built = build_confidential_supervisor_spec(
            &engine_root,
            &spec,
            &conf,
            "claim-uid-1",
            "daemon-tok",
            "egress-tok",
            uid,
            uid,
        )
        .expect("build supervisor spec");
        assert_eq!(built.host_data_hex, launch.host_data_hex);
        assert_eq!(
            fs::read_to_string(&built.init_data_path).expect("read staged toml"),
            toml
        );
        assert_eq!(
            fs::metadata(&built.init_data_path)
                .expect("meta")
                .permissions()
                .mode()
                & 0o777,
            0o400
        );

        // Non-ColdBoot fails closed.
        let mut fork_spec = spec.clone();
        fork_spec.launch_mode = LaunchMode::GoldenSnapshotFork {
            snapshot_id: "snap-1".into(),
        };
        assert!(
            build_confidential_supervisor_spec(
                &engine_root,
                &fork_spec,
                &conf,
                "claim-uid-1",
                "daemon-tok",
                "egress-tok",
                uid,
                uid,
            )
            .is_err()
        );

        // Host-side OCI pull fails closed.
        let mut oci_spec = spec.clone();
        oci_spec.image_ref = Some("docker.io/library/ubuntu:24.04".into());
        assert!(
            build_confidential_supervisor_spec(
                &engine_root,
                &oci_spec,
                &conf,
                "claim-uid-1",
                "daemon-tok",
                "egress-tok",
                uid,
                uid,
            )
            .is_err()
        );

        // Hibernate restore fails closed.
        let mut restore_spec = spec;
        restore_spec.restore_generation = Some(1);
        assert!(
            build_confidential_supervisor_spec(
                &engine_root,
                &restore_spec,
                &conf,
                "claim-uid-1",
                "daemon-tok",
                "egress-tok",
                uid,
                uid,
            )
            .is_err()
        );
    }

    #[test]
    fn resolve_admitted_igvm_path_fails_closed_when_missing() {
        let dir = tempfile::tempdir().expect("tempdir");
        assert!(resolve_admitted_igvm_path(dir.path()).is_none());
    }
}
