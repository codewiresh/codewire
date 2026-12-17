//! The confidential AMD SEV-SNP `pod-runtime` workspace Pod (`For #76`).
//!
//! Renders one unprivileged `pod-runtime` container running Cloud Hypervisor
//! `v55.0` with KVM AMD SEV-SNP + measured IGVM firmware (`stage0.igvm`),
//! holding exactly one `codewire.sh/sev-snp` device, one raw Block
//! `ReadWriteOncePod` workspace claim at `/dev/codewire-workspace`, one
//! read-only published `dm-verity` workspace disk at `/image`, and one
//! read-only `downwardAPI` projection delivering the unmodified `init_data.toml`
//! annotation at `/etc/codewire/init-data/init_data.toml`.

use std::net::{IpAddr, SocketAddrV4};

use serde_json::{Map, Value, json};

use codewire_daemon_proto::{
    POD_RUNTIME_DOCKER_DISK_MIB_ENV, POD_RUNTIME_EGRESS_MODE_BROKER, POD_RUNTIME_EGRESS_MODE_ENV,
    POD_RUNTIME_IMAGE_DIGEST_ENV, POD_RUNTIME_IMAGE_DISK_BUILD_ID_ENV,
    POD_RUNTIME_IMAGE_DISK_ID_ENV, POD_RUNTIME_IMAGE_DISK_MOUNT_PATH, POD_RUNTIME_MEMORY_MIB_ENV,
    POD_RUNTIME_PLATFORM_PEERS_ENV, POD_RUNTIME_ROOT_DISK_MIB_ENV, POD_RUNTIME_STATE_DISK_MIB_ENV,
    POD_RUNTIME_STATE_MOUNT_PATH, POD_RUNTIME_UDP_PEERS_ENV, POD_RUNTIME_VCPUS_ENV,
    POD_RUNTIME_VM_STATE_ENV, POD_RUNTIME_VM_STATE_EXISTING, POD_RUNTIME_VM_STATE_NEW,
    POD_RUNTIME_WORKSPACE_IMAGE_ENV, POD_RUNTIME_WORKSPACE_INIT_ENV,
};

use super::runtime_policy::RUNTIME_CLASS_CONFIDENTIAL;
use super::standard::{
    IMAGE_DISK_VOLUME, StandardRuntime, StandardSizing, StandardWorkspaceDisk, platform_peers,
    validate_sizing,
};
use super::workspace::{
    apply_pod_runtime_ready_probes_with_timeout, build_workspace_env, run_volume, tmp_volume,
};
use super::{
    CONFIDENTIAL_WORKSPACE_READY_TIMEOUT, CpuSharingRatio, HostedEgressTemplate,
    SANDBOX_SERVICE_ACCOUNT, TemplateOpts, WORKSPACE_DAEMON_PORT, WORKSPACE_EPHEMERAL_STORAGE_GI,
    hosted_egress, identity,
};

/// Extended resource advertised by `codewire-sev-snp-device-plugin`
/// (`/dev/kvm` + `/dev/sev`).
pub(crate) const SEV_SNP_DEVICE_RESOURCE: &str = "codewire.sh/sev-snp";

/// Pod annotation carrying the exact unmodified `init_data.toml` bytes whose
/// SHA-256 is bound into AMD SEV-SNP `HOST_DATA` and preauthorized in Trustee.
pub const CONFIDENTIAL_INIT_DATA_ANNOTATION_KEY: &str = "codewire.sh/confidential-init-data";

/// Read-only `downwardAPI` volume projecting
/// [`CONFIDENTIAL_INIT_DATA_ANNOTATION_KEY`] to `init_data.toml`.
pub const CONFIDENTIAL_INIT_DATA_VOLUME: &str = "init-data";
pub const CONFIDENTIAL_INIT_DATA_MOUNT_PATH: &str = "/etc/codewire/init-data";
pub const CONFIDENTIAL_INIT_DATA_FILE_PATH: &str = "/etc/codewire/init-data/init_data.toml";

/// Ephemeral in-memory host directory mounted at `/state` for VMM sockets and
/// staged read-only `CWSEED1` / `CWINITD1` disks. Never holds persistent user
/// state (encrypted user state lives exclusively on the raw Block PVC).
pub const CONFIDENTIAL_RUNTIME_STATE_VOLUME: &str = "runtime-state";

/// Raw Block `ReadWriteOncePod` PVC device path passed into Cloud Hypervisor
/// (`CWCONFWS`).
pub const CONFIDENTIAL_WORKSPACE_BLOCK_DEVICE_PATH: &str = "/dev/codewire-workspace";

/// Environment variables read by `cw __pod-runtime` (`pod_runtime/confidential.rs`).
pub const CODEWIRE_VM_CONFIDENTIAL_ENV: &str = "CODEWIRE_VM_CONFIDENTIAL";
pub const CODEWIRE_VM_CONFIDENTIAL_SEV_SNP: &str = "sev-snp";
pub const CODEWIRE_CONFIDENTIAL_INIT_DATA_PATH_ENV: &str = "CODEWIRE_CONFIDENTIAL_INIT_DATA_PATH";
pub const CODEWIRE_CONFIDENTIAL_WORKSPACE_BLOCK_DEVICE_ENV: &str =
    "CODEWIRE_CONFIDENTIAL_WORKSPACE_BLOCK_DEVICE";

/// Grace period for confidential SEV-SNP VM power-off (no VM hibernate).
pub const TERMINATION_GRACE_SECONDS: i64 = 120;

/// Extracts the literal `IPv4:port` Trustee KBS endpoint from `kbs_url`.
pub(super) fn kbs_peer_socket_addr(kbs_url: &str) -> anyhow::Result<SocketAddrV4> {
    let parsed = url::Url::parse(kbs_url.trim())
        .map_err(|err| anyhow::anyhow!("confidential KBS URL is not a valid URL: {err}"))?;
    anyhow::ensure!(
        parsed.scheme() == "https",
        "confidential KBS URL must use https"
    );
    let host = parsed
        .host_str()
        .ok_or_else(|| anyhow::anyhow!("confidential KBS URL has no host"))?;
    let ip = match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => v4,
        _ => anyhow::bail!(
            "confidential pod-runtime KBS URL must use a literal IPv4 address; got {host:?}"
        ),
    };
    anyhow::ensure!(
        !(ip.is_unspecified() || ip.is_loopback() || ip.is_link_local() || ip.is_broadcast()),
        "confidential pod-runtime KBS IPv4 address {ip} is not routable"
    );
    let port = parsed
        .port_or_known_default()
        .filter(|&port| port != 0)
        .ok_or_else(|| anyhow::anyhow!("confidential KBS URL has no valid port"))?;
    Ok(SocketAddrV4::new(ip, port))
}

/// Validates every invariant required to render a confidential SEV-SNP
/// `pod-runtime` workspace before any Kubernetes or Trustee write happens.
pub(super) fn validate(opts: &TemplateOpts) -> anyhow::Result<()> {
    let Some(egress) = &opts.hosted_egress else {
        anyhow::bail!(
            "confidential pod-runtime requires hosted egress on (broker mode is the VM's only network)"
        );
    };
    let Some(runtime) = &opts.standard_runtime else {
        anyhow::bail!(
            "confidential pod-runtime requires standard runtime configuration (pod-runtime image and workspace disks)"
        );
    };
    let Some(catalog_sha) = opts
        .confidential_cw_runtime_catalog_sha256
        .as_deref()
        .map(str::trim)
        .filter(|sha| !sha.is_empty())
    else {
        anyhow::bail!("confidential pod-runtime requires confidential.cw_runtime_catalog_sha256");
    };
    anyhow::ensure!(
        is_lowercase_hex(catalog_sha, 64),
        "confidential.cw_runtime_catalog_sha256 must be 64 lowercase hex characters"
    );
    anyhow::ensure!(
        !opts
            .name
            .starts_with(crate::sandbox::warm_pool::WARM_POOL_NAME_PREFIX),
        "confidential workspaces are never pooled"
    );
    anyhow::ensure!(
        opts.vm_restore_generation.is_none(),
        "VM checkpoint restore is forbidden in confidential SEV-SNP mode"
    );
    let disk = runtime.disk_for(&opts.image).ok_or_else(|| {
        anyhow::anyhow!(
            "confidential pod-runtime requires a published workspace disk matching {:?}; host-side OCI pull is forbidden",
            opts.image
        )
    })?;
    if disk.dm_verity_root_hash().is_some() != disk.dm_verity_data_blocks().is_some() {
        anyhow::bail!(
            "confidential workspace disk must set dm_verity_root_hash and dm_verity_data_blocks together"
        );
    }
    validate_sizing(opts.cpu_millicores, opts.memory_mib, opts.disk_gib)?;
    for peer in platform_peers(egress) {
        let literal = peer.parse::<SocketAddrV4>().ok().filter(|address| {
            let ip = address.ip();
            address.port() != 0
                && !(ip.is_unspecified()
                    || ip.is_loopback()
                    || ip.is_link_local()
                    || ip.is_broadcast())
        });
        anyhow::ensure!(
            literal.is_some(),
            "confidential pod-runtime reaches its platform peers by literal IPv4 address and port; {peer:?} is not one"
        );
    }
    kbs_peer_socket_addr(&opts.kata_coco_kbs_url)?;
    anyhow::ensure!(
        opts.kata_coco_kbs_peer.is_some(),
        "confidential pod-runtime requires SANDBOX_KATA_COCO_KBS_PEER for the literal IPv4 KBS address"
    );
    anyhow::ensure!(
        opts.kata_coco_kbs_ca_pem.contains("BEGIN CERTIFICATE"),
        "confidential pod-runtime requires the Trustee KBS CA certificate PEM"
    );
    const MAX_UDP_PEERS: usize = 8;
    anyhow::ensure!(
        egress.udp_relay_peers.len() <= MAX_UDP_PEERS,
        "confidential pod-runtime takes at most {MAX_UDP_PEERS} UDP relay peers"
    );
    for peer in &egress.udp_relay_peers {
        anyhow::ensure!(
            codewire_egress_policy::platform_peer(peer).is_ok(),
            "confidential pod-runtime reaches its UDP relay peers by literal IPv4 address and port; {peer:?} is not one"
        );
    }
    Ok(())
}

/// Builds the exact unmodified `init_data.toml` bytes whose SHA-256 is bound
/// into AMD SEV-SNP `HOST_DATA` and preauthorized in Trustee KBS.
pub(super) fn build_init_data_toml(
    opts: &TemplateOpts,
    runtime: &StandardRuntime,
    catalog_sha256: &str,
) -> anyhow::Result<String> {
    let kbs_url = opts.kata_coco_kbs_url.trim();
    anyhow::ensure!(
        kbs_url.starts_with("https://"),
        "confidential init_data requires an https KBS URL"
    );
    let kbs_ca_pem = opts.kata_coco_kbs_ca_pem.trim();
    anyhow::ensure!(
        kbs_ca_pem.contains("BEGIN CERTIFICATE"),
        "confidential init_data requires a PEM-encoded KBS CA certificate"
    );
    crate::confidential_storage::validate_environment_id(&opts.environment_id)?;
    let manifest_tag =
        crate::confidential_storage::manifest_resource_tag(&opts.confidential_storage_manifest_uri)
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "confidential storage manifest URI has no valid sha256 resource tag"
                )
            })?;
    let binding_url = opts.workspace_binding_url.trim();
    anyhow::ensure!(
        binding_url.starts_with("https://"),
        "confidential init_data requires an https workspace binding URL"
    );
    let measured_binding_roots = opts.measured_binding_roots.trim();
    anyhow::ensure!(
        measured_binding_roots.contains("BEGIN CERTIFICATE"),
        "confidential init_data requires PEM-encoded measured binding roots"
    );
    let catalog_sha = catalog_sha256.trim();
    anyhow::ensure!(
        is_lowercase_hex(catalog_sha, 64),
        "confidential init_data requires a 64-hex cw_runtime_catalog_sha256"
    );

    let disk = runtime.disk_for_or_primary(&opts.image);
    let mut payload = String::from("version = \"0.1.0\"\nalgorithm = \"sha256\"\n\n[data]\n");
    push_toml_kv(&mut payload, "codewire_kbs_url", kbs_url);
    push_toml_kv(&mut payload, "codewire_kbs_ca_pem", kbs_ca_pem);
    push_toml_kv(
        &mut payload,
        "codewire_workspace_storage_key_id",
        &opts.environment_id,
    );
    push_toml_kv(
        &mut payload,
        "codewire_workspace_storage_manifest_tag",
        manifest_tag,
    );
    push_toml_kv(&mut payload, "codewire_workspace_binding_url", binding_url);
    push_toml_kv(
        &mut payload,
        "codewire_measured_binding_roots",
        measured_binding_roots,
    );
    push_toml_kv(
        &mut payload,
        "codewire_cw_runtime_catalog_sha256",
        catalog_sha,
    );
    if let (Some(root_hash), Some(data_blocks)) =
        (disk.dm_verity_root_hash(), disk.dm_verity_data_blocks())
    {
        push_toml_kv(
            &mut payload,
            "codewire_workspace_verity_root_hash",
            root_hash,
        );
        push_toml_kv(
            &mut payload,
            "codewire_workspace_verity_salt",
            disk.verity_salt(),
        );
        push_toml_kv(
            &mut payload,
            "codewire_workspace_verity_data_blocks",
            &data_blocks.to_string(),
        );
    }
    Ok(payload)
}

/// Renders the hardened confidential SEV-SNP `pod-runtime` Pod spec.
pub(super) fn pod_spec(
    opts: &TemplateOpts,
    runtime: &StandardRuntime,
    egress: &HostedEgressTemplate,
) -> Value {
    // Confidential workspaces never overcommit CPU.
    let sizing = StandardSizing::compute(
        opts.cpu_millicores,
        opts.memory_mib,
        opts.disk_gib,
        CpuSharingRatio::NONE,
        super::MemorySharingRatio::NONE,
    );
    let disk = runtime.disk_for_or_primary(&opts.image);
    let volume_mounts = vec![
        json!({
            "name": CONFIDENTIAL_RUNTIME_STATE_VOLUME,
            "mountPath": POD_RUNTIME_STATE_MOUNT_PATH,
        }),
        json!({
            "name": IMAGE_DISK_VOLUME,
            "mountPath": POD_RUNTIME_IMAGE_DISK_MOUNT_PATH,
            "readOnly": true,
        }),
        json!({
            "name": CONFIDENTIAL_INIT_DATA_VOLUME,
            "mountPath": CONFIDENTIAL_INIT_DATA_MOUNT_PATH,
            "readOnly": true,
        }),
        json!({ "name": "codewire-run", "mountPath": "/codewire/run" }),
        json!({ "name": "tmp", "mountPath": "/tmp" }),
    ];
    let mut ws = json!({
        "name": "workspace",
        "image": runtime.runtime_image(),
        "env": build_workspace_env(opts),
        "ports": [
            { "name": "daemon", "containerPort": WORKSPACE_DAEMON_PORT, "protocol": "TCP" },
        ],
        "resources": {
            "requests": {
                "cpu": sizing.cpu_request,
                "memory": sizing.memory_request,
                "ephemeral-storage": format!("{WORKSPACE_EPHEMERAL_STORAGE_GI}Gi"),
            },
            "limits": {
                "cpu": sizing.cpu_limit,
                "memory": sizing.memory_limit,
                "ephemeral-storage": format!("{WORKSPACE_EPHEMERAL_STORAGE_GI}Gi"),
                SEV_SNP_DEVICE_RESOURCE: "1",
            },
        },
        "securityContext": {
            "allowPrivilegeEscalation": false,
            "readOnlyRootFilesystem": true,
            "capabilities": { "drop": ["ALL"] },
        },
        "volumeDevices": [
            {
                "name": "workspace",
                "devicePath": CONFIDENTIAL_WORKSPACE_BLOCK_DEVICE_PATH,
            },
        ],
        "volumeMounts": volume_mounts,
    });
    let mut volumes = vec![
        disk.image_disk_volume(),
        json!({
            "name": CONFIDENTIAL_RUNTIME_STATE_VOLUME,
            "emptyDir": { "medium": "Memory", "sizeLimit": "64Mi" },
        }),
        json!({
            "name": CONFIDENTIAL_INIT_DATA_VOLUME,
            "downwardAPI": {
                "items": [
                    {
                        "path": "init_data.toml",
                        "fieldRef": {
                            "fieldPath": format!("metadata.annotations['{CONFIDENTIAL_INIT_DATA_ANNOTATION_KEY}']"),
                        },
                    },
                ],
            },
        }),
        run_volume(),
        tmp_volume(),
    ];
    identity::mount_identity(opts, &mut ws, &mut volumes, hosted_egress::mount_identity);
    ws["env"]
        .as_array_mut()
        .expect("workspace env")
        .extend(settings(opts, &sizing, runtime, disk, egress));
    apply_pod_runtime_ready_probes_with_timeout(&mut ws, CONFIDENTIAL_WORKSPACE_READY_TIMEOUT);

    let mut spec = Map::new();
    spec.insert("restartPolicy".into(), "Never".into());
    spec.insert("serviceAccountName".into(), SANDBOX_SERVICE_ACCOUNT.into());
    spec.insert("automountServiceAccountToken".into(), false.into());
    spec.insert("enableServiceLinks".into(), false.into());
    spec.insert(
        "securityContext".into(),
        json!({
            "runAsUser": 1000,
            "runAsGroup": 1000,
            "runAsNonRoot": true,
            "fsGroup": 1000,
            "fsGroupChangePolicy": "OnRootMismatch",
            "seccompProfile": { "type": "RuntimeDefault" },
        }),
    );
    hosted_egress::resolver(&mut spec);
    spec.insert("runtimeClassName".into(), RUNTIME_CLASS_CONFIDENTIAL.into());
    spec.insert(
        "terminationGracePeriodSeconds".into(),
        TERMINATION_GRACE_SECONDS.into(),
    );
    spec.insert("containers".into(), json!([ws]));
    spec.insert("volumes".into(), Value::Array(volumes));
    Value::Object(spec)
}

fn settings(
    opts: &TemplateOpts,
    sizing: &StandardSizing,
    runtime: &StandardRuntime,
    disk: &StandardWorkspaceDisk,
    egress: &HostedEgressTemplate,
) -> Vec<Value> {
    let mut peers: Vec<String> = platform_peers(egress)
        .into_iter()
        .map(str::to_owned)
        .collect();
    if let Ok(kbs_addr) = kbs_peer_socket_addr(&opts.kata_coco_kbs_url) {
        let kbs_str = kbs_addr.to_string();
        if !peers.contains(&kbs_str) {
            peers.push(kbs_str);
        }
    }
    let mut entries = vec![
        (
            CODEWIRE_VM_CONFIDENTIAL_ENV,
            CODEWIRE_VM_CONFIDENTIAL_SEV_SNP.to_owned(),
        ),
        (
            CODEWIRE_CONFIDENTIAL_INIT_DATA_PATH_ENV,
            CONFIDENTIAL_INIT_DATA_FILE_PATH.to_owned(),
        ),
        (
            CODEWIRE_CONFIDENTIAL_WORKSPACE_BLOCK_DEVICE_ENV,
            CONFIDENTIAL_WORKSPACE_BLOCK_DEVICE_PATH.to_owned(),
        ),
        (POD_RUNTIME_VCPUS_ENV, sizing.vcpus.to_string()),
        (POD_RUNTIME_MEMORY_MIB_ENV, sizing.memory_mib.to_string()),
        (
            POD_RUNTIME_STATE_DISK_MIB_ENV,
            sizing.state_disk_mib.to_string(),
        ),
        (
            POD_RUNTIME_ROOT_DISK_MIB_ENV,
            sizing.root_disk_mib.to_string(),
        ),
        (
            POD_RUNTIME_DOCKER_DISK_MIB_ENV,
            sizing.docker_disk_mib.to_string(),
        ),
        (
            POD_RUNTIME_VM_STATE_ENV,
            if opts.workspace_source_snapshot.is_some() {
                POD_RUNTIME_VM_STATE_EXISTING
            } else {
                POD_RUNTIME_VM_STATE_NEW
            }
            .to_owned(),
        ),
        (
            POD_RUNTIME_EGRESS_MODE_ENV,
            POD_RUNTIME_EGRESS_MODE_BROKER.to_owned(),
        ),
        (
            POD_RUNTIME_WORKSPACE_IMAGE_ENV,
            disk.workspace_image().to_owned(),
        ),
        (
            POD_RUNTIME_WORKSPACE_INIT_ENV,
            disk.workspace_init().to_owned(),
        ),
        (
            POD_RUNTIME_IMAGE_DISK_ID_ENV,
            disk.verity_root_hash().to_owned(),
        ),
        (
            POD_RUNTIME_IMAGE_DISK_BUILD_ID_ENV,
            disk.verity_salt().to_owned(),
        ),
        (POD_RUNTIME_PLATFORM_PEERS_ENV, peers.join(",")),
    ];
    if !egress.udp_relay_peers.is_empty() {
        entries.push((POD_RUNTIME_UDP_PEERS_ENV, egress.udp_relay_peers.join(",")));
    }
    if let Some(digest) = runtime.runtime_image_digest() {
        entries.push((POD_RUNTIME_IMAGE_DIGEST_ENV, digest.to_owned()));
    }
    entries
        .into_iter()
        .map(|(name, value)| json!({ "name": name, "value": value }))
        .collect()
}

fn push_toml_kv(out: &mut String, key: &str, value: &str) {
    out.push('"');
    out.push_str(key);
    out.push_str("\" = \"");
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out.push_str("\"\n");
}

fn is_lowercase_hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}
