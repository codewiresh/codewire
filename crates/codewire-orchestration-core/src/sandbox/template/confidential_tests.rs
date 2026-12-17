use super::*;
use crate::sandbox::runtime_config::WorkspaceDiskConfig;

const TEST_RUNTIME_IMAGE: &str = "registry.example.invalid/codewire/pod-runtime@sha256:1111111111111111111111111111111111111111111111111111111111111111";
const TEST_WORKSPACE_IMAGE: &str = "registry.example.invalid/codewire/workspace@sha256:2222222222222222222222222222222222222222222222222222222222222222";
const TEST_DISK_IMAGE: &str = "registry.example.invalid/codewire/workspace-disk@sha256:3333333333333333333333333333333333333333333333333333333333333333";
const TEST_IMAGE_DISK_ID: &str = "4444444444444444444444444444444444444444444444444444444444444444";
const TEST_BUILD_ID: &str = "55555555555555555555555555555555";
const TEST_DM_VERITY_ROOT: &str =
    "6666666666666666666666666666666666666666666666666666666666666666";
const TEST_CATALOG_SHA: &str = "7777777777777777777777777777777777777777777777777777777777777777";
const TEST_ENV_ID: &str = "be31063a-8ec8-46d5-aa17-75cda1729370";
const TEST_MANIFEST_URI: &str = "kbs:///default/codewire-storage-manifests/sha256-8888888888888888888888888888888888888888888888888888888888888888";
const TEST_PEM: &str = "-----BEGIN CERTIFICATE-----\nMIIBTEST\n-----END CERTIFICATE-----\n";

fn test_runtime(with_dm_verity: bool) -> StandardRuntime {
    StandardRuntime::from_config(
        TEST_RUNTIME_IMAGE,
        &[WorkspaceDiskConfig {
            workspace_image: TEST_WORKSPACE_IMAGE.to_owned(),
            disk_image: TEST_DISK_IMAGE.to_owned(),
            verity_root_hash: TEST_IMAGE_DISK_ID.to_owned(),
            verity_salt: TEST_BUILD_ID.to_owned(),
            dm_verity_root_hash: with_dm_verity.then(|| TEST_DM_VERITY_ROOT.to_owned()),
            dm_verity_data_blocks: with_dm_verity.then_some(4096),
        }],
    )
    .expect("valid standard runtime")
}

fn test_hosted_egress() -> HostedEgressTemplate {
    crate::egress::gateway_check::assume_verified();
    HostedEgressTemplate {
        stream_addr: "10.44.0.10:9443".into(),
        binding_addr: "10.44.0.87:8087".into(),
        fence_revision: "rev-test-1".into(),
        gateway: GatewayPeer {
            namespace: "envoy-gateway-system".into(),
            gateway_name: "codewire".into(),
            gateway_namespace: "dev".into(),
            port: 10443,
        },
        derp_tls_port: 8443,
        gateway_addr: "10.44.0.20:443".into(),
        derp_addr: "derp.example.invalid=10.44.0.30:8443".into(),
        cluster_dns_ip: "10.44.0.10".into(),
        udp_relay_peers: vec!["10.44.0.40:41641".into()],
        oci_mirror_addr: None,
    }
}

fn confidential_pod_opts() -> TemplateOpts {
    TemplateOpts {
        name: "cw-env-conf".into(),
        image: TEST_WORKSPACE_IMAGE.into(),
        support_image: TEST_SUPPORT_IMAGE.into(),
        runtime_profile: RUNTIME_PROFILE_CONFIDENTIAL.into(),
        docker_mode: DOCKER_MODE_PROFILE_DEFAULT.into(),
        environment_id: TEST_ENV_ID.into(),
        confidential_storage_manifest_uri: TEST_MANIFEST_URI.into(),
        measured_binding_roots: TEST_PEM.into(),
        workspace_binding_url: "https://codewire-orchestration.dev.svc.cluster.local:8087".into(),
        server_namespace: "dev".into(),
        cpu_millicores: 2_000,
        memory_mib: 4_096,
        disk_gib: 20,
        workspace_storage_class: "linstor-confidential".into(),
        kata_coco_kbs_url: "https://10.44.0.45:8080".into(),
        kata_coco_kbs_ca_pem: TEST_PEM.into(),
        kata_coco_kbs_peer: Some(
            KbsPeer::parse("codewire-trustee:app.kubernetes.io/name=codewire-trustee-kbs")
                .expect("valid kbs peer"),
        ),
        hosted_egress: Some(test_hosted_egress()),
        standard_runtime: Some(test_runtime(true)),
        confidential_cw_runtime_catalog_sha256: Some(TEST_CATALOG_SHA.into()),
        ..TemplateOpts::default()
    }
}

#[test]
fn confidential_pod_runtime_renders_hardened_sev_snp_shape_and_measured_init_data() {
    let opts = confidential_pod_opts();
    opts.validate_confidential_pod_runtime().unwrap();

    let template = render_sandbox_template("dev-sandboxes", &opts);
    let pod_meta = &template["spec"]["podTemplate"]["metadata"];
    let pod_spec = &template["spec"]["podTemplate"]["spec"];

    assert_eq!(pod_spec["runtimeClassName"], "confidential");
    assert_eq!(
        pod_meta["labels"]["codewire.sh/isolation-tier"],
        "confidential"
    );
    assert_eq!(pod_meta["labels"]["codewire.sh/egress"], "broker");
    assert_eq!(
        pod_meta["annotations"]["codewire.sh/egress-fence-revision"],
        "rev-test-1"
    );
    assert!(
        pod_meta["annotations"]
            .get(KATA_COCO_INIT_DATA_ANNOTATION_KEY)
            .is_none()
    );
    assert!(
        pod_meta["annotations"]
            .get("io.katacontainers.config.hypervisor.kernel_params")
            .is_none()
    );
    assert!(
        pod_meta["annotations"]
            .get("io.katacontainers.volume.confidential")
            .is_none()
    );

    // Exact byte equality between Pod annotation and Trustee preauthorization init_data.
    let expected_init_data = confidential_init_data(&opts).unwrap();
    let rendered_init_data = pod_meta["annotations"][CONFIDENTIAL_INIT_DATA_ANNOTATION_KEY]
        .as_str()
        .expect("confidential init-data annotation");
    assert_eq!(rendered_init_data, expected_init_data);
    let measured =
        crate::sandbox::client::MeasuredPodTemplate::render("dev-sandboxes", &opts).unwrap();
    assert_eq!(measured.init_data(), expected_init_data);
    assert!(rendered_init_data.contains("version = \"0.1.0\""));
    assert!(rendered_init_data.contains("algorithm = \"sha256\""));
    assert!(rendered_init_data.contains("\"codewire_kbs_url\" = \"https://10.44.0.45:8080\""));
    assert!(rendered_init_data.contains(&format!(
        "\"codewire_cw_runtime_catalog_sha256\" = \"{TEST_CATALOG_SHA}\""
    )));
    assert!(rendered_init_data.contains(&format!(
        "\"codewire_workspace_verity_root_hash\" = \"{TEST_DM_VERITY_ROOT}\""
    )));
    assert!(rendered_init_data.contains(&format!(
        "\"codewire_workspace_verity_salt\" = \"{TEST_BUILD_ID}\""
    )));
    assert!(rendered_init_data.contains("\"codewire_workspace_verity_data_blocks\" = \"4096\""));

    // Single unprivileged workspace container, zero initContainers, no command/args.
    assert!(pod_spec.get("initContainers").is_none());
    let containers = pod_spec["containers"].as_array().unwrap();
    assert_eq!(containers.len(), 1);
    let ws = &containers[0];
    assert_eq!(ws["name"], "workspace");
    assert_eq!(ws["image"], TEST_RUNTIME_IMAGE);
    assert!(ws.get("command").is_none());
    assert!(ws.get("args").is_none());
    assert_eq!(ws["resources"]["limits"][SEV_SNP_DEVICE_RESOURCE], "1");
    assert!(ws["resources"]["limits"].get(KVM_DEVICE_RESOURCE).is_none());
    assert!(pod_spec.get("hostUsers").is_none());
    assert_eq!(ws["securityContext"]["allowPrivilegeEscalation"], false);
    assert_eq!(ws["securityContext"]["readOnlyRootFilesystem"], true);
    assert_eq!(
        ws["securityContext"]["capabilities"]["drop"],
        json!(["ALL"])
    );
    assert_eq!(
        ws["startupProbe"]["exec"]["command"],
        json!(["/usr/local/bin/cw", "__pod-runtime-ready"])
    );
    assert_eq!(
        ws["readinessProbe"]["exec"]["command"],
        json!(["/usr/local/bin/cw", "__pod-runtime-ready"])
    );

    // Raw block PVC at /dev/codewire-workspace, never filesystem-mounted.
    assert_eq!(
        ws["volumeDevices"],
        json!([{ "name": "workspace", "devicePath": "/dev/codewire-workspace" }])
    );
    let mounts = ws["volumeMounts"].as_array().unwrap();
    assert!(!mounts.iter().any(|m| m["name"] == "workspace"));
    assert!(mounts.iter().any(|m| {
        m["name"] == "image-disk" && m["mountPath"] == "/image" && m["readOnly"] == true
    }));
    assert!(mounts.iter().any(|m| {
        m["name"] == "init-data"
            && m["mountPath"] == "/etc/codewire/init-data"
            && m["readOnly"] == true
    }));
    assert!(
        mounts
            .iter()
            .any(|m| m["name"] == "runtime-state" && m["mountPath"] == "/state")
    );
    assert!(
        mounts
            .iter()
            .any(|m| m["name"] == "codewire-run" && m["mountPath"] == "/codewire/run")
    );
    assert!(
        mounts
            .iter()
            .any(|m| m["name"] == "tmp" && m["mountPath"] == "/tmp")
    );

    // Volumes include pinned downwardAPI init-data projection, tmp, and image-disk.
    let volumes = pod_spec["volumes"].as_array().unwrap();
    let tmp_vol = volumes
        .iter()
        .find(|v| v["name"] == "tmp")
        .expect("tmp volume");
    assert_eq!(
        tmp_vol["emptyDir"],
        json!({ "medium": "Memory", "sizeLimit": "16Mi" })
    );
    let init_data_vol = volumes
        .iter()
        .find(|v| v["name"] == "init-data")
        .expect("init-data volume");
    assert_eq!(
        init_data_vol["downwardAPI"]["items"][0]["path"],
        "init_data.toml"
    );
    assert_eq!(
        init_data_vol["downwardAPI"]["items"][0]["fieldRef"]["fieldPath"],
        "metadata.annotations['codewire.sh/confidential-init-data']"
    );

    // Env contract: SEV-SNP flags set, KBS peer appended, untrusted-host flags absent.
    let env = ws["env"].as_array().unwrap();
    let env_val = |key: &str| {
        env.iter()
            .find(|e| e["name"] == key)
            .and_then(|e| e["value"].as_str())
    };
    assert_eq!(env_val("CODEWIRE_VM_CONFIDENTIAL"), Some("sev-snp"));
    assert_eq!(
        env_val("CODEWIRE_CONFIDENTIAL_INIT_DATA_PATH"),
        Some("/etc/codewire/init-data/init_data.toml")
    );
    assert_eq!(
        env_val("CODEWIRE_CONFIDENTIAL_WORKSPACE_BLOCK_DEVICE"),
        Some("/dev/codewire-workspace")
    );
    assert_eq!(env_val("CODEWIRE_VM_EGRESS_MODE"), Some("broker"));
    assert_eq!(env_val("CODEWIRE_WORKSPACE_INIT"), Some("image"));
    assert!(
        env_val("CODEWIRE_POD_PLATFORM_PEERS")
            .unwrap()
            .contains("10.44.0.45:8080")
    );
    for forbidden in [
        "CODEWIRE_IMAGE_SOURCE",
        "CODEWIRE_TAILNET_HOST_TERMINATED",
        "CODEWIRE_SANDBOX_API_PROXY",
    ] {
        assert!(env_val(forbidden).is_none(), "unexpected {forbidden}");
    }

    // PVC template remains Block + ReadWriteOncePod + linstor-confidential.
    let pvc = &template["spec"]["volumeClaimTemplates"][0];
    assert_eq!(pvc["spec"]["volumeMode"], "Block");
    assert_eq!(pvc["spec"]["accessModes"], json!(["ReadWriteOncePod"]));
    assert_eq!(pvc["spec"]["storageClassName"], "linstor-confidential");
}

#[test]
fn confidential_pod_runtime_validation_refuses_unsafe_or_incomplete_inputs() {
    let base = confidential_pod_opts();

    // Missing hosted egress.
    let mut no_egress = base.clone();
    no_egress.hosted_egress = None;
    assert!(no_egress.validate_confidential_pod_runtime().is_err());

    // Non-IPv4 KBS URL.
    let mut dns_kbs = base.clone();
    dns_kbs.kata_coco_kbs_url =
        "https://codewire-trustee-kbs.codewire-trustee.svc.cluster.local:8080".into();
    assert!(dns_kbs.validate_confidential_pod_runtime().is_err());

    // Missing KBS peer.
    let mut no_kbs_peer = base.clone();
    no_kbs_peer.kata_coco_kbs_peer = None;
    assert!(no_kbs_peer.validate_confidential_pod_runtime().is_err());

    // Unmatched arbitrary image (host-side OCI pull forbidden).
    let mut arbitrary_image = base.clone();
    arbitrary_image.image = "ubuntu:24.04".into();
    assert!(arbitrary_image.validate_confidential_pod_runtime().is_err());

    // Checkpoint restore forbidden.
    let mut restore = base.clone();
    restore.vm_restore_generation = Some(2);
    assert!(restore.validate_confidential_pod_runtime().is_err());

    // Warm pool forbidden.
    let mut pooled = base.clone();
    pooled.name = "cw-pool-2000m-4096mi-20gi-deadbeef".into();
    assert!(pooled.validate_confidential_pod_runtime().is_err());

    // Missing catalog SHA must fail closed (no legacy Kata fallback).
    let mut missing_sha = base.clone();
    missing_sha.confidential_cw_runtime_catalog_sha256 = None;
    missing_sha.kata_agent_policy_enabled = true;
    missing_sha.kata_coco_init_data_enabled = true;
    assert!(missing_sha.validate_confidential_pod_runtime().is_err());
    assert!(confidential_init_data(&missing_sha).is_err());

    // Malformed catalog SHA.
    let mut bad_sha = base.clone();
    bad_sha.confidential_cw_runtime_catalog_sha256 = Some("not-hex".into());
    assert!(bad_sha.validate_confidential_pod_runtime().is_err());

    // Even with legacy Kata flags set, confidential rendering never emits Kata
    // init-data, kernel_params, or confidential-volume annotations.
    let mut with_legacy_flags = base;
    with_legacy_flags.kata_agent_policy_enabled = true;
    with_legacy_flags.kata_coco_init_data_enabled = true;
    with_legacy_flags.kata_coco_image_registry_auth_uri = "kbs:///default/containers/auth".into();
    let rendered = render_sandbox_template("dev-sandboxes", &with_legacy_flags);
    let annotations = &rendered["spec"]["podTemplate"]["metadata"]["annotations"];
    assert!(
        annotations
            .get(KATA_COCO_INIT_DATA_ANNOTATION_KEY)
            .is_none()
    );
    assert!(
        annotations
            .get("io.katacontainers.config.hypervisor.kernel_params")
            .is_none()
    );
    assert!(
        annotations
            .get("io.katacontainers.volume.confidential")
            .is_none()
    );
    assert!(
        annotations
            .get(CONFIDENTIAL_INIT_DATA_ANNOTATION_KEY)
            .is_some()
    );
}

#[test]
fn confidential_daemon_network_policy_omits_ssh_and_preview_port_range() {
    let mut conf = confidential_pod_opts();
    conf.server_namespace = "dev".into();
    let conf_policy = render_workspace_daemon_network_policy("dev-sandboxes", &conf);
    let conf_ports = conf_policy["spec"]["ingress"][0]["ports"]
        .as_array()
        .expect("confidential ingress ports");
    assert_eq!(
        conf_ports,
        &vec![json!({ "protocol": "TCP", "port": WORKSPACE_DAEMON_PORT })]
    );

    // Standard environments remain unchanged (7777, 2222, and 1-65535).
    let mut std_opts = confidential_pod_opts();
    std_opts.runtime_profile = RUNTIME_PROFILE_STANDARD.into();
    std_opts.server_namespace = "dev".into();
    let std_policy = render_workspace_daemon_network_policy("dev-sandboxes", &std_opts);
    let std_ports = std_policy["spec"]["ingress"][0]["ports"]
        .as_array()
        .expect("standard ingress ports");
    assert_eq!(std_ports.len(), 3);
    assert!(
        std_ports
            .iter()
            .any(|p| p["port"] == i64::from(codewire_daemon_proto::WORKSPACE_SSH_PORT))
    );
    assert!(
        std_ports
            .iter()
            .any(|p| p["port"] == 1 && p["endPort"] == 65535)
    );
}
