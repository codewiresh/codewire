//! Unit tests for Sandbox / SandboxTemplate resize mutation, covering
//! `standard` (warm-claimed and cold-created) as well as `commodity` and
//! `runc` non-regression (#6816).

use std::collections::BTreeMap;

use serde_json::{Value, json};

use super::*;
use crate::sandbox::template::{
    CpuSharingRatio, GatewayPeer, HostedEgressTemplate, RUNTIME_PROFILE_COMMODITY,
    RUNTIME_PROFILE_RUNC, RUNTIME_PROFILE_STANDARD, StandardRuntime, StandardSizing,
    TEST_SUPPORT_IMAGE, TemplateOpts, WORKSPACE_DISK_GIB_ANNOTATION_KEY, render_sandbox_template,
    standard_pvc_gib,
};

const NAMESPACE: &str = "dev-sandboxes";
const RUNTIME_IMAGE: &str = "registry.example.invalid/codewire/pod-runtime@sha256:1111111111111111111111111111111111111111111111111111111111111111";
const IMAGE_DISK: &str = "registry.example.invalid/codewire/workspace-disk@sha256:2222222222222222222222222222222222222222222222222222222222222222";
const IMAGE_DISK_ID: &str = "3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a";
const BUILD_ID: &str = "4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b";
const WORKSPACE_IMAGE: &str = "registry.example.invalid/codewire/workspace@sha256:5555555555555555555555555555555555555555555555555555555555555555";

fn standard_runtime() -> StandardRuntime {
    StandardRuntime::parse(
        RUNTIME_IMAGE,
        &format!("{IMAGE_DISK} {IMAGE_DISK_ID} {BUILD_ID} {WORKSPACE_IMAGE}"),
    )
    .unwrap()
    .unwrap()
}

fn egress() -> HostedEgressTemplate {
    crate::egress::gateway_check::assume_verified();
    HostedEgressTemplate {
        stream_addr: "10.44.0.89:8089".into(),
        binding_addr: "10.44.0.87:8087".into(),
        fence_revision: "2".into(),
        gateway: GatewayPeer {
            namespace: "gateway-proxies".into(),
            gateway_name: "public".into(),
            gateway_namespace: "gateway".into(),
            port: 10443,
        },
        derp_tls_port: 8443,
        gateway_addr: "10.44.0.43:443".into(),
        derp_addr: "derp.codewire-dev.sh=10.44.0.84:8443".into(),
        cluster_dns_ip: "10.44.0.10".into(),
        udp_relay_peers: vec![],
        oci_mirror_addr: None,
    }
}

fn standard_opts(
    cpu_millicores: i64,
    memory_mib: i64,
    disk_gib: i64,
    cpu_sharing: CpuSharingRatio,
    warm_pool: bool,
) -> TemplateOpts {
    TemplateOpts {
        name: if warm_pool {
            "cw-pool-standard".into()
        } else {
            "tmpl-env-1".into()
        },
        environment_id: if warm_pool {
            String::new()
        } else {
            "049b3137-081f-46b3-a624-8b198f3e7fa5".into()
        },
        organization_id: if warm_pool {
            String::new()
        } else {
            "0b6f0c55-3a9e-4f3e-9c55-9f6a3c1d2e7f".into()
        },
        image: WORKSPACE_IMAGE.into(),
        support_image: TEST_SUPPORT_IMAGE.into(),
        runtime_profile: RUNTIME_PROFILE_STANDARD.into(),
        workspace_binding_url:
            "https://codewire-orchestration-workspace-binding.dev.svc.cluster.local:8087".into(),
        server_namespace: "dev".into(),
        cpu_millicores,
        memory_mib,
        disk_gib,
        cpu_sharing,
        workspace_storage_class: "linstor-standard".into(),
        hosted_egress: Some(egress()),
        standard_runtime: Some(standard_runtime()),
        ..Default::default()
    }
}

fn workspace_container(obj: &Value) -> &Value {
    obj.pointer("/spec/podTemplate/spec/containers")
        .and_then(Value::as_array)
        .unwrap()
        .iter()
        .find(|container| container["name"] == "workspace")
        .unwrap()
}

fn workspace_env(obj: &Value) -> BTreeMap<String, String> {
    workspace_container(obj)["env"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|entry| {
            Some((
                entry.get("name")?.as_str()?.to_owned(),
                entry.get("value")?.as_str()?.to_owned(),
            ))
        })
        .collect()
}

#[test]
fn warm_claimed_standard_sandbox_8gib_to_16gib_updates_vm_env_and_preserves_vmm_headroom() {
    // Reproduces #6816: warm-claimed 2 CPU / 8 GiB / 120 GiB standard Sandbox
    // with canonicalized Kubernetes quantities resized to 2 CPU / 16 GiB.
    let mut sandbox = render_sandbox_template(
        NAMESPACE,
        &standard_opts(2_000, 8_192, 120, CpuSharingRatio::NONE, true),
    );
    // Simulate Kubernetes canonicalizing 2000m/3000m/8192Mi/9216Mi on the live CR.
    let ws = sandbox
        .pointer_mut("/spec/podTemplate/spec/containers/0/resources")
        .unwrap();
    ws["requests"]["cpu"] = json!("2");
    ws["requests"]["memory"] = json!("8Gi");
    ws["limits"]["cpu"] = json!("3");
    ws["limits"]["memory"] = json!("9Gi");

    let compute = apply_resize_to_runtime_object(&mut sandbox, 2_000, 16_384, 120, false).unwrap();

    // Exact standard Pod resources: user requests + VMM overhead limits.
    assert_eq!(compute.cpu_request, "2000m");
    assert_eq!(compute.cpu_limit, "3000m");
    assert_eq!(compute.memory_request, "16384Mi");
    assert_eq!(compute.memory_limit, "17408Mi");

    let resources = &workspace_container(&sandbox)["resources"];
    assert_eq!(resources["requests"]["cpu"], "2000m");
    assert_eq!(resources["requests"]["memory"], "16384Mi");
    assert_eq!(resources["limits"]["cpu"], "3000m");
    assert_eq!(resources["limits"]["memory"], "17408Mi");
    assert_eq!(resources["limits"]["codewire.sh/kvm"], "1");
    assert_eq!(resources["requests"]["ephemeral-storage"], "512Mi");
    assert_eq!(resources["limits"]["ephemeral-storage"], "8Gi");

    let expected = StandardSizing::compute(
        2_000,
        16_384,
        120,
        CpuSharingRatio::NONE,
        crate::sandbox::template::MemorySharingRatio::NONE,
    );
    let env = workspace_env(&sandbox);
    assert_eq!(env["CODEWIRE_VM_VCPUS"], "2");
    assert_eq!(env["CODEWIRE_VM_MEMORY_MIB"], "16384");
    assert_eq!(
        env["CODEWIRE_VM_STATE_DISK_MIB"],
        expected.state_disk_mib.to_string()
    );
    assert_eq!(
        env["CODEWIRE_VM_ROOT_DISK_MIB"],
        expected.root_disk_mib.to_string()
    );
    assert_eq!(
        env["CODEWIRE_VM_DOCKER_DISK_MIB"],
        expected.docker_disk_mib.to_string()
    );
}

#[test]
fn cold_created_standard_resize_matches_fresh_template_across_cpu_ram_and_disk() {
    let mut template = render_sandbox_template(
        NAMESPACE,
        &standard_opts(2_000, 8_192, 20, CpuSharingRatio::NONE, false),
    );

    // Grow CPU (2 -> 4), RAM (8 GiB -> 16 GiB), and Disk (20 GiB -> 60 GiB).
    apply_resize_to_runtime_object(&mut template, 4_000, 16_384, 60, true).unwrap();

    let fresh = render_sandbox_template(
        NAMESPACE,
        &standard_opts(4_000, 16_384, 60, CpuSharingRatio::NONE, false),
    );
    assert_eq!(
        workspace_container(&template)["resources"],
        workspace_container(&fresh)["resources"]
    );
    let env = workspace_env(&template);
    let fresh_env = workspace_env(&fresh);
    for key in [
        "CODEWIRE_VM_VCPUS",
        "CODEWIRE_VM_MEMORY_MIB",
        "CODEWIRE_VM_STATE_DISK_MIB",
        "CODEWIRE_VM_ROOT_DISK_MIB",
        "CODEWIRE_VM_DOCKER_DISK_MIB",
    ] {
        assert_eq!(env[key], fresh_env[key], "{key}");
    }
    assert_eq!(
        template.pointer(&format!(
            "/spec/podTemplate/metadata/annotations/{}",
            WORKSPACE_DISK_GIB_ANNOTATION_KEY.replace('/', "~1")
        )),
        Some(&json!("60"))
    );
    let expected_pvc = format!("{}Gi", standard_pvc_gib(60, 16_384));
    assert_eq!(
        template.pointer("/spec/volumeClaimTemplates/0/spec/resources/requests/storage"),
        Some(&json!(expected_pvc))
    );

    // Shrink RAM (16 GiB -> 4 GiB) and CPU (4 -> 1.5 vCPU -> 2 vCPUs): compute
    // shrinks, VMM headroom stays exact, and neither disk env nor PVC shrinks.
    apply_resize_to_runtime_object(&mut template, 1_500, 4_096, 60, true).unwrap();
    let resources = &workspace_container(&template)["resources"];
    assert_eq!(resources["requests"]["cpu"], "1500m");
    assert_eq!(resources["limits"]["cpu"], "2500m");
    assert_eq!(resources["requests"]["memory"], "4096Mi");
    assert_eq!(resources["limits"]["memory"], "5120Mi");

    let env_after_shrink = workspace_env(&template);
    assert_eq!(env_after_shrink["CODEWIRE_VM_VCPUS"], "2");
    assert_eq!(env_after_shrink["CODEWIRE_VM_MEMORY_MIB"], "4096");
    assert_eq!(
        env_after_shrink["CODEWIRE_VM_STATE_DISK_MIB"],
        fresh_env["CODEWIRE_VM_STATE_DISK_MIB"]
    );
    assert_eq!(
        env_after_shrink["CODEWIRE_VM_ROOT_DISK_MIB"],
        fresh_env["CODEWIRE_VM_ROOT_DISK_MIB"]
    );
    assert_eq!(
        env_after_shrink["CODEWIRE_VM_DOCKER_DISK_MIB"],
        fresh_env["CODEWIRE_VM_DOCKER_DISK_MIB"]
    );
    assert_eq!(
        template.pointer("/spec/volumeClaimTemplates/0/spec/resources/requests/storage"),
        Some(&json!(expected_pvc)),
        "RAM shrink must not shrink the workspace PVC request"
    );
}

#[test]
fn standard_resize_preserves_cpu_sharing_and_heals_corrupted_pre_fix_sandbox() {
    let shared = CpuSharingRatio::parse(Some("2")).unwrap();
    let mut sandbox =
        render_sandbox_template(NAMESPACE, &standard_opts(2_000, 8_192, 40, shared, false));
    assert_eq!(runtime_object_cpu_sharing(&sandbox), shared);

    apply_resize_to_runtime_object(&mut sandbox, 4_000, 16_384, 40, false).unwrap();
    let resources = &workspace_container(&sandbox)["resources"];
    assert_eq!(resources["requests"]["cpu"], "2000m");
    assert_eq!(resources["limits"]["cpu"], "5000m");
    assert_eq!(resources["requests"]["memory"], "16384Mi");
    assert_eq!(resources["limits"]["memory"], "17408Mi");
    assert_eq!(workspace_env(&sandbox)["CODEWIRE_VM_VCPUS"], "4");

    // Simulate a live Dev Sandbox already corrupted by the pre-fix resize bug
    // (requests.cpu=1, limits.cpu=2, limits.memory=16Gi, stale VM memory 8192).
    let mut corrupted = render_sandbox_template(
        NAMESPACE,
        &standard_opts(2_000, 8_192, 120, CpuSharingRatio::NONE, true),
    );
    let res = corrupted
        .pointer_mut("/spec/podTemplate/spec/containers/0/resources")
        .unwrap();
    res["requests"]["cpu"] = json!("1");
    res["requests"]["memory"] = json!("16Gi");
    res["limits"]["cpu"] = json!("2");
    res["limits"]["memory"] = json!("16Gi");

    apply_resize_to_runtime_object(&mut corrupted, 2_000, 16_384, 120, false).unwrap();
    let healed = &workspace_container(&corrupted)["resources"];
    assert_eq!(healed["requests"]["cpu"], "2000m");
    assert_eq!(healed["limits"]["cpu"], "3000m");
    assert_eq!(healed["requests"]["memory"], "16384Mi");
    assert_eq!(healed["limits"]["memory"], "17408Mi");
    assert_eq!(workspace_env(&corrupted)["CODEWIRE_VM_MEMORY_MIB"], "16384");
}

#[test]
fn standard_resize_never_shrinks_disk_env_and_rejects_invalid_sizing() {
    let mut sandbox = render_sandbox_template(
        NAMESPACE,
        &standard_opts(2_000, 8_192, 60, CpuSharingRatio::NONE, false),
    );
    let before_state = workspace_env(&sandbox)["CODEWIRE_VM_STATE_DISK_MIB"].clone();
    let before_root = workspace_env(&sandbox)["CODEWIRE_VM_ROOT_DISK_MIB"].clone();
    let before_docker = workspace_env(&sandbox)["CODEWIRE_VM_DOCKER_DISK_MIB"].clone();

    // Passing a smaller disk_gb never shrinks VM disk env vars or disk annotation.
    apply_resize_to_runtime_object(&mut sandbox, 2_000, 8_192, 20, false).unwrap();
    let after = workspace_env(&sandbox);
    assert_eq!(after["CODEWIRE_VM_STATE_DISK_MIB"], before_state);
    assert_eq!(after["CODEWIRE_VM_ROOT_DISK_MIB"], before_root);
    assert_eq!(after["CODEWIRE_VM_DOCKER_DISK_MIB"], before_docker);
    assert_eq!(
        sandbox.pointer(&format!(
            "/spec/podTemplate/metadata/annotations/{}",
            WORKSPACE_DISK_GIB_ANNOTATION_KEY.replace('/', "~1")
        )),
        Some(&json!("60"))
    );

    // Out-of-range standard VM sizes fail closed.
    assert!(apply_resize_to_runtime_object(&mut sandbox, 33_000, 8_192, 60, false).is_err());
    assert!(apply_resize_to_runtime_object(&mut sandbox, 2_000, 65_537, 60, false).is_err());
    assert!(apply_resize_to_runtime_object(&mut sandbox, 2_000, 8_192, 7, false).is_err());
}

#[test]
fn commodity_and_runc_resize_do_not_add_standard_vmm_overhead_or_vm_env() {
    for profile in [RUNTIME_PROFILE_COMMODITY, RUNTIME_PROFILE_RUNC] {
        let mut opts = TemplateOpts {
            name: format!("tmpl-{profile}"),
            environment_id: "env-non-std".into(),
            organization_id: "org-non-std".into(),
            image: WORKSPACE_IMAGE.into(),
            support_image: TEST_SUPPORT_IMAGE.into(),
            runtime_profile: profile.into(),
            workspace_binding_url:
                "https://codewire-orchestration-workspace-binding.dev.svc.cluster.local:8087".into(),
            server_namespace: "dev".into(),
            cpu_millicores: 2_000,
            memory_mib: 8_192,
            disk_gib: 40,
            cpu_sharing: CpuSharingRatio::parse(Some("2")).unwrap(),
            workspace_storage_class: "linstor-local".into(),
            ..Default::default()
        };
        if profile == RUNTIME_PROFILE_COMMODITY {
            opts.hosted_egress = Some(egress());
        }
        let mut template = render_sandbox_template(NAMESPACE, &opts);

        let compute =
            apply_resize_to_runtime_object(&mut template, 4_000, 16_384, 80, true).unwrap();
        assert_eq!(compute.cpu_request, "2000m", "{profile}");
        assert_eq!(compute.cpu_limit, "4000m", "{profile}");
        assert_eq!(compute.memory_request, "16384Mi", "{profile}");
        assert_eq!(compute.memory_limit, "16384Mi", "{profile}");

        let resources = &workspace_container(&template)["resources"];
        assert_eq!(resources["requests"]["cpu"], "2000m", "{profile}");
        assert_eq!(resources["limits"]["cpu"], "4000m", "{profile}");
        assert_eq!(resources["requests"]["memory"], "16384Mi", "{profile}");
        assert_eq!(resources["limits"]["memory"], "16384Mi", "{profile}");

        let env = workspace_env(&template);
        assert!(!env.contains_key("CODEWIRE_VM_VCPUS"), "{profile}");
        assert!(!env.contains_key("CODEWIRE_VM_MEMORY_MIB"), "{profile}");
        assert_eq!(
            template.pointer("/spec/volumeClaimTemplates/0/spec/resources/requests/storage"),
            Some(&json!("80Gi")),
            "{profile}"
        );
    }
}

#[test]
fn standard_oci_pull_resize_preserves_unbilled_image_headroom() {
    use crate::sandbox::template::standard_pvc_gib_for_image_source;

    let mut opts = standard_opts(2_000, 8_192, 20, CpuSharingRatio::NONE, false);
    opts.image = "ubuntu:24.04".into();
    opts.standard_runtime = Some(standard_runtime().with_arbitrary_images(true));
    let mut template = render_sandbox_template(NAMESPACE, &opts);

    let initial_pvc = format!("{}Gi", standard_pvc_gib_for_image_source(20, 8_192, true));
    assert_eq!(
        template.pointer("/spec/volumeClaimTemplates/0/spec/resources/requests/storage"),
        Some(&json!(initial_pvc))
    );

    apply_resize_to_runtime_object(&mut template, 4_000, 16_384, 60, true).unwrap();
    let grown_pvc = format!("{}Gi", standard_pvc_gib_for_image_source(60, 16_384, true));
    assert_eq!(
        template.pointer("/spec/volumeClaimTemplates/0/spec/resources/requests/storage"),
        Some(&json!(grown_pvc))
    );
}

#[test]
fn standard_resize_leaves_legacy_sandbox_without_root_disk_env_unovercommitted() {
    // A Sandbox rendered before #7118 had no CODEWIRE_VM_ROOT_DISK_MIB and
    // split 120 GiB after a fixed 4 GiB root into 54,963 MiB each for state
    // and Docker. Resizing RAM must not inject a larger root disk budget on
    // top of those existing disks.
    let mut legacy = render_sandbox_template(
        NAMESPACE,
        &standard_opts(2_000, 8_192, 120, CpuSharingRatio::NONE, false),
    );
    let env_list = legacy
        .pointer_mut("/spec/podTemplate/spec/containers/0/env")
        .and_then(Value::as_array_mut)
        .unwrap();
    env_list.retain(|entry| entry["name"] != "CODEWIRE_VM_ROOT_DISK_MIB");
    for entry in env_list.iter_mut() {
        if matches!(
            entry["name"].as_str(),
            Some("CODEWIRE_VM_STATE_DISK_MIB" | "CODEWIRE_VM_DOCKER_DISK_MIB")
        ) {
            entry["value"] = json!("54963");
        }
    }

    apply_resize_to_runtime_object(&mut legacy, 4_000, 16_384, 120, false).unwrap();
    let env = workspace_env(&legacy);
    assert!(!env.contains_key("CODEWIRE_VM_ROOT_DISK_MIB"));
    assert_eq!(env["CODEWIRE_VM_STATE_DISK_MIB"], "54963");
    assert_eq!(env["CODEWIRE_VM_DOCKER_DISK_MIB"], "54963");
    assert_eq!(env["CODEWIRE_VM_VCPUS"], "4");
    assert_eq!(env["CODEWIRE_VM_MEMORY_MIB"], "16384");
}
