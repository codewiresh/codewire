//! The `standard` workspace Pod against its contract: `SPEC.md` section 4,
//! "The `standard` profile" in `docs/dev/CODEWIRE-GUARD-RUNTIME-PROFILES.md`,
//! and the settings `cw __pod-runtime` reads.

use std::collections::BTreeMap;

use serde_json::{Value, json};

use super::*;

const NAMESPACE: &str = "dev-sandboxes";
const RUNTIME_IMAGE: &str = "registry.example.invalid/codewire/pod-runtime@sha256:1111111111111111111111111111111111111111111111111111111111111111";
const IMAGE_DISK: &str = "registry.example.invalid/codewire/workspace-disk@sha256:2222222222222222222222222222222222222222222222222222222222222222";
const IMAGE_DISK_ID: &str = "3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a";
const BUILD_ID: &str = "4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b";
const WORKSPACE_IMAGE: &str = "registry.example.invalid/codewire/workspace@sha256:5555555555555555555555555555555555555555555555555555555555555555";
const ENVIRONMENT_ID: &str = "be31063a-8ec8-46d5-aa17-75cda1729370";
const ORGANIZATION_ID: &str = "0b6f0c55-3a9e-4f3e-9c55-9f6a3c1d2e7f";

fn runtime() -> StandardRuntime {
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
        udp_relay_peers: vec!["198.51.100.35:41641".into()],
        oci_mirror_addr: None,
    }
}

fn opts() -> TemplateOpts {
    TemplateOpts {
        name: "tmpl-standard".into(),
        environment_id: ENVIRONMENT_ID.into(),
        organization_id: ORGANIZATION_ID.into(),
        image: "registry.example.invalid/codewire/workspace@sha256:6666666666666666666666666666666666666666666666666666666666666666".into(),
        support_image: TEST_SUPPORT_IMAGE.into(),
        runtime_profile: RUNTIME_PROFILE_STANDARD.into(),
        workspace_binding_url: "https://codewire-orchestration-workspace-binding.dev.svc.cluster.local:8087".into(),
        server_namespace: "dev".into(),
        cpu_millicores: 1500,
        memory_mib: 4096,
        disk_gib: 20,
        workspace_storage_class: "example-workspace-class".into(),
        hosted_egress: Some(egress()),
        standard_runtime: Some(runtime()),
        ..Default::default()
    }
}

fn pod(template: &Value) -> &Value {
    &template["spec"]["podTemplate"]["spec"]
}

fn workspace(template: &Value) -> &Value {
    &pod(template)["containers"][0]
}

fn env(template: &Value) -> BTreeMap<String, Value> {
    workspace(template)["env"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| {
            let value = entry
                .get("value")
                .cloned()
                .unwrap_or_else(|| entry["valueFrom"].clone());
            (entry["name"].as_str().unwrap().to_owned(), value)
        })
        .collect()
}

#[test]
fn a_standard_workspace_is_one_unprivileged_container_of_the_runtime_image() {
    let template = render_sandbox_template(NAMESPACE, &opts());
    let pod = pod(&template);
    let containers = pod["containers"].as_array().unwrap();
    assert_eq!(containers.len(), 1, "one container, and no dind");
    let workspace = &containers[0];
    assert_eq!(workspace["name"], "workspace");
    assert_eq!(workspace["image"], RUNTIME_IMAGE);
    // The image's own entrypoint, which admission pins.
    assert!(workspace.get("command").is_none() && workspace.get("args").is_none());
    assert!(pod.get("initContainers").is_none());
    assert_eq!(pod["runtimeClassName"], "standard");
    assert_eq!(
        pod["securityContext"],
        json!({
            "runAsUser": 1000,
            "runAsGroup": 1000,
            "runAsNonRoot": true,
            "fsGroup": 1000,
            "fsGroupChangePolicy": "OnRootMismatch",
            "seccompProfile": { "type": "RuntimeDefault" },
        })
    );
    assert_eq!(
        workspace["securityContext"],
        json!({
            "allowPrivilegeEscalation": false,
            "readOnlyRootFilesystem": true,
            "capabilities": { "drop": ["ALL"] },
        })
    );
    assert_eq!(pod["hostUsers"], false);
    assert_eq!(pod["automountServiceAccountToken"], false);
    assert_eq!(pod["terminationGracePeriodSeconds"], 360);
    // The Pod resolves nothing.
    assert_eq!(pod["dnsPolicy"], "None");
    assert_eq!(
        workspace["startupProbe"]["exec"]["command"],
        json!(["/usr/local/bin/cw", "__pod-runtime-ready"])
    );
    assert_eq!(
        workspace["readinessProbe"]["exec"]["command"],
        json!(["/usr/local/bin/cw", "__pod-runtime-ready"])
    );
}

#[test]
fn a_standard_workspace_mounts_only_its_claim_its_image_disk_its_tokens_and_roots() {
    let template = render_sandbox_template(NAMESPACE, &opts());
    let pod = pod(&template);
    let volumes: BTreeMap<&str, &Value> = pod["volumes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|volume| (volume["name"].as_str().unwrap(), volume))
        .collect();
    assert_eq!(
        volumes.keys().copied().collect::<Vec<_>>(),
        [
            "codewire-run",
            "image-disk",
            "orchestration-internal-roots",
            "sandbox-api-proxy-identity",
            "tmp",
            "workspace-binding-identity",
            "workspace-egress-identity",
        ]
    );
    assert_eq!(
        volumes["image-disk"]["image"],
        json!({ "reference": IMAGE_DISK, "pullPolicy": "IfNotPresent" })
    );
    assert_eq!(
        volumes["codewire-run"]["emptyDir"],
        json!({ "medium": "Memory", "sizeLimit": "16Mi" })
    );
    assert_eq!(
        volumes["tmp"]["emptyDir"],
        json!({ "medium": "Memory", "sizeLimit": "16Mi" })
    );
    let mounts: BTreeMap<&str, &Value> = workspace(&template)["volumeMounts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|mount| (mount["mountPath"].as_str().unwrap(), mount))
        .collect();
    assert_eq!(mounts["/state"]["name"], "workspace");
    assert_eq!(
        *mounts["/image"],
        json!({ "name": "image-disk", "mountPath": "/image", "readOnly": true })
    );
    assert_eq!(mounts["/codewire/run"]["name"], "codewire-run");
    assert_eq!(mounts["/tmp"]["name"], "tmp");
    // No TUN: the VM has no network device.
    assert!(!template.to_string().contains("egress-devnet"));
    // The claim is a filesystem: the VM's disks are files on it, plus unbilled
    // hibernate memory headroom (20 GiB disk + 5 GiB for 4096 MiB RAM = 25Gi).
    let claim = &template["spec"]["volumeClaimTemplates"][0]["spec"];
    assert_eq!(claim["resources"]["requests"]["storage"], "25Gi");
    assert!(claim.get("volumeMode").is_none());
}

#[test]
fn a_standard_workspace_requests_the_users_size_and_limits_hold_its_vm_process() {
    let template = render_sandbox_template(NAMESPACE, &opts());
    let resources = &workspace(&template)["resources"];
    assert_eq!(resources["requests"]["cpu"], "1500m");
    assert_eq!(resources["requests"]["memory"], "4096Mi");
    assert_eq!(resources["limits"]["cpu"], "2500m");
    assert_eq!(resources["limits"]["memory"], "5120Mi");
    assert_eq!(resources["limits"]["codewire.sh/kvm"], "1");
    assert!(resources["requests"].get("codewire.sh/kvm").is_none());
}

#[test]
fn a_standard_workspace_hands_cw_pod_runtime_its_settings_by_their_names() {
    let template = render_sandbox_template(NAMESPACE, &opts());
    let env = env(&template);
    for (name, value) in [
        ("CODEWIRE_VM_VCPUS", "2"),
        ("CODEWIRE_VM_MEMORY_MIB", "4096"),
        // 20 GiB less 7%, 256 MiB and the 4 GiB root disk is 14694 MiB,
        // shared evenly by the state and Docker disks.
        ("CODEWIRE_VM_STATE_DISK_MIB", "7347"),
        ("CODEWIRE_VM_ROOT_DISK_MIB", "4096"),
        ("CODEWIRE_VM_DOCKER_DISK_MIB", "7347"),
        // Until its daemon's first bind is answered.
        ("CODEWIRE_VM_STATE", "new"),
        // An environment's own template: broker mode inside the VM.
        ("CODEWIRE_VM_EGRESS_MODE", "broker"),
        ("CODEWIRE_WORKSPACE_IMAGE", WORKSPACE_IMAGE),
        // The disk holds the workspace image, which has no systemd.
        ("CODEWIRE_WORKSPACE_INIT", "image"),
        ("CODEWIRE_IMAGE_DISK_ID", IMAGE_DISK_ID),
        ("CODEWIRE_IMAGE_DISK_BUILD_ID", BUILD_ID),
        (
            "CODEWIRE_POD_PLATFORM_PEERS",
            "10.44.0.89:8089,10.44.0.87:8087,10.44.0.43:443,10.44.0.84:8443",
        ),
        ("CODEWIRE_POD_UDP_PEERS", "198.51.100.35:41641"),
        // The daemon's own, as a Kata broker workspace gets them.
        ("CODEWIRE_DERP_ADDR", "derp.codewire-dev.sh=10.44.0.84:8443"),
        ("CODEWIRE_EGRESS_STREAM_ADDR", "10.44.0.89:8089"),
        ("CODEWIRE_WORKSPACE_SHIM_ADDR", "0.0.0.0:7777"),
    ] {
        assert_eq!(env[name], value, "{name}");
    }
    assert_eq!(
        env["CODEWIRE_POD_UID"],
        json!({ "fieldRef": { "fieldPath": "metadata.uid" } })
    );
    // Docker is the guest's own.
    assert!(!env.contains_key("DOCKER_HOST"));

    // Empty udp_relay_peers omits CODEWIRE_POD_UDP_PEERS cleanly.
    let mut no_udp = opts();
    no_udp
        .hosted_egress
        .as_mut()
        .unwrap()
        .udp_relay_peers
        .clear();
    let no_udp_env = self::env(&render_sandbox_template(NAMESPACE, &no_udp));
    assert!(!no_udp_env.contains_key("CODEWIRE_POD_UDP_PEERS"));

    // Invalid or over-cap udp_relay_peers fail template validation closed.
    for bad in [
        vec!["127.0.0.1:41641".to_owned()],
        vec!["relay.example.invalid:41641".to_owned()],
        vec!["198.51.100.35:0".to_owned()],
        (1..=9).map(|n| format!("198.51.100.{n}:41641")).collect(),
    ] {
        let mut invalid = opts();
        invalid.hosted_egress.as_mut().unwrap().udp_relay_peers = bad.clone();
        assert!(
            invalid.validate_standard_runtime().is_err(),
            "must refuse {bad:?}"
        );
    }
}

#[test]
fn a_standard_fork_starts_with_vm_state_existing() {
    // A fork from a snapshot boots over the restored state disk, so it starts
    // as `existing` and refuses to create an empty disk if it is missing.
    let fork = env(&render_sandbox_template(
        NAMESPACE,
        &TemplateOpts {
            workspace_source_snapshot: Some("cw-snap-11111111-1111-4111-8111-111111111111".into()),
            ..opts()
        },
    ));
    assert_eq!(fork["CODEWIRE_VM_STATE"], "existing");
    assert!(
        !fork.contains_key("CODEWIRE_VM_RESTORE_GENERATION"),
        "cold snapshot fork must not set CODEWIRE_VM_RESTORE_GENERATION"
    );

    // A fork from a compatible live snapshot injects CODEWIRE_VM_RESTORE_GENERATION
    // alongside CODEWIRE_VM_STATE=existing (#7242).
    let live_fork = env(&render_sandbox_template(
        NAMESPACE,
        &TemplateOpts {
            workspace_source_snapshot: Some("cw-snap-11111111-1111-4111-8111-111111111111".into()),
            vm_restore_generation: Some(7),
            ..opts()
        },
    ));
    assert_eq!(live_fork["CODEWIRE_VM_STATE"], "existing");
    assert_eq!(live_fork["CODEWIRE_VM_RESTORE_GENERATION"], "7");

    // An OCI image-cache VolumeSnapshot only seeds `oci-image/image.raw` and
    // has no prior VM state disk, so the environment still boots as `new`.
    let oci_cache_seed = env(&render_sandbox_template(
        NAMESPACE,
        &TemplateOpts {
            workspace_source_snapshot: Some("cw-ocicache-0000000000000001".into()),
            ..opts()
        },
    ));
    assert_eq!(oci_cache_seed["CODEWIRE_VM_STATE"], "new");
}

/// Both per-environment and shared warm-pool `standard` templates run broker
/// mode inside the VM and mount the egress token, so a pool member's
/// rendering matches an adopting environment's rendering one-for-one (#5602).
#[test]
fn standard_environment_and_pool_templates_both_run_broker_mode_inside_the_vm() {
    let broker = env(&render_sandbox_template(NAMESPACE, &opts()));
    assert_eq!(broker["CODEWIRE_VM_EGRESS_MODE"], "broker");
    let stream = broker["CODEWIRE_EGRESS_STREAM_ADDR"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(
        broker["CODEWIRE_POD_PLATFORM_PEERS"]
            .as_str()
            .unwrap()
            .split(',')
            .any(|peer| peer == stream),
        "cw-egress's stream is a platform peer"
    );
    let pool_template = render_sandbox_template(
        NAMESPACE,
        &TemplateOpts {
            environment_id: String::new(),
            organization_id: String::new(),
            ..opts()
        },
    );
    let pool = env(&pool_template);
    assert_eq!(pool["CODEWIRE_VM_EGRESS_MODE"], "broker");
    let volumes = |template: &Value| -> Vec<String> {
        pod(template)["volumes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|volume| volume["name"].as_str().unwrap().to_owned())
            .collect()
    };
    let token = crate::sandbox::template::hosted_egress::EGRESS_TOKEN_VOLUME;
    assert!(
        volumes(&render_sandbox_template(NAMESPACE, &opts()))
            .iter()
            .any(|name| name == token)
    );
    assert!(volumes(&pool_template).iter().any(|name| name == token));
    assert!(
        pod(&pool_template)
            .to_string()
            .contains(codewire_daemon_proto::EGRESS_TOKEN_MOUNT_PATH)
    );
}

#[test]
fn a_standard_workspace_boots_systemd_for_unified_workspace_and_legacy_systemd_disks() {
    use crate::sandbox::runtime_images::RuntimeImages;

    const SYSTEMD_REPOSITORY: &str = "registry.example.invalid/codewire/workspace-systemd";
    let init = |workspace_image: &str, images: &RuntimeImages| {
        let runtime = StandardRuntime::parse(
            RUNTIME_IMAGE,
            &format!("{IMAGE_DISK} {IMAGE_DISK_ID} {BUILD_ID} {workspace_image}"),
        )
        .unwrap()
        .unwrap()
        .with_systemd_repository(images);
        let opts = TemplateOpts {
            standard_runtime: Some(runtime),
            ..opts()
        };
        env(&render_sandbox_template(NAMESPACE, &opts))["CODEWIRE_WORKSPACE_INIT"].clone()
    };
    let offered = RuntimeImages::example()
        .with_systemd_workspace_repository(SYSTEMD_REPOSITORY)
        .unwrap();
    let systemd_image = format!("{SYSTEMD_REPOSITORY}@sha256:{}", "7".repeat(64));
    let public_workspace = format!("ghcr.io/codewiresh/workspace@sha256:{}", "7".repeat(64));
    let custom_image = format!(
        "registry.example.invalid/codewire/custom-base@sha256:{}",
        "7".repeat(64)
    );
    // Unified `workspace` and legacy `workspace-systemd` disks both boot
    // systemd, whether or not the legacy systemd env var is set.
    assert_eq!(init(WORKSPACE_IMAGE, &RuntimeImages::example()), "systemd");
    assert_eq!(
        init(&public_workspace, &RuntimeImages::example()),
        "systemd"
    );
    assert_eq!(init(&systemd_image, &offered), "systemd");
    assert_eq!(init(&systemd_image, &RuntimeImages::example()), "systemd");
    // Unrelated or lookalike repositories stay on `image` mode.
    assert_eq!(init(&custom_image, &offered), "image");
    let lookalike = format!("{SYSTEMD_REPOSITORY}-old@sha256:{}", "7".repeat(64));
    assert_eq!(init(&lookalike, &offered), "image");
}

#[test]
fn only_the_image_its_disk_holds_renders_on_standard() {
    let runtime = runtime();
    let at_another_registry = format!(
        "registry.example.invalid/mirror/workspace@sha256:{}",
        "5".repeat(64)
    );
    for (deployment, runtime, image, expected) in [
        ("standard", Some(&runtime), WORKSPACE_IMAGE, "standard"),
        // The same manifest digest, whatever registry names it.
        (
            "standard",
            Some(&runtime),
            at_another_registry.as_str(),
            "standard",
        ),
        ("standard", Some(&runtime), "python:3.12", "standard"),
        ("standard", None, WORKSPACE_IMAGE, "standard"),
        ("gvisor", Some(&runtime), WORKSPACE_IMAGE, "gvisor"),
        (
            "confidential",
            Some(&runtime),
            WORKSPACE_IMAGE,
            "confidential",
        ),
    ] {
        assert_eq!(
            runtime_profile_of(deployment, runtime, image),
            expected,
            "{deployment} {image}"
        );
    }
}

#[test]
fn a_standard_workspace_is_identity_free() {
    let opts = opts();
    let text = render_sandbox_template(NAMESPACE, &opts).to_string();
    for forbidden in [
        "CODEWIRE_ENVIRONMENT_ID",
        "codewire.sh/environment-id",
        ENVIRONMENT_ID,
        ORGANIZATION_ID,
    ] {
        assert!(!text.contains(forbidden), "{forbidden}");
    }
}

#[test]
fn a_standard_rendering_is_refused_without_its_network_its_runtime_or_a_size_its_vm_takes() {
    assert!(opts().validate_standard_runtime().is_ok());
    let refused = |opts: TemplateOpts| opts.validate_standard_runtime().is_err();
    assert!(refused(TemplateOpts {
        hosted_egress: None,
        ..opts()
    }));
    assert!(refused(TemplateOpts {
        standard_runtime: None,
        ..opts()
    }));
    assert!(refused(TemplateOpts {
        disk_gib: 7,
        ..opts()
    }));
    assert!(
        TemplateOpts {
            disk_gib: 8,
            ..opts()
        }
        .validate_standard_runtime()
        .is_ok()
    );
    assert!(refused(TemplateOpts {
        cpu_millicores: 32_001,
        ..opts()
    }));
    assert!(refused(TemplateOpts {
        memory_mib: 65_537,
        ..opts()
    }));
    for peer in [
        "127.0.0.1:8089",
        "169.254.169.254:80",
        "codewire-egress:8089",
    ] {
        let mut egress = egress();
        egress.stream_addr = peer.into();
        assert!(
            refused(TemplateOpts {
                hosted_egress: Some(egress),
                ..opts()
            }),
            "{peer}"
        );
    }
    // Another profile is not this check's to refuse.
    assert!(
        TemplateOpts {
            runtime_profile: RUNTIME_PROFILE_COMMODITY.into(),
            standard_runtime: None,
            ..opts()
        }
        .validate_standard_runtime()
        .is_ok()
    );
}

#[test]
fn standard_runtime_settings_are_both_or_neither_and_pinned_by_digest() {
    assert_eq!(StandardRuntime::parse("", " "), Ok(None));
    let line = format!("{IMAGE_DISK} {IMAGE_DISK_ID} {BUILD_ID} {WORKSPACE_IMAGE}");
    assert!(
        StandardRuntime::parse(RUNTIME_IMAGE, &line)
            .unwrap()
            .is_some()
    );
    for (image, disk) in [
        (RUNTIME_IMAGE, String::new()),
        ("", line.clone()),
        ("registry.example.invalid/codewire/runtime:1", line.clone()),
        (
            RUNTIME_IMAGE,
            format!("{IMAGE_DISK} {IMAGE_DISK_ID} {BUILD_ID}"),
        ),
        (
            RUNTIME_IMAGE,
            format!(
                "{IMAGE_DISK} {} {BUILD_ID} {WORKSPACE_IMAGE}",
                IMAGE_DISK_ID.to_uppercase()
            ),
        ),
        (
            RUNTIME_IMAGE,
            format!(
                "{IMAGE_DISK} {IMAGE_DISK_ID} {BUILD_ID} registry.example.invalid/codewire/workspace:1"
            ),
        ),
    ] {
        assert!(
            StandardRuntime::parse(image, &disk).is_err(),
            "{image} {disk}"
        );
    }
}

/// The template the class's admission rule is tested against
/// (`scripts/ci/verify/kyverno-pods-from-goldens.py`).
#[test]
fn a_standard_template_matches_its_golden_file() {
    crate::test_golden::assert_golden(
        "standard-sandboxtemplate.golden.json",
        &render_sandbox_template(NAMESPACE, &opts()),
    );
}

/// A Sandbox of `template`'s Pod, as the controller makes it.
fn sandbox(template: &Value) -> Value {
    json!({
        "metadata": { "name": "sandbox-std", "uid": "sandbox-uid" },
        "spec": { "podTemplate": template["spec"]["podTemplate"].clone() },
    })
}

fn vm_state_entry(sandbox: &Value) -> usize {
    workspace(sandbox)["env"]
        .as_array()
        .unwrap()
        .iter()
        .position(|entry| entry["name"] == "CODEWIRE_VM_STATE")
        .unwrap()
}

#[test]
fn a_standard_sandbox_is_marked_existing_once_by_a_fenced_replace() {
    let mut sandbox = sandbox(&render_sandbox_template(NAMESPACE, &opts()));
    let entry = vm_state_entry(&sandbox);
    let path = format!("/spec/podTemplate/spec/containers/0/env/{entry}");
    let operations = vm_state_existing(&sandbox).unwrap();
    assert_eq!(
        operations,
        vec![
            json!({"op": "test", "path": "/metadata/uid", "value": "sandbox-uid"}),
            json!({"op": "test", "path": format!("{path}/name"), "value": "CODEWIRE_VM_STATE"}),
            json!({"op": "test", "path": format!("{path}/value"), "value": "new"}),
            json!({"op": "replace", "path": format!("{path}/value"), "value": "existing"}),
        ]
    );
    *sandbox.pointer_mut(&format!("{path}/value")).unwrap() = json!("existing");
    assert_eq!(env(&sandbox)["CODEWIRE_VM_STATE"], "existing");
    // Marked, it is never written again.
    assert!(vm_state_existing(&sandbox).unwrap().is_empty());
}

#[test]
fn a_sandbox_of_another_class_is_never_marked() {
    let mut commodity = opts();
    commodity.runtime_profile = super::runtime_policy::RUNTIME_PROFILE_COMMODITY.into();
    commodity.standard_runtime = None;
    let sandbox = sandbox(&render_sandbox_template(NAMESPACE, &commodity));
    assert_ne!(pod(&sandbox)["runtimeClassName"], "standard");
    assert!(vm_state_existing(&sandbox).unwrap().is_empty());
    assert!(vm_state_existing(&json!({})).unwrap().is_empty());
}

#[test]
fn a_standard_sandbox_without_its_vm_state_or_with_another_value_is_refused() {
    let rendered = sandbox(&render_sandbox_template(NAMESPACE, &opts()));
    let entry = vm_state_entry(&rendered);
    let env = format!("/spec/podTemplate/spec/containers/0/env/{entry}");
    for case in ["missing", "another value", "from a source", "no UID"] {
        let mut sandbox = rendered.clone();
        match case {
            "missing" => {
                sandbox
                    .pointer_mut("/spec/podTemplate/spec/containers/0/env")
                    .and_then(Value::as_array_mut)
                    .unwrap()
                    .remove(entry);
            }
            "another value" => {
                *sandbox.pointer_mut(&format!("{env}/value")).unwrap() = json!("blank")
            }
            "from a source" => {
                *sandbox.pointer_mut(&env).unwrap() = json!({
                    "name": "CODEWIRE_VM_STATE",
                    "valueFrom": { "fieldRef": { "fieldPath": "metadata.name" } },
                });
            }
            _ => {
                sandbox["metadata"].as_object_mut().unwrap().remove("uid");
            }
        }
        assert!(vm_state_existing(&sandbox).is_err(), "{case}");
    }
}

/// A standard Sandbox keeps the settings it was created with: the upgrade on
/// start, the one start path that rewrites a whole Pod spec, leaves an
/// identity-free object alone, and every standard rendering is one. So a
/// rendering change, such as new disk sizes, reaches only new Sandboxes.
#[test]
fn a_standard_sandbox_is_never_re_rendered_on_start() {
    let template = render_sandbox_template(NAMESPACE, &opts());
    let sandbox: kube::api::DynamicObject = serde_json::from_value(json!({
        "apiVersion": "agents.x-k8s.io/v1beta1",
        "kind": "Sandbox",
        "metadata": { "name": "sandbox-std", "uid": "sandbox-uid", "resourceVersion": "7" },
        "spec": { "podTemplate": template["spec"]["podTemplate"].clone() },
    }))
    .unwrap();
    // Today's rendering for the same environment at another size, so the
    // upgrade would change something if it ran.
    let mut grown = opts();
    grown.disk_gib += 4;
    let rendered =
        render_sandbox_template(NAMESPACE, &grown)["spec"]["podTemplate"]["spec"].clone();
    assert_ne!(rendered, template["spec"]["podTemplate"]["spec"]);
    let upgrade = |sandbox: &kube::api::DynamicObject| {
        crate::sandbox::client::identity_free_upgrade_patch(sandbox, &rendered, None).unwrap()
    };
    assert!(upgrade(&sandbox).is_none());
    // The control: without its binding URL the same Sandbox is not
    // identity-free, and it would be re-rendered.
    let mut legacy = sandbox.clone();
    legacy.data["spec"]["podTemplate"]["spec"]["containers"][0]["env"]
        .as_array_mut()
        .unwrap()
        .retain(|entry| entry["name"] != "CODEWIRE_WORKSPACE_BINDING_URL");
    assert!(upgrade(&legacy).is_some());
}

#[test]
fn the_state_and_docker_disks_never_outgrow_the_room_the_volume_has() {
    use super::standard::{
        MIN_DISK_GIB, MIN_DOCKER_DISK_MIB, STANDARD_ROOT_DISK_MAX_MIB, STANDARD_ROOT_DISK_MIN_MIB,
        disks_mib, docker_disk_mib, root_disk_mib, state_disk_mib, usable_volume_mib,
    };

    for disk_gib in [MIN_DISK_GIB, 9, 10, 20, 23, 24, 32, 40, 60, 80, 120, 200] {
        let root = root_disk_mib(disk_gib);
        let docker = docker_disk_mib(disk_gib);
        let state = state_disk_mib(disk_gib);
        let usable = usable_volume_mib(disk_gib);
        assert!(
            (STANDARD_ROOT_DISK_MIN_MIB..=STANDARD_ROOT_DISK_MAX_MIB).contains(&root),
            "{disk_gib}: root={root}"
        );
        assert!(docker >= MIN_DOCKER_DISK_MIB, "{disk_gib}");
        assert!(state > 0, "{disk_gib}");
        assert_eq!(state + docker, disks_mib(disk_gib), "{disk_gib}");
        assert!(
            root + state + docker <= usable,
            "{disk_gib}: {root} + {state} + {docker} > {usable}"
        );
    }
    // The smallest disk: 4 GiB root and about 1.6 GiB each for state/Docker.
    assert_eq!(root_disk_mib(MIN_DISK_GIB), 4_096);
    assert_eq!(
        (state_disk_mib(MIN_DISK_GIB), docker_disk_mib(MIN_DISK_GIB)),
        (1633, 1633)
    );
    // An odd room gives the state disk the extra MiB.
    assert_eq!(disks_mib(10) % 2, 1);
    assert_eq!(state_disk_mib(10), docker_disk_mib(10) + 1);
}

#[test]
fn root_disk_scales_across_small_medium_and_large_budgets_monotonically() {
    use super::standard::{
        MIN_DISK_GIB, MIN_DOCKER_DISK_MIB, STANDARD_ROOT_DISK_MAX_MIB, STANDARD_ROOT_DISK_MIN_MIB,
        docker_disk_mib, root_disk_mib, state_disk_mib, usable_volume_mib,
    };

    // Small disks (< 24 GiB) preserve the exact 4,096 MiB root budget.
    for small in [MIN_DISK_GIB, 10, 16, 20, 23] {
        assert_eq!(root_disk_mib(small), 4_096, "small disk {small} GiB");
    }

    // Medium and large disks (60-120+ GiB) provide >= 16,384 MiB on root
    // (leaving headroom for >= 16,000 MiB available on ext4) and cap at 32 GiB,
    // while keeping ample room for state + Docker.
    for large in [60, 80, 100, 120, 200, 500] {
        let root = root_disk_mib(large);
        let state = state_disk_mib(large);
        let docker = docker_disk_mib(large);
        assert!(root >= 16_384, "{large} GiB root={root} must be >= 16384");
        assert!(
            root <= STANDARD_ROOT_DISK_MAX_MIB,
            "{large} GiB root={root} must be <= {STANDARD_ROOT_DISK_MAX_MIB}"
        );
        assert!(
            state + docker > root,
            "{large} GiB should leave more space for workspace+Docker than root"
        );
    }

    // Every disk budget (root, state, docker) grows monotonically with disk_gib
    // and never overcommits usable_volume_mib, so disk resize never shrinks a
    // sparse disk or exceeds the PVC.
    let mut prev = (0_i64, 0_i64, 0_i64);
    for disk_gib in MIN_DISK_GIB..=256 {
        let root = root_disk_mib(disk_gib);
        let state = state_disk_mib(disk_gib);
        let docker = docker_disk_mib(disk_gib);
        let usable = usable_volume_mib(disk_gib);
        assert!(root >= STANDARD_ROOT_DISK_MIN_MIB, "{disk_gib}");
        assert!(docker >= MIN_DOCKER_DISK_MIB, "{disk_gib}");
        assert!(state > 0, "{disk_gib}");
        assert!(
            root + state + docker <= usable,
            "{disk_gib}: {root} + {state} + {docker} > {usable}"
        );
        assert!(root >= prev.0, "root shrank at {disk_gib}");
        assert!(state >= prev.1, "state shrank at {disk_gib}");
        assert!(docker >= prev.2, "docker shrank at {disk_gib}");
        prev = (root, state, docker);
    }

    // Rendered Pod specs pass the scaled CODEWIRE_VM_ROOT_DISK_MIB matching
    // root_disk_mib(disk_gib) and respecting usable_volume_mib.
    for disk_gib in [MIN_DISK_GIB, 20, 60, 120] {
        let rendered = render_sandbox_template(NAMESPACE, &TemplateOpts { disk_gib, ..opts() });
        let vars = env(&rendered);
        let root: i64 = vars["CODEWIRE_VM_ROOT_DISK_MIB"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap();
        let state: i64 = vars["CODEWIRE_VM_STATE_DISK_MIB"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap();
        let docker: i64 = vars["CODEWIRE_VM_DOCKER_DISK_MIB"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap();
        assert_eq!(root, root_disk_mib(disk_gib), "{disk_gib}");
        assert!(root + state + docker <= usable_volume_mib(disk_gib));
        if disk_gib < 24 {
            assert_eq!(root, 4_096, "{disk_gib}");
        } else if disk_gib >= 60 {
            assert!(root >= 16_384, "{disk_gib}");
        }
    }
}

#[test]
fn standard_pvc_includes_unbilled_hibernate_memory_headroom_and_runtime_digest() {
    let rendered = render_sandbox_template(NAMESPACE, &opts());
    let env_map = env(&rendered);
    let expected_digest = RUNTIME_IMAGE.rsplit_once('@').unwrap().1;
    assert_eq!(
        env_map
            .get("CODEWIRE_STANDARD_RUNTIME_IMAGE_DIGEST")
            .and_then(Value::as_str),
        Some(expected_digest)
    );
    // opts() has 20 GiB disk and 4096 MiB memory -> 5 GiB unbilled headroom -> 25Gi PVC.
    let storage = rendered
        .pointer("/spec/volumeClaimTemplates/0/spec/resources/requests/storage")
        .and_then(Value::as_str)
        .unwrap();
    assert_eq!(storage, "25Gi");
    // Billed disk annotation stays at the user's 20 GiB.
    let billed = rendered
        .pointer("/spec/podTemplate/metadata/annotations/codewire.sh~1disk-gib")
        .and_then(Value::as_str)
        .unwrap();
    assert_eq!(billed, "20");
}

#[test]
fn commodity_profile_gets_zero_hibernate_memory_headroom_even_with_standard_isolation_tier() {
    // Regression (#6667): environments.isolation_tier is "standard" on both
    // commodity and standard-profile Sandboxes; PVC headroom must key strictly
    // on runtime_profile so commodity Sandboxes never get extra PVC GiB.
    assert_eq!(
        crate::sandbox::template::workspace_pvc_target_gib("commodity", 20, 4096),
        20
    );
    assert_eq!(
        crate::sandbox::template::workspace_pvc_target_gib("confidential", 20, 4096),
        20
    );
    assert_eq!(
        crate::sandbox::template::workspace_pvc_target_gib("standard", 20, 4096),
        25
    );
}

#[test]
fn vm_restore_generation_patches_adds_replaces_and_removes_cleanly() {
    let mut sb = sandbox(&render_sandbox_template(NAMESPACE, &opts()));
    // Absent -> None is a no-op.
    assert!(vm_restore_generation(&sb, None).unwrap().is_empty());

    // Add generation 5.
    let add_ops = vm_restore_generation(&sb, Some(5)).unwrap();
    assert_eq!(
        add_ops,
        vec![
            json!({"op": "test", "path": "/metadata/uid", "value": "sandbox-uid"}),
            json!({
                "op": "add",
                "path": "/spec/podTemplate/spec/containers/0/env/-",
                "value": { "name": "CODEWIRE_VM_RESTORE_GENERATION", "value": "5" },
            }),
        ]
    );
    sb.pointer_mut("/spec/podTemplate/spec/containers/0/env")
        .and_then(Value::as_array_mut)
        .unwrap()
        .push(json!({ "name": "CODEWIRE_VM_RESTORE_GENERATION", "value": "5" }));
    let entry = workspace(&sb)["env"]
        .as_array()
        .unwrap()
        .iter()
        .position(|e| e["name"] == "CODEWIRE_VM_RESTORE_GENERATION")
        .unwrap();
    let path = format!("/spec/podTemplate/spec/containers/0/env/{entry}");
    assert_eq!(env(&sb)["CODEWIRE_VM_RESTORE_GENERATION"], "5");

    // Same generation is a no-op.
    assert!(vm_restore_generation(&sb, Some(5)).unwrap().is_empty());

    // Replace with generation 9.
    let replace_ops = vm_restore_generation(&sb, Some(9)).unwrap();
    assert_eq!(
        replace_ops,
        vec![
            json!({"op": "test", "path": "/metadata/uid", "value": "sandbox-uid"}),
            json!({"op": "test", "path": format!("{path}/name"), "value": "CODEWIRE_VM_RESTORE_GENERATION"}),
            json!({"op": "replace", "path": format!("{path}/value"), "value": "9"}),
        ]
    );
    *sb.pointer_mut(&format!("{path}/value")).unwrap() = json!("9");
    assert_eq!(env(&sb)["CODEWIRE_VM_RESTORE_GENERATION"], "9");

    // Remove generation.
    let remove_ops = vm_restore_generation(&sb, None).unwrap();
    assert_eq!(
        remove_ops,
        vec![
            json!({"op": "test", "path": "/metadata/uid", "value": "sandbox-uid"}),
            json!({"op": "test", "path": format!("{path}/name"), "value": "CODEWIRE_VM_RESTORE_GENERATION"}),
            json!({"op": "remove", "path": path}),
        ]
    );
    sb.pointer_mut("/spec/podTemplate/spec/containers/0/env")
        .and_then(Value::as_array_mut)
        .unwrap()
        .remove(entry);
    assert!(!env(&sb).contains_key("CODEWIRE_VM_RESTORE_GENERATION"));
}

#[test]
fn default_workspace_image_uses_the_standard_systemd_disk_only_when_standard_boots_systemd() {
    use crate::sandbox::runtime_images::RuntimeImages;
    use crate::sandbox::template::{
        RUNTIME_PROFILE_COMMODITY, RUNTIME_PROFILE_STANDARD, default_workspace_image,
    };

    const SYSTEMD_REPOSITORY: &str = "registry.example.invalid/codewire/workspace-systemd";
    const SYSTEMD_IMAGE: &str = "registry.example.invalid/codewire/workspace-systemd@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const CANONICAL: &str = "registry.example.invalid/codewire/workspace@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    let images = RuntimeImages::example()
        .with_systemd_workspace_repository(SYSTEMD_REPOSITORY)
        .unwrap();
    let systemd_rt = StandardRuntime::parse(
        RUNTIME_IMAGE,
        &format!("{IMAGE_DISK} {IMAGE_DISK_ID} {BUILD_ID} {SYSTEMD_IMAGE}"),
    )
    .unwrap()
    .unwrap()
    .with_systemd_repository(&images);
    let plain_rt = runtime();

    assert!(systemd_rt.boots_systemd());
    assert_eq!(systemd_rt.workspace_image(), SYSTEMD_IMAGE);
    assert!(!plain_rt.boots_systemd());

    // `standard` with a systemd disk defaults to the disk's systemd image.
    assert_eq!(
        default_workspace_image(RUNTIME_PROFILE_STANDARD, Some(&systemd_rt), CANONICAL),
        SYSTEMD_IMAGE
    );
    // `commodity`, no runtime, or a plain disk keep the canonical image.
    assert_eq!(
        default_workspace_image(RUNTIME_PROFILE_COMMODITY, Some(&systemd_rt), CANONICAL),
        CANONICAL
    );
    assert_eq!(
        default_workspace_image(RUNTIME_PROFILE_STANDARD, Some(&plain_rt), CANONICAL),
        CANONICAL
    );
    assert_eq!(
        default_workspace_image(RUNTIME_PROFILE_STANDARD, None, CANONICAL),
        CANONICAL
    );
}

#[test]
fn oci_pull_image_reference_validation_accepts_valid_refs_and_rejects_malformed() {
    use crate::sandbox::template::is_valid_oci_pull_image_ref;

    let digest = "a".repeat(64);
    for valid in [
        "ubuntu:24.04",
        "alpine:3.21",
        "python:3.12-slim",
        "debian",
        "org/app:v1.2.3",
        "ghcr.io/example/workspace:latest",
        "registry.example.invalid:5000/team/app:1.0",
        &format!("ghcr.io/example/app@sha256:{digest}"),
        &format!("registry.example.invalid/app:24.04@sha256:{digest}"),
    ] {
        assert!(
            is_valid_oci_pull_image_ref(valid),
            "expected valid: {valid}"
        );
    }

    for invalid in [
        "",
        "   ",
        "http://docker.io/library/ubuntu:24.04",
        "https://ghcr.io/org/app:latest",
        "user:pass@ghcr.io/org/app:latest",
        "ubuntu:24.04; id",
        "ubuntu 24.04",
        "ghcr.io/org/../escape:latest",
        "ghcr.io/org//app:latest",
        "/ubuntu:24.04",
        "ubuntu:24.04/",
        "ghcr.io/org/app@sha256:short",
        "ghcr.io/org/app@md5:1234",
        "ghcr.io/Org/App:latest",
        "ubuntu:-badtag",
        "ubuntu:.badtag",
        "registry.example.invalid:0/org/app:latest",
        &"a".repeat(513),
    ] {
        assert!(
            !is_valid_oci_pull_image_ref(invalid),
            "expected invalid: {invalid}"
        );
    }
}

#[test]
fn oci_pull_standard_template_renders_zero_image_volumes_and_unbilled_headroom() {
    use crate::sandbox::template::{
        OCI_PULL_IMAGE_HEADROOM_GIB, OCI_PULL_WORKSPACE_READY_TIMEOUT, is_standard_oci_pull_object,
        pool_runtime_profile_of, standard_pvc_gib, standard_pvc_gib_for_image_source,
    };

    let rt = runtime().with_arbitrary_images(true);
    // Per-environment routing sends arbitrary images to `standard`, while warm
    // pools remain strictly disk-backed (`commodity` for non-disk images).
    assert_eq!(
        runtime_profile_of("standard", Some(&rt), "ubuntu:24.04"),
        "standard"
    );
    assert_eq!(
        pool_runtime_profile_of("standard", Some(&rt), "ubuntu:24.04"),
        "commodity"
    );
    assert_eq!(
        pool_runtime_profile_of("standard", Some(&rt), WORKSPACE_IMAGE),
        "standard"
    );

    let oci_opts = TemplateOpts {
        image: "ubuntu:24.04".into(),
        standard_runtime: Some(rt.clone()),
        ..opts()
    };
    assert!(oci_opts.validate_standard_runtime().is_ok());

    let disk_template = render_sandbox_template(NAMESPACE, &opts());
    assert!(!is_standard_oci_pull_object(&disk_template));

    let template = render_sandbox_template(NAMESPACE, &oci_opts);
    assert!(is_standard_oci_pull_object(&template));
    assert_eq!(pod(&template)["runtimeClassName"], "standard");

    // Zero Kubernetes image volumes and no `image-disk` volume mount.
    let pod_volumes = pod(&template)["volumes"].as_array().unwrap();
    assert!(
        pod_volumes.iter().all(|v| v.get("image").is_none()),
        "oci-pull standard Pod must carry zero image volumes: {pod_volumes:?}"
    );
    let ws = &pod(&template)["containers"][0];
    let mounts = ws["volumeMounts"].as_array().unwrap();
    assert!(
        mounts.iter().all(|m| m["name"] != "image-disk"),
        "oci-pull standard Pod must not mount image-disk"
    );

    let vars = env(&template);
    assert_eq!(vars["CODEWIRE_IMAGE_SOURCE"], "oci-pull");
    assert_eq!(vars["CODEWIRE_WORKSPACE_IMAGE"], "ubuntu:24.04");
    assert_eq!(vars["CODEWIRE_WORKSPACE_INIT"], "auto");
    assert_eq!(vars["CODEWIRE_VM_EGRESS_MODE"], "broker");
    assert!(!vars.contains_key("CODEWIRE_IMAGE_DISK_ID"));
    assert!(!vars.contains_key("CODEWIRE_IMAGE_DISK_BUILD_ID"));

    // Unbilled PVC headroom adds +OCI_PULL_IMAGE_HEADROOM_GIB while keeping
    // guest state/Docker sparse disks identical to the billed `disk_gib`.
    let disk_vars = env(&disk_template);
    assert_eq!(
        vars["CODEWIRE_VM_STATE_DISK_MIB"],
        disk_vars["CODEWIRE_VM_STATE_DISK_MIB"]
    );
    assert_eq!(
        vars["CODEWIRE_VM_DOCKER_DISK_MIB"],
        disk_vars["CODEWIRE_VM_DOCKER_DISK_MIB"]
    );
    let expected_pvc = format!(
        "{}Gi",
        standard_pvc_gib_for_image_source(oci_opts.disk_gib, oci_opts.memory_mib, true)
    );
    assert_eq!(
        standard_pvc_gib_for_image_source(oci_opts.disk_gib, oci_opts.memory_mib, true),
        standard_pvc_gib(oci_opts.disk_gib, oci_opts.memory_mib) + OCI_PULL_IMAGE_HEADROOM_GIB
    );
    assert_eq!(
        template.pointer("/spec/volumeClaimTemplates/0/spec/resources/requests/storage"),
        Some(&json!(expected_pvc))
    );

    // Startup probe uses the extended 12-minute budget.
    assert_eq!(
        ws["startupProbe"]["failureThreshold"],
        json!(OCI_PULL_WORKSPACE_READY_TIMEOUT.as_secs())
    );

    // Warm pool names and malformed image refs are refused by `validate`.
    let pool_oci = TemplateOpts {
        name: "cw-pool-2000m-8192mi-20gi-abcdef01".into(),
        ..oci_opts.clone()
    };
    assert!(pool_oci.validate_standard_runtime().is_err());

    let bad_img = TemplateOpts {
        image: "http://evil.invalid/img:latest".into(),
        ..oci_opts
    };
    assert!(bad_img.validate_standard_runtime().is_err());
}

#[test]
fn snapshot_restore_min_gib_floors_pvc_without_inflating_billed_or_guest_disks() {
    use super::standard::{docker_disk_mib, root_disk_mib, state_disk_mib};
    // Source was a 60 GiB / 16 GiB RAM standard Sandbox (77 GiB PVC). Restoring
    // into a 60 GiB / 4 GiB RAM Sandbox (computed 65 GiB PVC) must request a
    // 77 GiB PVC to satisfy CSI `storage >= restoreSize`, while keeping billed
    // `codewire.sh/disk-gib` and VM sparse disks sized for 60 GiB (#7157).
    let base = TemplateOpts {
        disk_gib: 60,
        memory_mib: 4_096,
        workspace_source_snapshot: Some("cw-snap-11111111-1111-4111-8111-111111111111".into()),
        workspace_source_snapshot_min_gib: Some(77),
        ..opts()
    };
    let rendered = render_sandbox_template(NAMESPACE, &base);
    assert_eq!(
        rendered.pointer("/spec/volumeClaimTemplates/0/spec/resources/requests/storage"),
        Some(&json!("77Gi"))
    );
    assert_eq!(
        rendered.pointer("/spec/podTemplate/metadata/annotations/codewire.sh~1disk-gib"),
        Some(&json!("60"))
    );
    let vars = env(&rendered);
    assert_eq!(
        vars["CODEWIRE_VM_STATE_DISK_MIB"],
        state_disk_mib(60).to_string()
    );
    assert_eq!(
        vars["CODEWIRE_VM_ROOT_DISK_MIB"],
        root_disk_mib(60).to_string()
    );
    assert_eq!(
        vars["CODEWIRE_VM_DOCKER_DISK_MIB"],
        docker_disk_mib(60).to_string()
    );

    // When the clone's own standard PVC (60 + 17 = 77 GiB for 16 GiB RAM) is
    // already larger than the snapshot's restoreSize (65 GiB), the larger PVC
    // stands so hibernate memory headroom is preserved.
    let larger_ram = TemplateOpts {
        disk_gib: 60,
        memory_mib: 16_384,
        workspace_source_snapshot: Some("cw-snap-11111111-1111-4111-8111-111111111111".into()),
        workspace_source_snapshot_min_gib: Some(65),
        ..opts()
    };
    let rendered_larger = render_sandbox_template(NAMESPACE, &larger_ram);
    assert_eq!(
        rendered_larger.pointer("/spec/volumeClaimTemplates/0/spec/resources/requests/storage"),
        Some(&json!("77Gi"))
    );
}

#[test]
fn oci_mirror_addr_renders_only_on_oci_pull_standard_pods() {
    let mut mirror_egress = egress();
    mirror_egress.oci_mirror_addr = Some("10.44.0.50:5000".into());

    let disk_opts = TemplateOpts {
        hosted_egress: Some(mirror_egress.clone()),
        ..opts()
    };
    let disk_vars = env(&render_sandbox_template(NAMESPACE, &disk_opts));
    assert!(!disk_vars.contains_key("CODEWIRE_OCI_MIRROR_ADDR"));

    let oci_runtime = runtime().with_arbitrary_images(true);
    let oci_opts = TemplateOpts {
        image: "ubuntu:24.04".into(),
        standard_runtime: Some(oci_runtime),
        hosted_egress: Some(mirror_egress),
        ..opts()
    };
    let oci_vars = env(&render_sandbox_template(NAMESPACE, &oci_opts));
    assert_eq!(oci_vars["CODEWIRE_IMAGE_SOURCE"], "oci-pull");
    assert_eq!(oci_vars["CODEWIRE_OCI_MIRROR_ADDR"], "10.44.0.50:5000");
}

#[test]
fn standard_block_storage_layout_renders_raw_block_rwx_pvc_and_direct_device() {
    let block_opts = TemplateOpts {
        disk_gib: 30,
        memory_mib: 8_192,
        workspace_storage_class: "linstor-standard-block".into(),
        standard_storage_layout: super::StandardStorageLayout::Block,
        ..opts()
    };
    super::standard::validate(&block_opts).expect("standard block opts valid");
    let rendered = render_sandbox_template(NAMESPACE, &block_opts);

    // PVC uses volumeMode: Block, ReadWriteMany, linstor-standard-block, and
    // exact billed disk_gib with zero hibernate memory-headroom bloat.
    let claim = &rendered["spec"]["volumeClaimTemplates"][0]["spec"];
    assert_eq!(claim["volumeMode"], json!("Block"));
    assert_eq!(claim["accessModes"], json!(["ReadWriteMany"]));
    assert_eq!(claim["storageClassName"], json!("linstor-standard-block"));
    assert_eq!(claim["resources"]["requests"]["storage"], json!("30Gi"));

    // Workspace container attaches /dev/codewire-workspace via volumeDevices,
    // omits hostUsers (Kubernetes forbids volumeDevices under hostUsers: false),
    // keeps the rest of the hardened security context, mounts runtime-state
    // emptyDir at /state, and sets the block device env.
    let pod_spec = &rendered["spec"]["podTemplate"]["spec"];
    assert!(
        pod_spec.get("hostUsers").is_none(),
        "raw Block standard Pod must omit hostUsers"
    );
    assert_eq!(pod_spec["securityContext"]["runAsNonRoot"], json!(true));
    assert_eq!(pod_spec["securityContext"]["runAsUser"], json!(1000));
    assert_eq!(
        pod_spec["securityContext"]["seccompProfile"]["type"],
        json!("RuntimeDefault")
    );
    let ws = &pod_spec["containers"][0];
    assert_eq!(ws["securityContext"]["readOnlyRootFilesystem"], json!(true));
    assert_eq!(
        ws["securityContext"]["capabilities"]["drop"],
        json!(["ALL"])
    );
    assert_eq!(
        ws["volumeDevices"],
        json!([{ "name": "workspace", "devicePath": "/dev/codewire-workspace" }])
    );
    let mounts = ws["volumeMounts"].as_array().unwrap();
    assert!(
        mounts
            .iter()
            .any(|m| m["name"] == "runtime-state" && m["mountPath"] == "/state"),
        "runtime-state emptyDir must mount at /state: {mounts:?}"
    );
    assert!(
        !mounts.iter().any(|m| m["name"] == "workspace"),
        "raw Block PVC must not appear in volumeMounts"
    );
    let volumes = rendered["spec"]["podTemplate"]["spec"]["volumes"]
        .as_array()
        .unwrap();
    assert!(
        volumes.iter().any(|v| {
            v["name"] == "runtime-state"
                && v["emptyDir"].get("medium").is_none()
                && v["emptyDir"]["sizeLimit"] == "8704Mi"
        }),
        "runtime-state disk-backed emptyDir sized to memory_mib + 512Mi must be declared: {volumes:?}"
    );
    assert_eq!(
        ws["resources"]["limits"]["ephemeral-storage"],
        json!("9728Mi"),
        "block Pod ephemeral-storage limit must cover disk-backed /state emptyDir"
    );
    let vars = env(&rendered);
    assert_eq!(
        vars["CODEWIRE_VM_WORKSPACE_BLOCK_DEVICE"],
        "/dev/codewire-workspace"
    );

    // OciPull is refused fail-closed under Block layout.
    let oci_block = TemplateOpts {
        image: "ubuntu:24.04".into(),
        standard_runtime: Some(runtime().with_arbitrary_images(true)),
        workspace_storage_class: "linstor-standard-block".into(),
        standard_storage_layout: super::StandardStorageLayout::Block,
        ..opts()
    };
    assert!(super::standard::validate(&oci_block).is_err());

    // Existing Filesystem layout keeps ReadWriteOnce, hostUsers: false,
    // no volumeMode/volumeDevices, and retains hibernate memory headroom.
    let fs_opts = TemplateOpts {
        disk_gib: 30,
        memory_mib: 8_192,
        standard_storage_layout: super::StandardStorageLayout::Filesystem,
        ..opts()
    };
    let fs_rendered = render_sandbox_template(NAMESPACE, &fs_opts);
    let fs_claim = &fs_rendered["spec"]["volumeClaimTemplates"][0]["spec"];
    assert!(fs_claim.get("volumeMode").is_none());
    assert_eq!(fs_claim["accessModes"], json!(["ReadWriteOnce"]));
    assert_eq!(fs_claim["resources"]["requests"]["storage"], json!("39Gi"));
    assert_eq!(
        fs_rendered["spec"]["podTemplate"]["spec"]["hostUsers"],
        json!(false)
    );
    assert!(
        fs_rendered["spec"]["podTemplate"]["spec"]["containers"][0]
            .get("volumeDevices")
            .is_none()
    );
    assert!(!env(&fs_rendered).contains_key("CODEWIRE_VM_WORKSPACE_BLOCK_DEVICE"));
}

#[test]
fn block_runtime_state_matches_direct_warm_pool_vap_in_kustomize_and_helm() {
    let manifest_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let repo_root = manifest_dir.parent().unwrap().parent().unwrap();
    let vap_paths = [
        repo_root.join("deployments/k8s/orchestration/direct-warm-pool-authz.yaml"),
        repo_root
            .join("deployments/helm/codewire/templates/orchestration-direct-warm-pool-authz.yaml"),
    ];
    for path in &vap_paths {
        let content = std::fs::read_to_string(path)
            .unwrap_or_else(|err| panic!("read {}: {err}", path.display()));
        let compact: String = content.split_whitespace().collect::<Vec<_>>().join(" ");
        assert!(
            compact.contains(
                "variables.confidentialPod && has(v.emptyDir.medium) && v.emptyDir.medium == 'Memory' && has(v.emptyDir.sizeLimit) && string(v.emptyDir.sizeLimit) == '64Mi'"
            ),
            "{}: confidentialPod must keep 64Mi Memory runtime-state",
            path.display()
        );
        assert!(
            compact.contains(
                "variables.standardBlockPod && (!has(v.emptyDir.medium) || v.emptyDir.medium == '') && has(v.emptyDir.sizeLimit) && isQuantity(string(v.emptyDir.sizeLimit)) && quantity(string(v.emptyDir.sizeLimit)).isGreaterThan(quantity('0')) && !quantity(string(v.emptyDir.sizeLimit)).isGreaterThan(quantity('66Gi'))"
            ),
            "{}: standardBlockPod must allow disk-backed bounded (<= 66Gi) runtime-state emptyDir",
            path.display()
        );
        assert!(
            compact.contains("(!variables.standardBlockPod || ( !variables.standardOciPull &&"),
            "{}: standardBlockPod must continue forbidding standardOciPull",
            path.display()
        );
    }

    // Rendered Block runtime-state sizeLimit across the full MEMORY_MIB_RANGE
    // stays disk-backed (no medium) and within the VAP's (0, 66Gi] bound.
    const VAP_MAX_MIB: i64 = 66 * 1024;
    for memory_mib in [128_i64, 8_192, 65_536] {
        let block_opts = TemplateOpts {
            disk_gib: 30,
            memory_mib,
            workspace_storage_class: "linstor-standard-block".into(),
            standard_storage_layout: super::StandardStorageLayout::Block,
            ..opts()
        };
        super::standard::validate(&block_opts).unwrap();
        let rendered = render_sandbox_template(NAMESPACE, &block_opts);
        let volumes = rendered["spec"]["podTemplate"]["spec"]["volumes"]
            .as_array()
            .unwrap();
        let runtime_state = volumes
            .iter()
            .find(|v| v["name"] == "runtime-state")
            .expect("Block standard Pod must declare runtime-state volume");
        assert!(
            runtime_state["emptyDir"].get("medium").is_none(),
            "Block runtime-state must be disk-backed (no medium) for memory_mib={memory_mib}"
        );
        let size_limit = runtime_state["emptyDir"]["sizeLimit"]
            .as_str()
            .expect("Block runtime-state must set sizeLimit");
        let mib: i64 = size_limit
            .strip_suffix("Mi")
            .expect("Block runtime-state sizeLimit must be in Mi")
            .parse()
            .unwrap();
        assert!(
            mib > 0 && mib <= VAP_MAX_MIB,
            "Block runtime-state sizeLimit {size_limit} must stay within (0, {VAP_MAX_MIB}Mi]"
        );
    }
}
