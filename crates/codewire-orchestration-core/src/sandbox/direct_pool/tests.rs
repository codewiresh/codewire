use serde_json::json;

use super::*;
use crate::sandbox::template::{
    DOCKER_MODE_NONE, GatewayPeer, HostedEgressTemplate, RUNTIME_PROFILE_GVISOR,
    RUNTIME_PROFILE_RUNC, TemplateOpts,
};
use crate::sandbox::warm_pool::render_warm_pool;

fn base_pool_opts(profile: &str) -> TemplateOpts {
    let mut opts = TemplateOpts {
        image: "ghcr.io/codewiresh/workspace@sha256:1111111111111111111111111111111111111111111111111111111111111111".to_owned(),
        support_image: "ghcr.io/codewiresh/daemon@sha256:2222222222222222222222222222222222222222222222222222222222222222".to_owned(),
        runtime_profile: profile.to_owned(),
        docker_mode: DOCKER_MODE_NONE.to_owned(),
        cpu_millicores: 1000,
        memory_mib: 2048,
        disk_gib: 5,
        workspace_storage_class: "standard".to_owned(),
        server_namespace: "dev".to_owned(),
        workspace_binding_url: "https://codewire-orchestration.dev.svc.cluster.local:8087".to_owned(),
        ..TemplateOpts::default()
    };
    if profile == RUNTIME_PROFILE_GVISOR {
        crate::egress::gateway_check::assume_verified();
        opts.network_policy_management = "application".to_owned();
        opts.hosted_egress = Some(HostedEgressTemplate {
            stream_addr: "10.96.0.10:8089".to_owned(),
            binding_addr: "10.96.0.11:8087".to_owned(),
            gateway_addr: "10.96.0.12:443".to_owned(),
            derp_addr: "derp.example.test=10.96.0.13:8443".to_owned(),
            derp_tls_port: 8443,
            cluster_dns_ip: "10.96.0.10".to_owned(),
            fence_revision: "rev-1".to_owned(),
            udp_relay_peers: Vec::new(),
            oci_mirror_addr: None,
            gateway: GatewayPeer {
                namespace: "envoy-gateway-system".to_owned(),
                gateway_name: "codewire-public".to_owned(),
                gateway_namespace: "dev".to_owned(),
                port: 443,
            },
        });
    }
    opts
}

#[test]
fn slot_name_validates_pool_and_hex_suffix() {
    let pool = "cw-pool-1000m-2048mi-5gi-a1b2c3d4";
    assert_eq!(
        slot_name(pool, "deadbeef").unwrap(),
        "cw-dpool-1000m-2048mi-5gi-a1b2c3d4-deadbeef"
    );
    assert_eq!(
        slot_pvc_name("cw-dpool-1000m-2048mi-5gi-a1b2c3d4-deadbeef"),
        "cw-dpool-1000m-2048mi-5gi-a1b2c3d4-deadbeef-workspace"
    );
    assert!(slot_name("not-a-pool", "deadbeef").is_err());
    assert!(slot_name(pool, "DEADBEEF").is_err());
    assert!(slot_name(pool, "short").is_err());
}

#[test]
fn direct_pool_supports_at_least_128_members() {
    const { assert!(MAX_DIRECT_POOL_MEMBERS >= 128) };
}

#[test]
fn render_direct_slot_objects_pool_mode_and_start_mode_for_runc_and_gvisor() {
    for profile in [RUNTIME_PROFILE_RUNC, RUNTIME_PROFILE_GVISOR] {
        let opts = base_pool_opts(profile);
        let rendered = render_warm_pool("dev-sandboxes", &opts, profile == RUNTIME_PROFILE_RUNC)
            .expect("render warm pool");
        let slot = slot_name(&rendered.name, "0123abcd").unwrap();

        // Pool mode: unlabeled, 1:1 PVC tie, zero ownerReferences.
        let pool_objs = render_direct_slot_objects(
            "dev-sandboxes",
            &rendered.name,
            &rendered.revision,
            &slot,
            &rendered.template,
            None,
        )
        .expect("render pool slot");

        assert_eq!(pool_objs.pvc_name, format!("{slot}-workspace"));
        assert!(pool_objs.pvc.metadata.owner_references.is_none());
        assert!(pool_objs.pod.metadata.owner_references.is_none());

        let pod_labels = pool_objs.pod.metadata.labels.as_ref().unwrap();
        assert_eq!(
            pod_labels.get(DIRECT_WARM_POOL_LABEL).map(String::as_str),
            Some(rendered.name.as_str())
        );
        assert_eq!(
            pod_labels.get(LABEL_TYPE).map(String::as_str),
            Some("workspace")
        );
        assert!(!pod_labels.contains_key(LABEL_CLAIMED));
        assert!(!pod_labels.contains_key(LABEL_ENV_ID));
        assert!(!pod_labels.contains_key(LABEL_ORG_ID));
        assert!(!pod_labels.contains_key(LABEL_OPERATION_GENERATION));
        if profile == RUNTIME_PROFILE_GVISOR {
            assert_eq!(
                pod_labels.get("codewire.sh/egress").map(String::as_str),
                Some("broker")
            );
            assert_eq!(
                pod_labels.get(RUNTIME_PROFILE_LABEL).map(String::as_str),
                Some(RUNTIME_PROFILE_GVISOR),
                "gvisor direct Pods must carry codewire.sh/runtime-profile=gvisor so cw-direct-warm-claimed excludes them"
            );
        } else {
            assert!(
                !pod_labels.contains_key(RUNTIME_PROFILE_LABEL),
                "non-gvisor direct Pods must omit codewire.sh/runtime-profile"
            );
        }
        let pod_annotations = pool_objs.pod.metadata.annotations.as_ref().unwrap();
        assert_eq!(
            pod_annotations
                .get("codewire.sh/workspace")
                .map(String::as_str),
            Some("true"),
            "direct pool/cold Pods must preserve codewire.sh/workspace=true for Kyverno/VAP admission"
        );
        assert_eq!(
            pod_annotations
                .get(POOL_REVISION_ANNOTATION)
                .map(String::as_str),
            Some(rendered.revision.as_str())
        );
        if profile == RUNTIME_PROFILE_GVISOR {
            assert_eq!(
                pod_annotations
                    .get("codewire.sh/egress-fence-revision")
                    .map(String::as_str),
                Some("rev-1")
            );
        }

        let volumes = pool_objs
            .pod
            .spec
            .as_ref()
            .unwrap()
            .volumes
            .as_ref()
            .unwrap();
        let ws_vol = volumes
            .iter()
            .find(|v| v.name == "workspace")
            .expect("workspace volume");
        assert_eq!(
            ws_vol
                .persistent_volume_claim
                .as_ref()
                .expect("pvc source")
                .claim_name,
            pool_objs.pvc_name
        );

        // Start-from-stopped mode: stamps all 3 identity labels.
        let start_objs = render_direct_slot_objects(
            "dev-sandboxes",
            &rendered.name,
            &rendered.revision,
            &slot,
            &rendered.template,
            Some(StartIdentity {
                environment_id: "11111111-1111-1111-1111-111111111111",
                organization_id: "org-1",
                operation_generation: 3,
            }),
        )
        .expect("render start slot");
        let start_labels = start_objs.pod.metadata.labels.as_ref().unwrap();
        assert_eq!(
            start_labels.get(LABEL_CLAIMED).map(String::as_str),
            Some("true")
        );
        assert_eq!(
            start_labels.get(LABEL_ENV_ID).map(String::as_str),
            Some("11111111-1111-1111-1111-111111111111")
        );
        assert_eq!(
            start_labels.get(LABEL_ORG_ID).map(String::as_str),
            Some("org-1")
        );
        assert_eq!(
            start_labels
                .get(LABEL_OPERATION_GENERATION)
                .map(String::as_str),
            Some("3")
        );
    }
}

#[test]
fn identity_label_patch_fences_uid_and_escapes_slashes() {
    let patch = identity_label_json_patch(
        "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
        "11111111-1111-1111-1111-111111111111",
        "org-42",
        2,
    );
    assert_eq!(
        patch,
        json!([
            { "op": "test", "path": "/metadata/uid", "value": "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa" },
            { "op": "add", "path": "/metadata/labels/codewire.sh~1claimed", "value": "true" },
            { "op": "add", "path": "/metadata/labels/codewire.sh~1environment-id", "value": "11111111-1111-1111-1111-111111111111" },
            { "op": "add", "path": "/metadata/labels/codewire.sh~1org-id", "value": "org-42" },
            { "op": "add", "path": "/metadata/labels/codewire.sh~1environment-operation-generation", "value": "2" },
        ])
    );
}

fn ready_direct_slot_fixture(
    profile: &str,
) -> (
    store::WarmPoolSlotRow,
    Pod,
    PersistentVolumeClaim,
    crate::runtime::RuntimeFacts,
    TemplateOpts,
) {
    use k8s_openapi::api::core::v1::{
        ContainerStatus, PersistentVolumeClaimStatus, PodCondition, PodStatus,
    };

    let opts = base_pool_opts(profile);
    let rendered = render_warm_pool("dev-sandboxes", &opts, profile == RUNTIME_PROFILE_RUNC)
        .expect("render warm pool");
    let slot = slot_name(&rendered.name, "0123abcd").unwrap();
    let mut objs = render_direct_slot_objects(
        "dev-sandboxes",
        &rendered.name,
        &rendered.revision,
        &slot,
        &rendered.template,
        None,
    )
    .expect("render slot");

    let pod_uid = "11111111-2222-4333-8444-555555555555".to_owned();
    let pvc_uid = "66666666-7777-4888-8999-aaaaaaaaaaaa".to_owned();

    objs.pod.metadata.uid = Some(pod_uid.clone());
    let spec = objs.pod.spec.as_ref().unwrap();
    let container_statuses = spec
        .containers
        .iter()
        .map(|c| ContainerStatus {
            name: c.name.clone(),
            image: c.image.clone().unwrap_or_default(),
            image_id: c.image.clone().unwrap_or_default(),
            ready: true,
            ..Default::default()
        })
        .collect();
    let init_container_statuses = spec
        .init_containers
        .as_deref()
        .unwrap_or_default()
        .iter()
        .map(|c| ContainerStatus {
            name: c.name.clone(),
            image: c.image.clone().unwrap_or_default(),
            image_id: c.image.clone().unwrap_or_default(),
            ready: true,
            ..Default::default()
        })
        .collect();
    objs.pod.status = Some(PodStatus {
        phase: Some("Running".to_owned()),
        pod_ip: Some("10.42.0.99".to_owned()),
        conditions: Some(vec![PodCondition {
            type_: "Ready".to_owned(),
            status: "True".to_owned(),
            ..Default::default()
        }]),
        container_statuses: Some(container_statuses),
        init_container_statuses: Some(init_container_statuses),
        ..Default::default()
    });

    objs.pvc.metadata.uid = Some(pvc_uid.clone());
    objs.pvc.status = Some(PersistentVolumeClaimStatus {
        phase: Some("Bound".to_owned()),
        ..Default::default()
    });

    let row = store::WarmPoolSlotRow {
        pod_uid,
        namespace: "dev-sandboxes".to_owned(),
        pod_name: objs.slot_name,
        pod_ip: String::new(),
        node_name: String::new(),
        pool_name: rendered.name,
        pool_revision: rendered.revision,
        rollout_family: String::new(),
        shape: "1000m-2048mi-5gi".to_owned(),
        runtime_profile: profile.to_owned(),
        workspace_pvc_name: objs.pvc_name,
        workspace_pvc_uid: pvc_uid,
        storage_layout: opts.standard_storage_layout.as_str().to_owned(),
        state: "warming".to_owned(),
        daemon_parked_at: None,
        leased_environment_id: None,
    };
    let expected_runtime = attest::expected_runtime_facts_from_template(&rendered.template);
    (row, objs.pod, objs.pvc, expected_runtime, opts)
}

#[test]
fn attest_warming_slot_accepts_valid_runc_and_gvisor_and_rejects_security_tampering() {
    use k8s_openapi::apimachinery::pkg::apis::meta::v1::OwnerReference;

    for (profile, hosted_egress) in [
        (RUNTIME_PROFILE_RUNC, false),
        (RUNTIME_PROFILE_GVISOR, true),
    ] {
        let (slot, pod, pvc, expected_runtime, opts) = ready_direct_slot_fixture(profile);

        // Positive case: full attestation passes and returns live Pod IP.
        assert_eq!(
            attest::attest_warming_slot(
                &slot,
                &pod,
                &pvc,
                &expected_runtime,
                &opts,
                hosted_egress,
                true,
            ),
            Ok("10.42.0.99".to_owned()),
            "profile {profile} must pass attestation"
        );

        // Negative 1: hosted egress requires verified cw-direct-warm-pool NetworkPolicy.
        if hosted_egress {
            assert_eq!(
                attest::attest_warming_slot(
                    &slot,
                    &pod,
                    &pvc,
                    &expected_runtime,
                    &opts,
                    true,
                    false,
                ),
                Err("direct_pool_network_policy_unverified")
            );
        }

        // Negative 2: Pod carrying ownerReferences is rejected.
        let mut owned_pod = pod.clone();
        owned_pod.metadata.owner_references = Some(vec![OwnerReference {
            api_version: "v1".to_owned(),
            kind: "ReplicaSet".to_owned(),
            name: "rs-1".to_owned(),
            uid: "rs-uid-1".to_owned(),
            controller: Some(true),
            ..Default::default()
        }]);
        assert_eq!(
            attest::attest_warming_slot(
                &slot,
                &owned_pod,
                &pvc,
                &expected_runtime,
                &opts,
                hosted_egress,
                true,
            ),
            Err("pod_has_owner_references")
        );

        // Negative 3: Unclaimed Pod carrying environment-id label is rejected.
        let mut labeled_pod = pod.clone();
        labeled_pod
            .metadata
            .labels
            .as_mut()
            .unwrap()
            .insert(LABEL_ENV_ID.to_owned(), "env-spoof".to_owned());
        assert_eq!(
            attest::attest_warming_slot(
                &slot,
                &labeled_pod,
                &pvc,
                &expected_runtime,
                &opts,
                hosted_egress,
                true,
            ),
            Err("unclaimed_pod_carries_identity_or_forbidden_label")
        );

        // Negative 4: Node imageID digest mismatch is rejected.
        let mut tampered_digest_pod = pod.clone();
        tampered_digest_pod
            .status
            .as_mut()
            .unwrap()
            .container_statuses
            .as_mut()
            .unwrap()[0]
            .image_id =
            "ghcr.io/codewiresh/workspace@sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
                .to_owned();
        assert_eq!(
            attest::attest_warming_slot(
                &slot,
                &tampered_digest_pod,
                &pvc,
                &expected_runtime,
                &opts,
                hosted_egress,
                true,
            ),
            Err("images_or_digests_mismatch")
        );

        // Negative 5: Unbound PVC is rejected.
        let mut pending_pvc = pvc.clone();
        pending_pvc.status.as_mut().unwrap().phase = Some("Pending".to_owned());
        assert_eq!(
            attest::attest_warming_slot(
                &slot,
                &pod,
                &pending_pvc,
                &expected_runtime,
                &opts,
                hosted_egress,
                true,
            ),
            Err("pvc_not_bound")
        );

        // Negative 6: PVC UID mismatch is rejected.
        let mut wrong_uid_pvc = pvc.clone();
        wrong_uid_pvc.metadata.uid = Some("99999999-9999-4999-8999-999999999999".to_owned());
        assert_eq!(
            attest::attest_warming_slot(
                &slot,
                &pod,
                &wrong_uid_pvc,
                &expected_runtime,
                &opts,
                hosted_egress,
                true,
            ),
            Err("pvc_uid_mismatch")
        );

        // Negative 7: Wrong serviceAccountName is rejected.
        let mut wrong_sa_pod = pod.clone();
        wrong_sa_pod.spec.as_mut().unwrap().service_account_name = Some("default".to_owned());
        assert_eq!(
            attest::attest_warming_slot(
                &slot,
                &wrong_sa_pod,
                &pvc,
                &expected_runtime,
                &opts,
                hosted_egress,
                true,
            ),
            Err("service_account_mismatch")
        );

        // Negative 8: Wrong namespace on Pod or PVC is rejected.
        let mut wrong_ns_pod = pod.clone();
        wrong_ns_pod.metadata.namespace = Some("other-ns".to_owned());
        assert_eq!(
            attest::attest_warming_slot(
                &slot,
                &wrong_ns_pod,
                &pvc,
                &expected_runtime,
                &opts,
                hosted_egress,
                true,
            ),
            Err("pod_namespace_mismatch")
        );

        // Negative 9: Arbitrary stray label on unclaimed Pod is rejected (strict allowlist).
        let mut stray_label_pod = pod.clone();
        stray_label_pod
            .metadata
            .labels
            .as_mut()
            .unwrap()
            .insert("app".to_owned(), "other-service".to_owned());
        assert_eq!(
            attest::attest_warming_slot(
                &slot,
                &stray_label_pod,
                &pvc,
                &expected_runtime,
                &opts,
                hosted_egress,
                true,
            ),
            Err("unclaimed_pod_carries_identity_or_forbidden_label")
        );
    }
}

#[test]
fn gvisor_isolation_rejects_egress_tunnel_tampering_and_renamed_or_mixed_egress_jwt() {
    use crate::workspace_binding::checks::pool_member_isolated;

    let (_slot, pod, _pvc, _expected_runtime, opts) =
        ready_direct_slot_fixture(RUNTIME_PROFILE_GVISOR);
    let base_spec = serde_json::to_value(pod.spec.as_ref().unwrap()).unwrap();
    assert_eq!(pool_member_isolated(&base_spec, &opts), Ok(()));

    // 0. Kubernetes apiserver-defaulted fieldRef.apiVersion: "v1" is accepted,
    // while unexpected fieldRef keys or non-v1 apiVersion are rejected.
    let mut apiserver_defaulted = base_spec.clone();
    apiserver_defaulted["initContainers"][0]["env"][2]["valueFrom"]["fieldRef"]["apiVersion"] =
        serde_json::json!("v1");
    assert_eq!(pool_member_isolated(&apiserver_defaulted, &opts), Ok(()));

    let mut bad_field_ref = apiserver_defaulted;
    bad_field_ref["initContainers"][0]["env"][2]["valueFrom"]["fieldRef"]["extra"] =
        serde_json::json!("nope");
    assert!(pool_member_isolated(&bad_field_ref, &opts).is_err());

    // 1. Missing drop: ["ALL"] on egress-tunnel is rejected.
    let mut no_drop = base_spec.clone();
    no_drop["initContainers"][0]["securityContext"]["capabilities"]
        .as_object_mut()
        .unwrap()
        .remove("drop");
    assert!(pool_member_isolated(&no_drop, &opts).is_err());

    // 2. Extra LD_PRELOAD env on egress-tunnel is rejected.
    let mut ld_preload = base_spec.clone();
    ld_preload["initContainers"][0]["env"]
        .as_array_mut()
        .unwrap()
        .push(serde_json::json!({"name": "LD_PRELOAD", "value": "/tmp/evil.so"}));
    assert!(pool_member_isolated(&ld_preload, &opts).is_err());

    // 3. Extra volumeMount on egress-tunnel is rejected.
    let mut extra_mount = base_spec.clone();
    extra_mount["initContainers"][0]["volumeMounts"]
        .as_array_mut()
        .unwrap()
        .push(serde_json::json!({"name": "workspace", "mountPath": "/usr/local/bin"}));
    assert!(pool_member_isolated(&extra_mount, &opts).is_err());

    // 4. Renamed projected volume carrying EGRESS_TOKEN_AUDIENCE mounted into workspace is rejected.
    let mut renamed_jwt = base_spec.clone();
    renamed_jwt["volumes"]
        .as_array_mut()
        .unwrap()
        .push(serde_json::json!({
            "name": "alt-egress-jwt",
            "projected": {
                "sources": [{
                    "serviceAccountToken": {
                        "audience": codewire_daemon_proto::EGRESS_TOKEN_AUDIENCE,
                        "path": "token",
                        "expirationSeconds": 3600,
                    }
                }]
            }
        }));
    renamed_jwt["containers"][0]["volumeMounts"]
        .as_array_mut()
        .unwrap()
        .push(serde_json::json!({"name": "alt-egress-jwt", "mountPath": "/tmp/jwt"}));
    assert!(pool_member_isolated(&renamed_jwt, &opts).is_err());

    // 5. Mixed-audience projected volume (workspace + egress) is rejected.
    let mut mixed_jwt = base_spec.clone();
    for v in mixed_jwt["volumes"].as_array_mut().unwrap() {
        if v["name"] == crate::sandbox::template::HOSTED_EGRESS_TOKEN_VOLUME {
            v["projected"]["sources"]
                .as_array_mut()
                .unwrap()
                .push(serde_json::json!({
                    "serviceAccountToken": {
                        "audience": codewire_daemon_proto::CREDENTIAL_WORKSPACE_TOKEN_AUDIENCE,
                        "path": "cred",
                        "expirationSeconds": 3600,
                    }
                }));
        }
    }
    assert!(pool_member_isolated(&mixed_jwt, &opts).is_err());

    // 6. Writable egress-trust mount in workspace is rejected.
    let mut writable_trust = base_spec;
    for m in writable_trust["containers"][0]["volumeMounts"]
        .as_array_mut()
        .unwrap()
    {
        if m["name"] == crate::sandbox::template::GVISOR_EGRESS_TRUST_VOLUME {
            m.as_object_mut().unwrap().remove("readOnly");
        }
    }
    assert!(pool_member_isolated(&writable_trust, &opts).is_err());
}

#[test]
fn start_from_stopped_rendered_from_sandbox_template_includes_pool_revision_env() {
    let opts = base_pool_opts(RUNTIME_PROFILE_RUNC);
    let template = crate::sandbox::template::render_sandbox_template("dev-sandboxes", &opts);
    let rev = crate::sandbox::warm_pool::pool_revision(&template["spec"]);
    let pool_name = "cw-pool-1000m-2048mi-5gi-12345678";
    let slot = "cw-dpool-1000m-2048mi-5gi-12345678-deadbeef";
    let objs = render_direct_slot_objects(
        "dev-sandboxes",
        pool_name,
        &rev,
        slot,
        &template,
        Some(StartIdentity {
            environment_id: "env-start-1",
            organization_id: "org-1",
            operation_generation: 3,
        }),
    )
    .expect("render Start-from-stopped slot from render_sandbox_template");
    let member = crate::runtime::kubernetes::observation::member_facts(&objs.pod).unwrap();
    assert!(attest::workspace_has_exact_pool_revision_env(&member, &rev));
    assert_eq!(
        member
            .annotations
            .get(crate::sandbox::warm_pool::POOL_REVISION_ANNOTATION)
            .map(String::as_str),
        Some(rev.as_str())
    );
}

#[test]
fn cold_pool_name_validates_shape_and_revision() {
    let rev = "a1b2c3d4".repeat(8);
    let shape = crate::sandbox::warm_pool::WorkspaceShape {
        cpu_millicores: 2000,
        memory_mib: 4096,
        disk_gib: 20,
    };
    assert_eq!(
        cold_pool_name(shape, &rev).unwrap(),
        "cw-pool-2000m-4096mi-20gi-a1b2c3d4"
    );
    assert!(cold_pool_name(shape, "short").is_err());
    assert!(
        cold_pool_name(
            crate::sandbox::warm_pool::WorkspaceShape {
                cpu_millicores: 0,
                memory_mib: 4096,
                disk_gib: 20,
            },
            &rev,
        )
        .is_err()
    );
}

fn standard_cold_opts(
    image: &str,
    snapshot: Option<&str>,
    vm_restore_generation: Option<u64>,
) -> TemplateOpts {
    crate::egress::gateway_check::assume_verified();
    let runtime = crate::sandbox::template::StandardRuntime::from_config(
        "ghcr.io/codewiresh/pod-runtime@sha256:3333333333333333333333333333333333333333333333333333333333333333",
        &[crate::sandbox::runtime_config::WorkspaceDiskConfig {
            workspace_image: "ghcr.io/codewiresh/workspace@sha256:1111111111111111111111111111111111111111111111111111111111111111".to_owned(),
            disk_image: "ghcr.io/codewiresh/disk@sha256:4444444444444444444444444444444444444444444444444444444444444444".to_owned(),
            verity_root_hash: "a".repeat(64),
            verity_salt: "b".repeat(32),
            dm_verity_root_hash: None,
            dm_verity_data_blocks: None,
        }],
    )
    .unwrap()
    .with_arbitrary_images(true);
    TemplateOpts {
        image: image.to_owned(),
        support_image: "ghcr.io/codewiresh/daemon@sha256:2222222222222222222222222222222222222222222222222222222222222222".to_owned(),
        runtime_profile: crate::sandbox::template::RUNTIME_PROFILE_STANDARD.to_owned(),
        docker_mode: DOCKER_MODE_NONE.to_owned(),
        cpu_millicores: 2000,
        memory_mib: 4096,
        disk_gib: 20,
        workspace_storage_class: "standard".to_owned(),
        server_namespace: "dev".to_owned(),
        workspace_binding_url: "https://codewire-orchestration.dev.svc.cluster.local:8087".to_owned(),
        network_policy_management: "application".to_owned(),
        standard_runtime: Some(runtime),
        workspace_source_snapshot: snapshot.map(str::to_owned),
        vm_restore_generation,
        hosted_egress: Some(HostedEgressTemplate {
            stream_addr: "10.96.0.10:8089".to_owned(),
            binding_addr: "10.96.0.11:8087".to_owned(),
            gateway_addr: "10.96.0.12:443".to_owned(),
            derp_addr: "derp.example.test=10.96.0.13:8443".to_owned(),
            derp_tls_port: 8443,
            cluster_dns_ip: "10.96.0.10".to_owned(),
            fence_revision: "rev-1".to_owned(),
            udp_relay_peers: Vec::new(),
            oci_mirror_addr: None,
            gateway: GatewayPeer {
                namespace: "envoy-gateway-system".to_owned(),
                gateway_name: "codewire-public".to_owned(),
                gateway_namespace: "dev".to_owned(),
                port: 443,
            },
        }),
        ..TemplateOpts::default()
    }
}

fn pod_workspace_env(pod: &Pod) -> BTreeMap<String, String> {
    pod.spec
        .as_ref()
        .unwrap()
        .containers
        .iter()
        .find(|c| c.name == "workspace")
        .unwrap()
        .env
        .as_deref()
        .unwrap_or_default()
        .iter()
        .filter_map(|e| Some((e.name.clone(), e.value.clone()?)))
        .collect()
}

fn mark_pod_running_with_image_ids(pod: &mut Pod) {
    use k8s_openapi::api::core::v1::{ContainerStatus, PodStatus};

    let spec = pod.spec.as_ref().unwrap();
    let container_statuses = spec
        .containers
        .iter()
        .map(|c| ContainerStatus {
            name: c.name.clone(),
            image: c.image.clone().unwrap_or_default(),
            image_id: c.image.clone().unwrap_or_default(),
            ready: true,
            ..Default::default()
        })
        .collect();
    pod.status = Some(PodStatus {
        phase: Some("Running".to_owned()),
        pod_ip: Some("10.42.0.99".to_owned()),
        container_statuses: Some(container_statuses),
        ..Default::default()
    });
}

#[test]
fn render_direct_cold_standard_canonical_custom_oci_pull_and_snapshot_restore() {
    let shape = crate::sandbox::warm_pool::WorkspaceShape {
        cpu_millicores: 2000,
        memory_mib: 4096,
        disk_gib: 20,
    };
    let id = StartIdentity {
        environment_id: "11111111-1111-4111-8111-111111111111",
        organization_id: "org-1",
        operation_generation: 1,
    };

    // 1. Canonical cold standard create: CODEWIRE_VM_STATE=new, identity labels stamped, no dataSource.
    let canonical_opts = standard_cold_opts(
        "ghcr.io/codewiresh/workspace@sha256:1111111111111111111111111111111111111111111111111111111111111111",
        None,
        None,
    );
    let canonical_tpl =
        crate::sandbox::template::render_sandbox_template("dev-sandboxes", &canonical_opts);
    let canonical_rev = crate::sandbox::warm_pool::pool_revision(&canonical_tpl["spec"]);
    let canonical_pool = cold_pool_name(shape, &canonical_rev).unwrap();
    let canonical_slot = slot_name(&canonical_pool, "deadbeef").unwrap();
    let mut canonical_objs = render_direct_cold_slot_objects(
        "dev-sandboxes",
        &canonical_pool,
        &canonical_rev,
        &canonical_slot,
        &canonical_tpl,
        id.clone(),
    )
    .unwrap();
    mark_pod_running_with_image_ids(&mut canonical_objs.pod);
    assert!(
        canonical_objs
            .pvc
            .spec
            .as_ref()
            .unwrap()
            .data_source
            .is_none()
    );
    let canonical_env = pod_workspace_env(&canonical_objs.pod);
    assert_eq!(
        canonical_env.get("CODEWIRE_VM_STATE").map(String::as_str),
        Some("new")
    );
    assert!(!canonical_env.contains_key("CODEWIRE_IMAGE_SOURCE"));
    assert_eq!(
        canonical_objs
            .pod
            .metadata
            .labels
            .as_ref()
            .unwrap()
            .get(LABEL_ENV_ID)
            .map(String::as_str),
        Some(id.environment_id)
    );
    let canonical_member =
        crate::runtime::kubernetes::observation::member_facts(&canonical_objs.pod).unwrap();
    let canonical_expected = attest::expected_runtime_facts_from_template(&canonical_tpl);
    assert_eq!(
        attest::attest_direct_member_security(
            &canonical_member,
            &canonical_expected,
            &canonical_opts,
            true,
            true,
        ),
        Ok(())
    );

    // 2. Custom-image oci-pull create: CODEWIRE_IMAGE_SOURCE=oci-pull, CODEWIRE_WORKSPACE_INIT=auto,
    // CODEWIRE_VM_STATE=new, no image-disk volume, passes security attestation.
    let oci_opts = standard_cold_opts("ubuntu:24.04", None, None);
    let oci_tpl = crate::sandbox::template::render_sandbox_template("dev-sandboxes", &oci_opts);
    let oci_rev = crate::sandbox::warm_pool::pool_revision(&oci_tpl["spec"]);
    let oci_pool = cold_pool_name(shape, &oci_rev).unwrap();
    let oci_slot = slot_name(&oci_pool, "cafebabe").unwrap();
    let mut oci_objs = render_direct_cold_slot_objects(
        "dev-sandboxes",
        &oci_pool,
        &oci_rev,
        &oci_slot,
        &oci_tpl,
        id.clone(),
    )
    .unwrap();
    mark_pod_running_with_image_ids(&mut oci_objs.pod);
    let oci_env = pod_workspace_env(&oci_objs.pod);
    assert_eq!(
        oci_env.get("CODEWIRE_IMAGE_SOURCE").map(String::as_str),
        Some("oci-pull")
    );
    assert_eq!(
        oci_env.get("CODEWIRE_WORKSPACE_INIT").map(String::as_str),
        Some("auto")
    );
    assert_eq!(
        oci_env.get("CODEWIRE_VM_STATE").map(String::as_str),
        Some("new")
    );
    assert!(
        !oci_env.contains_key("CODEWIRE_WORKSPACE_POOL_REVISION"),
        "oci-pull direct cold Pod must omit CODEWIRE_WORKSPACE_POOL_REVISION so Kyverno warmPool stays false"
    );
    assert!(
        !oci_objs
            .pod
            .spec
            .as_ref()
            .unwrap()
            .volumes
            .as_deref()
            .unwrap_or_default()
            .iter()
            .any(|v| v.name == "image-disk")
    );
    let oci_member = crate::runtime::kubernetes::observation::member_facts(&oci_objs.pod).unwrap();
    assert!(attest::workspace_pool_revision_env_matches(
        &oci_member,
        &oci_opts,
        &oci_rev
    ));
    assert!(attest::workspace_pool_revision_env_matches(
        &canonical_member,
        &canonical_opts,
        &canonical_rev
    ));
    let oci_expected = attest::expected_runtime_facts_from_template(&oci_tpl);
    assert_eq!(
        attest::attest_direct_member_security(&oci_member, &oci_expected, &oci_opts, true, true),
        Ok(())
    );
    assert!(attest::pod_is_started_with_images(&oci_objs.pod));

    // 3. Snapshot-restore live fork: PVC dataSource points to VolumeSnapshot cw-snap-...,
    // CODEWIRE_VM_STATE=existing, CODEWIRE_VM_RESTORE_GENERATION=7, passes security attestation.
    let snap_name = "cw-snap-22222222-2222-4222-8222-222222222222";
    let snap_opts = standard_cold_opts(
        "ghcr.io/codewiresh/workspace@sha256:1111111111111111111111111111111111111111111111111111111111111111",
        Some(snap_name),
        Some(7),
    );
    let snap_tpl = crate::sandbox::template::render_sandbox_template("dev-sandboxes", &snap_opts);
    let snap_rev = crate::sandbox::warm_pool::pool_revision(&snap_tpl["spec"]);
    let snap_pool = cold_pool_name(shape, &snap_rev).unwrap();
    let snap_slot = slot_name(&snap_pool, "01234567").unwrap();
    let mut snap_objs = render_direct_cold_slot_objects(
        "dev-sandboxes",
        &snap_pool,
        &snap_rev,
        &snap_slot,
        &snap_tpl,
        id,
    )
    .unwrap();
    mark_pod_running_with_image_ids(&mut snap_objs.pod);
    let ds = snap_objs
        .pvc
        .spec
        .as_ref()
        .unwrap()
        .data_source
        .as_ref()
        .expect("snapshot restore PVC must carry dataSource");
    assert_eq!(ds.api_group.as_deref(), Some("snapshot.storage.k8s.io"));
    assert_eq!(ds.kind, "VolumeSnapshot");
    assert_eq!(ds.name, snap_name);
    let snap_env = pod_workspace_env(&snap_objs.pod);
    assert_eq!(
        snap_env.get("CODEWIRE_VM_STATE").map(String::as_str),
        Some("existing")
    );
    assert_eq!(
        snap_env
            .get("CODEWIRE_VM_RESTORE_GENERATION")
            .map(String::as_str),
        Some("7")
    );
    let snap_member =
        crate::runtime::kubernetes::observation::member_facts(&snap_objs.pod).unwrap();
    let snap_expected = attest::expected_runtime_facts_from_template(&snap_tpl);
    assert_eq!(
        attest::attest_direct_member_security(&snap_member, &snap_expected, &snap_opts, true, true),
        Ok(())
    );
}

#[test]
fn render_and_attest_direct_confidential_sev_snp_slot_and_reject_pooling_or_tampering() {
    let mut opts = standard_cold_opts(
        "ghcr.io/codewiresh/workspace@sha256:1111111111111111111111111111111111111111111111111111111111111111",
        None,
        None,
    );
    opts.runtime_profile = crate::sandbox::template::RUNTIME_PROFILE_CONFIDENTIAL.to_owned();
    opts.environment_id = "11111111-1111-4111-8111-111111111111".to_owned();
    opts.organization_id = "org-conf".to_owned();
    opts.confidential_storage_manifest_uri = format!(
        "kbs:///default/codewire-storage-manifests/sha256-{}",
        "1".repeat(64)
    );
    opts.confidential_cw_runtime_catalog_sha256 = Some("2".repeat(64));
    opts.kata_coco_kbs_url = "https://10.96.0.10:8080".to_owned();
    opts.kata_coco_kbs_peer = Some(
        crate::sandbox::template::KbsPeer::parse(
            "codewire-trustee:app.kubernetes.io/name=codewire-trustee-kbs",
        )
        .expect("valid kbs peer"),
    );
    opts.kata_coco_kbs_ca_pem =
        "-----BEGIN CERTIFICATE-----\nTESTKBSCA\n-----END CERTIFICATE-----\n".to_owned();
    opts.measured_binding_roots =
        "-----BEGIN CERTIFICATE-----\nTESTBINDROOT\n-----END CERTIFICATE-----\n".to_owned();

    let tpl = crate::sandbox::template::render_sandbox_template("dev-sandboxes", &opts);
    let rev = crate::sandbox::warm_pool::pool_revision(&tpl["spec"]);
    let shape = crate::sandbox::warm_pool::WorkspaceShape {
        cpu_millicores: 2000,
        memory_mib: 4096,
        disk_gib: 20,
    };
    let pool = cold_pool_name(shape, &rev).unwrap();
    let slot = slot_name(&pool, "cafebabe").unwrap();

    // Confidential direct Pods are never pooled (start_identity: None is refused).
    assert!(
        render_direct_slot_objects("dev-sandboxes", &pool, &rev, &slot, &tpl, None).is_err(),
        "confidential direct Pods must never render in pool mode"
    );

    let id = StartIdentity {
        environment_id: "11111111-1111-4111-8111-111111111111",
        organization_id: "org-conf",
        operation_generation: 1,
    };
    let mut objs =
        render_direct_cold_slot_objects("dev-sandboxes", &pool, &rev, &slot, &tpl, id).unwrap();
    mark_pod_running_with_image_ids(&mut objs.pod);

    // Labels: isolation-tier=confidential, NO direct-warm-pool (keeps warm-pool NetPols off confidential Pods).
    let pod_labels = objs.pod.metadata.labels.as_ref().unwrap();
    assert_eq!(
        pod_labels.get(ISOLATION_TIER_LABEL).map(String::as_str),
        Some(ISOLATION_TIER_CONFIDENTIAL)
    );
    assert!(!pod_labels.contains_key(DIRECT_WARM_POOL_LABEL));
    assert_eq!(
        pod_labels.get(LABEL_ENV_ID).map(String::as_str),
        Some("11111111-1111-4111-8111-111111111111")
    );
    let pvc_labels = objs.pvc.metadata.labels.as_ref().unwrap();
    assert_eq!(
        pvc_labels.get(ISOLATION_TIER_LABEL).map(String::as_str),
        Some(ISOLATION_TIER_CONFIDENTIAL)
    );
    assert!(!pvc_labels.contains_key(DIRECT_WARM_POOL_LABEL));
    assert_eq!(
        objs.pvc.spec.as_ref().unwrap().volume_mode.as_deref(),
        Some("Block")
    );
    assert_eq!(
        objs.pvc.spec.as_ref().unwrap().access_modes.as_deref(),
        Some(&["ReadWriteOncePod".to_owned()][..])
    );

    // Confidential raw Block PVCs must NEVER lease from the Filesystem blank PVC pool.
    assert!(blank_pvc::blank_pvc_lease_key(&objs.pvc).is_none());

    // Confidential Pod omits CODEWIRE_WORKSPACE_POOL_REVISION and carries init-data annotation.
    let member = crate::runtime::kubernetes::observation::member_facts(&objs.pod).unwrap();
    assert!(attest::workspace_pool_revision_env_matches(
        &member, &opts, &rev
    ));
    assert!(
        member
            .annotations
            .get(crate::sandbox::template::CONFIDENTIAL_INIT_DATA_ANNOTATION_KEY)
            .is_some_and(|v| v.contains("codewire_kbs_url"))
    );

    // Attestation passes even when direct_pool_policy_ok == false (confidential uses per-env NetPol).
    let expected = attest::expected_runtime_facts_from_template(&tpl);
    assert_eq!(
        attest::attest_direct_member_security(&member, &expected, &opts, true, false),
        Ok(())
    );

    // Tampering with codewire.sh/kvm or hostPath fails confidential isolation attestation.
    let mut bad_kvm = member.clone();
    bad_kvm.spec_json["containers"][0]["resources"]["limits"]["codewire.sh/kvm"] =
        serde_json::json!("1");
    assert_eq!(
        attest::attest_direct_member_security(&bad_kvm, &expected, &opts, true, false),
        Err("isolation_check_failed")
    );

    let mut bad_hostpath = member;
    bad_hostpath.spec_json["volumes"]
        .as_array_mut()
        .unwrap()
        .push(serde_json::json!({"name": "escape", "hostPath": {"path": "/"}}));
    assert_eq!(
        attest::attest_direct_member_security(&bad_hostpath, &expected, &opts, true, false),
        Err("isolation_check_failed")
    );
}

#[test]
fn direct_warm_pool_pods_spread_across_nodes_while_cold_pods_follow_pvc_affinity() {
    let (slot_row, warm_pod, warm_pvc, expected_runtime, opts) =
        ready_direct_slot_fixture(RUNTIME_PROFILE_GVISOR);
    let constraints = warm_pod
        .spec
        .as_ref()
        .and_then(|s| s.topology_spread_constraints.as_ref())
        .expect("warm-pool Pod should carry topologySpreadConstraints");
    assert_eq!(constraints.len(), 1);
    assert_eq!(constraints[0].max_skew, 2);
    assert_eq!(constraints[0].topology_key, "kubernetes.io/hostname");
    assert_eq!(constraints[0].when_unsatisfiable, "ScheduleAnyway");
    assert_eq!(
        constraints[0].node_affinity_policy.as_deref(),
        Some("Honor")
    );
    assert_eq!(constraints[0].node_taints_policy.as_deref(), Some("Honor"));
    assert_eq!(
        constraints[0]
            .label_selector
            .as_ref()
            .and_then(|s| s.match_labels.as_ref())
            .and_then(|m| m.get(DIRECT_WARM_POOL_LABEL))
            .map(String::as_str),
        Some(slot_row.pool_name.as_str())
    );
    assert!(
        attest::attest_warming_slot(
            &slot_row,
            &warm_pod,
            &warm_pvc,
            &expected_runtime,
            &opts,
            true,
            true,
        )
        .is_ok()
    );

    // Fresh non-snapshot direct cold-create Pod carries soft org-scoped
    // topologySpreadConstraints (#8536) so VMs for one org spread across hosts.
    let rendered = render_warm_pool("dev-sandboxes", &opts, false).expect("render warm pool");
    let slot = slot_name(&rendered.name, "0123abcd").unwrap();
    let cold = render_direct_cold_slot_objects(
        "dev-sandboxes",
        &rendered.name,
        &rendered.revision,
        &slot,
        &rendered.template,
        StartIdentity {
            environment_id: "11111111-1111-4111-8111-111111111111",
            organization_id: "org-spread",
            operation_generation: 1,
        },
    )
    .unwrap();
    let cold_constraints = cold
        .pod
        .spec
        .as_ref()
        .and_then(|s| s.topology_spread_constraints.as_ref())
        .expect("fresh non-snapshot direct cold Pod should carry org topologySpreadConstraints");
    assert_eq!(cold_constraints.len(), 1);
    assert_eq!(cold_constraints[0].max_skew, 1);
    assert_eq!(cold_constraints[0].topology_key, "kubernetes.io/hostname");
    assert_eq!(cold_constraints[0].when_unsatisfiable, "ScheduleAnyway");
    assert_eq!(
        cold_constraints[0].node_affinity_policy.as_deref(),
        Some("Honor")
    );
    assert_eq!(
        cold_constraints[0].node_taints_policy.as_deref(),
        Some("Honor")
    );
    assert_eq!(
        cold_constraints[0]
            .label_selector
            .as_ref()
            .and_then(|s| s.match_labels.as_ref())
            .and_then(|m| m.get(LABEL_ORG_ID))
            .map(String::as_str),
        Some("org-spread")
    );

    // Start-from-stopped Pod omits topologySpreadConstraints so existing PV affinity decides.
    let started = render_direct_slot_objects(
        "dev-sandboxes",
        &rendered.name,
        &rendered.revision,
        &slot,
        &rendered.template,
        Some(StartIdentity {
            environment_id: "11111111-1111-4111-8111-111111111111",
            organization_id: "org-spread",
            operation_generation: 2,
        }),
    )
    .unwrap();
    assert!(
        started
            .pod
            .spec
            .as_ref()
            .and_then(|s| s.topology_spread_constraints.as_ref())
            .is_none()
    );

    // Snapshot-restore cold Pod omits topologySpreadConstraints so local snapshot storage affinity decides.
    let snap_opts = standard_cold_opts("workspace:latest", Some("cw-snap-spread"), Some(1));
    let snap_rendered =
        render_warm_pool("dev-sandboxes", &snap_opts, false).expect("render snapshot template");
    let snap_slot = slot_name(&snap_rendered.name, "0123abcd").unwrap();
    let snap_cold = render_direct_cold_slot_objects(
        "dev-sandboxes",
        &snap_rendered.name,
        &snap_rendered.revision,
        &snap_slot,
        &snap_rendered.template,
        StartIdentity {
            environment_id: "22222222-2222-4222-8222-222222222222",
            organization_id: "org-spread",
            operation_generation: 1,
        },
    )
    .unwrap();
    assert!(
        snap_cold
            .pod
            .spec
            .as_ref()
            .and_then(|s| s.topology_spread_constraints.as_ref())
            .is_none()
    );
}

#[test]
fn attest_warming_slot_accepts_seeded_oci_pull_slot_without_pool_revision_env_and_rejects_tampering()
 {
    let opts = standard_cold_opts("docker.io/library/ubuntu:24.04", None, None);
    let rendered = render_warm_pool("dev-sandboxes", &opts, false).expect("render oci pool");
    let slot = slot_name(&rendered.name, "0123abcd").unwrap();
    let mut objs = render_direct_slot_objects(
        "dev-sandboxes",
        &rendered.name,
        &rendered.revision,
        &slot,
        &rendered.template,
        None,
    )
    .expect("render seeded oci warm slot");

    objs.pvc.metadata.uid = Some("pvc-uid-oci-1".to_owned());
    objs.pvc.status = Some(k8s_openapi::api::core::v1::PersistentVolumeClaimStatus {
        phase: Some("Bound".to_owned()),
        ..Default::default()
    });
    objs.pod.metadata.uid = Some("pod-uid-oci-1".to_owned());
    mark_pod_running_with_image_ids(&mut objs.pod);
    if let Some(status) = objs.pod.status.as_mut() {
        status.pod_ip = Some("10.42.0.99".to_owned());
        status.conditions = Some(vec![k8s_openapi::api::core::v1::PodCondition {
            type_: "Ready".to_owned(),
            status: "True".to_owned(),
            ..Default::default()
        }]);
    }

    let expected_runtime = attest::expected_runtime_facts_from_template(&rendered.template);
    let slot_row = store::WarmPoolSlotRow {
        pod_uid: "pod-uid-oci-1".to_owned(),
        namespace: "dev-sandboxes".to_owned(),
        pod_name: objs.slot_name.clone(),
        pod_ip: String::new(),
        node_name: String::new(),
        pool_name: rendered.name.clone(),
        pool_revision: rendered.revision.clone(),
        rollout_family: String::new(),
        shape: "1000m-2048mi-10gi".to_owned(),
        runtime_profile: crate::sandbox::template::RUNTIME_PROFILE_STANDARD.to_owned(),
        workspace_pvc_name: objs.pvc_name.clone(),
        workspace_pvc_uid: "pvc-uid-oci-1".to_owned(),
        storage_layout: opts.standard_storage_layout.as_str().to_owned(),
        state: "warming".to_owned(),
        daemon_parked_at: None,
        leased_environment_id: None,
    };

    assert_eq!(
        attest::attest_warming_slot(
            &slot_row,
            &objs.pod,
            &objs.pvc,
            &expected_runtime,
            &opts,
            true,
            true,
        ),
        Ok("10.42.0.99".to_owned())
    );

    // Tampering POOL_REVISION_ANNOTATION must fail attestation.
    let mut bad_ann_pod = objs.pod.clone();
    bad_ann_pod.metadata.annotations.as_mut().unwrap().insert(
        crate::sandbox::warm_pool::POOL_REVISION_ANNOTATION.to_owned(),
        "wrong-revision".to_owned(),
    );
    assert_eq!(
        attest::attest_warming_slot(
            &slot_row,
            &bad_ann_pod,
            &objs.pvc,
            &expected_runtime,
            &opts,
            true,
            true,
        ),
        Err("pool_revision_annotation_mismatch")
    );

    // Injecting POOL_REVISION_ENV on an oci-pull warm slot must also fail attestation.
    let mut bad_env_pod = objs.pod.clone();
    bad_env_pod
        .spec
        .as_mut()
        .unwrap()
        .containers
        .iter_mut()
        .find(|c| c.name == "workspace")
        .unwrap()
        .env
        .as_mut()
        .unwrap()
        .push(k8s_openapi::api::core::v1::EnvVar {
            name: crate::sandbox::warm_pool::POOL_REVISION_ENV.to_owned(),
            value: Some(rendered.revision.clone()),
            value_from: None,
        });
    assert_eq!(
        attest::attest_warming_slot(
            &slot_row,
            &bad_env_pod,
            &objs.pvc,
            &expected_runtime,
            &opts,
            true,
            true,
        ),
        Err("pool_revision_env_mismatch")
    );
}

#[test]
fn target_node_affinity_sets_vap_admitted_node_affinity_and_forbids_node_name() {
    let opts = base_pool_opts(RUNTIME_PROFILE_RUNC);
    let rendered = render_warm_pool("dev-sandboxes", &opts, true).expect("render warm pool");
    let slot = slot_name(&rendered.name, "cafe0123").unwrap();

    // Unclaimed warm-pool Pod must be refused fail-closed.
    let mut pool_objs = render_direct_slot_objects(
        "dev-sandboxes",
        &rendered.name,
        &rendered.revision,
        &slot,
        &rendered.template,
        None,
    )
    .expect("render pool slot");
    assert!(set_pod_target_node_affinity(&mut pool_objs.pod, "runtime-node-2").is_err());

    // Identity-labeled Start Pod accepts a valid target node via nodeAffinity,
    // leaving spec.node_name strictly None.
    let mut start_objs = render_direct_slot_objects(
        "dev-sandboxes",
        &rendered.name,
        &rendered.revision,
        &slot,
        &rendered.template,
        Some(StartIdentity {
            environment_id: "11111111-2222-3333-4444-555555555555",
            organization_id: "org-1",
            operation_generation: 7,
        }),
    )
    .expect("render start slot");
    set_pod_target_node_affinity(&mut start_objs.pod, "runtime-node-2")
        .expect("set target node affinity");

    let spec = start_objs.pod.spec.as_ref().unwrap();
    assert!(spec.node_name.is_none());
    let affinity = spec.affinity.as_ref().unwrap();
    assert!(affinity.pod_affinity.is_none());
    assert!(affinity.pod_anti_affinity.is_none());
    let node_affinity = affinity.node_affinity.as_ref().unwrap();
    assert!(
        node_affinity
            .preferred_during_scheduling_ignored_during_execution
            .is_none()
    );
    let terms = &node_affinity
        .required_during_scheduling_ignored_during_execution
        .as_ref()
        .unwrap()
        .node_selector_terms;
    assert_eq!(terms.len(), 1);
    assert!(terms[0].match_fields.is_none());
    let exprs = terms[0].match_expressions.as_ref().unwrap();
    assert_eq!(exprs.len(), 1);
    assert_eq!(exprs[0].key, "kubernetes.io/hostname");
    assert_eq!(exprs[0].operator, "In");
    assert_eq!(
        exprs[0].values.as_deref(),
        Some(&["runtime-node-2".to_owned()][..])
    );

    // Invalid node names, confidential runtimeClass, and pre-set spec.nodeName are refused.
    assert!(set_pod_target_node_affinity(&mut start_objs.pod, "").is_err());
    assert!(set_pod_target_node_affinity(&mut start_objs.pod, "UPPERCASE").is_err());
    assert!(set_pod_target_node_affinity(&mut start_objs.pod, "-leading-dash").is_err());
    assert!(set_pod_target_node_affinity(&mut start_objs.pod, "node with spaces").is_err());

    let mut node_name_pod = start_objs.pod.clone();
    node_name_pod.spec.as_mut().unwrap().node_name = Some("runtime-node-2".to_owned());
    assert!(set_pod_target_node_affinity(&mut node_name_pod, "runtime-node-2").is_err());

    let mut conf_pod = start_objs.pod.clone();
    conf_pod.spec.as_mut().unwrap().runtime_class_name =
        Some(crate::sandbox::template::RUNTIME_CLASS_CONFIDENTIAL.to_owned());
    assert!(set_pod_target_node_affinity(&mut conf_pod, "runtime-node-2").is_err());
}

#[test]
fn configure_live_migration_target_pod_enforces_block_layout_generation_and_affinity() {
    let standard_runtime = crate::sandbox::template::StandardRuntime::from_config(
        "ghcr.io/codewiresh/pod-runtime@sha256:3333333333333333333333333333333333333333333333333333333333333333",
        &[crate::sandbox::runtime_config::WorkspaceDiskConfig {
            workspace_image: "ghcr.io/codewiresh/workspace@sha256:1111111111111111111111111111111111111111111111111111111111111111".to_owned(),
            disk_image: "ghcr.io/codewiresh/workspace-disk@sha256:4444444444444444444444444444444444444444444444444444444444444444".to_owned(),
            verity_root_hash: "a".repeat(64),
            verity_salt: "b".repeat(32),
            dm_verity_root_hash: None,
            dm_verity_data_blocks: None,
        }],
    )
    .expect("construct standard runtime");
    let mut block_opts = base_pool_opts(crate::sandbox::template::RUNTIME_PROFILE_GVISOR);
    block_opts.runtime_profile = crate::sandbox::template::RUNTIME_PROFILE_STANDARD.to_owned();
    block_opts.disk_gib = 8;
    block_opts.standard_runtime = Some(standard_runtime.clone());
    block_opts.standard_storage_layout = crate::sandbox::template::StandardStorageLayout::Block;
    block_opts.workspace_storage_class = "linstor-standard-block".to_owned();
    let template = crate::sandbox::template::render_sandbox_template("dev-sandboxes", &block_opts);
    let rev = crate::sandbox::warm_pool::pool_revision(&template["spec"]);
    let pool_name = "cw-pool-1000m-2048mi-8gi-12345678";
    let target_slot = "cw-dpool-1000m-2048mi-8gi-12345678-beefcafe";
    let source_pvc = "cw-dpool-1000m-2048mi-8gi-12345678-deadbeef-workspace";

    let mut objs = render_direct_slot_objects(
        "dev-sandboxes",
        pool_name,
        &rev,
        target_slot,
        &template,
        Some(StartIdentity {
            environment_id: "11111111-2222-3333-4444-555555555555",
            organization_id: "org-1",
            operation_generation: 9,
        }),
    )
    .expect("render standard block start slot");

    let pin = "ab".repeat(32);
    configure_live_migration_target_pod(
        &mut objs.pod,
        &LiveMigrationTargetSpec {
            target_node: "runtime-node-2",
            source_pvc_name: source_pvc,
            operation_generation: 9,
            migration_port: codewire_daemon_proto::POD_RUNTIME_MIGRATION_PORT,
            source_peer_cert_sha256: Some(&pin),
        },
    )
    .expect("configure valid raw Block live-migration target Pod");

    let labels = objs.pod.metadata.labels.as_ref().unwrap();
    assert_eq!(
        labels.get(MIGRATION_TARGET_LABEL).map(String::as_str),
        Some("true")
    );
    let spec = objs.pod.spec.as_ref().unwrap();
    assert!(spec.node_name.is_none());
    let ws_vol = spec
        .volumes
        .as_ref()
        .unwrap()
        .iter()
        .find(|v| v.name == "workspace")
        .unwrap();
    assert_eq!(
        ws_vol.persistent_volume_claim.as_ref().unwrap().claim_name,
        source_pvc
    );
    let ws = spec
        .containers
        .iter()
        .find(|c| c.name == "workspace")
        .unwrap();
    let env = ws.env.as_ref().unwrap();
    let env_val = |k: &str| {
        env.iter()
            .find(|e| e.name == k)
            .and_then(|e| e.value.as_deref())
    };
    assert_eq!(
        env_val(codewire_daemon_proto::POD_RUNTIME_VM_STATE_ENV),
        Some(codewire_daemon_proto::POD_RUNTIME_VM_STATE_RECEIVE_MIGRATION)
    );
    assert_eq!(
        env_val(codewire_daemon_proto::POD_RUNTIME_MIGRATION_GENERATION_ENV),
        Some("9")
    );
    assert_eq!(
        env_val(codewire_daemon_proto::POD_RUNTIME_MIGRATION_PORT_ENV),
        Some("7786")
    );
    assert_eq!(
        env_val(codewire_daemon_proto::POD_RUNTIME_MIGRATION_PEER_CERT_SHA256_ENV),
        Some(pin.as_str())
    );

    // Generation mismatch is refused fail-closed.
    let mut wrong_gen = objs.pod.clone();
    assert!(
        configure_live_migration_target_pod(
            &mut wrong_gen,
            &LiveMigrationTargetSpec {
                target_node: "runtime-node-2",
                source_pvc_name: source_pvc,
                operation_generation: 10,
                migration_port: codewire_daemon_proto::POD_RUNTIME_MIGRATION_PORT,
                source_peer_cert_sha256: None,
            },
        )
        .is_err()
    );

    // Invalid PVC name and invalid cert SHA-256 pin are refused.
    let mut bad_pvc = objs.pod.clone();
    assert!(
        configure_live_migration_target_pod(
            &mut bad_pvc,
            &LiveMigrationTargetSpec {
                target_node: "runtime-node-2",
                source_pvc_name: "arbitrary-tenant-pvc",
                operation_generation: 9,
                migration_port: codewire_daemon_proto::POD_RUNTIME_MIGRATION_PORT,
                source_peer_cert_sha256: None,
            },
        )
        .is_err()
    );
    let mut bad_pin = objs.pod.clone();
    assert!(
        configure_live_migration_target_pod(
            &mut bad_pin,
            &LiveMigrationTargetSpec {
                target_node: "runtime-node-2",
                source_pvc_name: source_pvc,
                operation_generation: 9,
                migration_port: codewire_daemon_proto::POD_RUNTIME_MIGRATION_PORT,
                source_peer_cert_sha256: Some("not-a-sha256"),
            },
        )
        .is_err()
    );

    // Filesystem standard Pod MUST be refused fail-closed (Guardrail #2).
    let mut fs_opts = base_pool_opts(crate::sandbox::template::RUNTIME_PROFILE_GVISOR);
    fs_opts.runtime_profile = crate::sandbox::template::RUNTIME_PROFILE_STANDARD.to_owned();
    fs_opts.disk_gib = 8;
    fs_opts.standard_runtime = Some(standard_runtime);
    let fs_template = crate::sandbox::template::render_sandbox_template("dev-sandboxes", &fs_opts);
    let fs_rev = crate::sandbox::warm_pool::pool_revision(&fs_template["spec"]);
    let mut fs_objs = render_direct_slot_objects(
        "dev-sandboxes",
        pool_name,
        &fs_rev,
        target_slot,
        &fs_template,
        Some(StartIdentity {
            environment_id: "11111111-2222-3333-4444-555555555555",
            organization_id: "org-1",
            operation_generation: 9,
        }),
    )
    .expect("render standard filesystem start slot");
    assert!(
        configure_live_migration_target_pod(
            &mut fs_objs.pod,
            &LiveMigrationTargetSpec {
                target_node: "runtime-node-2",
                source_pvc_name: source_pvc,
                operation_generation: 9,
                migration_port: codewire_daemon_proto::POD_RUNTIME_MIGRATION_PORT,
                source_peer_cert_sha256: None,
            },
        )
        .is_err()
    );
}
