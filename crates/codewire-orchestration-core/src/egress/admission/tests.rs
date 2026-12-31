use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};

use serde_json::Value;

use super::*;

const SANDBOXES: &str = "dev-sandboxes";
const SERVER: &str = "dev";
const NODE: &str = "runtime-a";

fn peer() -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(10, 92, 4, 7))
}

fn guest_identity() -> Reviewed<'static> {
    Reviewed {
        namespace: SANDBOXES,
        pod_name: "workspace-1",
        pod_uid: "guest-uid",
    }
}

fn caller_identity() -> Reviewed<'static> {
    Reviewed {
        namespace: SERVER,
        pod_name: "codewire-egress-x",
        pod_uid: "caller-uid",
    }
}

fn facts(identity: Reviewed<'_>, account: &str, labels: &[(&str, &str)]) -> MemberFacts {
    MemberFacts {
        name: Some(identity.pod_name.to_owned()),
        namespace: Some(identity.namespace.to_owned()),
        uid: Some(identity.pod_uid.to_owned()),
        terminating: false,
        service_account: Some(account.to_owned()),
        controllers: Vec::new(),
        labels: labels
            .iter()
            .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
            .collect::<BTreeMap<_, _>>(),
        annotations: BTreeMap::new(),
        has_spec: true,
        volumes: Vec::new(),
        containers: Vec::new(),
        init_containers: Vec::new(),
        image_ids: Vec::new(),
        ip: peer().to_string(),
        ips: vec![peer().to_string()],
        phase: Some("Running".to_owned()),
        node_name: Some(NODE.to_owned()),
        spec_json: Value::Null,
    }
}

fn guest() -> MemberFacts {
    facts(
        guest_identity(),
        SANDBOX_SERVICE_ACCOUNT,
        &[
            (LABEL_TYPE, "workspace"),
            (EGRESS_MODE_LABEL, EGRESS_MODE_BROKER),
        ],
    )
}

fn caller() -> MemberFacts {
    facts(caller_identity(), EGRESS_NODE_SERVICE_ACCOUNT, &[])
}

fn admit(guest: &MemberFacts, peer: IpAddr) -> Result<(), GuestRefusal> {
    admit_guest(guest_identity(), guest, NODE, peer, SANDBOXES)
}

#[test]
fn the_callers_node_comes_from_its_own_live_pod() {
    for used in [CallerUse::NewStream, CallerUse::HeldStream] {
        assert_eq!(
            caller_node(caller_identity(), &caller(), SERVER, used).unwrap(),
            NODE
        );
    }
}

#[test]
fn a_caller_in_another_namespace_or_under_another_account_is_refused() {
    for used in [CallerUse::NewStream, CallerUse::HeldStream] {
        let elsewhere = Reviewed {
            namespace: "other",
            ..caller_identity()
        };
        assert_eq!(
            caller_node(elsewhere, &caller(), SERVER, used),
            Err(CallerRefusal::WrongNamespace)
        );
        let as_sandbox = facts(caller_identity(), SANDBOX_SERVICE_ACCOUNT, &[]);
        assert_eq!(
            caller_node(caller_identity(), &as_sandbox, SERVER, used),
            Err(CallerRefusal::NotTheCaller)
        );
        let mut replaced = caller();
        replaced.uid = Some("other-uid".to_owned());
        assert_eq!(
            caller_node(caller_identity(), &replaced, SERVER, used),
            Err(CallerRefusal::NotTheCaller)
        );
        let mut unscheduled = caller();
        unscheduled.node_name = None;
        assert_eq!(
            caller_node(caller_identity(), &unscheduled, SERVER, used),
            Err(CallerRefusal::NotTheCaller)
        );
    }
}

#[test]
fn a_draining_caller_keeps_the_streams_it_holds_but_admits_no_new_one() {
    let mut draining = caller();
    draining.terminating = true;
    assert_eq!(
        caller_node(caller_identity(), &draining, SERVER, CallerUse::NewStream),
        Err(CallerRefusal::Draining)
    );
    assert_eq!(
        caller_node(caller_identity(), &draining, SERVER, CallerUse::HeldStream).unwrap(),
        NODE
    );
    // Draining excuses nothing else: a replaced caller is still refused.
    draining.uid = Some("other-uid".to_owned());
    assert_eq!(
        caller_node(caller_identity(), &draining, SERVER, CallerUse::HeldStream),
        Err(CallerRefusal::NotTheCaller)
    );
}

#[test]
fn a_running_broker_mode_workspace_on_the_callers_node_from_its_own_address_is_admitted() {
    assert_eq!(admit(&guest(), peer()), Ok(()));
}

#[test]
fn a_pod_on_another_node_is_refused() {
    let mut elsewhere = guest();
    elsewhere.node_name = Some("runtime-b".to_owned());
    assert_eq!(
        admit(&elsewhere, peer()),
        Err(GuestRefusal::PodOnAnotherNode)
    );
}

#[test]
fn a_pod_without_the_label_is_refused_with_a_valid_token_node_and_address() {
    let mut unlabelled = guest();
    unlabelled.labels.remove(EGRESS_MODE_LABEL);
    assert_eq!(admit(&unlabelled, peer()), Err(GuestRefusal::NotBrokerMode));
    let mut other = guest();
    other
        .labels
        .insert(EGRESS_MODE_LABEL.to_owned(), "direct".to_owned());
    assert_eq!(admit(&other, peer()), Err(GuestRefusal::NotBrokerMode));
}

#[test]
fn a_recycled_address_or_a_replaced_pod_is_refused() {
    let other = IpAddr::V4(Ipv4Addr::new(10, 92, 4, 8));
    assert_eq!(admit(&guest(), other), Err(GuestRefusal::PeerIsNotThePod));
    let mut replaced = guest();
    replaced.uid = Some("new-uid".to_owned());
    assert_eq!(admit(&replaced, peer()), Err(GuestRefusal::PodReplaced));
}

#[test]
fn a_terminating_or_non_workspace_pod_is_refused() {
    let mut ending = guest();
    ending.terminating = true;
    assert_eq!(admit(&ending, peer()), Err(GuestRefusal::PodTerminating));
    let mut pending = guest();
    pending.phase = Some("Pending".to_owned());
    assert_eq!(
        admit(&pending, peer()),
        Err(GuestRefusal::NotARunningWorkspace)
    );
    let mut not_workspace = guest();
    not_workspace.labels.remove(LABEL_TYPE);
    assert_eq!(
        admit(&not_workspace, peer()),
        Err(GuestRefusal::NotARunningWorkspace)
    );
    let as_orchestration = facts(
        guest_identity(),
        "codewire-orchestration",
        &[
            (LABEL_TYPE, "workspace"),
            (EGRESS_MODE_LABEL, EGRESS_MODE_BROKER),
        ],
    );
    assert_eq!(
        admit(&as_orchestration, peer()),
        Err(GuestRefusal::NotARunningWorkspace)
    );
}

fn pending_gvisor_guest() -> MemberFacts {
    let mut pod = guest();
    pod.phase = Some("Pending".to_owned());
    pod.spec_json = serde_json::json!({"runtimeClassName": RUNTIME_CLASS_GVISOR});
    pod.init_containers.push(crate::runtime::ContainerFact {
        name: GVISOR_EGRESS_TUNNEL_CONTAINER.to_owned(),
        image: Some("registry.example.com/codewire/daemon@sha256:0".to_owned()),
        env: Vec::new(),
    });
    pod
}

#[test]
fn a_pending_gvisor_workspace_with_egress_tunnel_sidecar_is_admitted() {
    assert_eq!(admit(&pending_gvisor_guest(), peer()), Ok(()));
}

#[test]
fn a_pending_gvisor_workspace_still_enforces_sidecar_phase_and_identity_guards() {
    let mut without_sidecar = pending_gvisor_guest();
    without_sidecar.init_containers.clear();
    assert_eq!(
        admit(&without_sidecar, peer()),
        Err(GuestRefusal::NotARunningWorkspace)
    );

    let mut standard_pending = pending_gvisor_guest();
    standard_pending.spec_json = serde_json::json!({"runtimeClassName": RUNTIME_CLASS_STANDARD});
    assert_eq!(
        admit(&standard_pending, peer()),
        Err(GuestRefusal::NotARunningWorkspace)
    );

    let mut failed = pending_gvisor_guest();
    failed.phase = Some("Failed".to_owned());
    assert_eq!(
        admit(&failed, peer()),
        Err(GuestRefusal::NotARunningWorkspace)
    );

    let mut terminating = pending_gvisor_guest();
    terminating.terminating = true;
    assert_eq!(
        admit(&terminating, peer()),
        Err(GuestRefusal::PodTerminating)
    );

    let mut wrong_node = pending_gvisor_guest();
    wrong_node.node_name = Some("runtime-b".to_owned());
    assert_eq!(
        admit(&wrong_node, peer()),
        Err(GuestRefusal::PodOnAnotherNode)
    );

    let other_peer = IpAddr::V4(Ipv4Addr::new(10, 92, 4, 8));
    assert_eq!(
        admit(&pending_gvisor_guest(), other_peer),
        Err(GuestRefusal::PeerIsNotThePod)
    );
}

#[test]
fn a_guest_token_from_outside_the_sandbox_namespace_is_refused() {
    let elsewhere = Reviewed {
        namespace: SERVER,
        ..guest_identity()
    };
    assert_eq!(
        admit_guest(elsewhere, &guest(), NODE, peer(), SANDBOXES),
        Err(GuestRefusal::WrongNamespace)
    );
}

fn image_pull_guest() -> MemberFacts {
    let mut pod = guest();
    pod.spec_json = serde_json::json!({"runtimeClassName": RUNTIME_CLASS_STANDARD});
    pod.annotations.insert(
        HOSTED_EGRESS_FENCE_REVISION_ANNOTATION.to_owned(),
        "4".to_owned(),
    );
    pod.controllers.push(crate::runtime::ControllerFact {
        api_version: "agents.x-k8s.io/v1beta1".to_owned(),
        kind: "Sandbox".to_owned(),
        name: "sbx-1".to_owned(),
        uid: "sbx-uid-1".to_owned(),
    });
    pod.containers.push(crate::runtime::ContainerFact {
        name: "workspace".to_owned(),
        image: Some("registry.example.com/codewire/pod-runtime@sha256:0".to_owned()),
        env: vec![
            crate::runtime::EnvFact {
                name: POD_RUNTIME_VM_STATE_ENV.to_owned(),
                value: Some(POD_RUNTIME_VM_STATE_NEW.to_owned()),
                from_source: false,
            },
            crate::runtime::EnvFact {
                name: POD_RUNTIME_IMAGE_SOURCE_ENV.to_owned(),
                value: Some(POD_RUNTIME_IMAGE_SOURCE_OCI_PULL.to_owned()),
                from_source: false,
            },
        ],
    });
    pod
}

#[test]
fn admit_image_pull_accepts_only_fresh_standard_oci_pull_environment_pods() {
    assert_eq!(admit_image_pull(&image_pull_guest()), Ok(()));

    let mut commodity = image_pull_guest();
    commodity.spec_json = serde_json::json!({"runtimeClassName": "commodity"});
    assert_eq!(
        admit_image_pull(&commodity),
        Err(GuestRefusal::NotImagePullPod)
    );

    let mut unfenced = image_pull_guest();
    unfenced.annotations.clear();
    assert_eq!(
        admit_image_pull(&unfenced),
        Err(GuestRefusal::NotImagePullPod)
    );

    let mut warm_label = image_pull_guest();
    warm_label
        .labels
        .insert(MEMBER_POOL_LABEL.to_owned(), "pool-1".to_owned());
    assert_eq!(
        admit_image_pull(&warm_label),
        Err(GuestRefusal::NotImagePullPod)
    );

    let mut warm_controller = image_pull_guest();
    warm_controller.controllers[0].kind = "SandboxWarmPool".to_owned();
    assert_eq!(
        admit_image_pull(&warm_controller),
        Err(GuestRefusal::NotImagePullPod)
    );

    let mut existing = image_pull_guest();
    existing.containers[0].env[0].value = Some("existing".to_owned());
    assert_eq!(
        admit_image_pull(&existing),
        Err(GuestRefusal::NotImagePullPod)
    );

    let mut image_disk = image_pull_guest();
    image_disk.containers[0].env[1].value = Some("image-disk".to_owned());
    assert_eq!(
        admit_image_pull(&image_disk),
        Err(GuestRefusal::NotImagePullPod)
    );

    let mut from_source = image_pull_guest();
    from_source.containers[0].env[1].from_source = true;
    assert_eq!(
        admit_image_pull(&from_source),
        Err(GuestRefusal::NotImagePullPod)
    );
}

fn direct_cold_image_pull_guest() -> MemberFacts {
    let mut pod = image_pull_guest();
    pod.controllers.clear();
    pod.labels
        .insert(MANAGED_BY_LABEL.to_owned(), MANAGED_BY_CODEWIRE.to_owned());
    pod.labels.insert(
        crate::sandbox::DIRECT_WARM_POOL_LABEL.to_owned(),
        "cw-pool-2000m-8192mi-120gi-48975d9c".to_owned(),
    );
    pod.labels.insert(
        crate::sandbox::LABEL_ENV_ID.to_owned(),
        "2148aff7-277e-45b2-b780-20d71a0cfde0".to_owned(),
    );
    pod.labels
        .insert(crate::sandbox::LABEL_ORG_ID.to_owned(), "org-1".to_owned());
    pod.labels.insert(
        crate::sandbox::LABEL_OPERATION_GENERATION.to_owned(),
        "1".to_owned(),
    );
    pod
}

#[test]
fn admit_image_pull_accepts_direct_cold_oci_pull_pods_and_refuses_warm_pool_pods() {
    assert_eq!(admit_image_pull(&direct_cold_image_pull_guest()), Ok(()));

    // Unlabeled direct warm-pool Pods never carry environment identity labels.
    for missing in [
        crate::sandbox::LABEL_ENV_ID,
        crate::sandbox::LABEL_ORG_ID,
        crate::sandbox::LABEL_OPERATION_GENERATION,
        "app.kubernetes.io/managed-by",
    ] {
        let mut incomplete = direct_cold_image_pull_guest();
        incomplete.labels.remove(missing);
        assert_eq!(
            admit_image_pull(&incomplete),
            Err(GuestRefusal::NotImagePullPod),
            "missing label {missing} must be refused"
        );
    }

    // Any Pod carrying CODEWIRE_WORKSPACE_POOL_REVISION is a warm-pool member and must be refused.
    let mut with_pool_rev = direct_cold_image_pull_guest();
    with_pool_rev.containers[0]
        .env
        .push(crate::runtime::EnvFact {
            name: crate::sandbox::warm_pool::POOL_REVISION_ENV.to_owned(),
            value: Some("rev-1".to_owned()),
            from_source: false,
        });
    assert_eq!(
        admit_image_pull(&with_pool_rev),
        Err(GuestRefusal::NotImagePullPod)
    );

    // Hybrid direct-label + Sandbox controller is invalid and must be refused.
    let mut hybrid = direct_cold_image_pull_guest();
    hybrid.controllers.push(crate::runtime::ControllerFact {
        api_version: "agents.x-k8s.io/v1beta1".to_owned(),
        kind: "Sandbox".to_owned(),
        name: "sbx-1".to_owned(),
        uid: "sbx-uid-1".to_owned(),
    });
    assert_eq!(
        admit_image_pull(&hybrid),
        Err(GuestRefusal::NotImagePullPod)
    );
}

fn oci_cache_build_guest() -> MemberFacts {
    let mut pod = image_pull_guest();
    pod.controllers.clear();
    pod.labels
        .insert(MANAGED_BY_LABEL.to_owned(), MANAGED_BY_CODEWIRE.to_owned());
    pod.labels
        .insert(LABEL_TYPE.to_owned(), OCI_CACHE_BUILD_TYPE.to_owned());
    pod.labels.insert(
        OCI_CACHE_KEY_LABEL.to_owned(),
        "0000000000000001".to_owned(),
    );
    pod.containers[0].env.push(crate::runtime::EnvFact {
        name: POD_RUNTIME_OCI_PULL_ONLY_ENV.to_owned(),
        value: Some("true".to_owned()),
        from_source: false,
    });
    pod
}

#[test]
fn oci_cache_build_pods_are_admitted_only_for_image_pull_streams() {
    let pod = oci_cache_build_guest();
    assert_eq!(
        admit_guest_for_stream(guest_identity(), &pod, NODE, peer(), SANDBOXES, true),
        Ok(())
    );
    assert_eq!(
        admit_guest_for_stream(guest_identity(), &pod, NODE, peer(), SANDBOXES, false),
        Err(GuestRefusal::NotARunningWorkspace)
    );
    assert_eq!(admit_image_pull(&pod), Ok(()));

    // Missing CODEWIRE_OCI_PULL_ONLY=true must be refused.
    let mut without_pull_only = oci_cache_build_guest();
    without_pull_only.containers[0]
        .env
        .retain(|e| e.name != POD_RUNTIME_OCI_PULL_ONLY_ENV);
    assert_eq!(
        admit_image_pull(&without_pull_only),
        Err(GuestRefusal::NotImagePullPod)
    );

    // Non-hex cache key must be refused.
    let mut bad_key = oci_cache_build_guest();
    bad_key.labels.insert(
        OCI_CACHE_KEY_LABEL.to_owned(),
        "not-a-valid-key!".to_owned(),
    );
    assert_eq!(
        admit_image_pull(&bad_key),
        Err(GuestRefusal::NotImagePullPod)
    );

    // Environment identity labels must never be present on a cache-build Pod.
    let mut with_env_id = oci_cache_build_guest();
    with_env_id
        .labels
        .insert(LABEL_ENV_ID.to_owned(), "env-1".to_owned());
    assert_eq!(
        admit_image_pull(&with_env_id),
        Err(GuestRefusal::NotImagePullPod)
    );
}

#[test]
fn admit_image_pull_accepts_only_attested_metal_v2_oci_pull_vms() {
    let metal_oci = || {
        let mut vm = image_pull_guest();
        vm.controllers.clear();
        vm.annotations.clear();
        vm.containers.clear();
        vm.labels.clear();
        vm.has_spec = true;
        vm.labels
            .insert(LABEL_TYPE.to_owned(), "workspace".to_owned());
        vm.labels
            .insert(EGRESS_MODE_LABEL.to_owned(), EGRESS_MODE_BROKER.to_owned());
        vm.labels
            .insert(LABEL_ENV_ID.to_owned(), "env-metal-oci".to_owned());
        vm.labels
            .insert(LABEL_ORG_ID.to_owned(), "org-metal".to_owned());
        vm.spec_json = serde_json::json!({
            "runtimeClassName": crate::sandbox::template::RUNTIME_PROFILE_METAL_V2,
            "imageSource": POD_RUNTIME_IMAGE_SOURCE_OCI_PULL,
        });
        vm
    };

    assert_eq!(admit_image_pull(&metal_oci()), Ok(()));

    // Baked image-disk metal-v2 VM must be refused for ImagePull.
    let mut baked = metal_oci();
    baked.spec_json["imageSource"] = serde_json::json!("image-disk");
    assert_eq!(admit_image_pull(&baked), Err(GuestRefusal::NotImagePullPod));

    // Pooled metal-v2 member must be refused.
    let mut pooled = metal_oci();
    pooled
        .labels
        .insert(MEMBER_POOL_LABEL.to_owned(), "pool-1".to_owned());
    assert_eq!(
        admit_image_pull(&pooled),
        Err(GuestRefusal::NotImagePullPod)
    );

    // Missing org/env identity must be refused.
    let mut missing_env = metal_oci();
    missing_env.labels.remove(LABEL_ENV_ID);
    assert_eq!(
        admit_image_pull(&missing_env),
        Err(GuestRefusal::NotImagePullPod)
    );
}

#[test]
fn pending_metal_v2_oci_pull_vm_admitted_only_for_image_pull_streams() {
    let mut vm = image_pull_guest();
    vm.namespace = Some(crate::sandbox::template::RUNTIME_PROFILE_METAL_V2.to_owned());
    vm.phase = Some("Pending".to_owned());
    vm.controllers.clear();
    vm.annotations.clear();
    vm.containers.clear();
    vm.labels.clear();
    vm.has_spec = true;
    vm.labels.insert(
        crate::sandbox::RUNTIME_PROFILE_LABEL.to_owned(),
        crate::sandbox::template::RUNTIME_PROFILE_METAL_V2.to_owned(),
    );
    vm.labels
        .insert(LABEL_TYPE.to_owned(), "workspace".to_owned());
    vm.labels
        .insert(EGRESS_MODE_LABEL.to_owned(), EGRESS_MODE_BROKER.to_owned());
    vm.labels
        .insert(LABEL_ENV_ID.to_owned(), "env-metal-oci".to_owned());
    vm.labels
        .insert(LABEL_ORG_ID.to_owned(), "org-metal".to_owned());
    vm.spec_json = serde_json::json!({
        "runtimeClassName": crate::sandbox::template::RUNTIME_PROFILE_METAL_V2,
        "imageSource": POD_RUNTIME_IMAGE_SOURCE_OCI_PULL,
    });

    let identity = Reviewed {
        namespace: crate::sandbox::template::RUNTIME_PROFILE_METAL_V2,
        pod_name: vm.name.as_deref().unwrap(),
        pod_uid: vm.uid.as_deref().unwrap(),
    };
    let node = vm.node_name.as_deref().unwrap();

    // Image-pull stream succeeds while the metal-v2 VM is Creating/Pending.
    assert_eq!(
        admit_guest_for_stream(identity, &vm, node, peer(), "dev-sandboxes", true),
        Ok(())
    );

    // Regular workload stream is STILL refused while Pending.
    assert_eq!(
        admit_guest_for_stream(identity, &vm, node, peer(), "dev-sandboxes", false),
        Err(GuestRefusal::NotARunningWorkspace)
    );

    // Baked image-disk metal-v2 VM while Pending is STILL refused even with image_pull=true.
    let mut baked = vm.clone();
    baked.spec_json["imageSource"] = serde_json::json!("image-disk");
    assert_eq!(
        admit_guest_for_stream(identity, &baked, node, peer(), "dev-sandboxes", true),
        Err(GuestRefusal::NotARunningWorkspace)
    );

    // Terminating metal-v2 VM is STILL refused.
    let mut terminating = vm.clone();
    terminating.terminating = true;
    assert_eq!(
        admit_guest_for_stream(identity, &terminating, node, peer(), "dev-sandboxes", true),
        Err(GuestRefusal::PodTerminating)
    );

    // Pending metal-v2 VM with restoreGeneration attested is admitted for
    // workload streams (hibernate restore awaiting rebind-ok) and refused for
    // image-pull streams.
    let mut restoring = baked.clone();
    restoring.spec_json["restoreGeneration"] = serde_json::json!(1);
    assert_eq!(
        admit_guest_for_stream(identity, &restoring, node, peer(), "dev-sandboxes", false),
        Ok(())
    );
    assert_eq!(
        admit_guest_for_stream(identity, &restoring, node, peer(), "dev-sandboxes", true),
        Err(GuestRefusal::NotARunningWorkspace)
    );
}

#[test]
fn pending_metal_v2_precommitted_inline_binding_admits_only_matching_live_workspace() {
    let mut vm = image_pull_guest();
    vm.namespace = Some(crate::sandbox::template::RUNTIME_PROFILE_METAL_V2.to_owned());
    vm.phase = Some("Pending".to_owned());
    vm.controllers.clear();
    vm.annotations.clear();
    vm.containers.clear();
    vm.labels.clear();
    vm.has_spec = true;
    vm.labels.insert(
        crate::sandbox::RUNTIME_PROFILE_LABEL.to_owned(),
        crate::sandbox::template::RUNTIME_PROFILE_METAL_V2.to_owned(),
    );
    vm.labels
        .insert(LABEL_TYPE.to_owned(), "workspace".to_owned());
    vm.labels
        .insert(EGRESS_MODE_LABEL.to_owned(), EGRESS_MODE_BROKER.to_owned());
    vm.labels
        .insert(LABEL_ENV_ID.to_owned(), "env-metal-inline".to_owned());
    vm.labels
        .insert(LABEL_ORG_ID.to_owned(), "org-metal".to_owned());
    vm.spec_json = serde_json::json!({
        "runtimeClassName": crate::sandbox::template::RUNTIME_PROFILE_METAL_V2,
        "imageSource": "image-disk",
    });

    let pod_name = vm.name.as_deref().unwrap().to_owned();
    let pod_uid = vm.uid.as_deref().unwrap().to_owned();
    let node = vm.node_name.as_deref().unwrap().to_owned();
    let identity = Reviewed {
        namespace: crate::sandbox::template::RUNTIME_PROFILE_METAL_V2,
        pod_name: &pod_name,
        pod_uid: &pod_uid,
    };

    let binding = LiveBinding {
        environment_id: "env-metal-inline".to_owned(),
        pod_uid: pod_uid.clone(),
        namespace: crate::sandbox::template::RUNTIME_PROFILE_METAL_V2.to_owned(),
        pod_name: pod_name.clone(),
        claim_uid: pod_uid.clone(),
        sandbox_uid: pod_uid.clone(),
        operation_generation: 1,
        projection_selection_sha256: Some("sha-1".to_owned()),
        managed_credential_clients: String::new(),
        credential_scope: crate::environment_auth::WorkspaceCredentialScope::Pod,
        environment_generation: 1,
        isolation_tier: "standard".to_owned(),
        working_directory: String::new(),
        defaults: None,
        interception: Some(true),
        bound_hosts: Vec::new(),
        has_access_profile_binding: true,
        has_network_policy_assignment: false,
        has_lockdown_refusal: false,
    };

    // Attempt #1 pre-committed inline binding (interception = Some(true) or Some(false))
    // admits the Creating/Pending metal-v2 VM for workload streams.
    assert_eq!(
        admit_guest_for_stream_with_binding(
            identity,
            &vm,
            &node,
            peer(),
            "dev-sandboxes",
            false,
            Some(&binding),
        ),
        Ok(())
    );
    let mut non_intercepting = binding.clone();
    non_intercepting.interception = Some(false);
    assert_eq!(
        admit_guest_for_stream_with_binding(
            identity,
            &vm,
            &node,
            peer(),
            "dev-sandboxes",
            false,
            Some(&non_intercepting),
        ),
        Ok(())
    );

    // Without a live binding (unbound, stopped, suspended, deleting, or rolled-back TX1),
    // the Creating/Pending VM is still refused with NotARunningWorkspace.
    assert_eq!(
        admit_guest_for_stream_with_binding(
            identity,
            &vm,
            &node,
            peer(),
            "dev-sandboxes",
            false,
            None,
        ),
        Err(GuestRefusal::NotARunningWorkspace)
    );

    // Undecided binding (`interception = None`) is still refused.
    let mut undecided = binding.clone();
    undecided.interception = None;
    assert_eq!(
        admit_guest_for_stream_with_binding(
            identity,
            &vm,
            &node,
            peer(),
            "dev-sandboxes",
            false,
            Some(&undecided),
        ),
        Err(GuestRefusal::NotARunningWorkspace)
    );

    // Mismatched environment_id, pod_uid, pod_name, or namespace fails closed.
    let mut wrong_env = binding.clone();
    wrong_env.environment_id = "env-other".to_owned();
    assert_eq!(
        admit_guest_for_stream_with_binding(
            identity,
            &vm,
            &node,
            peer(),
            "dev-sandboxes",
            false,
            Some(&wrong_env),
        ),
        Err(GuestRefusal::NotARunningWorkspace)
    );
    let mut wrong_uid = binding.clone();
    wrong_uid.pod_uid = "other-uid".to_owned();
    assert_eq!(
        admit_guest_for_stream_with_binding(
            identity,
            &vm,
            &node,
            peer(),
            "dev-sandboxes",
            false,
            Some(&wrong_uid),
        ),
        Err(GuestRefusal::NotARunningWorkspace)
    );
    let mut wrong_name = binding.clone();
    wrong_name.pod_name = "other-pod".to_owned();
    assert_eq!(
        admit_guest_for_stream_with_binding(
            identity,
            &vm,
            &node,
            peer(),
            "dev-sandboxes",
            false,
            Some(&wrong_name),
        ),
        Err(GuestRefusal::NotARunningWorkspace)
    );
    let mut wrong_ns = binding.clone();
    wrong_ns.namespace = "dev-sandboxes".to_owned();
    assert_eq!(
        admit_guest_for_stream_with_binding(
            identity,
            &vm,
            &node,
            peer(),
            "dev-sandboxes",
            false,
            Some(&wrong_ns),
        ),
        Err(GuestRefusal::NotARunningWorkspace)
    );

    // Stopped / Fenced (`phase == "Succeeded"`) and Terminating VMs still fail closed
    // even when a binding is passed.
    let mut stopped = vm.clone();
    stopped.phase = Some("Succeeded".to_owned());
    assert_eq!(
        admit_guest_for_stream_with_binding(
            identity,
            &stopped,
            &node,
            peer(),
            "dev-sandboxes",
            false,
            Some(&binding),
        ),
        Err(GuestRefusal::NotARunningWorkspace)
    );
    let mut terminating = vm.clone();
    terminating.terminating = true;
    assert_eq!(
        admit_guest_for_stream_with_binding(
            identity,
            &terminating,
            &node,
            peer(),
            "dev-sandboxes",
            false,
            Some(&binding),
        ),
        Err(GuestRefusal::PodTerminating)
    );

    // Image-pull streams cannot bypass `admit_image_pull` via a pre-committed binding.
    assert_eq!(
        admit_guest_for_stream_with_binding(
            identity,
            &vm,
            &node,
            peer(),
            "dev-sandboxes",
            true,
            Some(&binding),
        ),
        Err(GuestRefusal::NotARunningWorkspace)
    );

    // Pending Kubernetes standard Pod is never admitted via the metal-v2 fast path.
    let mut k8s_pod = guest();
    k8s_pod.phase = Some("Pending".to_owned());
    let k8s_binding = LiveBinding {
        namespace: SANDBOXES.to_owned(),
        pod_name: k8s_pod.name.clone().unwrap(),
        pod_uid: k8s_pod.uid.clone().unwrap(),
        ..binding.clone()
    };
    assert_eq!(
        admit_guest_for_stream_with_binding(
            guest_identity(),
            &k8s_pod,
            NODE,
            peer(),
            SANDBOXES,
            false,
            Some(&k8s_binding),
        ),
        Err(GuestRefusal::NotARunningWorkspace)
    );
}

#[test]
fn metal_worker_image_pull_admission_accepts_only_running_metal_worker_on_caller_node() {
    let identity = Reviewed {
        namespace: SERVER,
        pod_name: "cw-metal-worker-abc",
        pod_uid: "11111111-2222-3333-4444-555555555555",
    };
    let pod = facts(
        identity,
        codewire_daemon_proto::METAL_WORKER_SERVICE_ACCOUNT,
        &[(
            "app.kubernetes.io/name",
            codewire_daemon_proto::METAL_WORKER_SERVICE_ACCOUNT,
        )],
    );

    assert_eq!(
        admit_metal_worker_image_pull_guest(identity, &pod, NODE, peer(), SERVER),
        Ok(())
    );

    // Wrong namespace is refused.
    assert_eq!(
        admit_metal_worker_image_pull_guest(identity, &pod, NODE, peer(), "prod"),
        Err(GuestRefusal::WrongNamespace)
    );

    // Wrong peer IP is refused.
    let other_peer: IpAddr = "10.0.0.99".parse().unwrap();
    assert_eq!(
        admit_metal_worker_image_pull_guest(identity, &pod, NODE, other_peer, SERVER),
        Err(GuestRefusal::PeerIsNotThePod)
    );

    // Wrong node is refused.
    assert_eq!(
        admit_metal_worker_image_pull_guest(identity, &pod, "other-node", peer(), SERVER),
        Err(GuestRefusal::PodOnAnotherNode)
    );

    // Wrong service account is refused.
    let mut wrong_sa = pod.clone();
    wrong_sa.service_account = Some(SANDBOX_SERVICE_ACCOUNT.to_owned());
    assert_eq!(
        admit_metal_worker_image_pull_guest(identity, &wrong_sa, NODE, peer(), SERVER),
        Err(GuestRefusal::NotImagePullPod)
    );

    // Terminating pod is refused.
    let mut term = pod.clone();
    term.terminating = true;
    assert_eq!(
        admit_metal_worker_image_pull_guest(identity, &term, NODE, peer(), SERVER),
        Err(GuestRefusal::PodTerminating)
    );

    // Non-running pod is refused.
    let mut pending = pod.clone();
    pending.phase = Some("Pending".to_owned());
    assert_eq!(
        admit_metal_worker_image_pull_guest(identity, &pending, NODE, peer(), SERVER),
        Err(GuestRefusal::NotImagePullPod)
    );
}

fn holder_pod(
    namespace: &str,
    node: &str,
    sa: &str,
    app_label: Option<&str>,
    phase: Option<&str>,
    terminating: bool,
    ip: &str,
) -> MemberFacts {
    let mut labels = BTreeMap::new();
    if let Some(app) = app_label {
        labels.insert("app.kubernetes.io/name".to_owned(), app.to_owned());
    }
    MemberFacts {
        name: Some("cw-metal-vmm-holder-4287t".to_owned()),
        namespace: Some(namespace.to_owned()),
        uid: Some("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee".to_owned()),
        terminating,
        service_account: Some(sa.to_owned()),
        controllers: Vec::new(),
        labels,
        annotations: BTreeMap::new(),
        has_spec: true,
        volumes: Vec::new(),
        containers: Vec::new(),
        init_containers: Vec::new(),
        image_ids: Vec::new(),
        ip: ip.to_owned(),
        ips: vec![ip.to_owned()],
        phase: phase.map(str::to_owned),
        node_name: Some(node.to_owned()),
        spec_json: serde_json::json!({}),
    }
}

#[test]
fn metal_vmm_holder_ips_and_preseed_admission_are_fail_closed() {
    let identity = Reviewed {
        namespace: SERVER,
        pod_name: "cw-metal-worker-xnglk",
        pod_uid: "11111111-2222-3333-4444-555555555555",
    };
    let worker_pod = facts(
        identity,
        codewire_daemon_proto::METAL_WORKER_SERVICE_ACCOUNT,
        &[(
            "app.kubernetes.io/name",
            codewire_daemon_proto::METAL_WORKER_SERVICE_ACCOUNT,
        )],
    );
    let holder_ip: IpAddr = "10.92.4.36".parse().unwrap();
    let holder_ip_v6_mapped: IpAddr = "::ffff:10.92.4.36".parse().unwrap();

    // Direct mode (no holder Pod): worker Pod IP is admitted; unattested IP is refused.
    let direct_holders = attested_metal_vmm_holder_ips(&[], SERVER, NODE);
    assert!(direct_holders.is_empty());
    assert_eq!(
        admit_metal_worker_image_pull_guest_with_holder_ips(
            identity,
            &worker_pod,
            &direct_holders,
            NODE,
            peer(),
            SERVER,
        ),
        Ok(())
    );
    assert_eq!(
        admit_metal_worker_image_pull_guest_with_holder_ips(
            identity,
            &worker_pod,
            &direct_holders,
            NODE,
            holder_ip,
            SERVER,
        ),
        Err(GuestRefusal::PeerIsNotThePod)
    );

    // Valid holder Pod on the exact same node in server_namespace is admitted.
    let valid_holder = holder_pod(
        SERVER,
        NODE,
        codewire_daemon_proto::METAL_WORKER_SERVICE_ACCOUNT,
        Some(METAL_VMM_HOLDER_APP_NAME),
        Some("Running"),
        false,
        "10.92.4.36",
    );
    let valid_ips =
        attested_metal_vmm_holder_ips(std::slice::from_ref(&valid_holder), SERVER, NODE);
    assert_eq!(valid_ips, vec![holder_ip]);
    assert_eq!(
        admit_metal_worker_image_pull_guest_with_holder_ips(
            identity,
            &worker_pod,
            &valid_ips,
            NODE,
            holder_ip,
            SERVER,
        ),
        Ok(())
    );
    assert_eq!(
        admit_metal_worker_image_pull_guest_with_holder_ips(
            identity,
            &worker_pod,
            &valid_ips,
            NODE,
            holder_ip_v6_mapped,
            SERVER,
        ),
        Ok(())
    );
    // Worker's own Pod IP remains admitted alongside the holder Pod IP.
    assert_eq!(
        admit_metal_worker_image_pull_guest_with_holder_ips(
            identity,
            &worker_pod,
            &valid_ips,
            NODE,
            peer(),
            SERVER,
        ),
        Ok(())
    );

    // Fail-closed negative cases: wrong node, wrong namespace, wrong SA, wrong/missing label,
    // terminating, non-Running, and unspecified IP are all refused with PeerIsNotThePod.
    let bad_holders = [
        holder_pod(
            SERVER,
            "other-node",
            codewire_daemon_proto::METAL_WORKER_SERVICE_ACCOUNT,
            Some(METAL_VMM_HOLDER_APP_NAME),
            Some("Running"),
            false,
            "10.92.4.36",
        ),
        holder_pod(
            "other-namespace",
            NODE,
            codewire_daemon_proto::METAL_WORKER_SERVICE_ACCOUNT,
            Some(METAL_VMM_HOLDER_APP_NAME),
            Some("Running"),
            false,
            "10.92.4.36",
        ),
        holder_pod(
            SERVER,
            NODE,
            SANDBOX_SERVICE_ACCOUNT,
            Some(METAL_VMM_HOLDER_APP_NAME),
            Some("Running"),
            false,
            "10.92.4.36",
        ),
        holder_pod(
            SERVER,
            NODE,
            codewire_daemon_proto::METAL_WORKER_SERVICE_ACCOUNT,
            Some("cw-metal-worker"),
            Some("Running"),
            false,
            "10.92.4.36",
        ),
        holder_pod(
            SERVER,
            NODE,
            codewire_daemon_proto::METAL_WORKER_SERVICE_ACCOUNT,
            None,
            Some("Running"),
            false,
            "10.92.4.36",
        ),
        holder_pod(
            SERVER,
            NODE,
            codewire_daemon_proto::METAL_WORKER_SERVICE_ACCOUNT,
            Some(METAL_VMM_HOLDER_APP_NAME),
            Some("Running"),
            true,
            "10.92.4.36",
        ),
        holder_pod(
            SERVER,
            NODE,
            codewire_daemon_proto::METAL_WORKER_SERVICE_ACCOUNT,
            Some(METAL_VMM_HOLDER_APP_NAME),
            Some("Pending"),
            false,
            "10.92.4.36",
        ),
        holder_pod(
            SERVER,
            NODE,
            codewire_daemon_proto::METAL_WORKER_SERVICE_ACCOUNT,
            Some(METAL_VMM_HOLDER_APP_NAME),
            Some("Running"),
            false,
            "0.0.0.0",
        ),
    ];
    for bad in &bad_holders {
        let ips = attested_metal_vmm_holder_ips(std::slice::from_ref(bad), SERVER, NODE);
        assert!(
            ips.is_empty(),
            "bad holder pod must not be attested: {bad:?}"
        );
        assert_eq!(
            admit_metal_worker_image_pull_guest_with_holder_ips(
                identity,
                &worker_pod,
                &ips,
                NODE,
                holder_ip,
                SERVER,
            ),
            Err(GuestRefusal::PeerIsNotThePod)
        );
    }
}
