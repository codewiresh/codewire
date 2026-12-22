//! #3628 PR 5b: the fact-reading binding checks equal their object-reading
//! reference on every Pod, Sandbox, binding and peer of a corpus. The
//! identity comes from a TokenReview through the driver, the only way to get
//! one.

use super::*;
use crate::runtime::kubernetes::observation::{member_facts, runtime_facts};
use crate::workspace_binding::authorize;
use crate::workspace_binding::authorize_reference as reference;
use k8s_openapi::api::core::v1::PodIP;
use kube::api::DynamicObject;

fn pods() -> Vec<(&'static str, Pod)> {
    type Edit = fn(&mut Pod);
    let edits: Vec<(&'static str, Edit)> = vec![
        ("as reviewed", |_| {}),
        ("scheduled", |pod| {
            pod.spec.as_mut().unwrap().node_name = Some(NODE_NAME.into())
        }),
        ("another name", |pod| {
            pod.metadata.name = Some("sandbox-other".into())
        }),
        ("no name", |pod| pod.metadata.name = None),
        ("another namespace", |pod| {
            pod.metadata.namespace = Some("elsewhere".into())
        }),
        ("no namespace", |pod| pod.metadata.namespace = None),
        ("recreated under the same name", |pod| {
            pod.metadata.uid = Some(OTHER_POD_UID.into())
        }),
        ("no UID", |pod| pod.metadata.uid = None),
        ("terminating", |pod| {
            pod.metadata.deletion_timestamp = Some(Time(k8s_openapi::jiff::Timestamp::now()))
        }),
        ("another service account", |pod| {
            pod.spec.as_mut().unwrap().service_account_name = Some("default".into())
        }),
        ("no service account", |pod| {
            pod.spec.as_mut().unwrap().service_account_name = None
        }),
        ("no spec", |pod| pod.spec = None),
        ("gateway role", |pod| {
            pod.metadata
                .labels
                .as_mut()
                .unwrap()
                .insert(LABEL_TYPE.into(), "gateway".into());
        }),
        ("no labels", |pod| pod.metadata.labels = None),
        ("another environment", |pod| {
            pod.metadata.labels.as_mut().unwrap().insert(
                LABEL_ENV_ID.into(),
                "6ba7b810-9dad-11d1-80b4-00c04fd430c8".into(),
            );
        }),
        ("pending", |pod| {
            pod.status.as_mut().unwrap().phase = Some("Pending".into())
        }),
        ("no phase", |pod| pod.status.as_mut().unwrap().phase = None),
        ("no status", |pod| pod.status = None),
        ("no controller", |pod| pod.metadata.owner_references = None),
        ("an owner that is not the controller", |pod| {
            pod.metadata.owner_references.as_mut().unwrap()[0].controller = Some(false)
        }),
        ("a second controller", |pod| {
            pod.metadata
                .owner_references
                .as_mut()
                .unwrap()
                .push(controller("apps/v1", "ReplicaSet", "rs", OTHER_POD_UID))
        }),
        ("a second owner, not a controller", |pod| {
            let mut owner = controller("apps/v1", "ReplicaSet", "rs", OTHER_POD_UID);
            owner.controller = None;
            pod.metadata.owner_references.as_mut().unwrap().push(owner)
        }),
        ("controller of another API version", |pod| {
            pod.metadata.owner_references.as_mut().unwrap()[0].api_version =
                "agents.x-k8s.io/v1alpha1".into()
        }),
        ("controller of another kind", |pod| {
            pod.metadata.owner_references.as_mut().unwrap()[0].kind = "ReplicaSet".into()
        }),
        ("controller without a name", |pod| {
            pod.metadata.owner_references.as_mut().unwrap()[0].name = String::new()
        }),
        ("controller UID not canonical", |pod| {
            pod.metadata.owner_references.as_mut().unwrap()[0].uid = SANDBOX_UID.to_uppercase()
        }),
        ("controlled by another Sandbox", |pod| {
            pod.metadata.owner_references.as_mut().unwrap()[0].uid = OTHER_POD_UID.into()
        }),
        ("addresses listed only", |pod| {
            let status = pod.status.as_mut().unwrap();
            status.pod_ip = None;
            status.pod_ips = Some(vec![PodIP {
                ip: PEER.to_string(),
            }]);
        }),
        ("dual stack", |pod| {
            pod.status.as_mut().unwrap().pod_ips = Some(vec![
                PodIP {
                    ip: PEER.to_string(),
                },
                PodIP {
                    ip: "fd00::9".into(),
                },
            ]);
        }),
        ("an unparsable address", |pod| {
            pod.status.as_mut().unwrap().pod_ip = Some("not-an-address".into())
        }),
        ("another address", |pod| {
            pod.status.as_mut().unwrap().pod_ip = Some(OTHER_PEER.to_string())
        }),
    ];
    edits
        .into_iter()
        .map(|(label, edit)| {
            let mut pod = workspace_pod();
            edit(&mut pod);
            (label, pod)
        })
        .collect()
}

fn sandboxes() -> Vec<(&'static str, DynamicObject)> {
    type Edit = fn(&mut Value);
    let edits: Vec<(&'static str, Edit)> = vec![
        ("as recorded", |_| {}),
        ("another API version", |o| {
            o["apiVersion"] = json!("agents.x-k8s.io/v1alpha1")
        }),
        ("another kind", |o| o["kind"] = json!("SandboxTemplate")),
        ("another name", |o| {
            o["metadata"]["name"] = json!("sandbox-other")
        }),
        ("another namespace", |o| {
            o["metadata"]["namespace"] = json!("elsewhere")
        }),
        ("another UID", |o| {
            o["metadata"]["uid"] = json!(OTHER_POD_UID)
        }),
        ("no UID", |o| {
            o["metadata"].as_object_mut().unwrap().remove("uid");
        }),
        ("terminating", |o| {
            o["metadata"]["deletionTimestamp"] = json!("2026-11-11T00:00:00Z")
        }),
        ("no controller", |o| {
            o["metadata"]
                .as_object_mut()
                .unwrap()
                .remove("ownerReferences");
        }),
        ("claimed by another Claim", |o| {
            o["metadata"]["ownerReferences"][0]["uid"] = json!(OTHER_POD_UID)
        }),
        ("controller of another kind", |o| {
            o["metadata"]["ownerReferences"][0]["kind"] = json!("Sandbox")
        }),
        ("controller of another API version", |o| {
            o["metadata"]["ownerReferences"][0]["apiVersion"] = json!("agents.x-k8s.io/v1beta1")
        }),
        ("two controllers", |o| {
            let second = o["metadata"]["ownerReferences"][0].clone();
            o["metadata"]["ownerReferences"]
                .as_array_mut()
                .unwrap()
                .push(second);
        }),
    ];
    edits
        .into_iter()
        .map(|(label, edit)| {
            let mut value = sandbox();
            edit(&mut value);
            (label, serde_json::from_value(value).unwrap())
        })
        .collect()
}

fn bindings() -> Vec<(&'static str, LiveBinding)> {
    type Edit = fn(&mut LiveBinding);
    let edits: Vec<(&'static str, Edit)> = vec![
        ("as recorded", |_| {}),
        ("another environment", |b| {
            b.environment_id = "6ba7b810-9dad-11d1-80b4-00c04fd430c8".into()
        }),
        ("another Sandbox", |b| b.sandbox_uid = OTHER_POD_UID.into()),
        ("another Claim", |b| b.claim_uid = OTHER_POD_UID.into()),
        ("another namespace", |b| b.namespace = "elsewhere".into()),
    ];
    edits
        .into_iter()
        .map(|(label, edit)| {
            let mut binding = binding(WorkspaceCredentialScope::Pod);
            edit(&mut binding);
            (label, binding)
        })
        .collect()
}

#[tokio::test]
async fn every_fact_reading_check_equals_the_object_reading_one() {
    let driver = crate::runtime::kubernetes::KubernetesDriver::shared(
        FakeCluster::valid().client(),
        Default::default(),
    );
    let identity = driver
        .review_member_credential(&valid_bearer())
        .await
        .unwrap();
    let owners = [
        authorize::SandboxOwner {
            name: SANDBOX_NAME.into(),
            uid: SANDBOX_UID.into(),
        },
        authorize::SandboxOwner {
            name: "sandbox-other".into(),
            uid: SANDBOX_UID.into(),
        },
    ];
    let peers: [IpAddr; 4] = [
        PEER,
        OTHER_PEER,
        "::ffff:10.244.0.9".parse().unwrap(),
        "fd00::9".parse().unwrap(),
    ];
    let mut bindable = 0;
    for (label, pod) in pods() {
        let member = member_facts(&pod).unwrap();
        let expected = reference::bindable_pod(&pod, &identity);
        bindable += usize::from(expected.is_some());
        assert_eq!(
            authorize::bindable_pod(&member, &identity),
            expected,
            "{label}"
        );
        for (binding_label, binding) in bindings() {
            assert_eq!(
                authorize::bound_pod(&member, &identity, &binding),
                reference::bound_pod(&pod, &identity, &binding),
                "{label}, {binding_label}"
            );
        }
        for peer in peers {
            assert_eq!(
                authorize::peer_is_pod(&member, peer),
                reference::peer_is_pod(&pod, peer),
                "{label}, {peer}"
            );
        }
    }
    let mut bound = 0;
    for (label, sandbox) in sandboxes() {
        let runtime = runtime_facts(&sandbox).unwrap();
        for owner in &owners {
            for (binding_label, binding) in bindings() {
                let expected = reference::bound_sandbox(&sandbox, owner, &binding);
                bound += usize::from(expected);
                assert_eq!(
                    authorize::bound_sandbox(&runtime, owner, &binding),
                    expected,
                    "{label}, {}, {binding_label}",
                    owner.name
                );
            }
        }
    }
    // The corpus reaches both outcomes of each check.
    assert!(bindable > 1 && bound > 0, "{bindable} {bound}");
}

#[tokio::test]
async fn direct_pod_attestation_rejects_controllers_missing_env_label_and_wrong_uids() {
    let driver = crate::runtime::kubernetes::KubernetesDriver::shared(
        FakeCluster::valid().client(),
        Default::default(),
    );
    let identity = driver
        .review_member_credential(&valid_bearer())
        .await
        .unwrap();

    let mut pod = workspace_pod();
    pod.metadata.owner_references = None;
    pod.metadata.labels.as_mut().unwrap().insert(
        crate::sandbox::DIRECT_WARM_POOL_LABEL.into(),
        "cw-pool-500m-1024mi-5gi-6b714524".into(),
    );
    let member = member_facts(&pod).unwrap();

    let mut binding = binding(WorkspaceCredentialScope::Pod);
    binding.claim_uid = identity.pod_uid().into();
    binding.sandbox_uid = identity.pod_uid().into();

    assert!(authorize::direct_bindable_pod(&member, &identity));
    assert!(authorize::direct_bound_pod(&member, &identity, &binding));

    // Any controller ownerReference disqualifies the direct-pool branch.
    let mut controlled = member.clone();
    controlled.controllers.push(crate::runtime::ControllerFact {
        api_version: "agents.x-k8s.io/v1beta1".into(),
        kind: "Sandbox".into(),
        name: "sandbox-1".into(),
        uid: identity.pod_uid().into(),
    });
    assert!(!authorize::is_direct_warm_pod(&controlled));
    assert!(!authorize::direct_bindable_pod(&controlled, &identity));

    // Missing environment-id label stays bindable (pre-lease warm Pod) but never bound.
    let mut unlabeled = member.clone();
    unlabeled.labels.remove(crate::sandbox::LABEL_ENV_ID);
    assert!(authorize::direct_bindable_pod(&unlabeled, &identity));
    assert!(!authorize::direct_bound_pod(
        &unlabeled, &identity, &binding
    ));

    // Mismatched claim_uid / sandbox_uid or non-Pod scope fails direct_bound_pod.
    let mut wrong_claim = binding.clone();
    wrong_claim.claim_uid = OTHER_POD_UID.into();
    assert!(!authorize::direct_bound_pod(
        &member,
        &identity,
        &wrong_claim
    ));

    let mut env_scope = binding;
    env_scope.credential_scope = WorkspaceCredentialScope::Environment;
    assert!(!authorize::direct_bound_pod(&member, &identity, &env_scope));
}

#[tokio::test]
async fn direct_confidential_pod_binds_without_warm_pool_label_and_requires_slot_prefix() {
    let slot_name = "cw-dpool-2000m-4096mi-20gi-a1b2c3d4-deadbeef";
    let mut review = valid_review();
    review
        .user
        .as_mut()
        .unwrap()
        .extra
        .as_mut()
        .unwrap()
        .insert(
            "authentication.kubernetes.io/pod-name".into(),
            vec![slot_name.into()],
        );
    let mut pod = workspace_pod();
    pod.metadata.name = Some(slot_name.into());
    pod.metadata.owner_references = None;
    let labels = pod.metadata.labels.get_or_insert_with(Default::default);
    labels.insert(
        crate::sandbox::direct_pool::ISOLATION_TIER_LABEL.into(),
        crate::sandbox::direct_pool::ISOLATION_TIER_CONFIDENTIAL.into(),
    );
    let cluster = FakeCluster::new(review, vec![Some(pod.clone())], Vec::new());
    let driver =
        crate::runtime::kubernetes::KubernetesDriver::shared(cluster.client(), Default::default());
    let identity = driver
        .review_member_credential(&valid_bearer())
        .await
        .unwrap();
    let member = member_facts(&pod).unwrap();

    let mut binding = binding(WorkspaceCredentialScope::Pod);
    binding.pod_name = slot_name.into();
    binding.claim_uid = identity.pod_uid().into();
    binding.sandbox_uid = identity.pod_uid().into();

    assert!(!authorize::is_direct_warm_pod(&member));
    assert!(authorize::is_direct_confidential_pod(&member));
    assert!(authorize::direct_bindable_pod(&member, &identity));
    assert!(authorize::direct_bound_pod(&member, &identity, &binding));

    // Non-cw-dpool Pod name is refused even with isolation-tier=confidential.
    let mut non_slot = member.clone();
    non_slot.name = Some("other-pod".into());
    assert!(!authorize::is_direct_confidential_pod(&non_slot));
    assert!(!authorize::direct_bindable_pod(&non_slot, &identity));

    // Any controller ownerReference disqualifies the direct confidential branch.
    let mut controlled = member;
    controlled.controllers.push(crate::runtime::ControllerFact {
        api_version: "agents.x-k8s.io/v1beta1".into(),
        kind: "Sandbox".into(),
        name: "sandbox-1".into(),
        uid: identity.pod_uid().into(),
    });
    assert!(!authorize::is_direct_confidential_pod(&controlled));
    assert!(!authorize::direct_bindable_pod(&controlled, &identity));
}

#[tokio::test]
async fn metal_v2_resumed_vm_with_rotated_pod_uid_is_authorized_and_fails_closed_on_mismatch() {
    let vm_name = "sandbox-env-metal-resume";
    let persistent_uid = "11111111-1111-4111-8111-111111111111";
    let rotated_pod_uid = "22222222-2222-4222-8222-222222222222";
    let metal_ns = crate::sandbox::template::RUNTIME_PROFILE_METAL_V2;

    let make_identity = |ns: &'static str| async move {
        let mut review = valid_review();
        let user = review.user.as_mut().unwrap();
        user.username = Some(format!("system:serviceaccount:{ns}:codewire-sandbox"));
        let extra = user.extra.as_mut().unwrap();
        extra.insert(
            "authentication.kubernetes.io/pod-name".into(),
            vec![vm_name.into()],
        );
        extra.insert(
            "authentication.kubernetes.io/pod-uid".into(),
            vec![rotated_pod_uid.into()],
        );
        let cluster = FakeCluster::new(review, Vec::new(), Vec::new());
        let driver = crate::runtime::kubernetes::KubernetesDriver::shared(
            cluster.client(),
            Default::default(),
        );
        driver
            .review_member_credential(&valid_bearer())
            .await
            .unwrap()
    };

    let identity = make_identity(metal_ns).await;
    let mut pod = workspace_pod();
    pod.metadata.name = Some(vm_name.into());
    pod.metadata.namespace = Some(metal_ns.into());
    pod.metadata.uid = Some(rotated_pod_uid.into());
    pod.metadata.owner_references = None;
    pod.metadata
        .labels
        .get_or_insert_with(Default::default)
        .insert(
            crate::sandbox::RUNTIME_PROFILE_LABEL.into(),
            metal_ns.into(),
        );
    let mut member = member_facts(&pod).unwrap();
    let mut binding = binding(WorkspaceCredentialScope::Pod);
    binding.namespace = metal_ns.into();
    binding.pod_name = vm_name.into();
    binding.pod_uid = rotated_pod_uid.into();
    binding.claim_uid = persistent_uid.into();
    binding.sandbox_uid = persistent_uid.into();

    assert!(authorize::direct_bound_pod(&member, &identity, &binding));

    // Mismatched claim_uid vs sandbox_uid must still fail closed.
    let mut mismatched = binding.clone();
    mismatched.sandbox_uid = "33333333-3333-4333-8333-333333333333".into();
    assert!(!authorize::direct_bound_pod(
        &member,
        &identity,
        &mismatched
    ));

    // Non-metal-v2 namespaces must still require claim_uid == sandbox_uid == pod_uid.
    member.namespace = Some("dev".into());
    let k8s_identity = make_identity("dev").await;
    assert!(!authorize::direct_bound_pod(
        &member,
        &k8s_identity,
        &binding
    ));
}
