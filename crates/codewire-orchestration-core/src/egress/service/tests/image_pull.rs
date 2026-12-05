//! Pre-bind Phase 1 arbitrary-OCI image-pull admission and watch tests for
//! `EgressService`.

use std::sync::atomic::{AtomicUsize, Ordering};

use codewire_daemon_proto::{
    POD_RUNTIME_IMAGE_SOURCE_ENV, POD_RUNTIME_IMAGE_SOURCE_IMAGE_DISK,
    POD_RUNTIME_IMAGE_SOURCE_OCI_PULL, POD_RUNTIME_VM_STATE_ENV, POD_RUNTIME_VM_STATE_EXISTING,
    POD_RUNTIME_VM_STATE_NEW,
};
use codewire_egress_policy::{CompiledPolicy, IMAGE_PULL_POLICY_REFERENCE};
use k8s_openapi::api::core::v1::{Container, EnvVar};

use super::*;
use crate::sandbox::template::{HOSTED_EGRESS_FENCE_REVISION_ANNOTATION, RUNTIME_CLASS_STANDARD};
use crate::sandbox::warm_pool::MEMBER_POOL_LABEL;

fn configure_oci_pull_pod(pod: &mut Pod, vm_state: &str, image_source: &str) {
    pod.metadata
        .annotations
        .get_or_insert_with(BTreeMap::new)
        .insert(
            HOSTED_EGRESS_FENCE_REVISION_ANNOTATION.to_owned(),
            "4".to_owned(),
        );
    let spec = pod.spec.as_mut().expect("pod spec");
    spec.runtime_class_name = Some(RUNTIME_CLASS_STANDARD.to_owned());
    spec.containers = vec![Container {
        name: "workspace".to_owned(),
        image: Some("registry.example.com/codewire/pod-runtime@sha256:0".to_owned()),
        env: Some(vec![
            EnvVar {
                name: POD_RUNTIME_VM_STATE_ENV.to_owned(),
                value: Some(vm_state.to_owned()),
                ..Default::default()
            },
            EnvVar {
                name: POD_RUNTIME_IMAGE_SOURCE_ENV.to_owned(),
                value: Some(image_source.to_owned()),
                ..Default::default()
            },
        ]),
        ..Default::default()
    }];
}

fn oci_pull_cluster() -> Arc<Cluster> {
    Cluster::healthy().with(|cluster| {
        cluster.edit_guest(|pod| {
            configure_oci_pull_pod(
                pod,
                POD_RUNTIME_VM_STATE_NEW,
                POD_RUNTIME_IMAGE_SOURCE_OCI_PULL,
            );
        });
    })
}

/// Binding store that records whether `record_trust` or `record_front_door_hosts`
/// was called and optionally returns a live binding.
struct RecordingBindings {
    bound: Mutex<Option<LiveBinding>>,
    trust_writes: AtomicUsize,
    front_door_writes: AtomicUsize,
}

impl RecordingBindings {
    fn unbound() -> Arc<Self> {
        Arc::new(Self {
            bound: Mutex::new(None),
            trust_writes: AtomicUsize::new(0),
            front_door_writes: AtomicUsize::new(0),
        })
    }

    fn bound_live() -> Arc<Self> {
        let mut binding = decided(Some(false));
        binding.pod_uid = GUEST_UID.into();
        binding.namespace = SANDBOXES.into();
        binding.pod_name = GUEST.into();
        binding.sandbox_uid = GUEST_SANDBOX_UID.into();
        Arc::new(Self {
            bound: Mutex::new(Some(binding)),
            trust_writes: AtomicUsize::new(0),
            front_door_writes: AtomicUsize::new(0),
        })
    }
}

#[async_trait]
impl BindingStore for RecordingBindings {
    async fn live_binding(
        &self,
        _pod_uid: &str,
        _namespace: &str,
        _pod_name: &str,
    ) -> Result<Option<LiveBinding>, BindingStoreUnavailable> {
        Ok(self.bound.lock().unwrap().clone())
    }

    async fn record_trust(
        &self,
        _pod_uid: &str,
        ca_given: bool,
    ) -> Result<bool, BindingStoreUnavailable> {
        self.trust_writes.fetch_add(1, Ordering::SeqCst);
        Ok(ca_given)
    }

    async fn record_front_door_hosts(
        &self,
        _pod_uid: &str,
        _report: &crate::egress::front_door_hosts::FrontDoorReport,
    ) -> Result<(), BindingStoreUnavailable> {
        self.front_door_writes.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

#[tokio::test]
async fn image_pull_admits_unbound_fresh_standard_oci_pull_without_touching_trust() {
    let cluster = oci_pull_cluster();
    let bindings = RecordingBindings::unbound();
    let mut svc = state(&cluster, bindings.clone(), None);
    svc.interception = true;
    let router = codewire_server_core::connect::connect_router(egress_router(Arc::new(svc)));

    let (status, body) = call_app(
        router,
        "Admit",
        json!({
            "guestToken": token(),
            "peerIp": GUEST_IP,
            "imagePull": true,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["podUid"], GUEST_UID);
    assert!(
        body.get("caCertificateDer").is_none()
            || body["caCertificateDer"].as_str().unwrap_or("").is_empty(),
        "image-pull admission must not return an interception CA: {body}"
    );
    let policy = &body["assignment"]["unbound"]["imagePullPolicy"];
    assert_eq!(policy["reference"], IMAGE_PULL_POLICY_REFERENCE);
    let expected = CompiledPolicy::image_pull_https();
    let expected_b64 =
        base64::engine::general_purpose::STANDARD.encode(expected.digest().as_bytes());
    assert_eq!(policy["digest"], expected_b64);
    assert_eq!(
        bindings.trust_writes.load(Ordering::SeqCst),
        0,
        "Phase 1 image-pull must never write the Pod's interception trust record"
    );
    assert_eq!(
        bindings.front_door_writes.load(Ordering::SeqCst),
        0,
        "Phase 1 image-pull must not record front-door hosts"
    );
}

#[tokio::test]
async fn image_pull_is_refused_for_bound_existing_image_disk_or_warm_pool_pods() {
    // Bound Pod: refused even when spec still has VM_STATE=new & oci-pull.
    let cluster = oci_pull_cluster();
    let router = app_with(&cluster, RecordingBindings::bound_live(), None);
    let (status, _) = call_app(
        router,
        "Admit",
        json!({"guestToken": token(), "peerIp": GUEST_IP, "imagePull": true}),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // VM_STATE=existing: refused.
    let existing = Cluster::healthy().with(|c| {
        c.edit_guest(|p| {
            configure_oci_pull_pod(
                p,
                POD_RUNTIME_VM_STATE_EXISTING,
                POD_RUNTIME_IMAGE_SOURCE_OCI_PULL,
            );
        });
    });
    let (status, _) = call(
        &existing,
        "Admit",
        json!({"guestToken": token(), "peerIp": GUEST_IP, "imagePull": true}),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // IMAGE_SOURCE=image-disk: refused.
    let image_disk = Cluster::healthy().with(|c| {
        c.edit_guest(|p| {
            configure_oci_pull_pod(
                p,
                POD_RUNTIME_VM_STATE_NEW,
                POD_RUNTIME_IMAGE_SOURCE_IMAGE_DISK,
            );
        });
    });
    let (status, _) = call(
        &image_disk,
        "Admit",
        json!({"guestToken": token(), "peerIp": GUEST_IP, "imagePull": true}),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Warm-pool member: refused.
    let warm = oci_pull_cluster().with(|c| {
        c.edit_guest(|p| {
            p.metadata
                .labels
                .get_or_insert_with(BTreeMap::new)
                .insert(MEMBER_POOL_LABEL.to_owned(), "pool-a".to_owned());
        });
    });
    let (status, _) = call(
        &warm,
        "Admit",
        json!({"guestToken": token(), "peerIp": GUEST_IP, "imagePull": true}),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn image_pull_watch_delivers_image_pull_policy_when_unbound() {
    let cluster = oci_pull_cluster();
    let frame = first_frame(
        &cluster,
        json!({"podUid": GUEST_UID, "podName": GUEST, "imagePull": true}),
    )
    .await;
    assert_eq!(
        frame["assignment"]["unbound"]["imagePullPolicy"]["reference"],
        IMAGE_PULL_POLICY_REFERENCE
    );
}
