//! Hibernate restore admission tests for `EgressService` (#7009):
//! a restoring `standard` Pod (`CODEWIRE_VM_RESTORE_GENERATION`) must wait
//! (returning `UNAVAILABLE`) until its workspace binding is recorded, while
//! still recording its front-door hosts so `BindWorkspace` is never blocked,
//! and never touching its trust record or calling `EnsureInterceptionCa` while
//! unbound.

use std::sync::atomic::{AtomicUsize, Ordering};

use codewire_daemon_proto::POD_RUNTIME_RESTORE_GENERATION_ENV;
use k8s_openapi::api::core::v1::{Container, EnvVar};

use super::*;
use crate::egress::interception_ca::{CaUnavailable, InterceptionCaSource};
use crate::sandbox::template::RUNTIME_CLASS_STANDARD;

struct CountingCaSource {
    calls: AtomicUsize,
}

#[async_trait]
impl InterceptionCaSource for CountingCaSource {
    async fn ensure(&self, _pod_uid: &str, _pod_name: &str) -> Result<Vec<u8>, CaUnavailable> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(vec![0x30, 0x82])
    }
}

struct RecordingUnboundBindings {
    trust_writes: AtomicUsize,
    front_door_writes: AtomicUsize,
}

#[async_trait]
impl BindingStore for RecordingUnboundBindings {
    async fn live_binding(
        &self,
        _pod_uid: &str,
        _namespace: &str,
        _pod_name: &str,
    ) -> Result<Option<LiveBinding>, BindingStoreUnavailable> {
        Ok(None)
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
async fn admit_waits_for_binding_on_restoring_pod_without_minting_unbound_ca() {
    let cluster = Cluster::healthy().with(|cluster| {
        cluster.edit_guest(|pod| {
            let spec = pod.spec.as_mut().expect("pod spec");
            spec.runtime_class_name = Some(RUNTIME_CLASS_STANDARD.to_owned());
            spec.containers = vec![Container {
                name: "workspace".to_owned(),
                image: Some("registry.example.com/codewire/pod-runtime@sha256:0".to_owned()),
                env: Some(vec![EnvVar {
                    name: POD_RUNTIME_RESTORE_GENERATION_ENV.to_owned(),
                    value: Some("2".to_owned()),
                    ..Default::default()
                }]),
                ..Default::default()
            }];
        });
    });
    let bindings = Arc::new(RecordingUnboundBindings {
        trust_writes: AtomicUsize::new(0),
        front_door_writes: AtomicUsize::new(0),
    });
    let cas = Arc::new(CountingCaSource {
        calls: AtomicUsize::new(0),
    });
    let mut svc = state(&cluster, bindings.clone(), None);
    svc.interception = true;
    svc.interception_cas = Some(cas.clone());
    let router = codewire_server_core::connect::connect_router(egress_router(Arc::new(svc)));

    let (status, body) = call_app(
        router,
        "Admit",
        json!({
            "guestToken": token(),
            "peerIp": GUEST_IP,
            "frontDoorHosts": [{"host": "api.anthropic.com", "port": 443, "suffix": false}],
            "boundRoutes": true,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(
        bindings.front_door_writes.load(Ordering::SeqCst),
        1,
        "front-door hosts must still be recorded so BindWorkspace is never blocked"
    );
    assert_eq!(
        bindings.trust_writes.load(Ordering::SeqCst),
        0,
        "restoring Pod must not record trust before its binding attaches"
    );
    assert_eq!(
        cas.calls.load(Ordering::SeqCst),
        0,
        "restoring Pod must not call EnsureInterceptionCa before its binding attaches"
    );
}

struct RecordingBoundBindings {
    trust_writes: AtomicUsize,
    front_door_writes: AtomicUsize,
}

#[async_trait]
impl BindingStore for RecordingBoundBindings {
    async fn live_binding(
        &self,
        _pod_uid: &str,
        _namespace: &str,
        _pod_name: &str,
    ) -> Result<Option<LiveBinding>, BindingStoreUnavailable> {
        Ok(Some(decided(Some(true))))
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
async fn admit_proceeds_to_trust_and_ca_for_bound_restoring_snapshot_fork() {
    let cluster = bound_guest(Some(BOUND_ENVIRONMENT), Some(rendered_policy())).with(|cluster| {
        cluster.edit_guest(|pod| {
            let spec = pod.spec.as_mut().expect("pod spec");
            spec.containers = vec![Container {
                name: "workspace".to_owned(),
                image: Some("registry.example.com/codewire/pod-runtime@sha256:0".to_owned()),
                env: Some(vec![EnvVar {
                    name: POD_RUNTIME_RESTORE_GENERATION_ENV.to_owned(),
                    value: Some("3".to_owned()),
                    ..Default::default()
                }]),
                ..Default::default()
            }];
        });
    });
    let bindings = Arc::new(RecordingBoundBindings {
        trust_writes: AtomicUsize::new(0),
        front_door_writes: AtomicUsize::new(0),
    });
    let cas = Arc::new(CountingCaSource {
        calls: AtomicUsize::new(0),
    });
    let mut svc = state(&cluster, bindings.clone(), None);
    svc.interception = true;
    svc.interception_cas = Some(cas.clone());
    let router = codewire_server_core::connect::connect_router(egress_router(Arc::new(svc)));

    // `state()` uses an unreachable DB pool, so `Admit` stops only at the
    // final `environment_policy` lookup AFTER passing the restoring-Pod
    // binding gate, lockdown check, trust recording, and `EnsureInterceptionCa`.
    let (status, body) = call_app(
        router,
        "Admit",
        json!({
            "guestToken": token(),
            "peerIp": GUEST_IP,
            "frontDoorHosts": [{"host": "api.anthropic.com", "port": 443, "suffix": false}],
            "boundRoutes": true,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(bindings.front_door_writes.load(Ordering::SeqCst), 1);
    assert_eq!(
        bindings.trust_writes.load(Ordering::SeqCst),
        1,
        "once bound and interception-decided, a restoring fork Pod must record trust"
    );
    assert_eq!(
        cas.calls.load(Ordering::SeqCst),
        1,
        "once bound and interception-decided, a restoring fork Pod must call EnsureInterceptionCa"
    );
}
