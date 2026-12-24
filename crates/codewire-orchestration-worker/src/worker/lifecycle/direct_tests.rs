use k8s_openapi::jiff::Timestamp;

use super::*;
use crate::sandbox::direct_pool::direct_claim_name;

fn direct_backend() -> BackendRow {
    BackendRow {
        namespace: "dev-sandboxes".into(),
        claim_name: direct_claim_name("env-direct"),
        claim_uid: "pod-uid-1".into(),
        pod_name: "cw-dpool-2000m-8192mi-120gi-44f0fd83-1dcea65b".into(),
        pod_ip: "10.92.0.10".into(),
        pod_uid: Some("pod-uid-1".into()),
        workspace_pvc_name: Some("cw-dpool-2000m-8192mi-120gi-44f0fd83-1dcea65b-workspace".into()),
        workspace_pvc_uid: Some("pvc-uid-1".into()),
        setup_complete: true,
        ..Default::default()
    }
}

fn healthy_direct_probe(backend: &BackendRow) -> RuntimeProbe {
    RuntimeProbe {
        claim_exists: true,
        claim_ready: true,
        pod_exists: true,
        pod_phase: "Running".into(),
        pod_name: backend.pod_name.clone(),
        pod_uid: backend.pod_uid.clone().unwrap_or_default(),
        pod_ip: backend.pod_ip.clone(),
        ..Default::default()
    }
}

#[test]
fn classify_direct_running_probe_distinguishes_healthy_wait_failed_replaced_and_exit() {
    let backend = direct_backend();
    let healthy = healthy_direct_probe(&backend);
    assert_eq!(
        classify_direct_running_probe(&backend, &healthy),
        DirectRunningProbeAction::Healthy
    );

    // Deleted direct Pod (no SandboxClaim, no Pod) -> RuntimeReplaced.
    assert_eq!(
        classify_direct_running_probe(&backend, &RuntimeProbe::default()),
        DirectRunningProbeAction::RuntimeReplaced
    );

    // Terminating direct Pod -> RuntimeReplaced even if its phase already flipped to Failed.
    let mut terminating_failed = healthy.clone();
    terminating_failed.claim_ready = false;
    terminating_failed.claim_reason = "PodFailed".into();
    terminating_failed.pod_phase = "Failed".into();
    terminating_failed.pod_deleting_at = Some(Timestamp::from_second(1_790_000_000).unwrap());
    assert_eq!(
        classify_direct_running_probe(&backend, &terminating_failed),
        DirectRunningProbeAction::RuntimeReplaced
    );

    // Crashed workspace container (phase=Failed) -> PodFailed, whether reason is
    // ContainersNotReady or PodFailed.
    for reason in ["PodFailed", "ContainersNotReady", ""] {
        let mut failed = healthy.clone();
        failed.claim_ready = false;
        failed.claim_reason = reason.into();
        failed.pod_phase = "Failed".into();
        assert_eq!(
            classify_direct_running_probe(&backend, &failed),
            DirectRunningProbeAction::PodFailed,
            "reason={reason}"
        );
    }

    // Same Pod incarnation still Running while unready (e.g. workspace-flush
    // shutting down after container exit, or transient readiness blip) -> Wait.
    let mut flushing = healthy.clone();
    flushing.claim_ready = false;
    flushing.claim_reason = "ContainersNotReady".into();
    assert_eq!(
        classify_direct_running_probe(&backend, &flushing),
        DirectRunningProbeAction::Wait
    );

    // Replacement Pod with different UID -> RuntimeReplaced.
    let mut new_uid = healthy.clone();
    new_uid.pod_uid = "pod-uid-2".into();
    assert_eq!(
        classify_direct_running_probe(&backend, &new_uid),
        DirectRunningProbeAction::RuntimeReplaced
    );

    // Succeeded without deletion timestamp, or NodeLost/NodeDeleted/Evicted -> UnexpectedExit.
    let mut succeeded = healthy.clone();
    succeeded.claim_ready = false;
    succeeded.claim_reason = "PodSucceeded".into();
    succeeded.pod_phase = "Succeeded".into();
    assert_eq!(
        classify_direct_running_probe(&backend, &succeeded),
        DirectRunningProbeAction::UnexpectedExit
    );

    // Evicted -> RuntimeReplaced so direct warm-Pod eviction recovers onto a new Pod
    // and records `runtime_replaced` (#5997, #6104).
    let mut evicted = healthy.clone();
    evicted.claim_ready = false;
    evicted.claim_reason = "Evicted".into();
    evicted.pod_phase = "Failed".into();
    assert_eq!(
        classify_direct_running_probe(&backend, &evicted),
        DirectRunningProbeAction::RuntimeReplaced
    );

    for reason in ["NodeLost", "NodeDeleted"] {
        let mut node_gone = healthy.clone();
        node_gone.claim_ready = false;
        node_gone.claim_reason = reason.into();
        node_gone.pod_phase = "Running".into();
        assert_eq!(
            classify_direct_running_probe(&backend, &node_gone),
            DirectRunningProbeAction::NodeLost,
            "reason={reason}"
        );
    }
}

#[test]
fn post_start_control_loss_excludes_setup_recovery_failed() {
    use crate::worker::activity_authority::AuthorityLost;
    use crate::worker::setup::{SetupActivityCancelled, SetupRecoveryFailed};

    assert!(is_post_start_control_loss(&anyhow::Error::new(
        AuthorityLost
    )));
    assert!(is_post_start_control_loss(&anyhow::Error::new(
        SetupActivityCancelled
    )));
    let recovery = anyhow::Error::new(SetupRecoveryFailed {
        message: "workspace exec attachment timed out".into(),
    });
    assert!(is_lifecycle_control_loss(&recovery));
    assert!(
        !is_post_start_control_loss(&recovery),
        "SetupRecoveryFailed must emit configure_environment failed so cw start does not hang"
    );
    assert!(!is_post_start_control_loss(&anyhow::anyhow!(
        "transient exec failure"
    )));
}
