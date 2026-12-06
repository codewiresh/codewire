//! Bind-readiness predicates for Kubernetes workspace runtimes.
//!
//! Extracted from `sandbox/client.rs` so bind-readiness checks and warm-pool
//! adoption status handling stay isolated and testable.

use codewire_daemon_proto::POD_RUNTIME_RESTORE_GENERATION_ENV;
use k8s_openapi::api::core::v1::{Container, ContainerStatus, Pod, PodSpec};
use kube::api::DynamicObject;
use serde_json::Value;

use super::super::template::RUNTIME_CLASS_STANDARD;
use super::super::warm_pool::{LAUNCH_TYPE_LABEL, LAUNCH_TYPE_WARM, is_warm_pool_name};
use super::super::{ClaimOpts, runtime_identity_labels};
use super::{json_labels_match, runtime_claim_labels_match};

/// The Sandbox's single `Ready` condition reports the current spec: its
/// `observedGeneration` equals `metadata.generation`, whatever its status. A
/// stale status could describe a Pod rendered from an older spec, which a
/// binding check would misread as an image mismatch.
fn sandbox_status_current(sandbox: &DynamicObject) -> bool {
    let Some(generation) = sandbox
        .metadata
        .generation
        .filter(|generation| *generation > 0)
    else {
        return false;
    };
    let Some(conditions) = sandbox
        .data
        .pointer("/status/conditions")
        .and_then(Value::as_array)
    else {
        return false;
    };
    let mut ready = conditions
        .iter()
        .filter(|condition| condition.get("type").and_then(Value::as_str) == Some("Ready"));
    matches!((ready.next(), ready.next()), (Some(condition), None)
        if condition.get("observedGeneration").and_then(Value::as_i64) == Some(generation))
}

/// Whether `container` is the `workspace` container of a `standard` Pod that
/// is restoring from hibernate (#6647) or a live snapshot checkpoint (#7242).
/// During restore, `pod-runtime` keeps `/codewire/run/daemon/ready` absent
/// until the restored guest daemon finishes `BindWorkspace` and reports
/// `rebind-ok\n`; because `workspace`'s `startupProbe` tests that same file,
/// kubelet leaves `started = false` while the container is already
/// `state.running` from its resolved image.
fn restoring_standard_workspace(spec: &PodSpec, container: &Container) -> bool {
    spec.runtime_class_name.as_deref() == Some(RUNTIME_CLASS_STANDARD)
        && container.name == "workspace"
        && container
            .env
            .as_deref()
            .unwrap_or_default()
            .iter()
            .any(|var| {
                var.name == POD_RUNTIME_RESTORE_GENERATION_ENV
                    && var.value_from.is_none()
                    && var
                        .value
                        .as_deref()
                        .and_then(|value| value.parse::<u64>().ok())
                        .is_some_and(|generation| generation > 0)
            })
}

/// Every container the Pod spec declares has started from a resolved image:
/// each regular container reports `started` with a non-empty `imageID` (or, for
/// a `standard` `workspace` container restoring from hibernate or a live
/// snapshot checkpoint, `state.running` while its startup probe waits on
/// post-restore re-bind), and each init container has a non-empty `imageID` and
/// either completed successfully or, as a restartable sidecar, started.
/// Readiness is not required, so a DinD container whose Docker daemon is still
/// starting counts.
pub(crate) fn pod_containers_started(pod: &Pod) -> bool {
    let (Some(spec), Some(status)) = (pod.spec.as_ref(), pod.status.as_ref()) else {
        return false;
    };
    let statuses = status.container_statuses.as_deref().unwrap_or_default();
    let init_statuses = status
        .init_container_statuses
        .as_deref()
        .unwrap_or_default();
    let resolved = |status: &ContainerStatus| !status.image_id.trim().is_empty();
    let running = |status: &ContainerStatus| {
        status
            .state
            .as_ref()
            .and_then(|state| state.running.as_ref())
            .is_some()
    };
    statuses.len() == spec.containers.len()
        && spec.containers.iter().all(|container| {
            statuses.iter().any(|status| {
                status.name == container.name
                    && resolved(status)
                    && (status.started == Some(true)
                        || (restoring_standard_workspace(spec, container) && running(status)))
            })
        })
        && init_statuses.len() == spec.init_containers.as_deref().unwrap_or_default().len()
        && spec.init_containers.iter().flatten().all(|container| {
            init_statuses.iter().any(|status| {
                status.name == container.name
                    && resolved(status)
                    && (status.started == Some(true)
                        || status
                            .state
                            .as_ref()
                            .and_then(|state| state.terminated.as_ref())
                            .is_some_and(|terminated| terminated.exit_code == 0))
            })
        })
}

/// Whether a freshly adopted warm-pool Sandbox is waiting only on
/// `SandboxReconciler` to advance `status.conditions[Ready].observedGeneration`
/// after `SandboxClaimReconciler` patched `spec.podTemplate.metadata` and
/// pushed the matching labels to the backing Pod inline (#6790).
///
/// Restricted to first-bind warm adoption (`operation_generation == 1`,
/// canonical `cw-pool-*` warm-pool Claim, `agents.x-k8s.io/launch-type == warm`,
/// non-Suspended Sandbox, and a single prior `Ready=True` condition at a
/// positive generation strictly below `metadata.generation`). Warm adoption
/// never mutates `spec.podTemplate.spec`, and `runtime_bind_ready` still
/// requires converged identity labels on Claim, Sandbox, and Pod, Running
/// phase, and started containers; `bind_workspace` still verifies container
/// images, PVC, and binding history; and `runtime_identity_converged` still
/// requires `observedGeneration == generation`.
fn warm_adoption_status_pending(
    claim: &DynamicObject,
    sandbox: &DynamicObject,
    opts: &ClaimOpts,
) -> bool {
    if opts.operation_generation != 1 {
        return false;
    }
    let warm_claim = claim
        .data
        .pointer("/spec/warmPoolRef/name")
        .and_then(Value::as_str)
        .is_some_and(is_warm_pool_name);
    let warm_sandbox = sandbox
        .metadata
        .labels
        .as_ref()
        .and_then(|labels| labels.get(LAUNCH_TYPE_LABEL))
        .map(String::as_str)
        == Some(LAUNCH_TYPE_WARM);
    let active = sandbox
        .data
        .pointer("/spec/operatingMode")
        .and_then(Value::as_str)
        != Some("Suspended");
    if !warm_claim || !warm_sandbox || !active {
        return false;
    }
    let Some(generation) = sandbox
        .metadata
        .generation
        .filter(|generation| *generation > 1)
    else {
        return false;
    };
    let Some(conditions) = sandbox
        .data
        .pointer("/status/conditions")
        .and_then(Value::as_array)
    else {
        return false;
    };
    let mut ready = conditions
        .iter()
        .filter(|condition| condition.get("type").and_then(Value::as_str) == Some("Ready"));
    matches!(
        (ready.next(), ready.next()),
        (Some(condition), None)
            if condition.get("status").and_then(Value::as_str) == Some("True")
                && condition
                    .get("observedGeneration")
                    .and_then(Value::as_i64)
                    .is_some_and(|observed| observed > 0 && observed < generation)
    )
}

/// Design §10 (amended): the record step's trigger, checked while the caller
/// still waits for Claim Ready. Claim Ready adds no security property beyond
/// label convergence, so it is not required here; it still gates MarkRunning
/// and setup. The exact UID chain and the absence of `deletionTimestamp` are
/// checked when the chain is read; images, the PVC, the credential scope and
/// the captured values by the recorder.
pub(crate) fn runtime_bind_ready(
    claim: &DynamicObject,
    sandbox: &DynamicObject,
    pod: &Pod,
    opts: &ClaimOpts,
) -> bool {
    let labels = runtime_identity_labels(
        &opts.environment_id,
        &opts.org_id,
        opts.operation_generation,
        "workspace",
    );
    runtime_claim_labels_match(claim, opts)
        && json_labels_match(
            sandbox.data.pointer("/spec/podTemplate/metadata/labels"),
            &labels,
        )
        && pod.metadata.labels.as_ref().is_some_and(|current| {
            labels
                .iter()
                .all(|(key, value)| current.get(key) == Some(value))
        })
        && claim.metadata.deletion_timestamp.is_none()
        && sandbox.metadata.deletion_timestamp.is_none()
        && pod.metadata.deletion_timestamp.is_none()
        && (sandbox_status_current(sandbox) || warm_adoption_status_pending(claim, sandbox, opts))
        && pod
            .status
            .as_ref()
            .and_then(|status| status.phase.as_deref())
            == Some("Running")
        && pod_containers_started(pod)
}
