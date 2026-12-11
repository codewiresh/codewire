//! Pre-ready attestation checks for direct warm-Pod slots (#7060).
//!
//! A direct warm-Pod slot transitions from `'warming'` to `'ready'` only after
//! every security invariant that the legacy `SandboxClaim` bind path enforces
//! holds on the live Pod and PVC (identity-free labels, zero controller
//! `ownerReferences`, immutable `CODEWIRE_WORKSPACE_POOL_REVISION`, isolation
//! profile, digest-pinned container `imageID`s, Pod-scoped credential volume,
//! 1:1 bound PVC UID, and hosted-egress broker lockdown when enabled).

use std::collections::BTreeMap;

use k8s_openapi::api::core::v1::{PersistentVolumeClaim, Pod};
use serde_json::Value;

use super::store::WarmPoolSlotRow;
use crate::environment_auth::WorkspaceCredentialScope;
use crate::runtime::kubernetes::observation::member_facts;
use crate::runtime::{MemberFacts, RuntimeFacts};
use crate::sandbox::client::WorkspacePvc;
use crate::sandbox::template::TemplateOpts;
use crate::sandbox::warm_pool::{POOL_REVISION_ANNOTATION, POOL_REVISION_ENV};
use crate::sandbox::{DIRECT_WARM_POOL_LABEL, LABEL_TYPE};
use crate::workspace_binding::checks::{
    credential_scope, images_match, pool_member_isolated, volume_matches,
};

const MANAGED_BY_LABEL: &str = "app.kubernetes.io/managed-by";
const MANAGED_BY_CODEWIRE: &str = "codewire";

const TERMINAL_WAITING_REASONS: [&str; 6] = [
    "ImagePullBackOff",
    "ErrImagePull",
    "InvalidImageName",
    "CreateContainerConfigError",
    "CreateContainerError",
    "RunContainerError",
];

/// Build the `RuntimeFacts` view of a rendered warm-pool template so
/// [`images_match`] compares live Pod container specs and node `imageID`
/// digests against the exact pool rendering.
pub fn expected_runtime_facts_from_template(template: &Value) -> RuntimeFacts {
    RuntimeFacts {
        api_version: None,
        kind: None,
        name: None,
        namespace: None,
        uid: None,
        terminating: false,
        controllers: Vec::new(),
        labels: BTreeMap::new(),
        template_containers: template
            .pointer("/spec/podTemplate/spec/containers")
            .cloned(),
        template_init_containers: template
            .pointer("/spec/podTemplate/spec/initContainers")
            .cloned(),
        json: Value::Null,
    }
}

/// Whether `pod` reports `phase == "Running"` and condition `Ready == "True"`.
pub fn pod_is_ready(pod: &Pod) -> bool {
    let Some(status) = pod.status.as_ref() else {
        return false;
    };
    if status.phase.as_deref() != Some("Running") {
        return false;
    }
    status
        .conditions
        .as_deref()
        .unwrap_or_default()
        .iter()
        .any(|c| c.type_ == "Ready" && c.status == "True")
}

/// Whether `pod` is running with a live Pod IP and every spec container and
/// init container already reports a resolved node `imageID`.
///
/// Used by direct cold-create and Start-from-stopped so `attest_and_bind`
/// writes `BindingRecord` as soon as containerd starts the workspace container
/// (~1-2s) instead of waiting for Kubelet's readinessProbe (`Ready=True`),
/// avoiding `BindWorkspace`/`Admit` 403 backoff races while keeping every
/// image-digest and security attestation check intact.
pub fn pod_is_started_with_images(pod: &Pod) -> bool {
    let Some(status) = pod.status.as_ref() else {
        return false;
    };
    if status.phase.as_deref() != Some("Running") {
        return false;
    }
    if !status
        .pod_ip
        .as_deref()
        .is_some_and(|ip| !ip.trim().is_empty())
    {
        return false;
    }
    let Some(spec) = pod.spec.as_ref() else {
        return false;
    };
    let init_statuses = status
        .init_container_statuses
        .as_deref()
        .unwrap_or_default();
    let all_inits_resolved = spec
        .init_containers
        .as_deref()
        .unwrap_or_default()
        .iter()
        .all(|c| {
            init_statuses
                .iter()
                .any(|s| s.name == c.name && !s.image_id.trim().is_empty())
        });
    if !all_inits_resolved {
        return false;
    }
    let container_statuses = status.container_statuses.as_deref().unwrap_or_default();
    !spec.containers.is_empty()
        && spec.containers.iter().all(|c| {
            container_statuses
                .iter()
                .any(|s| s.name == c.name && !s.image_id.trim().is_empty())
        })
}

/// Whether `pod` has entered a terminal failure or unrecoverable image/config wait.
pub fn pod_terminally_failed(pod: &Pod) -> bool {
    let Some(status) = pod.status.as_ref() else {
        return false;
    };
    if matches!(status.phase.as_deref(), Some("Failed" | "Succeeded")) {
        return true;
    }
    status
        .init_container_statuses
        .as_deref()
        .into_iter()
        .flatten()
        .chain(status.container_statuses.as_deref().into_iter().flatten())
        .filter_map(|c| c.state.as_ref()?.waiting.as_ref()?.reason.as_deref())
        .any(|reason| TERMINAL_WAITING_REASONS.contains(&reason))
}

/// Full pre-ready attestation gate for a `'warming'` direct warm-Pod slot.
/// Returns `Ok(pod_ip)` only when every check holds; returns `Err(reason)` with
/// a closed diagnostic label otherwise.
pub(crate) fn attest_warming_slot(
    slot: &WarmPoolSlotRow,
    pod: &Pod,
    pvc: &PersistentVolumeClaim,
    expected_runtime: &RuntimeFacts,
    pool_opts: &TemplateOpts,
    hosted_egress: bool,
    direct_pool_policy_ok: bool,
) -> Result<String, &'static str> {
    if pod.metadata.uid.as_deref() != Some(slot.pod_uid.as_str()) {
        return Err("pod_uid_mismatch");
    }
    if pod.metadata.name.as_deref() != Some(slot.pod_name.as_str()) {
        return Err("pod_name_mismatch");
    }
    if pod.metadata.namespace.as_deref() != Some(slot.namespace.as_str()) {
        return Err("pod_namespace_mismatch");
    }
    if pvc.metadata.namespace.as_deref() != Some(slot.namespace.as_str()) {
        return Err("pvc_namespace_mismatch");
    }
    if pod.metadata.deletion_timestamp.is_some() {
        return Err("pod_terminating");
    }
    if !pod
        .metadata
        .owner_references
        .as_deref()
        .unwrap_or_default()
        .is_empty()
    {
        return Err("pod_has_owner_references");
    }
    if !pod_is_ready(pod) {
        return Err("pod_not_ready");
    }
    let Some(pod_ip) = pod
        .status
        .as_ref()
        .and_then(|s| s.pod_ip.as_deref())
        .map(str::trim)
        .filter(|ip| !ip.is_empty())
    else {
        return Err("pod_ip_missing");
    };

    let member = member_facts(pod).map_err(|_| "member_facts_unreadable")?;
    attest_unclaimed_direct_member(
        &member,
        &slot.pool_name,
        &slot.pool_revision,
        expected_runtime,
        pool_opts,
        hosted_egress,
        direct_pool_policy_ok,
    )?;

    attest_bound_direct_pvc(pvc, &slot.workspace_pvc_name, &slot.workspace_pvc_uid)?;

    let claimed_pvc = WorkspacePvc::Claim {
        name: slot.workspace_pvc_name.clone(),
        uid: slot.workspace_pvc_uid.clone(),
        bound: true,
    };
    if !volume_matches(&member, &claimed_pvc) {
        return Err("workspace_volume_mismatch");
    }

    Ok(pod_ip.to_owned())
}

/// Attest an unclaimed direct warm-Pod's labels, annotations, immutable
/// revision env, credential scope, isolation profile, digest-pinned images, and
/// hosted-egress broker lockdown.
pub(crate) fn attest_unclaimed_direct_member(
    member: &MemberFacts,
    pool_name: &str,
    pool_revision: &str,
    expected_runtime: &RuntimeFacts,
    pool_opts: &TemplateOpts,
    hosted_egress: bool,
    direct_pool_policy_ok: bool,
) -> Result<(), &'static str> {
    if member
        .labels
        .get(DIRECT_WARM_POOL_LABEL)
        .map(String::as_str)
        != Some(pool_name)
    {
        return Err("direct_pool_label_mismatch");
    }
    if member.labels.get(LABEL_TYPE).map(String::as_str) != Some("workspace") {
        return Err("type_label_mismatch");
    }
    if member.labels.get(MANAGED_BY_LABEL).map(String::as_str) != Some(MANAGED_BY_CODEWIRE) {
        return Err("managed_by_label_mismatch");
    }
    let allowed_extra_egress = hosted_egress
        && member
            .labels
            .get(crate::egress::admission::EGRESS_MODE_LABEL)
            .map(String::as_str)
            == Some("broker");
    for key in member.labels.keys() {
        let allowed = matches!(
            key.as_str(),
            MANAGED_BY_LABEL | LABEL_TYPE | DIRECT_WARM_POOL_LABEL
        ) || (allowed_extra_egress
            && key.as_str() == crate::egress::admission::EGRESS_MODE_LABEL);
        if !allowed {
            return Err("unclaimed_pod_carries_identity_or_forbidden_label");
        }
    }
    if member
        .annotations
        .get(POOL_REVISION_ANNOTATION)
        .map(String::as_str)
        != Some(pool_revision)
    {
        return Err("pool_revision_annotation_mismatch");
    }
    if !workspace_has_exact_pool_revision_env(member, pool_revision) {
        return Err("pool_revision_env_mismatch");
    }
    attest_direct_member_security(
        member,
        expected_runtime,
        pool_opts,
        hosted_egress,
        direct_pool_policy_ok,
    )
}

/// Shared security checks enforced both on unclaimed warm-Pod promotion and on
/// Start-from-stopped recreation of a direct warm-Pod.
pub fn attest_direct_member_security(
    member: &MemberFacts,
    expected_runtime: &RuntimeFacts,
    pool_opts: &TemplateOpts,
    hosted_egress: bool,
    direct_pool_policy_ok: bool,
) -> Result<(), &'static str> {
    if member.service_account.as_deref() != Some(crate::sandbox::template::SANDBOX_SERVICE_ACCOUNT)
    {
        return Err("service_account_mismatch");
    }
    if credential_scope(member) != Some(WorkspaceCredentialScope::Pod) {
        return Err("credential_scope_not_pod");
    }
    if pool_member_isolated(&member.spec_json, pool_opts).is_err() {
        return Err("isolation_check_failed");
    }
    if !images_match(expected_runtime, member) {
        return Err("images_or_digests_mismatch");
    }
    if hosted_egress {
        if !direct_pool_policy_ok {
            return Err("direct_pool_network_policy_unverified");
        }
        if crate::egress::pre_switch::pod_made_before(
            true,
            &member.labels,
            &member.annotations,
            &member.spec_json,
        ) {
            return Err("pod_made_before_hosted_egress");
        }
        if !crate::egress::pre_switch::pod_whole_broker(member) {
            return Err("pod_not_whole_broker");
        }
    }
    Ok(())
}

/// Verify a direct warm-Pod's 1:1 workspace PVC is live, bound, unowned, and
/// matches the recorded name and UID.
pub fn attest_bound_direct_pvc(
    pvc: &PersistentVolumeClaim,
    expected_name: &str,
    expected_uid: &str,
) -> Result<(), &'static str> {
    if pvc.metadata.name.as_deref() != Some(expected_name) {
        return Err("pvc_name_mismatch");
    }
    if pvc.metadata.uid.as_deref() != Some(expected_uid) {
        return Err("pvc_uid_mismatch");
    }
    if pvc.metadata.deletion_timestamp.is_some() {
        return Err("pvc_terminating");
    }
    if !pvc
        .metadata
        .owner_references
        .as_deref()
        .unwrap_or_default()
        .is_empty()
    {
        return Err("pvc_has_owner_references");
    }
    if pvc.status.as_ref().and_then(|s| s.phase.as_deref()) != Some("Bound") {
        return Err("pvc_not_bound");
    }
    Ok(())
}

pub fn workspace_has_exact_pool_revision_env(
    member: &MemberFacts,
    expected_revision: &str,
) -> bool {
    let Some(workspace) = member.containers.iter().find(|c| c.name == "workspace") else {
        return false;
    };
    let mut matches = workspace
        .env
        .iter()
        .filter(|var| var.name == POOL_REVISION_ENV);
    match (matches.next(), matches.next()) {
        (Some(var), None) => !var.from_source && var.value.as_deref() == Some(expected_revision),
        _ => false,
    }
}

/// Whether `opts` renders a per-environment `standard` `oci-pull` Pod (never a
/// warm-pool member; Kyverno forbids `CODEWIRE_WORKSPACE_POOL_REVISION` there).
pub fn is_standard_oci_pull_opts(opts: &TemplateOpts) -> bool {
    opts.runtime_profile == crate::sandbox::template::RUNTIME_PROFILE_STANDARD
        && opts
            .standard_runtime
            .as_ref()
            .is_some_and(|s| s.uses_oci_pull(&opts.image))
}

pub fn workspace_has_no_pool_revision_env(member: &MemberFacts) -> bool {
    let Some(workspace) = member.containers.iter().find(|c| c.name == "workspace") else {
        return false;
    };
    !workspace
        .env
        .iter()
        .any(|var| var.name == POOL_REVISION_ENV)
}

/// Verify `CODEWIRE_WORKSPACE_POOL_REVISION` matches `expected_revision` on
/// disk-backed direct Pods, or is absent on per-environment `standard`
/// `oci-pull` Pods.
pub fn workspace_pool_revision_env_matches(
    member: &MemberFacts,
    opts: &TemplateOpts,
    expected_revision: &str,
) -> bool {
    if is_standard_oci_pull_opts(opts) {
        workspace_has_no_pool_revision_env(member)
    } else {
        workspace_has_exact_pool_revision_env(member, expected_revision)
    }
}
