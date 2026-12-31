//! Whether orchestration admits a guest's egress stream for the cw-egress
//! that forwards it (#4000). Both decisions are pure functions of what the
//! service reviewed and read, so every refusal is tested without Kubernetes.
//!
//! The stream is plaintext on the Pod network and stays on its node by
//! routing; admission is what refuses a stream whose Pod is not on the
//! caller's node. `peer` is the one fact taken from cw-egress unverified: a
//! caller could misstate it only for Pods on its own node.

use std::net::IpAddr;

use codewire_daemon_proto::{
    EGRESS_NODE_SERVICE_ACCOUNT, METAL_WORKER_SERVICE_ACCOUNT, POD_RUNTIME_IMAGE_SOURCE_ENV,
    POD_RUNTIME_IMAGE_SOURCE_OCI_PULL, POD_RUNTIME_OCI_PULL_ONLY_ENV, POD_RUNTIME_VM_STATE_ENV,
    POD_RUNTIME_VM_STATE_NEW, SANDBOX_SERVICE_ACCOUNT,
};
use codewire_server_core::pod_identity::VerifiedPodIdentity;

use crate::runtime::{ContainerFact, MemberFacts};
use crate::sandbox::direct_pool::oci_cache::{OCI_CACHE_BUILD_TYPE, OCI_CACHE_KEY_LABEL};
use crate::sandbox::direct_pool::oci_cache_store::is_oci_cache_key;
use crate::sandbox::template::{
    GVISOR_EGRESS_TUNNEL_CONTAINER, HOSTED_EGRESS_FENCE_REVISION_ANNOTATION, RUNTIME_CLASS_GVISOR,
    RUNTIME_CLASS_STANDARD,
};
use crate::sandbox::warm_pool::{MEMBER_POOL_LABEL, POOL_REVISION_ENV};
use crate::sandbox::{
    DIRECT_WARM_POOL_LABEL, LABEL_ENV_ID, LABEL_OPERATION_GENERATION, LABEL_ORG_ID, LABEL_TYPE,
};
use crate::workspace_binding::authorize::{peer_is_pod, peer_matches_any_ip};
use crate::workspace_binding::store::LiveBinding;

const MANAGED_BY_LABEL: &str = "app.kubernetes.io/managed-by";
const MANAGED_BY_CODEWIRE: &str = "codewire";
const APP_NAME_LABEL: &str = "app.kubernetes.io/name";
/// Pod `app.kubernetes.io/name` label for the per-node `cw-metal-vmm-holder`
/// Pod that hosts `metal-v2` guest VMs and Phase-1 OCI pull VMs (#8109).
pub const METAL_VMM_HOLDER_APP_NAME: &str = "cw-metal-vmm-holder";

/// The Pod label orchestration renders on every broker-mode sandbox at
/// creation. Only orchestration sets it.
pub const EGRESS_MODE_LABEL: &str = "codewire.sh/egress";
pub const EGRESS_MODE_BROKER: &str = "broker";

/// The Pod a token was reviewed for. Built only from a
/// [`VerifiedPodIdentity`], so a request field never supplies it.
#[derive(Debug, Clone, Copy)]
pub struct Reviewed<'a> {
    pub namespace: &'a str,
    pub pod_name: &'a str,
    pub pod_uid: &'a str,
}

impl<'a> From<&'a VerifiedPodIdentity> for Reviewed<'a> {
    fn from(identity: &'a VerifiedPodIdentity) -> Self {
        Self {
            namespace: identity.namespace(),
            pod_name: identity.pod_name(),
            pod_uid: identity.pod_uid(),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum CallerRefusal {
    /// The token is cw-egress's account in another namespace.
    WrongNamespace,
    /// The caller Pod is gone, replaced, not cw-egress or not scheduled.
    NotTheCaller,
    /// The caller Pod is terminating, and asked for a new stream.
    Draining,
}

/// What a cw-egress call is for. A terminating cw-egress is draining: it
/// takes no new stream, but keeps the streams it holds until its deadline,
/// so their calls are still served (#6483).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallerUse {
    /// Admitting a new stream.
    NewStream,
    /// A call for a stream the caller already holds: its assignment watch,
    /// reports, leaves and front-door sessions.
    HeldStream,
}

#[derive(Debug, PartialEq, Eq)]
pub enum GuestRefusal {
    WrongNamespace,
    /// The Pod the token names is gone or was replaced under its name.
    PodReplaced,
    PodTerminating,
    NotARunningWorkspace,
    /// The Pod is not on the caller's node.
    PodOnAnotherNode,
    PeerIsNotThePod,
    NotBrokerMode,
    /// The Pod is not eligible for a Phase 1 arbitrary-OCI image-pull stream.
    NotImagePullPod,
}

/// The caller's node, from its own reviewed token and live Pod: never from a
/// request field.
pub fn caller_node(
    identity: Reviewed<'_>,
    caller: &MemberFacts,
    server_namespace: &str,
    used: CallerUse,
) -> Result<String, CallerRefusal> {
    if identity.namespace != server_namespace {
        return Err(CallerRefusal::WrongNamespace);
    }
    if caller.name.as_deref() != Some(identity.pod_name)
        || caller.namespace.as_deref() != Some(identity.namespace)
        || caller.uid.as_deref() != Some(identity.pod_uid)
        || caller.service_account.as_deref() != Some(EGRESS_NODE_SERVICE_ACCOUNT)
    {
        return Err(CallerRefusal::NotTheCaller);
    }
    let node = caller
        .node_name
        .clone()
        .ok_or(CallerRefusal::NotTheCaller)?;
    if caller.terminating && used == CallerUse::NewStream {
        return Err(CallerRefusal::Draining);
    }
    Ok(node)
}

/// The guest Pod is the reviewed, running, broker-mode workspace on the
/// caller's node. Every method that names a guest Pod checks this.
pub fn guest_on_node(
    identity: Reviewed<'_>,
    guest: &MemberFacts,
    caller_node: &str,
    sandbox_namespace: &str,
) -> Result<(), GuestRefusal> {
    guest_on_node_for_stream(identity, guest, caller_node, sandbox_namespace, false)
}

/// Stream-aware [`guest_on_node`]: allows `codewire.sh/type=oci-image-cache-build`
/// Pods only when `allow_oci_cache_build` is true (Phase 1 image-pull streams
/// and enforcement/record reports from `cw-egress`; never workload streams,
/// front-door sessions, or interception leaf signing).
pub fn guest_on_node_for_stream(
    identity: Reviewed<'_>,
    guest: &MemberFacts,
    caller_node: &str,
    sandbox_namespace: &str,
    allow_oci_cache_build: bool,
) -> Result<(), GuestRefusal> {
    guest_on_node_for_stream_with_binding(
        identity,
        guest,
        caller_node,
        sandbox_namespace,
        allow_oci_cache_build,
        None,
    )
}

/// Whether `guest` is a `metal-v2` VM still in `VmPhase::Creating`
/// (`phase == "Pending"`) without a hibernate `restoreGeneration`, for a
/// non-image-pull workload stream whose admission may be satisfied by a live
/// pre-committed inline workspace binding (#8109).
pub(crate) fn is_pending_metal_v2_workload(
    identity: Reviewed<'_>,
    guest: &MemberFacts,
    allow_oci_cache_build: bool,
) -> bool {
    !allow_oci_cache_build
        && identity.namespace == crate::sandbox::template::RUNTIME_PROFILE_METAL_V2
        && label(guest, crate::sandbox::RUNTIME_PROFILE_LABEL)
            == Some(crate::sandbox::template::RUNTIME_PROFILE_METAL_V2)
        && guest.name.as_deref() == Some(identity.pod_name)
        && guest.namespace.as_deref() == Some(identity.namespace)
        && guest.uid.as_deref() == Some(identity.pod_uid)
        && !guest.terminating
        && guest.phase.as_deref() == Some("Pending")
        && guest
            .spec_json
            .get("restoreGeneration")
            .and_then(serde_json::Value::as_u64)
            .is_none()
}

/// Whether `binding` proves a pre-committed inline-bound `metal-v2` workspace
/// for the attested `guest` VM while `cw-metal-worker` is still finishing
/// `VmPhase::Creating` -> `VmPhase::Running` (#8109).
fn matches_precommitted_metal_v2_inline_binding(
    identity: Reviewed<'_>,
    guest: &MemberFacts,
    binding: &LiveBinding,
) -> bool {
    binding.namespace == crate::sandbox::template::RUNTIME_PROFILE_METAL_V2
        && binding.pod_name == identity.pod_name
        && binding.pod_uid == identity.pod_uid
        && binding.interception.is_some()
        && label(guest, LABEL_ENV_ID)
            .is_some_and(|env_id| !env_id.is_empty() && env_id == binding.environment_id)
}

/// Binding-aware [`guest_on_node_for_stream`]: additionally admits a `metal-v2`
/// VM still in `VmPhase::Creating` (`phase == "Pending"`) for a workload stream
/// when orchestration already holds a live pre-committed workspace binding
/// matching its attested `(namespace, pod_name, pod_uid, environment_id)` with
/// a decided interception mode (#8109).
pub fn guest_on_node_for_stream_with_binding(
    identity: Reviewed<'_>,
    guest: &MemberFacts,
    caller_node: &str,
    sandbox_namespace: &str,
    allow_oci_cache_build: bool,
    precommitted_binding: Option<&LiveBinding>,
) -> Result<(), GuestRefusal> {
    let is_metal_v2 = identity.namespace == crate::sandbox::template::RUNTIME_PROFILE_METAL_V2
        && label(guest, crate::sandbox::RUNTIME_PROFILE_LABEL)
            == Some(crate::sandbox::template::RUNTIME_PROFILE_METAL_V2);
    if identity.namespace != sandbox_namespace && !is_metal_v2 {
        return Err(GuestRefusal::WrongNamespace);
    }
    if guest.name.as_deref() != Some(identity.pod_name)
        || guest.namespace.as_deref() != Some(identity.namespace)
        || guest.uid.as_deref() != Some(identity.pod_uid)
    {
        return Err(GuestRefusal::PodReplaced);
    }
    if guest.terminating {
        return Err(GuestRefusal::PodTerminating);
    }
    let allowed_type = label(guest, LABEL_TYPE) == Some("workspace")
        || (allow_oci_cache_build && label(guest, LABEL_TYPE) == Some(OCI_CACHE_BUILD_TYPE));
    // A `metal-v2` VM stays in `VmPhase::Creating` (`phase == "Pending"`) in
    // three narrow cases:
    // 1. Phase 1 OCI pull (admitted strictly for `image_pull` streams whose
    //    attested facts pass `admit_image_pull`).
    // 2. Hibernate restore (admitted strictly for workload streams when the
    //    worker attests a non-null `restoreGeneration` while awaiting
    //    `rebind-ok` before transitioning to `VmPhase::Running`, #8109).
    // 3. Pre-committed inline-bound warm claim (admitted strictly for workload
    //    streams when Postgres already holds a live, non-released binding for
    //    the exact attested `(metal-v2, pod_name, pod_uid, environment_id)`
    //    with a decided interception mode while `cw-metal-worker` finishes
    //    transitioning `VmPhase::Creating` -> `Running`, #8109).
    let is_metal_v2_pending = is_metal_v2 && guest.phase.as_deref() == Some("Pending");
    let is_metal_v2_hibernate_restore = !allow_oci_cache_build
        && is_metal_v2_pending
        && guest
            .spec_json
            .get("restoreGeneration")
            .and_then(serde_json::Value::as_u64)
            .is_some();
    let is_metal_v2_precommitted_inline = !allow_oci_cache_build
        && is_metal_v2_pending
        && precommitted_binding.is_some_and(|binding| {
            matches_precommitted_metal_v2_inline_binding(identity, guest, binding)
        });
    let live_for_stream = is_live_egress_pod(guest)
        || (allow_oci_cache_build && is_metal_v2_pending && admit_image_pull(guest).is_ok())
        || is_metal_v2_hibernate_restore
        || is_metal_v2_precommitted_inline;
    if guest.service_account.as_deref() != Some(SANDBOX_SERVICE_ACCOUNT)
        || !allowed_type
        || !live_for_stream
    {
        return Err(GuestRefusal::NotARunningWorkspace);
    }
    if guest.node_name.as_deref() != Some(caller_node) {
        return Err(GuestRefusal::PodOnAnotherNode);
    }
    if label(guest, EGRESS_MODE_LABEL) != Some(EGRESS_MODE_BROKER) {
        return Err(GuestRefusal::NotBrokerMode);
    }
    Ok(())
}

/// Admits a new stream: the Pod is on the caller's node and the stream comes
/// from its address.
pub fn admit_guest(
    identity: Reviewed<'_>,
    guest: &MemberFacts,
    caller_node: &str,
    peer: IpAddr,
    sandbox_namespace: &str,
) -> Result<(), GuestRefusal> {
    admit_guest_for_stream(identity, guest, caller_node, peer, sandbox_namespace, false)
}

/// Stream-aware [`admit_guest`]; see [`guest_on_node_for_stream`].
pub fn admit_guest_for_stream(
    identity: Reviewed<'_>,
    guest: &MemberFacts,
    caller_node: &str,
    peer: IpAddr,
    sandbox_namespace: &str,
    allow_oci_cache_build: bool,
) -> Result<(), GuestRefusal> {
    admit_guest_for_stream_with_binding(
        identity,
        guest,
        caller_node,
        peer,
        sandbox_namespace,
        allow_oci_cache_build,
        None,
    )
}

/// Binding-aware [`admit_guest_for_stream`]; see
/// [`guest_on_node_for_stream_with_binding`].
pub fn admit_guest_for_stream_with_binding(
    identity: Reviewed<'_>,
    guest: &MemberFacts,
    caller_node: &str,
    peer: IpAddr,
    sandbox_namespace: &str,
    allow_oci_cache_build: bool,
    precommitted_binding: Option<&LiveBinding>,
) -> Result<(), GuestRefusal> {
    guest_on_node_for_stream_with_binding(
        identity,
        guest,
        caller_node,
        sandbox_namespace,
        allow_oci_cache_build,
        precommitted_binding,
    )?;
    if !peer_is_pod(guest, peer) {
        return Err(GuestRefusal::PeerIsNotThePod);
    }
    Ok(())
}

/// Narrow Phase-1 `ImagePull`-only liveness check for a `cw-metal-worker` Pod
/// in `server_namespace` on `caller_node` (#8109). Never admits workload,
/// bound, interception, or front-door streams.
pub fn metal_worker_image_pull_on_node(
    identity: Reviewed<'_>,
    guest: &MemberFacts,
    caller_node: &str,
    server_namespace: &str,
) -> Result<(), GuestRefusal> {
    if identity.namespace != server_namespace {
        return Err(GuestRefusal::WrongNamespace);
    }
    if guest.name.as_deref() != Some(identity.pod_name)
        || guest.namespace.as_deref() != Some(identity.namespace)
        || guest.uid.as_deref() != Some(identity.pod_uid)
    {
        return Err(GuestRefusal::PodReplaced);
    }
    if guest.terminating {
        return Err(GuestRefusal::PodTerminating);
    }
    if guest.service_account.as_deref() != Some(METAL_WORKER_SERVICE_ACCOUNT)
        || label(guest, APP_NAME_LABEL) != Some(METAL_WORKER_SERVICE_ACCOUNT)
        || guest.phase.as_deref() != Some("Running")
    {
        return Err(GuestRefusal::NotImagePullPod);
    }
    if guest.node_name.as_deref() != Some(caller_node) {
        return Err(GuestRefusal::PodOnAnotherNode);
    }
    Ok(())
}

/// Extracts live Kubernetes-attested IP addresses of `cw-metal-vmm-holder`
/// Pods on `node_name` in `server_namespace` (#8109).
///
/// Fail-closed: a Pod contributes its parsed, non-unspecified IP addresses
/// only when ALL of the following match:
/// - `namespace == server_namespace` (non-empty)
/// - `node_name == node_name` (non-empty)
/// - label `app.kubernetes.io/name == "cw-metal-vmm-holder"`
/// - `service_account == "cw-metal-worker"`
/// - `phase == "Running"`
/// - `!terminating`
pub fn attested_metal_vmm_holder_ips<'a>(
    pods: impl IntoIterator<Item = &'a MemberFacts>,
    server_namespace: &str,
    node_name: &str,
) -> Vec<IpAddr> {
    if server_namespace.is_empty() || node_name.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    for pod in pods {
        if pod.terminating
            || pod.namespace.as_deref() != Some(server_namespace)
            || pod.node_name.as_deref() != Some(node_name)
            || label(pod, APP_NAME_LABEL) != Some(METAL_VMM_HOLDER_APP_NAME)
            || pod.service_account.as_deref() != Some(METAL_WORKER_SERVICE_ACCOUNT)
            || pod.phase.as_deref() != Some("Running")
        {
            continue;
        }
        let raw_ips = pod
            .ips
            .iter()
            .map(String::as_str)
            .chain(std::iter::once(pod.ip.as_str()));
        for raw in raw_ips {
            if let Ok(ip) = raw.trim().parse::<IpAddr>()
                && !ip.is_unspecified()
                && !out.contains(&ip)
            {
                out.push(ip);
            }
        }
    }
    out
}

/// Admits a new Phase-1 `ImagePull` stream from `cw-metal-worker` on
/// `caller_node` whose source IP matches the live `cw-metal-worker` Pod IP.
pub fn admit_metal_worker_image_pull_guest(
    identity: Reviewed<'_>,
    guest: &MemberFacts,
    caller_node: &str,
    peer: IpAddr,
    server_namespace: &str,
) -> Result<(), GuestRefusal> {
    admit_metal_worker_image_pull_guest_with_holder_ips(
        identity,
        guest,
        &[],
        caller_node,
        peer,
        server_namespace,
    )
}

/// Admits a new Phase-1 `ImagePull` stream from `cw-metal-worker` on
/// `caller_node` whose source IP matches either the live `cw-metal-worker`
/// Pod IP or a Kubernetes-attested `cw-metal-vmm-holder` Pod IP on the exact
/// same `caller_node` in `server_namespace` (#8109).
pub fn admit_metal_worker_image_pull_guest_with_holder_ips(
    identity: Reviewed<'_>,
    guest: &MemberFacts,
    holder_ips: &[IpAddr],
    caller_node: &str,
    peer: IpAddr,
    server_namespace: &str,
) -> Result<(), GuestRefusal> {
    metal_worker_image_pull_on_node(identity, guest, caller_node, server_namespace)?;
    if !peer_is_pod(guest, peer) && !peer_matches_any_ip(holder_ips, peer) {
        return Err(GuestRefusal::PeerIsNotThePod);
    }
    Ok(())
}

/// Checks whether an already-admitted broker-mode Pod is eligible for a Phase 1
/// arbitrary-OCI image-pull stream before workspace bind:
/// - `runtimeClassName == "standard"` with the egress fence annotation
/// - either owned by an environment `Sandbox` or a direct cold per-environment
///   Pod carrying all three immutable identity labels and no warm-pool revision
///   env (never an unlabeled or pooled warm-pool member)
/// - `workspace` container carries literal `CODEWIRE_VM_STATE=new` and
///   `CODEWIRE_IMAGE_SOURCE=oci-pull`.
pub fn admit_image_pull(guest: &MemberFacts) -> Result<(), GuestRefusal> {
    if !guest.has_spec {
        return Err(GuestRefusal::NotImagePullPod);
    }
    let runtime_class = guest
        .spec_json
        .get("runtimeClassName")
        .and_then(serde_json::Value::as_str);
    if runtime_class == Some(crate::sandbox::template::RUNTIME_PROFILE_METAL_V2) {
        return admit_metal_v2_image_pull(guest);
    }
    if runtime_class != Some(RUNTIME_CLASS_STANDARD) {
        return Err(GuestRefusal::NotImagePullPod);
    }
    if !guest
        .annotations
        .contains_key(HOSTED_EGRESS_FENCE_REVISION_ANNOTATION)
    {
        return Err(GuestRefusal::NotImagePullPod);
    }
    if guest.labels.contains_key(MEMBER_POOL_LABEL)
        || guest
            .controllers
            .iter()
            .any(|c| c.kind == "SandboxWarmPool")
    {
        return Err(GuestRefusal::NotImagePullPod);
    }
    let Some(workspace) = guest
        .containers
        .iter()
        .find(|container| container.name == "workspace")
    else {
        return Err(GuestRefusal::NotImagePullPod);
    };
    let is_sandbox_environment_pod = !guest.labels.contains_key(DIRECT_WARM_POOL_LABEL)
        && guest.controllers.iter().any(|c| c.kind == "Sandbox");
    if !is_sandbox_environment_pod
        && !is_direct_cold_oci_pull_pod(guest, workspace)
        && !is_oci_cache_build_pod(guest, workspace)
    {
        return Err(GuestRefusal::NotImagePullPod);
    }
    let literal_env = |name: &str| -> Option<&str> {
        workspace
            .env
            .iter()
            .find(|env| env.name == name && !env.from_source)
            .and_then(|env| env.value.as_deref())
    };
    if literal_env(POD_RUNTIME_VM_STATE_ENV) != Some(POD_RUNTIME_VM_STATE_NEW)
        || literal_env(POD_RUNTIME_IMAGE_SOURCE_ENV) != Some(POD_RUNTIME_IMAGE_SOURCE_OCI_PULL)
    {
        return Err(GuestRefusal::NotImagePullPod);
    }
    Ok(())
}

/// Whether `facts` belongs to a `metal-v2` VM whose control-plane signed
/// inline workspace binding explicitly set `interception = false` (#8109).
pub(crate) fn is_inline_non_intercepting(facts: Option<&MemberFacts>) -> bool {
    facts.is_some_and(|f| {
        label(f, crate::sandbox::RUNTIME_PROFILE_LABEL)
            == Some(crate::sandbox::template::RUNTIME_PROFILE_METAL_V2)
            && f.spec_json
                .get("inlineInterception")
                .and_then(serde_json::Value::as_bool)
                == Some(false)
    })
}

/// Fail-closed Phase 1 arbitrary-OCI image-pull admission for `metal-v2` VMs
/// (#8109): requires an attested non-pooled `metal-v2` workspace VM with
/// broker egress mode, environment+organization identity labels, and
/// `spec_json.imageSource == "oci-pull"`.
fn admit_metal_v2_image_pull(guest: &MemberFacts) -> Result<(), GuestRefusal> {
    if guest.labels.contains_key(MEMBER_POOL_LABEL) {
        return Err(GuestRefusal::NotImagePullPod);
    }
    if label(guest, LABEL_TYPE) != Some("workspace")
        || label(guest, EGRESS_MODE_LABEL) != Some(EGRESS_MODE_BROKER)
        || !label(guest, LABEL_ENV_ID).is_some_and(|v| !v.is_empty())
        || !label(guest, LABEL_ORG_ID).is_some_and(|v| !v.is_empty())
    {
        return Err(GuestRefusal::NotImagePullPod);
    }
    let image_source = guest
        .spec_json
        .get("imageSource")
        .and_then(serde_json::Value::as_str);
    if image_source != Some(POD_RUNTIME_IMAGE_SOURCE_OCI_PULL) {
        return Err(GuestRefusal::NotImagePullPod);
    }
    Ok(())
}

/// Direct cold per-environment `oci-pull` Pods have zero controllers, carry
/// `codewire.sh/direct-warm-pool` plus all three immutable environment identity
/// labels stamped at creation, and omit `CODEWIRE_WORKSPACE_POOL_REVISION`
/// (which Kyverno and direct-warm-pool VAP reserve for pooled warm members).
fn is_direct_cold_oci_pull_pod(guest: &MemberFacts, workspace: &ContainerFact) -> bool {
    guest.controllers.is_empty()
        && label(guest, DIRECT_WARM_POOL_LABEL).is_some_and(|v| !v.is_empty())
        && label(guest, MANAGED_BY_LABEL) == Some(MANAGED_BY_CODEWIRE)
        && label(guest, LABEL_TYPE) == Some("workspace")
        && label(guest, LABEL_ENV_ID).is_some_and(|v| !v.is_empty())
        && label(guest, LABEL_ORG_ID).is_some_and(|v| !v.is_empty())
        && label(guest, LABEL_OPERATION_GENERATION).is_some_and(|v| !v.is_empty())
        && !workspace
            .env
            .iter()
            .any(|env| env.name == POOL_REVISION_ENV)
}

fn is_oci_cache_build_pod(guest: &MemberFacts, workspace: &ContainerFact) -> bool {
    guest.controllers.is_empty()
        && !guest.labels.contains_key(DIRECT_WARM_POOL_LABEL)
        && !guest.labels.contains_key(LABEL_ENV_ID)
        && !guest.labels.contains_key(LABEL_ORG_ID)
        && !guest.labels.contains_key(LABEL_OPERATION_GENERATION)
        && label(guest, MANAGED_BY_LABEL) == Some(MANAGED_BY_CODEWIRE)
        && label(guest, LABEL_TYPE) == Some(OCI_CACHE_BUILD_TYPE)
        && label(guest, OCI_CACHE_KEY_LABEL).is_some_and(is_oci_cache_key)
        && !workspace
            .env
            .iter()
            .any(|env| env.name == POOL_REVISION_ENV)
        && workspace.env.iter().any(|env| {
            env.name == POD_RUNTIME_OCI_PULL_ONLY_ENV
                && !env.from_source
                && env.value.as_deref() == Some("true")
        })
}

/// Whether the guest Pod is live enough to hold an egress stream.
///
/// Most Sandboxes connect from the `workspace` container after the Pod enters
/// `Running`. A `gvisor` Sandbox runs its pinned `egress-tunnel` native
/// sidecar (`restartPolicy: Always`) as an `initContainer` with a
/// `startupProbe` that waits for the egress session's first self-check and
/// trust installation before `workspace` starts (#6935); Kubernetes keeps the
/// Pod in `Pending` until that `startupProbe` succeeds.
fn is_live_egress_pod(guest: &MemberFacts) -> bool {
    if guest.is_running() {
        return true;
    }
    label(guest, LABEL_TYPE) == Some("workspace")
        && guest.phase.as_deref() == Some("Pending")
        && guest.has_spec
        && guest
            .spec_json
            .get("runtimeClassName")
            .and_then(serde_json::Value::as_str)
            == Some(RUNTIME_CLASS_GVISOR)
        && guest
            .init_containers
            .iter()
            .any(|container| container.name == GVISOR_EGRESS_TUNNEL_CONTAINER)
}

fn label<'a>(member: &'a MemberFacts, key: &str) -> Option<&'a str> {
    member.labels.get(key).map(String::as_str)
}

#[cfg(test)]
mod tests;
