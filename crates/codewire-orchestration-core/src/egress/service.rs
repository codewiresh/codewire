//! `EgressService` on the internal-connect listener (#4000). Every method
//! first authenticates cw-egress by TokenReview of its own token and reads
//! its node from its live Pod; every method that names a guest Pod refuses
//! one that is not on that node.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use codewire_access::WorkspaceBindingClients;
use codewire_proto::codewire::internal::v1::__buffa::oneof::egress_assignment::Binding;
use codewire_proto::codewire::internal::v1::{
    AdmitRequest, AdmitResponse, BoundAssignment, EgressAssignment, EgressPolicyRevision,
    EgressService, FrontDoorSessionRequest, FrontDoorSessionResponse, InterceptionBinding,
    PlatformAllow, ReportEnforcementRequest, ReportEnforcementResponse, ReportRecordsRequest,
    ReportRecordsResponse, SignInterceptionLeavesRequest, SignInterceptionLeavesResponse,
    UnboundAssignment, WatchAssignmentRequest, WatchAssignmentResponse,
};
use codewire_server_core::pod_identity::PodIdentityError;
use connectrpc::{
    ConnectError, InboundStream, RequestContext, ServiceRequest, ServiceResult, ServiceStream,
};
use sqlx::PgPool;
use tokio_util::sync::CancellationToken;

use codewire_egress_node::replacement::AdmissionLimiter;

use super::admission::{self, CallerUse, Reviewed};
use super::assignment::{
    AssignedPolicy, Intercept, environment_policy, image_pull_policy, interception_bindings,
    open_builtin_policy, with_bound_hosts,
};
use super::front_door_hosts;
use super::lockdown;
use super::reports;

mod wire;
use crate::runtime::{Isolation, RuntimeAttestation};
use crate::workspace_binding::BindingStore;
use crate::workspace_binding::store::LiveBinding;

/// How often a watch re-reads a Pod's assignment and sends it if it changed.
/// Each re-read is one Pod GET and one or two indexed database reads, so a
/// hundred watched sandboxes cost about 50 Pod GETs and 50 to 100 database
/// reads a second. That is acceptable for the closed beta's few dozen
/// sandboxes. Before a deployment runs about a hundred broker-mode
/// sandboxes, this moves to reading only on change: the binding and policy
/// NOTIFY channels, and a per-node Pod watch.
pub const WATCH_INTERVAL: Duration = Duration::from_secs(2);

/// How long `Admit` waits for a freshly bound Pod's first `BindWorkspace` to
/// store its interception decision (#6790) before failing closed with 503.
const FIRST_BIND_DECISION_WAIT: Duration = Duration::from_secs(5);
/// Fallback re-check interval while waiting for a first-bind interception
/// decision, in case a PostgreSQL notification was missed during reconnect.
const FIRST_BIND_DECISION_REQUERY: Duration = Duration::from_millis(250);

/// One destination every sandbox may reach whatever its policy: from the
/// deployment's configuration only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlatformDestination {
    pub host: String,
    pub port: u16,
}

pub struct EgressServiceState {
    pub attestation: Arc<dyn RuntimeAttestation>,
    pub bindings: Arc<dyn BindingStore>,
    pub pool: PgPool,
    /// The platform network policy store's switch. While it is off every
    /// environment is assigned `open`, whatever it selects (#6120).
    pub network_policies: bool,
    pub server_namespace: String,
    pub sandbox_namespace: String,
    pub platform: Vec<PlatformDestination>,
    /// Whether bound non-confidential sandboxes intercept (#4001): each gets
    /// the bindings for its own binding's clients, or none when this is off.
    /// An unbound warm-pool member never gets them. Only a broker-mode sandbox
    /// gets an assignment at all (`admission::guest_on_node`), so this is the
    /// setting AND-ed with broker mode, as the bind response's is.
    pub interception: bool,
    /// Opt-in switch allowing egress TLS interception (`EnvironmentCa` /
    /// credential proxy front door) for `confidential` isolation-tier
    /// sandboxes. Defaults to `false` (passthrough) even when `interception`
    /// is `true`.
    pub confidential_interception: bool,
    /// Admissions per caller node, keyed by authenticated VM/Pod identity
    /// (`pod_uid` / `claim_uid`) with separate per-peer unauthenticated
    /// failure limiting (#4000, #8577). cw-egress applies the same limit on
    /// its side.
    pub starts: std::sync::Mutex<HashMap<String, AdmissionLimiter<String>>>,
    /// The credential relay's admitted epochs on this process (#4001).
    /// `None` while hosted interception is off: `FrontDoorSession` answers
    /// UNIMPLEMENTED to an authenticated caller.
    pub front_doors: Option<Arc<crate::front_door::FrontDoorEpochs>>,
    /// The CA certificates of intercepting sandboxes, when interception is
    /// on (#4001).
    pub interception_cas: Option<Arc<dyn super::interception_ca::InterceptionCaSource>>,
    /// The startup re-apply of broker policies (`super::reapply`): until it
    /// has finished, no lockdown is decided.
    pub reapplied: Arc<super::reapply::PoliciesReapplied>,
    /// Cancelled when this replica's drain begins. The credential relays
    /// move to the next leader then, so front-door sessions end and new ones
    /// are refused, and cw-egress opens them again where the epochs are
    /// (#6099).
    pub draining: CancellationToken,
    /// Wakes `Admit` when a Pod's first `BindWorkspace` stores its
    /// interception decision (#6790), eliminating the transient 503 race when
    /// a resumed warm-pool Pod calls `Admit` concurrently with `BindWorkspace`.
    pub interception_notifications:
        Option<Arc<crate::workspace_binding::InterceptionNotifications>>,
    /// Standby-to-leader forwarder for leader-only credential-relay RPCs
    /// (`FrontDoorSession`, `SignInterceptionLeaves`) when orchestration runs
    /// with multiple replicas.
    pub leader_forwarder: Option<super::leader_forward::LeaderForwarder>,
}

mod front_door;
mod leaves;
mod start_limit;
#[cfg(test)]
mod tests;

pub fn egress_router(state: Arc<EgressServiceState>) -> connectrpc::Router {
    connectrpc::Router::new()
        .add_service(Arc::new(EgressConnectService { state }))
        .with_route_limits(
            "/codewire.internal.v1.EgressService/FrontDoorSession",
            connectrpc::Limits::default().with_max_message_size(front_door::MAX_MESSAGE_BYTES),
        )
}

struct EgressConnectService {
    state: Arc<EgressServiceState>,
}

/// What a Pod is assigned, compared between watch reads.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Assignment {
    Unbound,
    ImagePull(AssignedPolicy),
    Bound {
        environment_id: String,
        operation_generation: i64,
        policy: AssignedPolicy,
        /// The hosts its front door serves, from the binding's clients.
        intercepts: Vec<Intercept>,
    },
}

/// A guest Pod named by name and UID; checked against its live Pod before
/// any use. Marked `#[must_use]` so callers never discard the resolved
/// namespace (e.g. `"metal-v2"`) returned by `guest_on_node`.
#[must_use]
#[derive(Debug, Clone)]
struct GuestPod {
    namespace: String,
    name: String,
    uid: String,
}

impl GuestPod {
    fn reviewed(&self) -> Reviewed<'_> {
        Reviewed {
            namespace: &self.namespace,
            pod_name: &self.name,
            pod_uid: &self.uid,
        }
    }
}

/// The authenticated cw-egress behind a request, kept by a watch so it can
/// be checked again while the stream is open.
#[derive(Debug, Clone)]
struct Caller {
    namespace: String,
    name: String,
    uid: String,
    node: String,
    /// When the token it presented expires, on the runtime's clock; a watch
    /// ends then, and cw-egress opens it again with a fresh token.
    expires_at: tokio::time::Instant,
}

impl Caller {
    fn reviewed(&self) -> Reviewed<'_> {
        Reviewed {
            namespace: &self.namespace,
            pod_name: &self.name,
            pod_uid: &self.uid,
        }
    }
}

/// Consecutive failed Kubernetes reads a watch tolerates before it ends, so
/// one API blip does not send every stream on a node through a reconnect.
pub const WATCH_READ_FAILURES: u32 = 3;

/// The longest one recheck may take. A read that hangs past it counts as one
/// failed read, and a recheck never runs past the caller's token expiry.
pub const RECHECK_TIMEOUT: Duration = Duration::from_secs(5);

/// How long a watch withholds a bound assignment whose lockdown is not
/// applied before it ends, failing closed. A claim records the binding as
/// soon as the Pod is bind-ready and applies the environment's NetworkPolicy
/// with the access stack afterwards, so a watch can read the binding first;
/// until the policy is the rendered one the member stays unbound, on
/// `locked`.
pub const LOCKDOWN_BIND_GRACE: Duration = Duration::from_secs(30);

fn invalid_report() -> ConnectError {
    ConnectError::invalid_argument("the report is not well formed")
}

fn denied() -> ConnectError {
    ConnectError::permission_denied("egress is not admitted")
}

/// The hosts a bound sandbox's front door serves, from its binding's encoded
/// clients and the hosts its first bind recorded for bound secrets (#4003),
/// or none while the Pod doesn't intercept. The encoding is read only while
/// it does; then one this build can't read withholds the assignment, so the
/// sandbox has no egress rather than another selection's hosts.
fn binding_intercepts(
    interception: bool,
    encoded: &str,
    bound_hosts: &[String],
) -> Result<Vec<Intercept>, ConnectError> {
    if !interception {
        return Ok(Vec::new());
    }
    let clients = WorkspaceBindingClients::decode(encoded)
        .map_err(|error| unavailable("read the binding's credential clients", error))?
        .intercepted;
    interception_bindings(true, clients)
        .and_then(|intercepts| with_bound_hosts(intercepts, bound_hosts))
        .map_err(|error| unavailable("select the binding's interception hosts", error))
}

/// Whether `facts` belongs to a `standard` Pod or `metal-v2` VM restoring from
/// hibernate or a live snapshot checkpoint (`CODEWIRE_VM_RESTORE_GENERATION`
/// on K8s `standard`, or `restoreGeneration` on `metal-v2`).
fn is_vm_restore_pod(facts: &crate::runtime::MemberFacts) -> bool {
    if facts
        .spec_json
        .get("restoreGeneration")
        .and_then(serde_json::Value::as_u64)
        .is_some()
    {
        return true;
    }
    facts
        .spec_json
        .get("containers")
        .and_then(serde_json::Value::as_array)
        .into_iter()
        .flatten()
        .filter(|container| {
            container.get("name").and_then(serde_json::Value::as_str) == Some("workspace")
        })
        .filter_map(|container| container.get("env").and_then(serde_json::Value::as_array))
        .flatten()
        .any(|var| {
            var.get("name").and_then(serde_json::Value::as_str)
                == Some(codewire_daemon_proto::POD_RUNTIME_RESTORE_GENERATION_ENV)
                && var
                    .get("value")
                    .and_then(serde_json::Value::as_str)
                    .is_some_and(|v| !v.trim().is_empty())
        })
}

fn unavailable(what: &str, error: impl std::fmt::Display) -> ConnectError {
    tracing::warn!(%error, "egress service: {what}");
    ConnectError::unavailable("egress assignment is unavailable")
}

impl EgressServiceState {
    /// The caller, from its own reviewed token and live Pod.
    async fn caller(&self, ctx: &RequestContext, used: CallerUse) -> Result<Caller, ConnectError> {
        let identity = self
            .attestation
            .review_egress_node(ctx.headers(), &self.server_namespace)
            .await
            .map_err(|error| match error {
                PodIdentityError::PermissionDenied => denied(),
                PodIdentityError::Unavailable => unavailable("review the caller", "TokenReview"),
                _ => ConnectError::unauthenticated("egress node credential required"),
            })?;
        let caller = Caller {
            namespace: identity.namespace().to_owned(),
            name: identity.pod_name().to_owned(),
            uid: identity.pod_uid().to_owned(),
            node: String::new(),
            expires_at: tokio::time::Instant::now()
                + Duration::from_secs(identity.expires_at_unix().saturating_sub(unix_now())),
        };
        let node = self.caller_still_serving(&caller, used, false).await?;
        Ok(Caller { node, ..caller })
    }

    async fn caller_node(
        &self,
        ctx: &RequestContext,
        used: CallerUse,
    ) -> Result<String, ConnectError> {
        Ok(self.caller(ctx, used).await?.node)
    }

    /// The caller's node, checked from its Pod: it must still be the reviewed
    /// cw-egress, in orchestration's own namespace. When `live` is true (open
    /// watch rechecks), always bypasses the short-TTL Pod metadata cache.
    async fn caller_still_serving(
        &self,
        caller: &Caller,
        used: CallerUse,
        live: bool,
    ) -> Result<String, ConnectError> {
        let facts = if live {
            self.attestation
                .attested_pod_live(&caller.namespace, &caller.name)
                .await
        } else {
            self.attestation
                .attested_pod(&caller.namespace, &caller.name)
                .await
        }
        .map_err(|error| unavailable("read the caller Pod", error))?
        .ok_or_else(denied)?;
        admission::caller_node(caller.reviewed(), &facts, &self.server_namespace, used).map_err(
            |refusal| {
                self.attestation
                    .invalidate_pod_name_attestation(&caller.namespace, &caller.name);
                tracing::warn!(?refusal, "egress caller refused");
                denied()
            },
        )
    }

    /// A guest Pod as a request names it, in the sandbox namespace.
    fn named_guest(&self, name: &str, uid: &str) -> GuestPod {
        GuestPod {
            namespace: self.sandbox_namespace.clone(),
            name: name.to_owned(),
            uid: uid.to_owned(),
        }
    }

    /// The named guest Pod, if it is a broker-mode workspace on `node`.
    /// Returns the resolved [`GuestPod`] (preserving `"metal-v2"` when the
    /// attested member is a `metal-v2` VM).
    async fn guest_on_node(&self, guest: &GuestPod, node: &str) -> Result<GuestPod, ConnectError> {
        self.guest_on_node_checked(guest, node, false, false).await
    }

    /// Stream-aware [`Self::guest_on_node`] that admits `oci-image-cache-build`
    /// Pods when `allow_oci_cache_build` is true.
    async fn guest_on_node_for_stream(
        &self,
        guest: &GuestPod,
        node: &str,
        allow_oci_cache_build: bool,
    ) -> Result<GuestPod, ConnectError> {
        self.guest_on_node_checked(guest, node, false, allow_oci_cache_build)
            .await
    }

    /// Live-read variant of [`Self::guest_on_node_for_stream`] for open-watch rechecks.
    async fn guest_on_node_live_for_stream(
        &self,
        guest: &GuestPod,
        node: &str,
        allow_oci_cache_build: bool,
    ) -> Result<GuestPod, ConnectError> {
        self.guest_on_node_checked(guest, node, true, allow_oci_cache_build)
            .await
    }

    async fn guest_on_node_checked(
        &self,
        guest: &GuestPod,
        node: &str,
        live: bool,
        allow_oci_cache_build: bool,
    ) -> Result<GuestPod, ConnectError> {
        let primary_facts = if live {
            self.attestation
                .attested_pod_live(&guest.namespace, &guest.name)
                .await
        } else {
            self.attestation
                .attested_pod(&guest.namespace, &guest.name)
                .await
        }
        .map_err(|error| unavailable("read the guest Pod", error))?;
        let facts = match primary_facts {
            Some(facts) => facts,
            None if allow_oci_cache_build && guest.namespace != self.server_namespace => {
                let server_facts = if live {
                    self.attestation
                        .attested_pod_live(&self.server_namespace, &guest.name)
                        .await
                } else {
                    self.attestation
                        .attested_pod(&self.server_namespace, &guest.name)
                        .await
                }
                .map_err(|error| unavailable("read the metal-worker Pod", error))?
                .ok_or_else(denied)?;
                let resolved = GuestPod {
                    namespace: self.server_namespace.clone(),
                    name: guest.name.clone(),
                    uid: guest.uid.clone(),
                };
                admission::metal_worker_image_pull_on_node(
                    resolved.reviewed(),
                    &server_facts,
                    node,
                    &self.server_namespace,
                )
                .map_err(|refusal| {
                    self.attestation
                        .invalidate_pod_name_attestation(&resolved.namespace, &resolved.name);
                    tracing::info!(?refusal, pod = %resolved.name, "metal-worker image-pull guest refused");
                    denied()
                })?;
                return Ok(resolved);
            }
            None => return Err(denied()),
        };
        if allow_oci_cache_build
            && guest.namespace == self.server_namespace
            && self.server_namespace != self.sandbox_namespace
        {
            admission::metal_worker_image_pull_on_node(
                guest.reviewed(),
                &facts,
                node,
                &self.server_namespace,
            )
            .map_err(|refusal| {
                self.attestation
                    .invalidate_pod_name_attestation(&guest.namespace, &guest.name);
                tracing::info!(?refusal, pod = %guest.name, "metal-worker image-pull guest refused");
                denied()
            })?;
            return Ok(guest.clone());
        }
        let resolved = if facts.namespace.as_deref()
            == Some(crate::sandbox::template::RUNTIME_PROFILE_METAL_V2)
            && facts
                .labels
                .get(crate::sandbox::RUNTIME_PROFILE_LABEL)
                .map(String::as_str)
                == Some(crate::sandbox::template::RUNTIME_PROFILE_METAL_V2)
        {
            GuestPod {
                namespace: crate::sandbox::template::RUNTIME_PROFILE_METAL_V2.to_owned(),
                name: guest.name.clone(),
                uid: guest.uid.clone(),
            }
        } else {
            guest.clone()
        };
        let preloaded_binding = if admission::is_pending_metal_v2_workload(
            resolved.reviewed(),
            &facts,
            allow_oci_cache_build,
        ) {
            self.live_binding(&resolved).await?
        } else {
            None
        };
        admission::guest_on_node_for_stream_with_binding(
            resolved.reviewed(),
            &facts,
            node,
            &self.sandbox_namespace,
            allow_oci_cache_build,
            preloaded_binding.as_ref(),
        )
        .map_err(|refusal| {
            self.attestation
                .invalidate_pod_name_attestation(&resolved.namespace, &resolved.name);
            tracing::info!(?refusal, pod = %resolved.name, "egress guest refused");
            denied()
        })?;
        Ok(resolved)
    }

    /// The out-of-band half of the self-check (#4000 P6, #4964): the
    /// NetworkPolicy the cluster holds for the environment `binding` records
    /// is the one orchestration renders for it and selects the guest, and
    /// every other policy that selects the guest is its template's or its
    /// warm-member bridge as orchestration renders them, or allows nothing.
    /// `Some` is why it is not; an error is a read that could not be made,
    /// never a pass.
    /// Nothing the guest reports is read here. A pass clears a refusal stored
    /// for the guest earlier (#5068).
    async fn lockdown_refusal(
        &self,
        guest: &GuestPod,
        facts: &crate::runtime::MemberFacts,
        binding: &LiveBinding,
    ) -> Result<Option<lockdown::LockdownRefusal>, ConnectError> {
        // Until the startup sweep has applied each broker policy again, a
        // difference may be a release's, not a tamper: retryable, not decided.
        if !self.reapplied.is_finished() {
            return Err(ConnectError::unavailable(
                "egress assignment is unavailable while policies are applied again",
            ));
        }
        if !self.sandbox_whole_broker(guest, facts, binding).await? {
            return Ok(Some(lockdown::LockdownRefusal::NotBrokerMode));
        }
        let runtime_class = facts
            .spec_json
            .get("runtimeClassName")
            .and_then(serde_json::Value::as_str);
        // `metal-v2` VMs live in the synthetic `metal-v2` namespace with
        // per-VM netns + TAP broker isolation enforced by `cw-metal-worker`
        // rather than Kubernetes `NetworkPolicy` objects. `sandbox_whole_broker`
        // above already verified `pod_whole_broker(facts)` and the binding UIDs.
        if guest.namespace == crate::sandbox::template::RUNTIME_CLASS_METAL_V2
            && runtime_class == Some(crate::sandbox::template::RUNTIME_CLASS_METAL_V2)
        {
            if binding.has_lockdown_refusal
                && let Err(error) = reports::clear_lockdown_refusal(&self.pool, &guest.uid).await
            {
                tracing::warn!(%error, pod = %guest.name, "clearing a passed lockdown's refusal failed");
            }
            return Ok(None);
        }
        let isolation = Isolation::of_tier(&binding.isolation_tier)
            .map_err(|error| unavailable("read the environment's isolation", error))?;
        let rendered = self
            .attestation
            .rendered_workspace_network_policy(
                &guest.namespace,
                &binding.environment_id,
                isolation,
                runtime_class,
            )
            .map_err(|error| unavailable("render the guest's NetworkPolicy", error))?;
        let rendered_template = match lockdown::template_ref_hash(facts) {
            Some(hash) => self
                .attestation
                .rendered_template_network_policy(isolation, hash)
                .map_err(|error| unavailable("render the guest's template NetworkPolicy", error))?,
            None => None,
        };
        let is_direct = isolation != Isolation::Confidential
            && facts.controllers.is_empty()
            && facts
                .labels
                .get(crate::sandbox::DIRECT_WARM_POOL_LABEL)
                .is_some_and(|v| !v.is_empty());
        let rendered_direct_pool = if is_direct {
            self.attestation
                .rendered_direct_warm_pool_network_policy(isolation)
                .map_err(|error| unavailable("render the direct warm-pool NetworkPolicy", error))?
        } else {
            None
        };
        let is_direct_confidential = facts.controllers.is_empty()
            && facts
                .labels
                .get(crate::sandbox::direct_pool::ISOLATION_TIER_LABEL)
                .map(String::as_str)
                == Some(crate::sandbox::direct_pool::ISOLATION_TIER_CONFIDENTIAL)
            && facts
                .labels
                .get(crate::sandbox::LABEL_TYPE)
                .map(String::as_str)
                == Some("workspace");
        let rendered_direct_claimed = if is_direct || is_direct_confidential {
            self.attestation
                .rendered_direct_warm_claimed_network_policy(isolation, runtime_class)
                .map_err(|error| {
                    unavailable("render the direct warm-claimed NetworkPolicy", error)
                })?
        } else {
            None
        };
        let is_gvisor = runtime_class == Some(crate::sandbox::template::RUNTIME_CLASS_GVISOR)
            || facts
                .labels
                .get(crate::sandbox::RUNTIME_PROFILE_LABEL)
                .map(String::as_str)
                == Some(crate::sandbox::template::RUNTIME_PROFILE_GVISOR);
        let rendered_live_migration = if is_direct && !is_gvisor {
            Some(crate::runtime::NetworkPolicyFacts {
                spec: crate::sandbox::template::render_live_migration_network_policy()["spec"]
                    .clone(),
            })
        } else {
            None
        };
        let live = self
            .attestation
            .workspace_network_policies(&guest.namespace)
            .await
            .map_err(|error| unavailable("read the guest's NetworkPolicies", error))?;
        let refusal = lockdown::lockdown_applied_with_policies(
            facts,
            &binding.environment_id,
            &lockdown::LockdownExpected {
                own: rendered.as_ref(),
                template: rendered_template.as_ref(),
                direct_pool: rendered_direct_pool.as_ref(),
                direct_claimed: rendered_direct_claimed.as_ref(),
                live_migration: rendered_live_migration.as_ref(),
            },
            &live,
        )
        .err();
        if refusal.is_none()
            && binding.has_lockdown_refusal
            && let Err(error) = reports::clear_lockdown_refusal(&self.pool, &guest.uid).await
        {
            tracing::warn!(%error, pod = %guest.name, "clearing a passed lockdown's refusal failed");
        }
        Ok(refusal)
    }

    /// Whether the Sandbox the binding recorded has the whole broker shape, as
    /// orchestration wrote it (#6070): a bound guest is authorized by its
    /// Sandbox's mode, never the switch or the Pod's own labels, so a direct
    /// or hollow Sandbox's Pod is refused with the switch on or off. The
    /// Pod's controller reference only names the Sandbox; its UID must be the
    /// one the binding recorded.
    async fn sandbox_whole_broker(
        &self,
        guest: &GuestPod,
        facts: &crate::runtime::MemberFacts,
        binding: &LiveBinding,
    ) -> Result<bool, ConnectError> {
        // Direct workspace Pods (#7060, #7414) have no controlling Sandbox CR;
        // their binding records claim_uid == sandbox_uid == pod_uid and the
        // live Pod has zero controllers and carries either
        // `codewire.sh/direct-warm-pool` (standard/commodity/gVisor) or
        // `codewire.sh/isolation-tier=confidential` on a `cw-dpool-*` Pod.
        let is_direct_warm = facts
            .labels
            .get(crate::sandbox::DIRECT_WARM_POOL_LABEL)
            .is_some_and(|v| !v.is_empty());
        let is_direct_confidential = guest
            .name
            .starts_with(crate::sandbox::direct_pool::DIRECT_SLOT_PREFIX)
            && facts
                .labels
                .get(crate::sandbox::direct_pool::ISOLATION_TIER_LABEL)
                .map(String::as_str)
                == Some(crate::sandbox::direct_pool::ISOLATION_TIER_CONFIDENTIAL);
        let is_metal_v2 = guest.namespace == crate::sandbox::template::RUNTIME_CLASS_METAL_V2
            && facts
                .spec_json
                .get("runtimeClassName")
                .and_then(serde_json::Value::as_str)
                == Some(crate::sandbox::template::RUNTIME_CLASS_METAL_V2);
        // On `metal-v2`, `claim_uid == sandbox_uid` stays constant across
        // `stop_vm -> start_vm` while `pod_uid` rotates to a fresh per-boot
        // incarnation UID (#8109).
        let metal_v2_uids_match =
            is_metal_v2 && binding.claim_uid == binding.sandbox_uid && !binding.pod_uid.is_empty();
        let direct_uids_match = (is_direct_warm || is_direct_confidential)
            && binding.claim_uid == binding.pod_uid
            && binding.sandbox_uid == binding.pod_uid;
        if facts.controllers.is_empty() && (direct_uids_match || metal_v2_uids_match) {
            return Ok(super::pre_switch::pod_whole_broker(facts));
        }
        let Some(controller) = facts.controllers.iter().find(|controller| {
            controller.kind == "Sandbox" && controller.uid == binding.sandbox_uid
        }) else {
            return Ok(false);
        };
        let sandbox = self
            .attestation
            .attested_runtime(
                &crate::runtime::Placement::new(&guest.namespace),
                &controller.name,
            )
            .await
            .map_err(|error| unavailable("read the guest's Sandbox", error))?;
        Ok(sandbox.is_some_and(|sandbox| {
            sandbox.uid.as_deref() == Some(binding.sandbox_uid.as_str())
                && super::pre_switch::template_whole_broker(
                    sandbox.json.pointer("/spec/podTemplate"),
                )
        }))
    }

    /// The guest fails closed for `refusal`, as it does for a failed probe:
    /// counted by reason, logged, and recorded as its enforcement status
    /// (#5068). A failed record is logged and changes nothing else: the
    /// stream ends either way.
    async fn failed_closed(
        &self,
        guest: &GuestPod,
        refusal: &lockdown::LockdownRefusal,
    ) -> ConnectError {
        lockdown::count_failed_closed(refusal);
        if let Err(error) = reports::record_lockdown_refusal(&self.pool, &guest.uid, refusal).await
        {
            tracing::warn!(%error, pod = %guest.name, "recording a lockdown refusal failed");
        }
        let policy = match refusal {
            lockdown::LockdownRefusal::PolicyDiffers { policy } => Some(policy.as_str()),
            _ => None,
        };
        tracing::warn!(
            reason = refusal.reason(),
            pod = %guest.name,
            namespace = %guest.namespace,
            policy,
            outcome = "self_check_failed",
            "egress lockdown is not applied; the sandbox fails closed"
        );
        denied()
    }

    /// [`Self::lockdown_refusal`] for Admit: a refusal fails the stream
    /// closed at once.
    async fn lockdown_applied(
        &self,
        guest: &GuestPod,
        facts: &crate::runtime::MemberFacts,
        binding: &LiveBinding,
    ) -> Result<(), ConnectError> {
        match self.lockdown_refusal(guest, facts, binding).await? {
            Some(refusal) => Err(self.failed_closed(guest, &refusal).await),
            None => Ok(()),
        }
    }

    /// What a watch of `guest` may send now. A binding to an environment the
    /// stream has not been sent as bound to (`bound_to`) is a first bound
    /// assignment: a member admitted unbound and since claimed, or a guest
    /// whose watch has just opened. Its lockdown is checked before the
    /// assignment is read, exactly as Admit checks it, and a refusal
    /// withholds it.
    async fn watched_assignment(
        &self,
        guest: &GuestPod,
        bound_to: Option<&str>,
        image_pull: bool,
    ) -> Result<Watched, ConnectError> {
        let binding = self.live_binding(guest).await?;
        if image_pull {
            if guest.namespace == self.server_namespace
                && self.server_namespace != self.sandbox_namespace
            {
                let policy = image_pull_policy()
                    .map_err(|error| unavailable("compile the image-pull policy", error))?;
                return Ok(Watched::Assignment(Assignment::ImagePull(policy)));
            }
            if binding.is_some() {
                return Err(denied());
            }
            let facts = self
                .attestation
                .attested_pod(&guest.namespace, &guest.name)
                .await
                .map_err(|error| unavailable("read the guest Pod", error))?
                .ok_or_else(denied)?;
            admission::admit_image_pull(&facts).map_err(|_| denied())?;
            let policy = image_pull_policy()
                .map_err(|error| unavailable("compile the image-pull policy", error))?;
            return Ok(Watched::Assignment(Assignment::ImagePull(policy)));
        }
        if let Some(binding_ref) = &binding
            && bound_to != Some(binding_ref.environment_id.as_str())
        {
            let facts = self
                .attestation
                .attested_pod(&guest.namespace, &guest.name)
                .await
                .map_err(|error| unavailable("read the guest Pod", error))?
                .ok_or_else(denied)?;
            let (refusal_res, assignment_res) = tokio::join!(
                self.lockdown_refusal(guest, &facts, binding_ref),
                self.assignment_of(binding.clone()),
            );
            if let Some(refusal) = refusal_res? {
                return Ok(Watched::Withheld(refusal));
            }
            return Ok(Watched::Assignment(assignment_res?));
        }
        Ok(Watched::Assignment(self.assignment_of(binding).await?))
    }

    /// Whether `facts` or `binding` belongs to a `confidential` isolation-tier
    /// sandbox. Checking both fails closed even when only one carries the tier.
    fn is_confidential(
        facts: Option<&crate::runtime::MemberFacts>,
        binding: Option<&LiveBinding>,
    ) -> bool {
        facts.is_some_and(|f| {
            f.labels
                .get(crate::sandbox::direct_pool::ISOLATION_TIER_LABEL)
                .map(String::as_str)
                == Some(crate::sandbox::direct_pool::ISOLATION_TIER_CONFIDENTIAL)
        }) || binding.is_some_and(|b| {
            b.isolation_tier == crate::sandbox::direct_pool::ISOLATION_TIER_CONFIDENTIAL
        })
    }

    /// Whether interception is enabled by deployment settings for this Pod's
    /// isolation tier: `confidential` sandboxes default to passthrough (`false`)
    /// unless explicitly opted in via `confidential_interception`, and
    /// inline-bound `metal-v2` VMs with `interception = false` skip CA minting.
    fn interception_setting(
        &self,
        facts: Option<&crate::runtime::MemberFacts>,
        binding: Option<&LiveBinding>,
    ) -> bool {
        if !self.interception || admission::is_inline_non_intercepting(facts) {
            return false;
        }
        if Self::is_confidential(facts, binding) {
            return self.confidential_interception;
        }
        true
    }

    /// Whether `guest`'s streams intercept: the decision its first bind
    /// stored (C5, #5468, #5496), which every rebind and relay epoch reads
    /// too, so its CA, its assignment's bindings and its epochs never
    /// disagree. An unbound warm member has no decision yet, and the
    /// tier-effective setting is what its trust record is first written with,
    /// if its first admission comes before its first bind (#6200). A bound Pod
    /// with none was bound before decisions were stored: while interception is
    /// off for its tier it counts as not intercepted, which it was, as its
    /// relay stores; while it is on it is refused, as its relay refuses it an
    /// epoch, until it is replaced.
    fn intercepts(
        &self,
        facts: Option<&crate::runtime::MemberFacts>,
        binding: Option<&LiveBinding>,
    ) -> Result<bool, ConnectError> {
        let setting = self.interception_setting(facts, binding);
        match binding.map(|binding| binding.interception) {
            None => Ok(setting),
            Some(Some(decided)) => Ok(decided),
            Some(None) if !setting => Ok(false),
            Some(None) => Err(unavailable(
                "read the Pod's interception decision",
                "none stored",
            )),
        }
    }

    /// The guest's interception CA certificate, or nothing when its trust
    /// carries none. The guest keeps the trust of its first session for the
    /// Pod's life (#5006), so the Pod's trust record decides (#6200): the
    /// first of its first admission and first bind writes it, here what
    /// [`Self::intercepts`] answers, and every admission follows it whatever
    /// the switch says by then. `facts` is the Pod as read from the API, whose
    /// UID admission already matched to the reviewed token. An intercepting
    /// guest whose certificate can't be had is refused rather than admitted
    /// with an empty trust frame, which would refuse every later session that
    /// carries the CA. It redials instead.
    async fn interception_ca(
        &self,
        guest: &GuestPod,
        facts: &crate::runtime::MemberFacts,
        binding: Option<&LiveBinding>,
    ) -> Result<Vec<u8>, ConnectError> {
        let proposed = self.intercepts(Some(facts), binding)?;
        let pod_uid = facts.uid.as_deref().ok_or_else(denied)?;
        let trusted = self
            .bindings
            .record_trust(pod_uid, proposed)
            .await
            .map_err(|_| {
                unavailable(
                    "record the Pod's interception trust",
                    "binding store unavailable",
                )
            })?;
        if !trusted {
            return Ok(Vec::new());
        }
        let source = self
            .interception_cas
            .as_ref()
            .ok_or_else(|| unavailable("get the interception CA", "no source"))?;
        source
            .ensure(&guest.uid, &guest.name)
            .await
            .map_err(|error| match error {
                crate::egress::interception_ca::CaUnavailable::Denied => denied(),
                crate::egress::interception_ca::CaUnavailable::RateLimited => {
                    ConnectError::resource_exhausted("interception CA requests are rate-limited")
                }
                other => unavailable("get the interception CA", other),
            })
    }

    /// Orchestration's own record of whether `guest` is bound, and to what.
    async fn live_binding(&self, guest: &GuestPod) -> Result<Option<LiveBinding>, ConnectError> {
        self.bindings
            .live_binding(&guest.uid, &guest.namespace, &guest.name)
            .await
            .map_err(|_| unavailable("read the binding", "binding store unavailable"))
    }

    /// Waits briefly when a bound Pod has no stored interception decision yet
    /// and interception is on (#6790): after a warm-pool Pod wakes from pause,
    /// its egress reconnect (`Admit`) and its daemon's first `BindWorkspace`
    /// race. `record_front_door_hosts` has already run before this wait, so
    /// `BindWorkspace` is never blocked on `Admit`. If no decision arrives
    /// within `budget`, returns the latest undecided binding so `intercepts`
    /// still fails closed with 503.
    async fn wait_for_interception_decision(
        &self,
        guest: &GuestPod,
        facts: &crate::runtime::MemberFacts,
        binding: Option<LiveBinding>,
        budget: Duration,
    ) -> Result<Option<LiveBinding>, ConnectError> {
        let Some(current) = binding else {
            return Ok(None);
        };
        if !self.interception_setting(Some(facts), Some(&current)) || current.interception.is_some()
        {
            return Ok(Some(current));
        }
        let Some(hub) = &self.interception_notifications else {
            return Ok(Some(current));
        };
        let subscription = hub.subscribe(&guest.uid);
        let deadline = tokio::time::Instant::now() + budget;
        loop {
            let notified = subscription.notified_future();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let latest = self.live_binding(guest).await?;
            match &latest {
                None => return Ok(None),
                Some(b) if b.interception.is_some() => return Ok(latest),
                Some(_) => {}
            }
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Ok(latest);
            }
            let _ =
                tokio::time::timeout(remaining.min(FIRST_BIND_DECISION_REQUERY), notified).await;
        }
    }

    /// Records what this cw-egress's front door serves (#6290), and whether it
    /// serves bound-secret routes (#4003), kept for the Pod's first bind; an
    /// unreadable report keeps nothing, so that bind waits.
    async fn record_front_door_report<'a>(
        &self,
        guest: &GuestPod,
        bindings: impl IntoIterator<Item = (&'a str, u32, bool)>,
        bound_routes: bool,
    ) -> Result<Option<front_door_hosts::FrontDoorReport>, ConnectError> {
        let reported =
            front_door_hosts::reported(bindings).map(|hosts| front_door_hosts::FrontDoorReport {
                hosts,
                bound_routes,
            });
        match &reported {
            Some(report) => self
                .bindings
                .record_front_door_hosts(&guest.uid, report)
                .await
                .map_err(|_| unavailable("record the front door's hosts", "the binding store"))?,
            None => {
                tracing::warn!(pod = %guest.name, "egress admission reported unreadable front-door hosts");
            }
        }
        Ok(reported)
    }

    async fn assignment_of(
        &self,
        binding: Option<LiveBinding>,
    ) -> Result<Assignment, ConnectError> {
        Ok(self.assignment_with_bound_hosts(binding).await?.0)
    }

    async fn assignment_with_bound_hosts(
        &self,
        binding: Option<LiveBinding>,
    ) -> Result<(Assignment, Vec<String>), ConnectError> {
        let Some(binding) = binding else {
            return Ok((Assignment::Unbound, Vec::new()));
        };
        let policy_fut = async {
            if !self.network_policies || !binding.has_network_policy_assignment {
                open_builtin_policy()
                    .map_err(|error| unavailable("compile the default open policy", error))
            } else {
                environment_policy(&self.pool, &binding.environment_id, self.network_policies)
                    .await
                    .map_err(|error| unavailable("read the environment's policy", error))
            }
        };
        let registry_fut = async {
            if !binding.has_access_profile_binding {
                return Ok(Vec::new());
            }
            self.bindings
                .bound_registry_hosts(&binding.environment_id)
                .await
                .map_err(|_| unavailable("read bound registry hosts", "the binding store"))
        };
        let cred_fut = async {
            if !binding.has_access_profile_binding {
                return Ok(Vec::new());
            }
            self.bindings
                .bound_credential_hosts(&binding.environment_id)
                .await
                .map_err(|_| unavailable("read bound credential hosts", "the binding store"))
        };
        let (policy, registry_hosts, bound_cred_hosts) =
            tokio::try_join!(policy_fut, registry_fut, cred_fut)?;
        let mut bound_hosts = binding.bound_hosts.clone();
        for host in registry_hosts.into_iter().chain(bound_cred_hosts) {
            if !bound_hosts.contains(&host) {
                bound_hosts.push(host);
            }
        }
        let intercepts = binding_intercepts(
            self.intercepts(None, Some(&binding))?,
            &binding.managed_credential_clients,
            &bound_hosts,
        )?;
        Ok((
            Assignment::Bound {
                environment_id: binding.environment_id,
                operation_generation: binding.operation_generation,
                policy,
                intercepts,
            },
            bound_hosts,
        ))
    }

    fn proto(&self, assignment: &Assignment) -> EgressAssignment {
        let binding = match assignment {
            Assignment::Unbound => Binding::Unbound(Box::default()),
            Assignment::ImagePull(policy) => Binding::Unbound(Box::new(UnboundAssignment {
                image_pull_policy: Some(EgressPolicyRevision {
                    reference: policy.name.clone(),
                    revision: policy.revision,
                    document: policy.document.clone(),
                    digest: policy.digest.to_vec(),
                    ..Default::default()
                })
                .into(),
                ..Default::default()
            })),
            Assignment::Bound {
                environment_id,
                operation_generation,
                policy,
                intercepts,
            } => Binding::Bound(Box::new(BoundAssignment {
                environment_id: environment_id.clone(),
                operation_generation: *operation_generation,
                policy: Some(EgressPolicyRevision {
                    reference: policy.name.clone(),
                    revision: policy.revision,
                    document: policy.document.clone(),
                    digest: policy.digest.to_vec(),
                    ..Default::default()
                })
                .into(),
                interception: !intercepts.is_empty(),
                interception_bindings: intercepts
                    .iter()
                    .map(|intercept| InterceptionBinding {
                        host: intercept.binding.hostname().to_owned(),
                        port: u32::from(intercept.binding.port()),
                        suffix: intercept.suffix,
                        ..Default::default()
                    })
                    .collect(),
                ..Default::default()
            })),
        };
        EgressAssignment {
            binding: Some(binding),
            platform_allows: self
                .platform
                .iter()
                .map(|destination| PlatformAllow {
                    host: destination.host.clone(),
                    port: u32::from(destination.port),
                    ..Default::default()
                })
                .collect(),
            ..Default::default()
        }
    }
}

/// What one read of a watched Pod's assignment found.
enum Watched {
    Assignment(Assignment),
    /// The Pod is bound, but its lockdown is not applied: the bound
    /// assignment is not sent.
    Withheld(lockdown::LockdownRefusal),
}

/// One Pod's assignment watch: the first message is the current
/// assignment, then each change. A Pod that leaves the caller's node, or
/// ends, gets one error and the stream ends.
///
/// A bound assignment is sent only after the lockdown check passes for it
/// (#4000 P6). While the check refuses, the stream says unbound, so the
/// member stays on `locked`; a refusal that outlasts
/// [`LOCKDOWN_BIND_GRACE`] ends the stream, failing closed.
struct Watch {
    state: Arc<EgressServiceState>,
    caller: Caller,
    guest: GuestPod,
    image_pull: bool,
    wakeup: Option<crate::workspace_binding::store::BindingSubscription>,
    sent: Option<Assignment>,
    next: Option<Assignment>,
    /// When the bound assignment now withheld was first refused.
    withheld_since: Option<tokio::time::Instant>,
    read_failures: u32,
    ended: bool,
}

impl Watch {
    async fn step(mut self) -> Option<(Result<WatchAssignmentResponse, ConnectError>, Self)> {
        if self.ended {
            return None;
        }
        loop {
            if let Some(assignment) = self.next.take()
                && self.sent.as_ref() != Some(&assignment)
            {
                let message = WatchAssignmentResponse {
                    assignment: Some(self.state.proto(&assignment)).into(),
                    ..Default::default()
                };
                self.sent = Some(assignment);
                return Some((Ok(message), self));
            }
            self.wait_for_recheck().await;
            if let Err(error) = self.recheck().await {
                if error.code == connectrpc::ErrorCode::Unavailable
                    && self.read_failures < WATCH_READ_FAILURES
                {
                    self.read_failures += 1;
                    continue;
                }
                self.ended = true;
                return Some((Err(error), self));
            }
            self.read_failures = 0;
            // A failed read keeps the last assignment; cw-egress enforces it.
            // A permission refusal (e.g., an image-pull Pod became bound) ends
            // the stream immediately.
            match self
                .state
                .watched_assignment(&self.guest, self.bound_to(), self.image_pull)
                .await
            {
                Ok(watched) => {
                    if let Err(error) = self.take(watched).await {
                        self.ended = true;
                        return Some((Err(error), self));
                    }
                }
                Err(error) if error.code == connectrpc::ErrorCode::PermissionDenied => {
                    self.ended = true;
                    return Some((Err(error), self));
                }
                Err(error) => tracing::warn!(?error, "egress watch kept the last assignment"),
            }
            // A read that straddled the token's expiry sends nothing.
            if tokio::time::Instant::now() >= self.caller.expires_at {
                self.ended = true;
                return Some((
                    Err(ConnectError::unauthenticated(
                        "egress node credential expired",
                    )),
                    self,
                ));
            }
        }
    }

    /// The environment this stream was last sent as bound to, if any.
    fn bound_to(&self) -> Option<&str> {
        match &self.sent {
            Some(Assignment::Bound { environment_id, .. }) => Some(environment_id),
            Some(Assignment::Unbound | Assignment::ImagePull(_)) | None => None,
        }
    }

    /// Sleeps up to [`WATCH_INTERVAL`], waking early when an unbound warm-pool
    /// Pod receives a workspace-binding or interception notification so
    /// `cw-egress` unlocks DNS/egress immediately on claim (#7566).
    async fn wait_for_recheck(&self) {
        if self.bound_to().is_none()
            && let Some(wakeup) = &self.wakeup
        {
            let notified = wakeup.notified_future();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let _ = tokio::time::timeout(WATCH_INTERVAL, notified).await;
        } else {
            tokio::time::sleep(WATCH_INTERVAL).await;
        }
    }

    /// Take one read as what to send next. A withheld bound assignment is
    /// sent as unbound; once it has been withheld for
    /// [`LOCKDOWN_BIND_GRACE`] the watch ends instead, failing closed.
    async fn take(&mut self, watched: Watched) -> Result<(), ConnectError> {
        match watched {
            Watched::Assignment(assignment) => {
                self.withheld_since = None;
                self.next = Some(assignment);
            }
            Watched::Withheld(refusal) => {
                let now = tokio::time::Instant::now();
                let since = *self.withheld_since.get_or_insert_with(|| {
                    tracing::info!(
                        reason = refusal.reason(),
                        pod = %self.guest.name,
                        "egress watch withholds a bound assignment until the lockdown is applied"
                    );
                    now
                });
                if now.duration_since(since) >= LOCKDOWN_BIND_GRACE {
                    return Err(self.state.failed_closed(&self.guest, &refusal).await);
                }
                self.next = Some(Assignment::Unbound);
            }
        }
        Ok(())
    }

    /// The caller's token has not expired, the caller is still the same
    /// cw-egress on the same node, and the guest is still on that node.
    async fn recheck(&self) -> Result<(), ConnectError> {
        let expired = || ConnectError::unauthenticated("egress node credential expired");
        let left = self
            .caller
            .expires_at
            .saturating_duration_since(tokio::time::Instant::now());
        if left.is_zero() {
            return Err(expired());
        }
        let deadline = RECHECK_TIMEOUT.min(left);
        let reads = async {
            if self
                .state
                .caller_still_serving(&self.caller, CallerUse::HeldStream, true)
                .await?
                != self.caller.node
            {
                return Err(denied());
            }
            self.state
                .guest_on_node_live_for_stream(&self.guest, &self.caller.node, self.image_pull)
                .await
        };
        let result = match tokio::time::timeout(deadline, reads).await {
            Ok(result) => result,
            Err(_) => Err(unavailable("recheck the stream", "a read timed out")),
        };
        // The token may have run out while the reads waited.
        if tokio::time::Instant::now() >= self.caller.expires_at {
            return Err(expired());
        }
        result.map(|_| ())
    }
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

#[allow(refining_impl_trait)]
impl EgressService for EgressConnectService {
    async fn admit(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, AdmitRequest>,
    ) -> ServiceResult<AdmitResponse> {
        use tracing::Instrument as _;

        let span = tracing::debug_span!(
            "egress_service.admit",
            otel.name = "egress_service.admit",
            pod_uid = tracing::field::Empty,
            environment_id = tracing::field::Empty,
            image_pull = request.view().image_pull,
        );
        async move {
            let node = self.state.caller_node(&ctx, CallerUse::NewStream).await?;
            let request = request.view();
            let peer: IpAddr = request.peer_ip.parse().map_err(|_| denied())?;
            let (guest, is_metal_worker_preseed) = self
                .state
                .review_and_rate_limit_guest(&node, peer, request.guest_token, request.image_pull)
                .await?;
            let facts = self
                .state
                .attestation
                .attested_pod(&guest.namespace, &guest.name)
                .await
                .map_err(|error| unavailable("read the guest Pod", error))?
                .ok_or_else(denied)?;
            if is_metal_worker_preseed {
                debug_assert!(request.image_pull);
                if !request.image_pull {
                    return Err(denied());
                }
                let holder_ips = if crate::workspace_binding::authorize::peer_is_pod(&facts, peer) {
                    Vec::new()
                } else {
                    self.state
                        .attestation
                        .attested_metal_vmm_holder_ips(
                            Some(&self.state.server_namespace),
                            &node,
                            false,
                        )
                        .await
                        .map_err(|error| unavailable("read the metal-vmm-holder Pod", error))?
                };
                admission::admit_metal_worker_image_pull_guest_with_holder_ips(
                    guest.reviewed(),
                    &facts,
                    &holder_ips,
                    &node,
                    peer,
                    &self.state.server_namespace,
                )
                .map_err(|refusal| {
                    self.state
                        .attestation
                        .invalidate_pod_name_attestation(&guest.namespace, &guest.name);
                    tracing::info!(?refusal, pod = %guest.name, "metal-worker image-pull egress stream refused");
                    denied()
                })?;
                let policy = image_pull_policy()
                    .map_err(|error| unavailable("compile the image-pull policy", error))?;
                return connectrpc::Response::ok(AdmitResponse {
                    pod_uid: guest.uid,
                    pod_name: guest.name,
                    assignment: Some(self.state.proto(&Assignment::ImagePull(policy))).into(),
                    ca_certificate_der: Vec::new(),
                    ..Default::default()
                });
            }
            let preloaded_binding = if admission::is_pending_metal_v2_workload(
                guest.reviewed(),
                &facts,
                request.image_pull,
            ) {
                Some(self.state.live_binding(&guest).await?)
            } else {
                None
            };
            admission::admit_guest_for_stream_with_binding(
                guest.reviewed(),
                &facts,
                &node,
                peer,
                &self.state.sandbox_namespace,
                request.image_pull,
                preloaded_binding.as_ref().and_then(Option::as_ref),
            )
            .map_err(|refusal| {
                self.state
                    .attestation
                    .invalidate_pod_name_attestation(&guest.namespace, &guest.name);
                tracing::info!(?refusal, pod = %guest.name, "egress stream refused");
                denied()
            })?;
            if request.image_pull {
                admission::admit_image_pull(&facts).map_err(|refusal| {
                    tracing::info!(?refusal, pod = %guest.name, "image-pull egress stream refused");
                    denied()
                })?;
                if self.state.live_binding(&guest).await?.is_some() {
                    tracing::info!(pod = %guest.name, "image-pull egress stream refused for bound Pod");
                    return Err(denied());
                }
                let policy = image_pull_policy()
                    .map_err(|error| unavailable("compile the image-pull policy", error))?;
                // Phase 1 image-pull streams never touch front-door host reports
                // or the Pod's interception trust record; Phase 2 owns both.
                return connectrpc::Response::ok(AdmitResponse {
                    pod_uid: guest.uid,
                    pod_name: guest.name,
                    assignment: Some(self.state.proto(&Assignment::ImagePull(policy))).into(),
                    ca_certificate_der: Vec::new(),
                    ..Default::default()
                });
            }
            let (reported, binding) = match preloaded_binding {
                Some(binding) => (
                    self.state
                        .record_front_door_report(
                            &guest,
                            request
                                .front_door_hosts
                                .iter()
                                .map(|binding| (binding.host, binding.port, binding.suffix)),
                            request.bound_routes,
                        )
                        .await?,
                    binding,
                ),
                None => {
                    tokio::try_join!(
                        self.state.record_front_door_report(
                            &guest,
                            request
                                .front_door_hosts
                                .iter()
                                .map(|binding| (binding.host, binding.port, binding.suffix)),
                            request.bound_routes,
                        ),
                        self.state.live_binding(&guest),
                    )?
                }
            };
            if binding.is_none() && is_vm_restore_pod(&facts) {
                // A restoring Pod either inherits its environment's hibernated
                // CA (#7009) or mints a fresh per-Pod CA for a live-snapshot
                // fork (#7242) once its workspace binding inserts. Front-door
                // hosts are already recorded above, so retrying Admit avoids
                // minting a premature unbound CA.
                return Err(unavailable(
                    "wait for restoring Pod's workspace binding",
                    "not recorded yet",
                ));
            }
            let binding = self
                .state
                .wait_for_interception_decision(&guest, &facts, binding, FIRST_BIND_DECISION_WAIT)
                .await?;
            // An unbound warm member has no environment policy yet: its lockdown
            // is the shared template's, and it is assigned nothing of an
            // environment's. Its watch checks the lockdown before its first
            // bound assignment.
            let (ca_certificate_der, (assignment, bound_hosts)) =
                if let Some(binding_ref) = &binding {
                    tracing::Span::current()
                        .record("environment_id", binding_ref.environment_id.as_str());
                    if binding_ref.interception.is_some() {
                        let (lockdown_res, assignment_res, ca_res) = tokio::join!(
                            self.state.lockdown_applied(&guest, &facts, binding_ref),
                            self.state.assignment_with_bound_hosts(binding.clone()),
                            self.state.interception_ca(&guest, &facts, binding.as_ref()),
                        );
                        lockdown_res?;
                        (ca_res?, assignment_res?)
                    } else {
                        let (lockdown_res, assignment_res) = tokio::join!(
                            self.state.lockdown_applied(&guest, &facts, binding_ref),
                            self.state.assignment_with_bound_hosts(binding.clone()),
                        );
                        lockdown_res?;
                        let ca_certificate_der = self
                            .state
                            .interception_ca(&guest, &facts, binding.as_ref())
                            .await?;
                        (ca_certificate_der, assignment_res?)
                    }
                } else {
                    tokio::try_join!(
                        self.state.interception_ca(&guest, &facts, binding.as_ref()),
                        self.state.assignment_with_bound_hosts(binding.clone()),
                    )?
                };
            // A front door that reports fewer names than the Pod is intercepted
            // for keeps every binding, and refuses the lost ones by name (#6421).
            if let (
                Some(report),
                Assignment::Bound {
                    environment_id,
                    intercepts,
                    ..
                },
            ) = (&reported, &assignment)
            {
                front_door_hosts::note_shrink(
                    environment_id,
                    &guest.uid,
                    intercepts,
                    &bound_hosts,
                    report,
                );
            }
            connectrpc::Response::ok(AdmitResponse {
                pod_uid: guest.uid,
                pod_name: guest.name,
                assignment: Some(self.state.proto(&assignment)).into(),
                ca_certificate_der,
                ..Default::default()
            })
        }
        .instrument(span)
        .await
    }

    async fn watch_assignment(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, WatchAssignmentRequest>,
    ) -> ServiceResult<ServiceStream<WatchAssignmentResponse>> {
        let caller = self.state.caller(&ctx, CallerUse::HeldStream).await?;
        let request = request.view();
        let guest = self.state.named_guest(request.pod_name, request.pod_uid);
        let guest = self
            .state
            .guest_on_node_for_stream(&guest, &caller.node, request.image_pull)
            .await?;
        let first = self
            .state
            .watched_assignment(&guest, None, request.image_pull)
            .await?;
        let wakeup = self
            .state
            .interception_notifications
            .as_ref()
            .map(|hub| hub.subscribe(&guest.uid));
        let mut watch = Watch {
            state: Arc::clone(&self.state),
            caller,
            guest,
            image_pull: request.image_pull,
            wakeup,
            sent: None,
            next: None,
            withheld_since: None,
            read_failures: 0,
            ended: false,
        };
        watch.take(first).await?;
        let stream = futures::stream::unfold(watch, Watch::step);
        connectrpc::Response::stream_ok(stream)
    }

    async fn report_enforcement(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, ReportEnforcementRequest>,
    ) -> ServiceResult<ReportEnforcementResponse> {
        use tracing::Instrument as _;

        let request = request.to_owned_message();
        let span = tracing::debug_span!(
            "egress_service.report_enforcement",
            otel.name = "egress_service.report_enforcement",
            pod_uid = tracing::field::Empty,
        );
        async move {
            let node = self.state.caller_node(&ctx, CallerUse::HeldStream).await?;
            let guest = self.state.named_guest(&request.pod_name, &request.pod_uid);
            if let Ok(uid) = uuid::Uuid::parse_str(&guest.uid) {
                tracing::Span::current().record("pod_uid", tracing::field::display(uid));
            }
            let guest = self
                .state
                .guest_on_node_for_stream(&guest, &node, true)
                .await?;
            let enforcement = wire::enforcement(&request).ok_or_else(invalid_report)?;
            reports::record_enforcement(&self.state.pool, &guest.uid, &node, &enforcement)
                .await
                .map_err(|error| match error {
                    reports::ReportError::Store(error) => {
                        unavailable("store the enforcement report", error)
                    }
                    // A retry cannot fix it.
                    _ => invalid_report(),
                })?;
            connectrpc::Response::ok(ReportEnforcementResponse::default())
        }
        .instrument(span)
        .await
    }

    async fn report_records(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, ReportRecordsRequest>,
    ) -> ServiceResult<ReportRecordsResponse> {
        use tracing::Instrument as _;

        let request = request.to_owned_message();
        let span = tracing::debug_span!(
            "egress_service.report_records",
            otel.name = "egress_service.report_records",
            pod_uid = tracing::field::Empty,
            record_count = request.records.len(),
            dropped = request.dropped,
        );
        async move {
            let node = self.state.caller_node(&ctx, CallerUse::HeldStream).await?;
            let guest = self.state.named_guest(&request.pod_name, &request.pod_uid);
            if let Ok(uid) = uuid::Uuid::parse_str(&guest.uid) {
                tracing::Span::current().record("pod_uid", tracing::field::display(uid));
            }
            let guest = self
                .state
                .guest_on_node_for_stream(&guest, &node, true)
                .await?;
            if request.records.len() > reports::MAX_RECORDS_PER_REPORT {
                return Err(invalid_report());
            }
            let parsed = request
                .records
                .iter()
                .map(wire::record)
                .collect::<Option<Vec<_>>>()
                .ok_or_else(invalid_report)?;
            let mut unknown = 0_u64;
            let records: Vec<_> = parsed
                .into_iter()
                .filter_map(|parsed| match parsed {
                    wire::Parsed::Record(record) => Some(record),
                    wire::Parsed::UnknownReason { count } => {
                        unknown = unknown.saturating_add(count);
                        None
                    }
                })
                .collect();
            if unknown > 0 {
                tracing::warn!(
                    pod_uid = %guest.uid,
                    refusals = unknown,
                    "egress records dropped: a refusal reason this orchestration doesn't know"
                );
            }
            match reports::record_records(&self.state.pool, &guest.uid, &records, request.dropped)
                .await
            {
                // An unbound warm member has no log; its records are dropped.
                Ok(_) => connectrpc::Response::ok(ReportRecordsResponse::default()),
                Err(reports::ReportError::Store(error)) => {
                    Err(unavailable("store the egress records", error))
                }
                Err(reports::ReportError::Audit(error)) => {
                    Err(unavailable("record the refusals in the audit log", error))
                }
                Err(_) => Err(invalid_report()),
            }
        }
        .instrument(span)
        .await
    }

    async fn front_door_session(
        &self,
        ctx: RequestContext,
        requests: InboundStream<FrontDoorSessionRequest>,
    ) -> ServiceResult<ServiceStream<FrontDoorSessionResponse>> {
        self.state.front_door_session(&ctx, requests).await
    }

    async fn sign_interception_leaves(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, SignInterceptionLeavesRequest>,
    ) -> ServiceResult<SignInterceptionLeavesResponse> {
        use tracing::Instrument as _;

        let span = tracing::debug_span!(
            "egress_service.sign_interception_leaves",
            otel.name = "egress_service.sign_interception_leaves",
            pod_uid = tracing::field::Empty,
            environment_id = tracing::field::Empty,
        );
        async move {
            let node = self.state.caller_node(&ctx, CallerUse::HeldStream).await?;
            let request = request.view();
            let guest = self.state.named_guest(request.pod_name, request.pod_uid);
            if let Ok(uid) = uuid::Uuid::parse_str(&guest.uid) {
                tracing::Span::current().record("pod_uid", tracing::field::display(uid));
            }
            let guest = self.state.guest_on_node(&guest, &node).await?;
            let Some(binding) = self.state.live_binding(&guest).await? else {
                return Err(denied());
            };
            tracing::Span::current().record("environment_id", binding.environment_id.as_str());
            if !self.state.intercepts(None, Some(&binding))? {
                return Err(denied());
            }
            let signed = match self
                .state
                .sign_leaves(&guest, &binding, request.leaf_public_key.to_vec())
                .await
            {
                Ok(signed) => signed,
                Err(err) if err.code == connectrpc::ErrorCode::Unavailable => {
                    if let Some(forwarder) = &self.state.leader_forwarder
                        && let Some(forwarded) = forwarder
                            .try_forward_sign_leaves(
                                &ctx,
                                &guest.uid,
                                &guest.name,
                                request.leaf_public_key,
                            )
                            .await
                    {
                        forwarded?
                    } else if self.state.wait_for_signing_epoch(&guest, &binding).await {
                        self.state
                            .sign_leaves(&guest, &binding, request.leaf_public_key.to_vec())
                            .await?
                    } else {
                        return Err(err);
                    }
                }
                Err(err) => return Err(err),
            };
            connectrpc::Response::ok(signed)
        }
        .instrument(span)
        .await
    }
}
