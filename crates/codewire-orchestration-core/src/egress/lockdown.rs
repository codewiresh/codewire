//! The out-of-band half of the egress self-check (#4000 P6). The guest
//! probes from inside that its lockdown holds; orchestration checks from
//! outside, before it admits a bound guest's stream, that the NetworkPolicy
//! the cluster holds for the guest's environment is exactly the one
//! orchestration renders for it. infra#1806 showed a NetworkPolicy can stop
//! enforcing without anyone noticing; this check and the guest's probes
//! together are what notice.
//!
//! What it proves: nobody removed, replaced or widened the environment's
//! policy, the Pod carries the labels that policy selects by, and no other
//! NetworkPolicy in the namespace adds to what the Pod may reach (#4964).
//! Kubernetes adds together every policy that selects a Pod, so each one that
//! selects it must be the environment's, the policy the sandbox controller
//! makes from the Pod's template exactly as orchestration renders that
//! template, a claimed warm member's bridge (#2434) exactly as orchestration
//! renders it for the Sandbox the binding recorded, or a policy with no rules
//! at all, which allows nothing. The bridge grants only the environment
//! policy's own ingress, so accepting it adds nothing the environment's
//! policy does not already allow. Which environment the Pod is bound to
//! comes from orchestration's live binding, never from the Pod's labels, so a
//! Pod cannot leave the check by dropping a label.
//!
//! It reads Kubernetes NetworkPolicies only. A Cilium policy can allow
//! traffic too and is not seen here; only infra's reviewed GitOps creates
//! those (infra#1822).
//!
//! What it does not prove: that the rendered policy itself confines egress to
//! the broker. That is the broker-mode policy of #4000 P5, and checking its
//! rules is a done-when of P5 before the hosted-egress flag is turned on.
//!
//! A refusal means the sandbox fails closed, the same outcome as a failed
//! guest probe (`FAILED_CLOSED`, `self_check_failed`). The guest's own result
//! is not an input: a guest that reports its probes passed is still refused
//! here.
//!
//! The guest's Sandbox must have the whole broker shape too, read from the
//! Sandbox object its binding recorded, and the policies it expects are the
//! broker ones from the broker settings, whatever the switch says (#6070).
//!
//! When it runs: at Admit for a guest that is already bound, and on its
//! assignment watch before the first bound assignment for a member admitted
//! unbound, which is how a warm-pool member is claimed. A policy changed
//! later under an already bound sandbox is not checked again yet.

use std::sync::OnceLock;

use prometheus::{IntCounterVec, Opts, register_int_counter_vec};

use crate::runtime::{MemberFacts, NamedNetworkPolicy, NetworkPolicyFacts};
use crate::sandbox::LABEL_ENV_ID;
use crate::sandbox::template::{
    warm_member_daemon_bridge_name, workspace_daemon_network_policy_name,
};
use crate::sandbox::warm_pool::TEMPLATE_REF_HASH_LABEL;

use super::admission::{EGRESS_MODE_BROKER, EGRESS_MODE_LABEL};

#[derive(Debug, PartialEq, Eq)]
pub enum LockdownRefusal {
    /// The Pod has no broker label, or the Sandbox its binding recorded is
    /// not whole broker as orchestration wrote it (#6070).
    NotBrokerMode,
    /// The Pod's environment label is absent, or names another environment
    /// than the one its live binding records.
    NotLabelledForItsBinding,
    /// This deployment leaves workspace NetworkPolicies to someone else, so
    /// orchestration has no rendering to hold the cluster to.
    PolicyUnmanaged,
    /// The environment's NetworkPolicy does not exist.
    PolicyMissing,
    /// A policy that selects the Pod is not one orchestration renders for
    /// it: the environment's with a rule added, removed or widened, or its
    /// selector or types changed; a template's that is not the template
    /// orchestration renders, such as one made before hosted egress; or any
    /// other policy with a rule. `policy` names it for the operator's log; the
    /// stored and counted reason is the same for each.
    PolicyDiffers { policy: String },
    /// It is the rendered policy but does not select this Pod.
    PolicyDoesNotSelect,
}

impl LockdownRefusal {
    /// The refusal as a metric label and a log field: a closed set, never a
    /// Pod's or an environment's identifier.
    pub const fn reason(&self) -> &'static str {
        match self {
            Self::NotBrokerMode => "not_broker_mode",
            Self::NotLabelledForItsBinding => "not_labelled_for_its_binding",
            Self::PolicyUnmanaged => "policy_unmanaged",
            Self::PolicyMissing => "policy_missing",
            Self::PolicyDiffers { .. } => "policy_differs",
            Self::PolicyDoesNotSelect => "policy_does_not_select",
        }
    }
}

static FAILED_CLOSED: OnceLock<IntCounterVec> = OnceLock::new();

fn failed_closed_metric() -> &'static IntCounterVec {
    FAILED_CLOSED.get_or_init(|| {
        register_int_counter_vec!(
            Opts::new(
                "codewire_egress_lockdown_failed_closed_total",
                "Sandboxes failed closed because their egress lockdown was not applied, by reason."
            ),
            &["reason"]
        )
        .expect("egress lockdown metric registration must be unique")
    })
}

/// Count one sandbox failed closed for `refusal`. Recording `FAILED_CLOSED`
/// in the sandbox's own status follows with enforcement storage; until then
/// this counter is what an alert reads.
pub fn count_failed_closed(refusal: &LockdownRefusal) {
    failed_closed_metric()
        .with_label_values(&[refusal.reason()])
        .inc();
}

/// How many sandboxes failed closed for `refusal` since this process started.
#[cfg(test)]
pub(super) fn failed_closed(refusal: &LockdownRefusal) -> u64 {
    failed_closed_metric()
        .with_label_values(&[refusal.reason()])
        .get()
}

/// The NetworkPolicy the Pod bound to `environment_id` must be selected by.
pub fn policy_name(environment_id: &str) -> String {
    workspace_daemon_network_policy_name(environment_id)
}

/// The template hash the sandbox controller selects `guest` by, if it has
/// one: the label every Sandbox made from a template carries.
pub fn template_ref_hash(guest: &MemberFacts) -> Option<&str> {
    guest
        .labels
        .get(TEMPLATE_REF_HASH_LABEL)
        .map(String::as_str)
}

/// Rendered NetworkPolicies expected to select a bound workspace Pod.
pub struct LockdownExpected<'a> {
    pub own: Option<&'a NetworkPolicyFacts>,
    pub template: Option<&'a NetworkPolicyFacts>,
    pub warm_bridge: Option<&'a NetworkPolicyFacts>,
    pub direct_pool: Option<&'a NetworkPolicyFacts>,
    pub direct_claimed: Option<&'a NetworkPolicyFacts>,
    pub live_migration: Option<&'a NetworkPolicyFacts>,
}

/// Whether the lockdown orchestration renders is applied to `guest`, which
/// the live binding says is bound to `environment_id`. `rendered` is what
/// orchestration renders for that environment, `rendered_template` what the
/// sandbox controller makes from the guest's template as orchestration
/// renders it, `rendered_bridge` the warm-member bridge orchestration renders
/// for the Sandbox the binding recorded, and `live` every NetworkPolicy in
/// the guest's namespace.
pub fn lockdown_applied(
    guest: &MemberFacts,
    environment_id: &str,
    rendered: Option<&NetworkPolicyFacts>,
    rendered_template: Option<&NetworkPolicyFacts>,
    rendered_bridge: Option<&NetworkPolicyFacts>,
    live: &[NamedNetworkPolicy],
) -> Result<(), LockdownRefusal> {
    lockdown_applied_with_policies(
        guest,
        environment_id,
        &LockdownExpected {
            own: rendered,
            template: rendered_template,
            warm_bridge: rendered_bridge,
            direct_pool: None,
            direct_claimed: None,
            live_migration: None,
        },
        live,
    )
}

/// Like [`lockdown_applied`], also accepting the cluster-owned
/// `cw-direct-warm-pool` (#7060) and `cw-direct-warm-claimed` (#7140)
/// NetworkPolicies when their live specs match `expected.direct_pool` /
/// `expected.direct_claimed` exactly. For a claimed direct warm-pool Pod, an
/// exact `cw-direct-warm-claimed` satisfies the bound policy even when
/// per-environment `cw-daemon-net-<env>` is absent.
pub fn lockdown_applied_with_policies(
    guest: &MemberFacts,
    environment_id: &str,
    expected: &LockdownExpected<'_>,
    live: &[NamedNetworkPolicy],
) -> Result<(), LockdownRefusal> {
    if guest.labels.get(EGRESS_MODE_LABEL).map(String::as_str) != Some(EGRESS_MODE_BROKER) {
        return Err(LockdownRefusal::NotBrokerMode);
    }
    if guest.labels.get(LABEL_ENV_ID).map(String::as_str) != Some(environment_id) {
        return Err(LockdownRefusal::NotLabelledForItsBinding);
    }
    let rendered = expected.own.ok_or(LockdownRefusal::PolicyUnmanaged)?;
    let is_direct = is_direct_warm_guest(guest);
    let is_gvisor = is_gvisor_guest(guest);
    let is_direct_confidential = is_direct_confidential_guest(guest);
    let own_name = policy_name(environment_id);
    let bound_name: &str = if let Some(own) = live.iter().find(|policy| policy.name == own_name) {
        if !matches_rendered_or_legacy_world_peers(&own.facts, rendered) {
            return Err(LockdownRefusal::PolicyDiffers { policy: own_name });
        }
        if !selects(rendered, guest) {
            return Err(LockdownRefusal::PolicyDoesNotSelect);
        }
        own_name.as_str()
    } else if is_direct
        && !is_gvisor
        && let Some(expected_claimed) = expected.direct_claimed
    {
        let claimed_name = crate::sandbox::DIRECT_WARM_CLAIMED_NETWORK_POLICY;
        let claimed = live
            .iter()
            .find(|policy| policy.name == claimed_name)
            .ok_or(LockdownRefusal::PolicyMissing)?;
        if !direct_warm_claimed_facts_match(&claimed.facts, expected_claimed) {
            return Err(LockdownRefusal::PolicyDiffers {
                policy: claimed_name.to_owned(),
            });
        }
        if !selects_direct_claimed(&claimed.facts, guest) {
            return Err(LockdownRefusal::PolicyDoesNotSelect);
        }
        claimed_name
    } else if is_direct
        && is_gvisor
        && let Some(expected_claimed) = expected.direct_claimed
    {
        let claimed_name = crate::sandbox::DIRECT_WARM_CLAIMED_GVISOR_NETWORK_POLICY;
        let claimed = live
            .iter()
            .find(|policy| policy.name == claimed_name)
            .ok_or(LockdownRefusal::PolicyMissing)?;
        if &claimed.facts != expected_claimed {
            return Err(LockdownRefusal::PolicyDiffers {
                policy: claimed_name.to_owned(),
            });
        }
        if !selects_direct_claimed_gvisor(&claimed.facts, guest) {
            return Err(LockdownRefusal::PolicyDoesNotSelect);
        }
        claimed_name
    } else if is_direct_confidential && let Some(expected_claimed) = expected.direct_claimed {
        let claimed_name = crate::sandbox::CONFIDENTIAL_CLAIMED_NETWORK_POLICY;
        let claimed = live
            .iter()
            .find(|policy| policy.name == claimed_name)
            .ok_or(LockdownRefusal::PolicyMissing)?;
        if &claimed.facts != expected_claimed {
            return Err(LockdownRefusal::PolicyDiffers {
                policy: claimed_name.to_owned(),
            });
        }
        if !selects_confidential_claimed(&claimed.facts, guest) {
            return Err(LockdownRefusal::PolicyDoesNotSelect);
        }
        claimed_name
    } else {
        return Err(LockdownRefusal::PolicyMissing);
    };
    for policy in live.iter().filter(|policy| policy.name != bound_name) {
        if !may_select(&policy.facts, guest)
            || allows_nothing(&policy.facts)
            || is_template_policy(policy, expected.template)
            || is_warm_member_bridge(policy, environment_id, expected.warm_bridge)
            || (is_direct && is_direct_pool_policy(policy, expected.direct_pool))
            || (is_direct
                && !is_gvisor
                && is_direct_claimed_policy(policy, expected.direct_claimed))
            || (is_direct
                && is_gvisor
                && is_direct_claimed_gvisor_policy(policy, expected.direct_claimed))
            || (is_direct_confidential
                && is_confidential_claimed_policy(policy, expected.direct_claimed))
            || (is_direct
                && !is_gvisor
                && is_live_migration_policy(policy, expected.live_migration))
        {
            continue;
        }
        return Err(LockdownRefusal::PolicyDiffers {
            policy: policy.name.clone(),
        });
    }
    Ok(())
}

/// Whether `guest` is a direct warm-pool Pod: zero controllers and a non-empty
/// `codewire.sh/direct-warm-pool` label.
fn is_direct_warm_guest(guest: &MemberFacts) -> bool {
    guest.controllers.is_empty()
        && guest
            .labels
            .get(crate::sandbox::DIRECT_WARM_POOL_LABEL)
            .is_some_and(|v| !v.is_empty())
}

/// Whether `guest` is a `gvisor` runtime-profile Pod.
fn is_gvisor_guest(guest: &MemberFacts) -> bool {
    guest
        .labels
        .get(crate::sandbox::RUNTIME_PROFILE_LABEL)
        .map(String::as_str)
        == Some(crate::sandbox::template::RUNTIME_PROFILE_GVISOR)
}

/// Whether `guest` is a direct `confidential` workspace Pod: zero controllers,
/// `codewire.sh/isolation-tier=confidential`, and `codewire.sh/type=workspace`.
fn is_direct_confidential_guest(guest: &MemberFacts) -> bool {
    guest.controllers.is_empty()
        && guest
            .labels
            .get(crate::sandbox::direct_pool::ISOLATION_TIER_LABEL)
            .map(String::as_str)
            == Some(crate::sandbox::direct_pool::ISOLATION_TIER_CONFIDENTIAL)
        && guest
            .labels
            .get(crate::sandbox::LABEL_TYPE)
            .map(String::as_str)
            == Some("workspace")
}

/// Whether `policy` is the cluster-owned `cw-direct-warm-claimed-gvisor`
/// NetworkPolicy with the exact rendered broker-mode spec (#7838).
fn is_direct_claimed_gvisor_policy(
    policy: &NamedNetworkPolicy,
    rendered: Option<&NetworkPolicyFacts>,
) -> bool {
    policy.name == crate::sandbox::DIRECT_WARM_CLAIMED_GVISOR_NETWORK_POLICY
        && rendered == Some(&policy.facts)
}

/// Whether `policy` is the cluster-owned `cw-confidential-claimed`
/// NetworkPolicy with the exact rendered broker-mode spec (#7838).
fn is_confidential_claimed_policy(
    policy: &NamedNetworkPolicy,
    rendered: Option<&NetworkPolicyFacts>,
) -> bool {
    policy.name == crate::sandbox::CONFIDENTIAL_CLAIMED_NETWORK_POLICY
        && rendered == Some(&policy.facts)
}

/// Whether `policy` is the cluster-owned `cw-direct-warm-pool` NetworkPolicy
/// with the exact rendered broker-mode spec (#7060). Never accepted by name
/// alone.
fn is_direct_pool_policy(
    policy: &NamedNetworkPolicy,
    rendered: Option<&NetworkPolicyFacts>,
) -> bool {
    policy.name == crate::sandbox::DIRECT_WARM_POOL_NETWORK_POLICY
        && rendered == Some(&policy.facts)
}

/// Whether `policy` is the cluster-owned `cw-direct-warm-claimed` NetworkPolicy
/// with the exact rendered broker-mode spec (#7140), or its exact pre-#3319
/// world-peers variant on UDP 31000 during a rolling upgrade. Never accepted by
/// name alone.
fn is_direct_claimed_policy(
    policy: &NamedNetworkPolicy,
    rendered: Option<&NetworkPolicyFacts>,
) -> bool {
    policy.name == crate::sandbox::DIRECT_WARM_CLAIMED_NETWORK_POLICY
        && rendered.is_some_and(|expected| direct_warm_claimed_facts_match(&policy.facts, expected))
}

/// Whether `policy` is the cluster-owned `cw-live-migration` NetworkPolicy
/// with the exact rendered spec (`codewire.sh/claimed In ["true"]`, #8023,
/// #7838), or its legacy `codewire.sh/environment-id: Exists` selector variant
/// during the rolling transition before GitOps overlays switch. Never accepted
/// by name alone.
fn is_live_migration_policy(
    policy: &NamedNetworkPolicy,
    rendered: Option<&NetworkPolicyFacts>,
) -> bool {
    policy.name == crate::sandbox::LIVE_MIGRATION_NETWORK_POLICY
        && rendered.is_some_and(|expected| live_migration_facts_match(&policy.facts, expected))
}

/// Whether a live `cw-live-migration` NetworkPolicy matches `expected` exactly
/// (`codewire.sh/claimed In ["true"]`) or differs only by using the legacy
/// `codewire.sh/environment-id: Exists` selector across all three expressions
/// (podSelector, ingress peer, egress peer) during a rolling upgrade (#7838).
pub fn live_migration_facts_match(
    live: &NetworkPolicyFacts,
    expected: &NetworkPolicyFacts,
) -> bool {
    if live == expected {
        return true;
    }
    legacy_env_id_live_migration_spec(&expected.spec).is_some_and(|variant| live.spec == variant)
}

/// Replace `codewire.sh/claimed In ["true"]` with the legacy
/// `codewire.sh/environment-id: Exists` expression in a
/// `podSelector.matchExpressions` array during the rolling transition (#7838).
fn swap_claimed_to_legacy_env_id_in_expressions(expressions: &mut [serde_json::Value]) -> bool {
    let legacy_expr = serde_json::json!({
        "key": LABEL_ENV_ID,
        "operator": "Exists",
    });
    let mut replaced = false;
    for req in expressions.iter_mut() {
        if req.get("key").and_then(serde_json::Value::as_str) == Some(crate::sandbox::LABEL_CLAIMED)
            && req.get("operator").and_then(serde_json::Value::as_str) == Some("In")
            && req
                .get("values")
                .and_then(serde_json::Value::as_array)
                .is_some_and(|vals| vals.len() == 1 && vals[0].as_str() == Some("true"))
        {
            *req = legacy_expr.clone();
            replaced = true;
        }
    }
    replaced
}

fn legacy_env_id_direct_warm_spec(expected: &serde_json::Value) -> Option<serde_json::Value> {
    let mut variant = expected.clone();
    let expressions = variant
        .pointer_mut("/podSelector/matchExpressions")
        .and_then(serde_json::Value::as_array_mut)?;
    swap_claimed_to_legacy_env_id_in_expressions(expressions).then_some(variant)
}

fn legacy_env_id_live_migration_spec(expected: &serde_json::Value) -> Option<serde_json::Value> {
    let mut variant = expected.clone();
    let pod_swapped = variant
        .pointer_mut("/podSelector/matchExpressions")
        .and_then(serde_json::Value::as_array_mut)
        .is_some_and(|exprs| swap_claimed_to_legacy_env_id_in_expressions(exprs));
    let ingress_swapped = variant
        .pointer_mut("/ingress/0/from/0/podSelector/matchExpressions")
        .and_then(serde_json::Value::as_array_mut)
        .is_some_and(|exprs| swap_claimed_to_legacy_env_id_in_expressions(exprs));
    let egress_swapped = variant
        .pointer_mut("/egress/0/to/0/podSelector/matchExpressions")
        .and_then(serde_json::Value::as_array_mut)
        .is_some_and(|exprs| swap_claimed_to_legacy_env_id_in_expressions(exprs));
    (pod_swapped && ingress_swapped && egress_swapped).then_some(variant)
}

/// Whether a live `cw-direct-warm-claimed` NetworkPolicy matches `expected`.
///
/// Accepts an exact match (`codewire.sh/claimed In ["true"]`, or its pre-#3319
/// world-peers variant), its legacy `codewire.sh/environment-id: Exists`
/// selector variant during the rolling transition before GitOps overlays switch
/// (#7838), or during the rolling transition to `gvisor` exclusion (#6935) an
/// otherwise matching spec whose only difference is omitting the
/// `codewire.sh/runtime-profile NotIn ["gvisor"]` selector expression. Because
/// `gvisor`'s `expected` spec never contains `standard`'s world UDP 31000
/// ingress rule, a legacy `standard` policy still fails closed for `gvisor`
/// Pods until GitOps adds the `NotIn` selector.
pub fn direct_warm_claimed_facts_match(
    live: &NetworkPolicyFacts,
    expected: &NetworkPolicyFacts,
) -> bool {
    if direct_warm_claimed_spec_matches_with_gvisor_fallback(live, expected) {
        return true;
    }
    legacy_env_id_direct_warm_spec(&expected.spec).is_some_and(|variant| {
        direct_warm_claimed_spec_matches_with_gvisor_fallback(
            live,
            &NetworkPolicyFacts { spec: variant },
        )
    })
}

fn direct_warm_claimed_spec_matches_with_gvisor_fallback(
    live: &NetworkPolicyFacts,
    expected: &NetworkPolicyFacts,
) -> bool {
    if matches_rendered_or_legacy_world_peers(live, expected) {
        return true;
    }
    let mut legacy_expected = expected.spec.clone();
    let Some(expressions) = legacy_expected
        .pointer_mut("/podSelector/matchExpressions")
        .and_then(serde_json::Value::as_array_mut)
    else {
        return false;
    };
    let before = expressions.len();
    expressions.retain(|req| {
        !(req.get("key").and_then(serde_json::Value::as_str)
            == Some(crate::sandbox::RUNTIME_PROFILE_LABEL)
            && req.get("operator").and_then(serde_json::Value::as_str) == Some("NotIn")
            && req
                .get("values")
                .and_then(serde_json::Value::as_array)
                .is_some_and(|vals| {
                    vals.len() == 1
                        && vals[0].as_str()
                            == Some(crate::sandbox::template::RUNTIME_PROFILE_GVISOR)
                }))
    });
    if expressions.len() == before {
        return false;
    }
    matches_rendered_or_legacy_world_peers(
        live,
        &NetworkPolicyFacts {
            spec: legacy_expected,
        },
    )
}

/// Whether `policy` is the one the sandbox controller makes from the guest's
/// template, exactly as orchestration renders that template. The controller
/// names it `<template>-network-policy`.
fn is_template_policy(policy: &NamedNetworkPolicy, rendered: Option<&NetworkPolicyFacts>) -> bool {
    policy.name.ends_with("-network-policy") && rendered == Some(&policy.facts)
}

/// Whether `policy` is the bridge orchestration applies to the environment's
/// adopted warm member: its name, and the rendered content (or its exact
/// pre-#3319 world-peers variant on UDP 31000 during a rolling upgrade), whose
/// selector names the Sandbox the binding recorded. Another environment's
/// bridge, or one rendered from other settings, is not.
fn is_warm_member_bridge(
    policy: &NamedNetworkPolicy,
    environment_id: &str,
    rendered: Option<&NetworkPolicyFacts>,
) -> bool {
    policy.name == warm_member_daemon_bridge_name(environment_id)
        && rendered
            .is_some_and(|expected| matches_rendered_or_legacy_world_peers(&policy.facts, expected))
}

/// Whether `live` matches `expected` exactly, or differs only by carrying the
/// exact pre-#3319 world-peer `except` lists on the tailnet UDP 31000 ingress
/// rule during a rolling upgrade before GitOps reconciles cluster-owned
/// policies or startup re-apply completes.
fn matches_rendered_or_legacy_world_peers(
    live: &NetworkPolicyFacts,
    expected: &NetworkPolicyFacts,
) -> bool {
    if live == expected {
        return true;
    }
    legacy_world_udp_ingress_spec(&expected.spec).is_some_and(|legacy| live.spec == legacy)
}

fn legacy_world_udp_ingress_spec(expected: &serde_json::Value) -> Option<serde_json::Value> {
    let current_world = crate::sandbox::template::world_peers();
    let legacy_world = crate::sandbox::template::legacy_world_peers();
    let tailnet_ports = serde_json::json!([{
        "protocol": "UDP",
        "port": i64::from(codewire_daemon_proto::WORKSPACE_TAILNET_UDP_PORT),
    }]);
    let mut legacy = expected.clone();
    let ingress = legacy.get_mut("ingress")?.as_array_mut()?;
    let mut replaced = false;
    for rule in ingress.iter_mut() {
        if rule.get("ports") == Some(&tailnet_ports) && rule.get("from") == Some(&current_world) {
            rule["from"] = legacy_world.clone();
            replaced = true;
        }
    }
    replaced.then_some(legacy)
}

/// Whether `policy` has no rule in either direction, whatever its types. It
/// can only isolate: a Pod's allowed traffic is the union of its policies'
/// rules. A single empty rule (`[{}]`) is a rule that allows everything.
fn allows_nothing(policy: &NetworkPolicyFacts) -> bool {
    let empty = |field: &str| {
        policy
            .spec
            .get(field)
            .is_none_or(|rules| rules.as_array().is_some_and(Vec::is_empty))
    };
    empty("ingress") && empty("egress")
}

/// Whether `policy`'s Pod selector may select `guest`, by the Kubernetes
/// label-selector rules: every `matchLabels` entry and every
/// `matchExpressions` requirement holds, and an empty selector selects every
/// Pod. A selector this cannot read, such as an unknown operator, counts as
/// selecting, so it is compared rather than skipped.
fn may_select(policy: &NetworkPolicyFacts, guest: &MemberFacts) -> bool {
    let Some(selector) = policy.spec.get("podSelector") else {
        return true;
    };
    let labels_hold = selector.get("matchLabels").is_none_or(|labels| {
        labels.as_object().is_none_or(|labels| {
            labels.iter().all(|(key, value)| {
                value
                    .as_str()
                    .is_none_or(|value| guest.labels.get(key).map(String::as_str) == Some(value))
            })
        })
    });
    let expressions_hold = selector.get("matchExpressions").is_none_or(|expressions| {
        expressions.as_array().is_none_or(|expressions| {
            expressions
                .iter()
                .all(|requirement| requirement_holds(requirement, guest))
        })
    });
    labels_hold && expressions_hold
}

/// One `matchExpressions` requirement. An operator or form this does not know
/// holds, so the policy counts as selecting.
fn requirement_holds(requirement: &serde_json::Value, guest: &MemberFacts) -> bool {
    let Some(key) = requirement.get("key").and_then(serde_json::Value::as_str) else {
        return true;
    };
    let value = guest.labels.get(key);
    let values = || {
        requirement
            .get("values")
            .and_then(serde_json::Value::as_array)
            .map(|values| {
                values
                    .iter()
                    .filter_map(serde_json::Value::as_str)
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default()
    };
    match requirement
        .get("operator")
        .and_then(serde_json::Value::as_str)
    {
        Some("In") => value.is_some_and(|value| values().contains(&value.as_str())),
        Some("NotIn") => value.is_none_or(|value| !values().contains(&value.as_str())),
        Some("Exists") => value.is_some(),
        Some("DoesNotExist") => value.is_none(),
        _ => true,
    }
}

/// Whether `policy` selects `guest` by labels alone. A selector with no
/// labels, or with expressions, is not one orchestration renders for a
/// workspace, and is never taken as selecting it.
fn selects(policy: &NetworkPolicyFacts, guest: &MemberFacts) -> bool {
    let selector = &policy.spec["podSelector"];
    selector.get("matchExpressions").is_none()
        && selector["matchLabels"].as_object().is_some_and(|labels| {
            !labels.is_empty()
                && labels
                    .iter()
                    .all(|(key, value)| guest.labels.get(key).map(String::as_str) == value.as_str())
        })
}

/// Whether `cw-direct-warm-claimed` strictly selects `guest`: its selector must
/// require `codewire.sh/direct-warm-pool` Exists plus either
/// `codewire.sh/environment-id` Exists or `codewire.sh/claimed In ["true"]`,
/// and every selector term must hold with no unknown operator.
fn selects_direct_claimed(policy: &NetworkPolicyFacts, guest: &MemberFacts) -> bool {
    let Some(selector) = policy.spec.get("podSelector") else {
        return false;
    };
    let Some(expressions) = selector
        .get("matchExpressions")
        .and_then(serde_json::Value::as_array)
    else {
        return false;
    };
    let has_exists = |key: &str| {
        expressions.iter().any(|req| {
            req.get("key").and_then(serde_json::Value::as_str) == Some(key)
                && req.get("operator").and_then(serde_json::Value::as_str) == Some("Exists")
        })
    };
    let has_claimed_true = expressions.iter().any(|req| {
        req.get("key").and_then(serde_json::Value::as_str) == Some(crate::sandbox::LABEL_CLAIMED)
            && req.get("operator").and_then(serde_json::Value::as_str) == Some("In")
            && req
                .get("values")
                .and_then(serde_json::Value::as_array)
                .is_some_and(|vals| vals.len() == 1 && vals[0].as_str() == Some("true"))
    });
    if !has_exists(crate::sandbox::DIRECT_WARM_POOL_LABEL)
        || (!has_exists(LABEL_ENV_ID) && !has_claimed_true)
    {
        return false;
    }
    let labels_hold = selector.get("matchLabels").is_none_or(|labels| {
        labels.as_object().is_some_and(|labels| {
            labels.iter().all(|(key, value)| {
                value
                    .as_str()
                    .is_some_and(|value| guest.labels.get(key).map(String::as_str) == Some(value))
            })
        })
    });
    let expressions_hold = expressions
        .iter()
        .all(|req| strict_requirement_holds(req, guest));
    labels_hold && expressions_hold
}

/// Whether `cw-direct-warm-claimed-gvisor` strictly selects `guest`: requires
/// `codewire.sh/direct-warm-pool` Exists, `codewire.sh/claimed In ["true"]`,
/// and `codewire.sh/runtime-profile In ["gvisor"]`, with every selector term
/// holding and no unknown operator (#7838).
fn selects_direct_claimed_gvisor(policy: &NetworkPolicyFacts, guest: &MemberFacts) -> bool {
    let Some(selector) = policy.spec.get("podSelector") else {
        return false;
    };
    let Some(expressions) = selector
        .get("matchExpressions")
        .and_then(serde_json::Value::as_array)
    else {
        return false;
    };
    let has_direct_pool = expressions.iter().any(|req| {
        req.get("key").and_then(serde_json::Value::as_str)
            == Some(crate::sandbox::DIRECT_WARM_POOL_LABEL)
            && req.get("operator").and_then(serde_json::Value::as_str) == Some("Exists")
    });
    let has_in_single = |key: &str, expected_val: &str| {
        expressions.iter().any(|req| {
            req.get("key").and_then(serde_json::Value::as_str) == Some(key)
                && req.get("operator").and_then(serde_json::Value::as_str) == Some("In")
                && req
                    .get("values")
                    .and_then(serde_json::Value::as_array)
                    .is_some_and(|vals| vals.len() == 1 && vals[0].as_str() == Some(expected_val))
        })
    };
    if !has_direct_pool
        || !has_in_single(crate::sandbox::LABEL_CLAIMED, "true")
        || !has_in_single(
            crate::sandbox::RUNTIME_PROFILE_LABEL,
            crate::sandbox::template::RUNTIME_PROFILE_GVISOR,
        )
    {
        return false;
    }
    strict_selector_holds(selector, expressions, guest)
}

/// Whether `cw-confidential-claimed` strictly selects `guest`: requires
/// `codewire.sh/isolation-tier In ["confidential"]` and
/// `codewire.sh/type In ["workspace"]`, with every selector term holding and
/// no unknown operator (#7838).
fn selects_confidential_claimed(policy: &NetworkPolicyFacts, guest: &MemberFacts) -> bool {
    let Some(selector) = policy.spec.get("podSelector") else {
        return false;
    };
    let Some(expressions) = selector
        .get("matchExpressions")
        .and_then(serde_json::Value::as_array)
    else {
        return false;
    };
    let has_in_single = |key: &str, expected_val: &str| {
        expressions.iter().any(|req| {
            req.get("key").and_then(serde_json::Value::as_str) == Some(key)
                && req.get("operator").and_then(serde_json::Value::as_str) == Some("In")
                && req
                    .get("values")
                    .and_then(serde_json::Value::as_array)
                    .is_some_and(|vals| vals.len() == 1 && vals[0].as_str() == Some(expected_val))
        })
    };
    if !has_in_single(
        crate::sandbox::direct_pool::ISOLATION_TIER_LABEL,
        crate::sandbox::direct_pool::ISOLATION_TIER_CONFIDENTIAL,
    ) || !has_in_single(crate::sandbox::LABEL_TYPE, "workspace")
    {
        return false;
    }
    strict_selector_holds(selector, expressions, guest)
}

fn strict_selector_holds(
    selector: &serde_json::Value,
    expressions: &[serde_json::Value],
    guest: &MemberFacts,
) -> bool {
    let labels_hold = selector.get("matchLabels").is_none_or(|labels| {
        labels.as_object().is_some_and(|labels| {
            labels.iter().all(|(key, value)| {
                value
                    .as_str()
                    .is_some_and(|value| guest.labels.get(key).map(String::as_str) == Some(value))
            })
        })
    });
    let expressions_hold = expressions
        .iter()
        .all(|req| strict_requirement_holds(req, guest));
    labels_hold && expressions_hold
}

/// Fail-closed variant of [`requirement_holds`]: unknown operators or missing
/// keys return `false` so a claimed-policy selector never passes on an
/// unreadable expression.
fn strict_requirement_holds(requirement: &serde_json::Value, guest: &MemberFacts) -> bool {
    let Some(key) = requirement.get("key").and_then(serde_json::Value::as_str) else {
        return false;
    };
    let value = guest.labels.get(key);
    let values = || {
        requirement
            .get("values")
            .and_then(serde_json::Value::as_array)
            .map(|values| {
                values
                    .iter()
                    .filter_map(serde_json::Value::as_str)
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default()
    };
    match requirement
        .get("operator")
        .and_then(serde_json::Value::as_str)
    {
        Some("In") => value.is_some_and(|value| values().contains(&value.as_str())),
        Some("NotIn") => value.is_none_or(|value| !values().contains(&value.as_str())),
        Some("Exists") => value.is_some(),
        Some("DoesNotExist") => value.is_none(),
        _ => false,
    }
}

#[cfg(test)]
mod tests;
