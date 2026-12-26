//! The supervisor's network policy RPCs (#2537, protocol 16): the host's
//! policy store behind the owner-only socket. Every request is checked into
//! the typed rule subset before the store sees it, and every refusal names
//! what to change.

use codewire_egress_policy::reference::{PolicyId, PolicyName, PolicyReferenceError};
use codewire_egress_policy::typed::{AllowRule, AllowTarget, DenyRule, RuleProtocol};
use tonic::Status;

use codewire_egress_policy::BuiltinPolicy;
use codewire_egress_policy::reference::{PolicyReference, PolicyStore};

use crate::control::v1;
use crate::network_policy_store::{
    NetworkPolicyStore, NetworkPolicyStoreError, PolicyBase, PolicySelection, PolicySelector,
    StoredPolicy,
};

/// An environment's policy reference as a selection: `None` for `open` or
/// an empty reference.
pub(crate) fn selection_from_reference(reference: &str) -> Result<Option<PolicySelection>, Status> {
    if reference.is_empty() {
        return Ok(None);
    }
    let parsed = PolicyReference::parse(reference).map_err(|error| {
        Status::invalid_argument(format!("network policy {reference:?}: {error}"))
    })?;
    match parsed {
        PolicyReference::Builtin(BuiltinPolicy::Open) => Ok(None),
        PolicyReference::Builtin(BuiltinPolicy::Web) => Ok(Some(PolicySelection::Web)),
        PolicyReference::Builtin(BuiltinPolicy::Locked) => Ok(Some(PolicySelection::Locked)),
        PolicyReference::Name {
            store: Some(PolicyStore::Platform),
            ..
        }
        | PolicyReference::Id {
            store: PolicyStore::Platform,
            ..
        } => Err(Status::failed_precondition(
            "platform network policies are not available yet; select a policy on this host",
        )),
        PolicyReference::Name { name, .. } => {
            Ok(Some(PolicySelection::Stored(PolicySelector::Name(name))))
        }
        PolicyReference::Id { id, .. } => Ok(Some(PolicySelection::Stored(PolicySelector::Id(id)))),
    }
}

/// Fail when `reference` names a policy this host does not have.
pub(crate) fn check_selectable(store: &NetworkPolicyStore, reference: &str) -> Result<(), Status> {
    if let Some(PolicySelection::Stored(selector)) = selection_from_reference(reference)? {
        store.get(&selector, None).map_err(status)?;
    }
    Ok(())
}

/// The error code that refuses a create replayed from the operation journal
/// whose reference is a bare built-in name while this host stores a policy of
/// that name (#3997). A cw from before #3997 journaled a bare `web` for the
/// user's own policy, so the name can't say which one is meant.
pub(crate) fn replayed_reference_refusal(
    store: &NetworkPolicyStore,
    reference: &str,
) -> Option<&'static str> {
    let builtin = BuiltinPolicy::from_name(reference)?;
    let name = PolicyName::from_stored(builtin.name()).ok()?;
    match store.get(&PolicySelector::Name(name), None) {
        Err(NetworkPolicyStoreError::NotFound(_)) => None,
        Ok(_) => Some(match builtin {
            BuiltinPolicy::Open => "create_stored_policy_named_open",
            BuiltinPolicy::Web => "create_stored_policy_named_web",
            BuiltinPolicy::Locked => "create_stored_policy_named_locked",
        }),
        Err(_) => Some("supervisor_network_policy_store"),
    }
}

impl super::Supervisor {
    /// A journaled create's request and plan as `run_operation` replays it,
    /// or the error code that interrupts it. One replayed before it selects
    /// its policy is refused by [`replayed_reference_refusal`], so nothing is
    /// selected or booted; a create this supervisor admitted, or one past its
    /// selection, keeps a bare name's built-in meaning.
    pub(super) fn replayed_create(
        &self,
        operation: &super::OperationRecord,
        recovering: bool,
    ) -> Result<(v1::CreateEnvironmentRequest, super::WorkspacePlan), &'static str> {
        let prepared = super::create_request_from_operation(operation)
            .map_err(|_| "invalid_replay_payload")?;
        let selects_next = matches!(
            super::supervisor_effect(operation.kind, operation.checkpoint),
            Ok(Some(super::LifecycleEffect::RecordEnvironment))
        );
        if recovering && selects_next {
            let store = std::sync::Arc::clone(&self.core().network_policies);
            if let Some(error_code) = replayed_reference_refusal(&store, &prepared.0.network_policy)
            {
                return Err(error_code);
            }
        }
        Ok(prepared)
    }
}

/// A stored selection's `Network policy` status for an environment.
pub(crate) fn status_proto(
    store: &NetworkPolicyStore,
    environment_id: uuid::Uuid,
    running: bool,
) -> Result<v1::EnvironmentNetworkPolicy, Status> {
    let policy = store.environment_policy(environment_id).map_err(status)?;
    let enforced = policy.enforced.filter(|_| running);
    Ok(v1::EnvironmentNetworkPolicy {
        reference: policy.selected.reference(),
        name: policy.selected.display_name(),
        revision: policy.selected.revision().unwrap_or(0),
        digest: policy.selected.compile().digest().to_hex(),
        enforced_revision: enforced.and_then(|(revision, _)| revision).unwrap_or(0),
        enforced_digest: enforced
            .map(|(_, digest)| digest.to_hex())
            .unwrap_or_default(),
        restart_required: running && policy.enforcement_is_stale(),
    })
}

/// At most this many rules, or targets to remove, in one request.
const MAX_REQUEST_RULES: usize = codewire_egress_policy::typed::MAX_ALLOW_RULES;

pub(super) fn create(
    store: &NetworkPolicyStore,
    request: v1::CreateNetworkPolicyRequest,
) -> Result<v1::NetworkPolicy, Status> {
    let name = policy_name(&request.name)?;
    let base = match request.from {
        None => PolicyBase::Locked,
        Some(selector) => PolicyBase::Policy(selector_from(Some(selector))?),
    };
    let rules = rules_from(&request.allow)?;
    store
        .create_with_public_udp(&name, &base, rules, request.allow_public_udp)
        .map(|stored| policy_proto(&stored))
        .map_err(status)
}

pub(super) fn list(store: &NetworkPolicyStore) -> Result<v1::ListNetworkPoliciesResponse, Status> {
    Ok(v1::ListNetworkPoliciesResponse {
        policies: store
            .list()
            .map_err(status)?
            .iter()
            .map(policy_proto)
            .collect(),
    })
}

/// The policies stored under `root`, read without starting or asking a
/// supervisor, as the supervisor lists them; `None` when none were ever
/// stored. A read such as `cw policy ls` starts nothing (CLI-PARITY.md, P3).
pub fn read_network_policies(
    root: &std::path::Path,
) -> Result<Option<Vec<v1::NetworkPolicy>>, NetworkPolicyStoreError> {
    let Some(store) = NetworkPolicyStore::open_read_only(root)? else {
        return Ok(None);
    };
    Ok(Some(store.list()?.iter().map(policy_proto).collect()))
}

pub(super) fn get(
    store: &NetworkPolicyStore,
    request: v1::GetNetworkPolicyRequest,
) -> Result<v1::NetworkPolicy, Status> {
    let selector = selector_from(request.policy)?;
    let revision = (request.revision != 0).then_some(request.revision);
    store
        .get(&selector, revision)
        .map(|stored| policy_proto(&stored))
        .map_err(status)
}

/// The stored policy a `NetworkPolicy` message describes.
pub(super) fn policy_id(policy: &v1::NetworkPolicy) -> Result<PolicyId, Status> {
    PolicyId::parse(&policy.id).map_err(|_| Status::internal("stored policy id is not canonical"))
}

pub(super) fn update(
    store: &NetworkPolicyStore,
    request: v1::UpdateNetworkPolicyRequest,
) -> Result<v1::NetworkPolicy, Status> {
    let selector = selector_from(request.policy)?;
    let add = rules_from(&request.allow)?;
    let deny = deny_rules_from(&request.deny)?;
    if request.remove.len() > MAX_REQUEST_RULES {
        return Err(Status::invalid_argument(format!(
            "at most {MAX_REQUEST_RULES} targets can be removed at once"
        )));
    }
    let remove = request
        .remove
        .iter()
        .map(|target| target_from(target))
        .collect::<Result<Vec<_>, _>>()?;
    if add.is_empty() && deny.is_empty() && remove.is_empty() && request.allow_public_udp.is_none()
    {
        return Err(Status::invalid_argument(
            "name at least one target to allow, deny or remove",
        ));
    }
    store
        .update_with_options(&selector, add, deny, &remove, request.allow_public_udp)
        .map(|stored| policy_proto(&stored))
        .map_err(status)
}

/// Delete a policy unless an environment selects it; `names` maps the
/// selecting environments' ids to their names for the refusal.
pub(super) fn delete(
    store: &NetworkPolicyStore,
    selector: v1::NetworkPolicySelector,
    names: impl FnOnce(&[uuid::Uuid]) -> Vec<String>,
) -> Result<v1::NetworkPolicy, Status> {
    let selector = selector_from(Some(selector))?;
    store
        .delete(&selector, names)
        .map(|stored| policy_proto(&stored))
        .map_err(status)
}

fn policy_name(value: &str) -> Result<PolicyName, Status> {
    PolicyName::parse(value).map_err(|error| match error {
        PolicyReferenceError::ReservedName => Status::invalid_argument(format!(
            "{value} is a built-in policy; choose another name"
        )),
        _ => Status::invalid_argument(
            "a policy name is lowercase letters and digits, with -, _ or . inside, at most 64 bytes",
        ),
    })
}

fn selector_from(selector: Option<v1::NetworkPolicySelector>) -> Result<PolicySelector, Status> {
    match selector.and_then(|selector| selector.selector) {
        Some(v1::network_policy_selector::Selector::Name(name)) => {
            Ok(PolicySelector::Name(policy_name(&name)?))
        }
        Some(v1::network_policy_selector::Selector::Id(id)) => {
            Ok(PolicySelector::Id(PolicyId::parse(&id).map_err(|_| {
                Status::invalid_argument("a policy id is a canonical UUID")
            })?))
        }
        None => Err(Status::invalid_argument("name the network policy")),
    }
}

fn target_from(value: &str) -> Result<AllowTarget, Status> {
    AllowTarget::parse(value).map_err(|error| Status::invalid_argument(error.to_string()))
}

fn rule_protocol_from_proto(value: i32) -> Result<RuleProtocol, Status> {
    match v1::NetworkPolicyProtocol::try_from(value) {
        Ok(v1::NetworkPolicyProtocol::Unspecified | v1::NetworkPolicyProtocol::Tcp) => {
            Ok(RuleProtocol::Tcp)
        }
        Ok(v1::NetworkPolicyProtocol::Udp) => Ok(RuleProtocol::Udp),
        Err(_) => Err(Status::invalid_argument(
            "unsupported network policy protocol",
        )),
    }
}

fn rule_protocol_to_proto(protocol: RuleProtocol) -> i32 {
    match protocol {
        RuleProtocol::Tcp => v1::NetworkPolicyProtocol::Tcp as i32,
        RuleProtocol::Udp => v1::NetworkPolicyProtocol::Udp as i32,
    }
}

fn rules_from(rules: &[v1::NetworkPolicyRule]) -> Result<Vec<AllowRule>, Status> {
    if rules.len() > MAX_REQUEST_RULES {
        return Err(Status::invalid_argument(format!(
            "at most {MAX_REQUEST_RULES} rules can be added at once"
        )));
    }
    rules
        .iter()
        .map(|rule| {
            let protocol = rule_protocol_from_proto(rule.protocol)?;
            let proto_label = match protocol {
                RuleProtocol::Tcp => "TCP",
                RuleProtocol::Udp => "UDP",
            };
            let ports = rule
                .ports
                .iter()
                .map(|port| {
                    u16::try_from(*port).map_err(|_| {
                        Status::invalid_argument(format!("{port} is not a {proto_label} port"))
                    })
                })
                .collect::<Result<Vec<_>, _>>()?;
            AllowRule::with_protocol(target_from(&rule.target)?, protocol, ports)
                .map_err(|error| Status::invalid_argument(error.to_string()))
        })
        .collect()
}

fn deny_rules_from(rules: &[v1::NetworkPolicyRule]) -> Result<Vec<DenyRule>, Status> {
    if rules.len() > MAX_REQUEST_RULES {
        return Err(Status::invalid_argument(format!(
            "at most {MAX_REQUEST_RULES} rules can be added at once"
        )));
    }
    rules
        .iter()
        .map(|rule| {
            let protocol = rule_protocol_from_proto(rule.protocol)?;
            let proto_label = match protocol {
                RuleProtocol::Tcp => "TCP",
                RuleProtocol::Udp => "UDP",
            };
            let ports = rule
                .ports
                .iter()
                .map(|port| {
                    u16::try_from(*port).map_err(|_| {
                        Status::invalid_argument(format!("{port} is not a {proto_label} port"))
                    })
                })
                .collect::<Result<Vec<_>, _>>()?;
            DenyRule::with_protocol(target_from(&rule.target)?, protocol, ports)
                .map_err(|error| Status::invalid_argument(error.to_string()))
        })
        .collect()
}

pub(super) fn policy_proto(stored: &StoredPolicy) -> v1::NetworkPolicy {
    v1::NetworkPolicy {
        id: stored.id.to_string(),
        name: stored.name.to_string(),
        revision: stored.revision,
        current_revision: stored.current_revision,
        rules: stored
            .policy
            .rules()
            .iter()
            .map(|rule| v1::NetworkPolicyRule {
                target: rule.target().to_string(),
                ports: rule.ports().iter().map(|port| u32::from(*port)).collect(),
                protocol: rule_protocol_to_proto(rule.protocol()),
            })
            .collect(),
        deny_rules: stored
            .policy
            .deny_rules()
            .iter()
            .map(|rule| v1::NetworkPolicyRule {
                target: rule.target().to_string(),
                ports: rule.ports().iter().map(|port| u32::from(*port)).collect(),
                protocol: rule_protocol_to_proto(rule.protocol()),
            })
            .collect(),
        digest: stored.digest.to_hex(),
        created_unix_ms: stored.created_unix_ms,
        enforced_in: Vec::new(),
        restart_required_in: Vec::new(),
        allow_public_udp: stored.policy.allow_public_udp(),
    }
}

fn status(error: NetworkPolicyStoreError) -> Status {
    match error {
        NetworkPolicyStoreError::NotFound(_) | NetworkPolicyStoreError::RevisionNotFound { .. } => {
            Status::not_found(error.to_string())
        }
        NetworkPolicyStoreError::AlreadyExists(_) => Status::already_exists(error.to_string()),
        NetworkPolicyStoreError::InUse { .. }
        | NetworkPolicyStoreError::Unchanged(_)
        | NetworkPolicyStoreError::TooManyPolicies
        | NetworkPolicyStoreError::TooManyRevisions(_) => {
            Status::failed_precondition(error.to_string())
        }
        NetworkPolicyStoreError::Rule(_) => Status::invalid_argument(error.to_string()),
        NetworkPolicyStoreError::InvalidDocument
        | NetworkPolicyStoreError::InvalidDatabase
        | NetworkPolicyStoreError::DatabaseIdentityChanged
        | NetworkPolicyStoreError::Path(_)
        | NetworkPolicyStoreError::Database(_) => {
            Status::internal("the local network policy store could not be read")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(target: &str, ports: &[u32]) -> v1::NetworkPolicyRule {
        v1::NetworkPolicyRule {
            target: target.to_owned(),
            ports: ports.to_vec(),
            protocol: v1::NetworkPolicyProtocol::Tcp as i32,
        }
    }

    fn by_name(name: &str) -> Option<v1::NetworkPolicySelector> {
        Some(v1::NetworkPolicySelector {
            selector: Some(v1::network_policy_selector::Selector::Name(name.to_owned())),
        })
    }

    #[test]
    fn requests_are_checked_into_the_typed_subset_with_actionable_errors() {
        let store = NetworkPolicyStore::in_memory().unwrap();
        let created = create(
            &store,
            v1::CreateNetworkPolicyRequest {
                name: "work".to_owned(),
                from: None,
                allow: vec![rule("GitHub.com", &[443, 22])],
                allow_public_udp: false,
            },
        )
        .unwrap();
        assert_eq!(created.revision, 1);
        assert_eq!(created.rules, [rule("github.com", &[22, 443])]);
        assert_eq!(created.digest.len(), 64);

        for (request, code, contains) in [
            ("open", tonic::Code::InvalidArgument, "built-in"),
            (
                "web",
                tonic::Code::InvalidArgument,
                "web is a built-in policy",
            ),
            ("locked", tonic::Code::InvalidArgument, "built-in"),
            ("Work", tonic::Code::InvalidArgument, "lowercase"),
            ("work", tonic::Code::AlreadyExists, "already exists"),
        ] {
            let error = create(
                &store,
                v1::CreateNetworkPolicyRequest {
                    name: request.to_owned(),
                    from: None,
                    allow: vec![],
                    allow_public_udp: false,
                },
            )
            .unwrap_err();
            assert_eq!(error.code(), code, "{request}");
            assert!(
                error.message().contains(contains),
                "{request}: {}",
                error.message()
            );
        }
        for (target, ports) in [
            ("10.0.0.0/8", vec![443]),
            ("metadata.google.internal", vec![443]),
            ("*", vec![443]),
            ("github.com", vec![]),
            ("github.com", vec![70_000]),
            ("https://github.com/x", vec![443]),
        ] {
            let error = update(
                &store,
                v1::UpdateNetworkPolicyRequest {
                    policy: by_name("work"),
                    allow: vec![rule(target, &ports)],
                    remove: vec![],
                    deny: vec![],
                    allow_public_udp: None,
                },
            )
            .unwrap_err();
            assert_eq!(
                error.code(),
                tonic::Code::InvalidArgument,
                "{target} {ports:?}"
            );
        }
        let error = update(
            &store,
            v1::UpdateNetworkPolicyRequest {
                policy: by_name("work"),
                allow: vec![],
                remove: vec!["pypi.org".to_owned()],
                deny: vec![],
                allow_public_udp: None,
            },
        )
        .unwrap_err();
        assert_eq!(error.code(), tonic::Code::FailedPrecondition);
        assert!(error.message().contains("no rule for pypi.org"));
        assert_eq!(
            get(
                &store,
                v1::GetNetworkPolicyRequest {
                    policy: by_name("work"),
                    revision: 0
                }
            )
            .unwrap()
            .revision,
            1,
            "a refused edit adds no revision"
        );
    }

    #[test]
    fn a_reference_selects_a_built_in_or_a_policy_on_this_host() {
        use crate::network_policy_store::PolicySelection;
        assert_eq!(selection_from_reference("").unwrap(), None);
        assert_eq!(selection_from_reference("open").unwrap(), None);
        assert_eq!(
            selection_from_reference("web").unwrap(),
            Some(PolicySelection::Web)
        );
        assert_eq!(
            selection_from_reference("locked").unwrap(),
            Some(PolicySelection::Locked)
        );
        for reference in ["work", "local:work"] {
            assert!(matches!(
                selection_from_reference(reference).unwrap(),
                Some(PolicySelection::Stored(PolicySelector::Name(_)))
            ));
        }
        assert!(matches!(
            selection_from_reference("local:id:3f2a7c1e-9b4d-4c2a-8e1f-0a1b2c3d4e5f").unwrap(),
            Some(PolicySelection::Stored(PolicySelector::Id(_)))
        ));
        let platform = selection_from_reference("platform:work").unwrap_err();
        assert_eq!(platform.code(), tonic::Code::FailedPrecondition);
        assert!(platform.message().contains("not available yet"));
        assert_eq!(
            selection_from_reference("Work!").unwrap_err().code(),
            tonic::Code::InvalidArgument
        );

        let store = NetworkPolicyStore::in_memory().unwrap();
        assert_eq!(
            check_selectable(&store, "work").unwrap_err().code(),
            tonic::Code::NotFound
        );
        assert!(check_selectable(&store, "locked").is_ok());
    }

    #[test]
    fn the_status_says_when_a_running_vm_enforces_an_older_revision() {
        use crate::network_policy_store::PolicySelection;
        let store = NetworkPolicyStore::in_memory().unwrap();
        create(
            &store,
            v1::CreateNetworkPolicyRequest {
                name: "work".to_owned(),
                from: None,
                allow: vec![rule("github.com", &[443])],
                allow_public_udp: false,
            },
        )
        .unwrap();
        let environment = uuid::Uuid::new_v4();
        let open = status_proto(&store, environment, true).unwrap();
        assert_eq!((open.name.as_str(), open.restart_required), ("open", false));

        let selected = store
            .select(
                environment,
                Some(&PolicySelection::Stored(PolicySelector::Name(
                    PolicyName::parse("work").unwrap(),
                ))),
            )
            .unwrap();
        store.record_enforced(environment, &selected).unwrap();
        let running = status_proto(&store, environment, true).unwrap();
        assert_eq!(
            (
                running.revision,
                running.enforced_revision,
                running.restart_required
            ),
            (1, 1, false)
        );
        update(
            &store,
            v1::UpdateNetworkPolicyRequest {
                policy: by_name("work"),
                allow: vec![rule("pypi.org", &[443])],
                remove: vec![],
                deny: vec![],
                allow_public_udp: None,
            },
        )
        .unwrap();
        let stale = status_proto(&store, environment, true).unwrap();
        assert_eq!(
            (
                stale.revision,
                stale.enforced_revision,
                stale.restart_required
            ),
            (2, 1, true)
        );
        // A stopped VM enforces nothing, so nothing is pending a restart.
        let stopped = status_proto(&store, environment, false).unwrap();
        assert_eq!(
            (stopped.enforced_revision, stopped.restart_required),
            (0, false)
        );
    }

    #[test]
    fn deletion_names_the_environments_that_select_the_policy() {
        let store = NetworkPolicyStore::in_memory().unwrap();
        create(
            &store,
            v1::CreateNetworkPolicyRequest {
                name: "work".to_owned(),
                from: None,
                allow: vec![],
                allow_public_udp: false,
            },
        )
        .unwrap();
        let selector = by_name("work").unwrap();
        let team = uuid::Uuid::new_v4();
        store
            .select(
                team,
                Some(&crate::network_policy_store::PolicySelection::Stored(
                    PolicySelector::Name(PolicyName::parse("work").unwrap()),
                )),
            )
            .unwrap();
        // The names come from the caller; the store's own lookup decides.
        let error = delete(&store, selector.clone(), |_| vec!["team".to_owned()]).unwrap_err();
        assert_eq!(error.code(), tonic::Code::FailedPrecondition);
        assert!(error.message().contains("selected by team"));
        store.select(team, None).unwrap();
        assert_eq!(
            delete(&store, selector, |_| Vec::new()).unwrap().name,
            "work"
        );
        assert!(list(&store).unwrap().policies.is_empty());
    }

    #[test]
    fn deny_rules_add_a_revision_reject_noops_and_remove_by_target() {
        let store = NetworkPolicyStore::in_memory().unwrap();
        create(
            &store,
            v1::CreateNetworkPolicyRequest {
                name: "no-claude".to_owned(),
                from: None,
                allow: vec![],
                allow_public_udp: false,
            },
        )
        .unwrap();

        let denied = update(
            &store,
            v1::UpdateNetworkPolicyRequest {
                policy: by_name("no-claude"),
                allow: vec![],
                remove: vec![],
                deny: vec![rule("API.Anthropic.com", &[443])],
                allow_public_udp: None,
            },
        )
        .unwrap();
        assert_eq!(denied.revision, 2);
        assert!(denied.rules.is_empty());
        assert_eq!(denied.deny_rules, [rule("api.anthropic.com", &[443])]);

        let unchanged = update(
            &store,
            v1::UpdateNetworkPolicyRequest {
                policy: by_name("no-claude"),
                allow: vec![],
                remove: vec![],
                deny: vec![rule("api.anthropic.com", &[443])],
                allow_public_udp: None,
            },
        )
        .unwrap_err();
        assert_eq!(unchanged.code(), tonic::Code::FailedPrecondition);
        assert!(unchanged.message().contains("already denies"));

        let removed = update(
            &store,
            v1::UpdateNetworkPolicyRequest {
                policy: by_name("no-claude"),
                allow: vec![],
                remove: vec!["api.anthropic.com".to_owned()],
                deny: vec![],
                allow_public_udp: None,
            },
        )
        .unwrap();
        assert_eq!(removed.revision, 3);
        assert!(removed.deny_rules.is_empty());
    }

    #[test]
    fn opt_in_udp_rules_round_trip_and_unknown_protocol_is_refused() {
        let store = NetworkPolicyStore::in_memory().unwrap();
        let udp_rule = v1::NetworkPolicyRule {
            target: "STUN.Example.org".to_owned(),
            ports: vec![5349, 3478],
            protocol: v1::NetworkPolicyProtocol::Udp as i32,
        };
        let created = create(
            &store,
            v1::CreateNetworkPolicyRequest {
                name: "webrtc".to_owned(),
                from: None,
                allow: vec![rule("github.com", &[443]), udp_rule],
                allow_public_udp: false,
            },
        )
        .unwrap();
        assert_eq!(created.revision, 1);
        assert!(!created.allow_public_udp);
        assert_eq!(
            created.rules,
            [
                rule("github.com", &[443]),
                v1::NetworkPolicyRule {
                    target: "stun.example.org".to_owned(),
                    ports: vec![3478, 5349],
                    protocol: v1::NetworkPolicyProtocol::Udp as i32,
                },
            ]
        );

        let public_udp = create(
            &store,
            v1::CreateNetworkPolicyRequest {
                name: "wireguard".to_owned(),
                from: None,
                allow: vec![],
                allow_public_udp: true,
            },
        )
        .unwrap();
        assert!(public_udp.allow_public_udp);
        assert_eq!(public_udp.revision, 1);

        let disabled = update(
            &store,
            v1::UpdateNetworkPolicyRequest {
                policy: by_name("wireguard"),
                allow: vec![],
                remove: vec![],
                deny: vec![],
                allow_public_udp: Some(false),
            },
        )
        .unwrap();
        assert!(!disabled.allow_public_udp);
        assert_eq!(disabled.revision, 2);

        let bad_proto = create(
            &store,
            v1::CreateNetworkPolicyRequest {
                name: "bad-proto".to_owned(),
                from: None,
                allow: vec![v1::NetworkPolicyRule {
                    target: "stun.example.org".to_owned(),
                    ports: vec![3478],
                    protocol: 99,
                }],
                allow_public_udp: false,
            },
        )
        .unwrap_err();
        assert_eq!(bad_proto.code(), tonic::Code::InvalidArgument);
    }
}
