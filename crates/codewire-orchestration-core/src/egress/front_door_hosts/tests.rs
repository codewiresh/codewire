use codewire_access::ManagedCredentialClients;

use super::*;
use crate::egress::assignment::{interception_bindings, with_bound_hosts};

fn binding(host: &str, suffix: bool) -> (&str, u32, bool) {
    (host, 443, suffix)
}

fn clients(slots: &[&str]) -> ManagedCredentialClients {
    ManagedCredentialClients::from_profile_slots(slots.iter().copied()).unwrap()
}

/// A report is read as exact names and suffixes on their port; one that names
/// something no front door could bind is unreadable as a whole.
#[test]
fn a_report_is_read_as_canonical_names_or_not_at_all() {
    let set = reported([
        binding("api.anthropic.com", false),
        binding("chatgpt.com", true),
    ])
    .unwrap();
    assert_eq!(
        set.into_iter().collect::<Vec<_>>(),
        ["*.chatgpt.com:443", "api.anthropic.com:443"]
    );
    assert_eq!(reported([]), Some(BTreeSet::new()));
    for bad in ["API.anthropic.com", "10.0.0.1", ""] {
        assert_eq!(reported([binding(bad, false)]), None, "{bad}");
    }
    assert_eq!(reported([("api.anthropic.com", 0, false)]), None);
    let too_many = vec![binding("api.anthropic.com", false); MAX_REPORTED + 1];
    assert_eq!(reported(too_many), None);
}

/// What a selection needs is what the assignment binds for it, compared in
/// the report's own form: a front door built from the same source serves it.
#[test]
fn a_front_door_built_from_the_same_list_serves_every_selection() {
    let built_in = front_door_routes();
    for slots in [
        &["anthropic"][..],
        &["codex", "openai"],
        &["github"],
        &["anthropic", "codex", "openai", "github"],
    ] {
        let needed = needed(&interception_bindings(true, clients(slots)).unwrap());
        assert!(
            missing(&needed, &built_in).is_empty(),
            "{slots:?}: {:?}",
            missing(&needed, &built_in)
        );
    }
}

/// A front door without GitHub's routes leaves exactly GitHub's two hosts
/// missing for a GitHub selection, and nothing for an Anthropic-only one.
#[test]
fn the_missing_names_are_exactly_the_selections_unserved_hosts() {
    let without_github: BTreeSet<String> = front_door_routes()
        .into_iter()
        .filter(|name| !name.contains("github.com"))
        .collect();
    let github = needed(&interception_bindings(true, clients(&["github"])).unwrap());
    assert_eq!(
        missing(&github, &without_github),
        ["api.github.com", "github.com"]
    );
    let anthropic = needed(&interception_bindings(true, clients(&["anthropic"])).unwrap());
    assert!(missing(&anthropic, &without_github).is_empty());
    // An older cw-egress reports nothing, so a selection that binds anything
    // misses all of it.
    assert_eq!(missing(&anthropic, &BTreeSet::new()), ["api.anthropic.com"]);
}

/// A re-admission whose front door lost GitHub's routes, for a Pod already
/// intercepted for a GitHub selection, names exactly GitHub's hosts (#6421);
/// the intercepts it was given are left as they are, so the Pod stays bound
/// for them and its front door refuses them by name. A full report, or a
/// selection that needs nothing it lost, names none. A bound-secret host
/// (#4003) is served while `bound_routes` is true and reported missing if
/// `bound_routes` drops to false.
#[test]
fn a_shrunk_report_names_the_lost_hosts_and_keeps_every_binding() {
    let shrank_count = || -> f64 {
        prometheus::default_registry()
            .gather()
            .into_iter()
            .find(|family| family.name() == "codewire_egress_front_door_hosts_shrank_total")
            .and_then(|family| family.get_metric().first().cloned())
            .map_or(0.0, |metric| metric.get_counter().value())
    };
    let without_github = FrontDoorReport {
        hosts: front_door_routes()
            .into_iter()
            .filter(|name| !name.contains("github.com"))
            .collect(),
        bound_routes: true,
    };
    let full = FrontDoorReport {
        hosts: front_door_routes(),
        bound_routes: true,
    };
    let github = interception_bindings(true, clients(&["github", "anthropic"])).unwrap();
    let before = needed(&github);
    let count_before = shrank_count();
    assert_eq!(
        note_shrink("environment-a", "pod-a", &github, &[], &without_github),
        ["api.github.com", "github.com"]
    );
    assert_eq!(needed(&github), before, "the bindings stay as they were");
    assert_eq!(shrank_count(), count_before + 1.0);
    assert!(note_shrink("environment-a", "pod-a", &github, &[], &full).is_empty());
    let anthropic = interception_bindings(true, clients(&["anthropic"])).unwrap();
    assert!(note_shrink("environment-a", "pod-a", &anthropic, &[], &without_github).is_empty());
    assert_eq!(shrank_count(), count_before + 1.0);

    let bound_hosts = vec!["api.fancy.com".to_owned()];
    let with_secret = with_bound_hosts(anthropic, &bound_hosts).unwrap();
    assert!(
        note_shrink("environment-a", "pod-a", &with_secret, &bound_hosts, &full).is_empty(),
        "bound-secret hosts are served while bound_routes is true"
    );
    assert_eq!(shrank_count(), count_before + 1.0);
    let without_bound_routes = FrontDoorReport {
        hosts: front_door_routes(),
        bound_routes: false,
    };
    assert_eq!(
        note_shrink(
            "environment-a",
            "pod-a",
            &with_secret,
            &bound_hosts,
            &without_bound_routes,
        ),
        ["api.fancy.com"]
    );
    assert_eq!(shrank_count(), count_before + 2.0);
}

/// The widest built-in report a current cw-egress sends: every host the
/// shared selection can bind, and the `chatgpt.com` suffix.
fn front_door_routes() -> BTreeSet<String> {
    let widest = clients(&["codex", "openai", "anthropic", "ssh", "github"])
        .with_anthropic_sign_in()
        .unwrap();
    needed(&interception_bindings(true, widest).unwrap())
}
