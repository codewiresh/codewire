use super::*;
use codewire_project::{CredentialBinding, StoragePlacement};

const PROJECT: &str = "96b91974-a022-4c0f-bbb9-3f8398b9f86e";
const PROFILE: &str = "98657d60-ce77-40c7-897c-6323b52e3a96";

fn capture() -> ProjectionCapture {
    ProjectionCapture {
        creator: Some("synthetic-creator".into()),
        profile_id: None,
        profile_revision: None,
        profile_revision_exists: false,
        profile_slots: Vec::new(),
        profile_slots_overflow: false,
        github_connected: true,
        anthropic_subscription_token: false,
        anthropic_sign_in: false,
    }
}

fn selected_profile() -> (ProjectSpec, ProjectionCapture) {
    let project = ProjectSpec {
        credentials: Some(CredentialBinding {
            profile: format!("platform:id:{PROFILE}"),
        }),
        ..ProjectSpec::default()
    };
    let mut captured = capture();
    captured.profile_id = Some(PROFILE.into());
    captured.profile_revision = Some(3);
    captured.profile_revision_exists = true;
    captured.profile_slots = vec!["codex".into()];
    (project, captured)
}

/// A bind without a projection is never intercepted (#4001): with no
/// profile, no secrets and no GitHub repository the selection is none, the
/// clients are empty, and so a bound Pod's cw-egress hands no host to its
/// front door. The binding row keeps both for the bind's life (migration
/// 0042), so a credential added later takes effect only at the next bind,
/// whose daemon then names its CA (#6072).
#[test]
fn no_projection_means_no_clients_and_nothing_intercepted() {
    let captured = capture();
    let project = ProjectSpec::default();
    assert_eq!(captured.selection(&project, "synthetic-org", 7), Ok(None));
    let clients = captured.managed_credential_clients(&project).unwrap();
    assert_eq!(
        clients,
        codewire_access::ManagedCredentialClients::default()
    );
    assert!(
        crate::egress::assignment::interception_bindings(true, clients)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn no_selection_is_none_and_app_only_selection_never_needs_a_profile() {
    assert_eq!(
        capture().selection(&ProjectSpec::default(), "synthetic-org", 7),
        Ok(None)
    );
    for source in 0..3 {
        let mut project = ProjectSpec::default();
        match source {
            0 => project.secrets.organization = true,
            1 => project.secrets.project = format!("platform:id:{PROJECT}"),
            2 => project.secrets.user = Some(StoragePlacement::Platform),
            _ => unreachable!(),
        }
        let selected = capture()
            .selection(&project, "synthetic-org", 7)
            .unwrap()
            .unwrap();
        assert!(selected.profile.is_none());
        assert_eq!(selected.organization_selected, source == 0);
        assert_eq!(
            selected.project_id.as_deref(),
            (source == 1).then_some(PROJECT)
        );
        assert_eq!(selected.user_selected, source == 2);
        assert_eq!(
            selected.reserved_keys,
            platform_projection_reserved_keys([]).unwrap()
        );
    }
}

#[test]
fn profile_uses_exact_pinned_revision_and_shared_reserved_key_reducer() {
    let (mut project, mut captured) = selected_profile();
    project.secrets.organization = true;
    project.secrets.project = format!("platform:id:{PROJECT}");
    project.secrets.user = Some(StoragePlacement::Platform);
    captured.profile_slots = ["codex", "openai", "anthropic", "github", "ssh"]
        .map(str::to_owned)
        .into();
    let selected = captured
        .selection(&project, "synthetic-org", 7)
        .unwrap()
        .unwrap();
    assert_eq!(selected.profile, Some((PROFILE.into(), 3)));
    assert_eq!(selected.creator, "synthetic-creator");
    assert_eq!(selected.organization, "synthetic-org");
    assert_eq!(
        selected.reserved_keys,
        platform_projection_reserved_keys(captured.profile_slots.iter().map(String::as_str))
            .unwrap()
    );
    captured.profile_revision = Some(4);
    let changed = captured
        .selection(&project, "synthetic-org", 7)
        .unwrap()
        .unwrap();
    assert_ne!(selected.sha256().unwrap(), changed.sha256().unwrap());
}

#[test]
fn exact_pinned_empty_profile_is_valid_but_missing_revision_is_not() {
    let (project, mut captured) = selected_profile();
    captured.profile_slots.clear();
    let selected = captured
        .selection(&project, "synthetic-org", 7)
        .unwrap()
        .unwrap();
    assert_eq!(selected.profile, Some((PROFILE.into(), 3)));
    assert_eq!(
        selected.reserved_keys,
        platform_projection_reserved_keys([]).unwrap()
    );
    assert_eq!(
        captured.managed_credential_clients(&project).unwrap(),
        Default::default()
    );

    captured.profile_revision_exists = false;
    assert_eq!(captured.selection(&project, "synthetic-org", 7), Err(Error));
}

#[test]
fn digest_binds_ordinary_names_but_never_their_values_or_an_extra_generation() {
    let mut project = ProjectSpec::default();
    project.secrets.user = Some(StoragePlacement::Platform);
    project
        .environment
        .insert("DATABASE_URL".into(), "synthetic-ordinary-first".into());
    let selected = capture()
        .selection(&project, "synthetic-org", 7)
        .unwrap()
        .unwrap();
    assert_eq!(selected.ordinary_keys, ["DATABASE_URL".into()].into());
    assert!(!format!("{selected:?}").contains("synthetic-ordinary-first"));
    project
        .environment
        .insert("DATABASE_URL".into(), "synthetic-ordinary-second".into());
    let changed = capture()
        .selection(&project, "synthetic-org", 8)
        .unwrap()
        .unwrap();
    assert_eq!(selected.sha256(), changed.sha256());
    project
        .environment
        .insert("SECOND_NAME".into(), "synthetic-ordinary-second".into());
    let renamed = capture()
        .selection(&project, "synthetic-org", 8)
        .unwrap()
        .unwrap();
    assert_ne!(selected.sha256(), renamed.sha256());
}

#[test]
fn capture_errors_are_content_free_and_do_not_require_a_live_cleanup_binding() {
    let project = ProjectSpec::default();
    for generation in [0, -1, i64::MIN] {
        assert_eq!(
            capture().selection(&project, "synthetic-org", generation),
            Err(Error)
        );
    }
    let (project, mut captured) = selected_profile();
    captured.profile_id = None;
    captured.profile_revision = None;
    captured.profile_revision_exists = false;
    captured.profile_slots.clear();
    // The loader stores this error as data, allowing teardown after authority
    // cleanup removed the binding. Creation/rendering must refuse the error.
    assert_eq!(captured.selection(&project, "synthetic-org", 7), Err(Error));
    assert_eq!(
        Error.to_string(),
        "invalid platform environment projection selection"
    );
    let mut missing_creator = capture();
    missing_creator.creator = None;
    assert_eq!(
        missing_creator.selection(&ProjectSpec::default(), "synthetic-org", 7),
        Err(Error)
    );
}

#[test]
fn missing_partial_stale_and_orphan_profile_bindings_are_rejected() {
    for changed_field in 0..6 {
        let (mut project, mut captured) = selected_profile();
        match changed_field {
            0 => captured.profile_id = None,
            1 => captured.profile_revision = None,
            2 => captured.profile_id = Some(PROJECT.into()),
            3 => captured.profile_revision = Some(0),
            4 => captured.profile_revision_exists = false,
            5 => project.credentials = None,
            _ => unreachable!(),
        }
        assert_eq!(captured.selection(&project, "synthetic-org", 7), Err(Error));
    }
}

#[test]
fn bare_local_nil_and_noncanonical_storage_references_are_not_reresolved() {
    for reference in [
        "work",
        "platform:work",
        "platform:user/work",
        "local:id:98657d60-ce77-40c7-897c-6323b52e3a96",
        "platform:id:00000000-0000-0000-0000-000000000000",
        "platform:id:98657D60-CE77-40C7-897C-6323B52E3A96",
    ] {
        let (mut project, captured) = selected_profile();
        project.credentials.as_mut().unwrap().profile = reference.into();
        assert_eq!(captured.selection(&project, "synthetic-org", 7), Err(Error));
        let mut project = ProjectSpec::default();
        project.secrets.project = reference.into();
        assert_eq!(
            capture().selection(&project, "synthetic-org", 7),
            Err(Error)
        );
    }
    let mut project = ProjectSpec::default();
    project.secrets.user = Some(StoragePlacement::Local);
    assert_eq!(
        capture().selection(&project, "synthetic-org", 7),
        Err(Error)
    );
}

#[test]
fn duplicate_unknown_and_truncated_slots_fail_instead_of_changing_reserved_keys() {
    for slots in [vec!["codex", "codex"], vec!["unknown"], vec!["codex", ""]] {
        let (project, mut captured) = selected_profile();
        captured.profile_slots = slots.into_iter().map(str::to_owned).collect();
        assert_eq!(captured.selection(&project, "synthetic-org", 7), Err(Error));
    }
    let (project, mut captured) = selected_profile();
    captured.profile_slots = (0..65).map(|slot| format!("slot-{slot}")).collect();
    assert_eq!(captured.selection(&project, "synthetic-org", 7), Err(Error));
    captured.profile_slots = vec!["codex".into()];
    captured.profile_slots_overflow = true;
    assert_eq!(captured.selection(&project, "synthetic-org", 7), Err(Error));
}

#[test]
fn captured_clients_are_exact_slots_not_provider_families_or_global_configuration() {
    for (slots, encoded) in [
        (vec!["codex"], "v1:codex"),
        (vec!["openai"], "v1:openai"),
        (vec!["anthropic"], "v1:anthropic"),
        (vec!["github"], "v2:10"),
        (vec!["ssh"], "v1:ssh"),
        (vec!["codex", "openai"], "v1:codex,openai"),
        (
            vec!["codex", "openai", "anthropic", "github", "ssh"],
            "v2:1f",
        ),
    ] {
        let (project, mut captured) = selected_profile();
        captured.profile_slots = slots.into_iter().map(str::to_owned).collect();
        assert!(captured.selection(&project, "synthetic-org", 7).is_ok());
        assert_eq!(
            captured
                .managed_credential_clients(&project)
                .unwrap()
                .encode(),
            encoded
        );
    }
    assert_eq!(
        capture()
            .managed_credential_clients(&ProjectSpec::default())
            .unwrap()
            .encode(),
        "v1:none"
    );
}

#[test]
fn a_claude_subscription_token_selects_the_anthropic_subscription_form_only() {
    for (slots, encoded) in [
        (vec!["anthropic"], "v2:24"),
        (vec!["codex", "anthropic"], "v2:25"),
        (vec!["anthropic", "github"], "v2:34"),
        (
            vec!["codex", "openai", "anthropic", "github", "ssh"],
            "v2:3f",
        ),
    ] {
        let (project, mut captured) = selected_profile();
        captured.profile_slots = slots.into_iter().map(str::to_owned).collect();
        let api_key = captured
            .selection(&project, "synthetic-org", 7)
            .unwrap()
            .unwrap();
        captured.anthropic_subscription_token = true;
        let subscription = captured
            .selection(&project, "synthetic-org", 7)
            .unwrap()
            .unwrap();
        let clients = captured.managed_credential_clients(&project).unwrap();
        assert_eq!(clients.encode(), encoded);
        assert!(clients.anthropic_subscription_token());
        // The form changes client values only: the reserved names and so the
        // bound selection digest are those of the API-key form.
        assert_eq!(subscription.reserved_keys, api_key.reserved_keys);
        assert_eq!(subscription.sha256().unwrap(), api_key.sha256().unwrap());
    }
    // A subscription capture without an Anthropic slot is not a selection.
    let (project, mut captured) = selected_profile();
    captured.anthropic_subscription_token = true;
    assert!(captured.managed_credential_clients(&project).is_err());
    assert!(captured.selection(&project, "synthetic-org", 7).is_err());
    // Its stock-client names still reject declared ordinary collisions.
    let (mut project, mut captured) = selected_profile();
    captured.profile_slots = vec!["anthropic".into()];
    captured.anthropic_subscription_token = true;
    project
        .environment
        .insert("CLAUDE_CODE_OAUTH_TOKEN".into(), "must-not-appear".into());
    assert!(captured.selection(&project, "synthetic-org", 7).is_err());
}

#[test]
fn a_claude_sign_in_selects_the_anthropic_sign_in_form_only() {
    for (slots, encoded) in [
        (vec!["anthropic"], "v2:44"),
        (vec!["codex", "anthropic"], "v2:45"),
        (vec!["anthropic", "github"], "v2:54"),
        (
            vec!["codex", "openai", "anthropic", "github", "ssh"],
            "v2:5f",
        ),
    ] {
        let (project, mut captured) = selected_profile();
        captured.profile_slots = slots.into_iter().map(str::to_owned).collect();
        let api_key = captured
            .selection(&project, "synthetic-org", 7)
            .unwrap()
            .unwrap();
        captured.anthropic_sign_in = true;
        let sign_in = captured
            .selection(&project, "synthetic-org", 7)
            .unwrap()
            .unwrap();
        let clients = captured.managed_credential_clients(&project).unwrap();
        assert_eq!(clients.encode(), encoded);
        assert!(clients.anthropic_sign_in() && !clients.anthropic_subscription_token());
        assert_eq!(sign_in.reserved_keys, api_key.reserved_keys);
        assert_eq!(sign_in.sha256().unwrap(), api_key.sha256().unwrap());
    }
    // Without an Anthropic slot it is not a selection, and one slot never
    // holds both forms.
    let (project, mut captured) = selected_profile();
    captured.anthropic_sign_in = true;
    assert!(captured.managed_credential_clients(&project).is_err());
    let (project, mut captured) = selected_profile();
    captured.profile_slots = vec!["anthropic".into()];
    captured.anthropic_sign_in = true;
    captured.anthropic_subscription_token = true;
    assert!(captured.managed_credential_clients(&project).is_err());
    // A declared Claude token still collides: it would outrank the login.
    let (mut project, mut captured) = selected_profile();
    captured.profile_slots = vec!["anthropic".into()];
    captured.anthropic_sign_in = true;
    project
        .environment
        .insert("CLAUDE_CODE_OAUTH_TOKEN".into(), "must-not-appear".into());
    assert!(captured.selection(&project, "synthetic-org", 7).is_err());
}

#[test]
fn github_connection_selects_the_client_but_never_changes_the_bound_digest() {
    let (project, mut captured) = selected_profile();
    captured.profile_slots = vec!["codex".into(), "github".into()];
    let connected = captured
        .selection(&project, "synthetic-org", 7)
        .unwrap()
        .unwrap();
    assert_eq!(
        captured
            .managed_credential_clients(&project)
            .unwrap()
            .encode(),
        "v2:11"
    );
    // A missing connection is omitted from the managed clients, never
    // fabricated, while GitHub's names stay reserved under the same digest.
    captured.github_connected = false;
    let missing = captured
        .selection(&project, "synthetic-org", 7)
        .unwrap()
        .unwrap();
    assert_eq!(
        captured
            .managed_credential_clients(&project)
            .unwrap()
            .encode(),
        "v1:codex"
    );
    assert_eq!(
        missing.reserved_keys,
        platform_projection_reserved_keys(["codex", "github"]).unwrap()
    );
    assert_eq!(missing.sha256().unwrap(), connected.sha256().unwrap());
}

#[test]
fn only_selected_clients_reject_declared_routing_collisions_without_reading_values() {
    for (slot, name) in [
        ("codex", "CODEX_HOME"),
        ("openai", "OPENAI_BASE_URL"),
        ("anthropic", "ANTHROPIC_AUTH_TOKEN"),
        ("ssh", "SSH_AUTH_SOCK"),
    ] {
        let (mut project, mut captured) = selected_profile();
        captured.profile_slots = vec![slot.into()];
        project
            .environment
            .insert(name.into(), "must-not-appear-in-error".into());
        let error = captured
            .selection(&project, "synthetic-org", 7)
            .unwrap_err();
        assert!(!format!("{error:?}").contains("must-not-appear-in-error"));
        captured.profile_slots = vec!["github".into()];
        assert!(captured.selection(&project, "synthetic-org", 7).is_ok());
    }
}

#[test]
fn app_only_and_other_clients_preserve_unselected_ordinary_provider_settings() {
    let mut project = ProjectSpec::default();
    project.secrets.user = Some(StoragePlacement::Platform);
    for name in [
        "CODEX_HOME",
        "CODEX_CA_CERTIFICATE",
        "OPENAI_BASE_URL",
        "ANTHROPIC_BASE_URL",
        "SSH_AUTH_SOCK",
    ] {
        project
            .environment
            .insert(name.into(), "ordinary-user-setting".into());
    }
    assert!(capture().selection(&project, "synthetic-org", 7).is_ok());
    assert_eq!(
        capture().managed_credential_clients(&project).unwrap(),
        Default::default()
    );
    let (mut project, captured) = selected_profile(); // Codex, not OpenAI API.
    project.environment.insert(
        "OPENAI_BASE_URL".into(),
        "https://ordinary.example.test".into(),
    );
    assert!(captured.selection(&project, "synthetic-org", 7).is_ok());
    assert_eq!(
        captured
            .managed_credential_clients(&project)
            .unwrap()
            .encode(),
        "v1:codex"
    );
}

#[test]
fn a_selected_github_repository_uses_the_creators_connection_without_a_profile() {
    let repository = |source: &str| codewire_project::RepositorySpec {
        source: source.into(),
        destination: "/workspace/repository".into(),
        ..Default::default()
    };
    let project = |source: &str| ProjectSpec {
        repositories: vec![repository(source)],
        ..ProjectSpec::default()
    };
    let github = project("https://github.com/synthetic-user/private.git");
    let bare = capture()
        .selection(&ProjectSpec::default(), "synthetic-org", 7)
        .unwrap();
    assert_eq!(bare, None);

    // The selection exists only to carry the GitHub client; it reserves no
    // GitHub names, so the digest is the same as any other profile-free one.
    let selected = capture()
        .selection(&github, "synthetic-org", 7)
        .unwrap()
        .expect("account GitHub selection");
    assert!(selected.profile.is_none());
    assert_eq!(
        selected.reserved_keys,
        platform_projection_reserved_keys([]).unwrap()
    );
    assert_eq!(
        capture().managed_credential_clients(&github).unwrap(),
        codewire_access::ManagedCredentialClients::from_profile_slots(["github"]).unwrap()
    );

    // No connection, or no GitHub repository selected: no client, no selection.
    let mut disconnected = capture();
    disconnected.github_connected = false;
    for (captured, project) in [
        (disconnected, github.clone()),
        (
            capture(),
            project("https://gitlab.com/synthetic-user/private.git"),
        ),
        (
            capture(),
            project("https://github.com.example/synthetic-user/private.git"),
        ),
    ] {
        assert_eq!(captured.selection(&project, "synthetic-org", 7), Ok(None));
        assert_eq!(
            captured.managed_credential_clients(&project).unwrap(),
            Default::default()
        );
    }

    // An organization profile never carries the creator's GitHub.
    let (mut organization_project, mut organization) = selected_profile();
    organization_project.repositories = github.repositories.clone();
    organization.github_connected = false;
    assert!(
        !organization
            .managed_credential_clients(&organization_project)
            .unwrap()
            .contains(codewire_access::ManagedCredentialClient::GitHub)
    );
}

#[test]
fn bound_only_profile_keeps_selection_and_excludes_bound_slots_in_query() {
    assert_eq!(
        ENVIRONMENT_QUERY
            .matches("entry.capability_slot NOT LIKE 'bound/%'")
            .count(),
        2,
        "both profile_slots and profile_slots_overflow must exclude bound/<id> entries"
    );
    let (project, mut captured) = selected_profile();
    captured.profile_slots.clear();
    captured.github_connected = false;
    let selected = captured
        .selection(&project, "synthetic-org", 7)
        .unwrap()
        .expect("bound-only profile still produces a platform projection selection");
    assert_eq!(selected.profile, Some((PROFILE.into(), 3)));
    assert_eq!(
        captured.managed_credential_clients(&project).unwrap(),
        codewire_access::ManagedCredentialClients::default()
    );
}
