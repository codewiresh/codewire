use super::*;
use codewire_server_core::connect_error::{ConnectCode, ConnectError, ConnectErrorDetail};

/// #3747: `org_id` passes through untouched, and asking for both is refused
/// before any read, so a mismatch can't pick one.
#[tokio::test]
async fn a_create_names_its_organization_one_way() {
    let pool = sqlx::postgres::PgPoolOptions::new()
        .connect_lazy("postgres://synthetic@127.0.0.1:1/synthetic")
        .unwrap();
    let user = codewire_server_core::auth::AuthUser {
        user_id: "synthetic-user".into(),
        org_id: None,
        is_admin: false,
        via_api_key: false,
    };
    let by_id = proto::CreateEnvironmentRequest {
        org_id: "org-1".into(),
        ..Default::default()
    };
    assert_eq!(
        create_organization(&pool, &user, &by_id).await.unwrap(),
        "org-1"
    );
    let both = proto::CreateEnvironmentRequest {
        organization: Some("org-2".into()),
        ..by_id
    };
    let error = create_organization(&pool, &user, &both).await.unwrap_err();
    let rendered = ConnectError::from_app_error(&error, None);
    assert_eq!(rendered.code, ConnectCode::InvalidArgument);
}

#[test]
fn source_update_requires_both_complete_selections_and_preserves_fences() {
    assert!(source_update_body(proto::UpdateEnvironmentSourcesRequest::default()).is_err());
    let selection = EnvironmentSourceSelection {
        credentials: Some(codewire_project::CredentialBinding {
            profile: "platform:id:6bf8d155-e84c-4fc5-b479-b17022fe41dd".into(),
        }),
        profile_revision: Some(3),
        ..Default::default()
    };
    let body = source_update_body(proto::UpdateEnvironmentSourcesRequest {
        expected_operation_generation: 7,
        expected: Some(proto_source_selection(selection.clone())).into(),
        replacement: Some(proto::EnvironmentSourceSelection::default()).into(),
        confirm_personal_secrets: true,
        ..Default::default()
    })
    .unwrap();
    assert_eq!(body.expected_operation_generation, 7);
    assert_eq!(body.expected, selection);
    assert_eq!(body.replacement, EnvironmentSourceSelection::default());
    assert!(
        body.confirm_personal_secrets && !body.confirm_personal_credentials && !body.allow_restart
    );
    let unknown = proto::EnvironmentSourceSelection {
        secrets: Some(proto::ProjectSecretBindings {
            user: Some(99.into()),
            ..Default::default()
        })
        .into(),
        ..Default::default()
    };
    assert!(source_selection(Some(unknown)).is_err());
}

#[test]
fn source_metadata_and_restart_outcomes_never_collapse_into_successful_start() {
    let mut environment = test_environment("stopped", true);
    environment
        .source_selection
        .as_mut()
        .unwrap()
        .secrets
        .organization = true;
    let wire = proto_environment(
        environment,
        NetworkPolicyFlags::default(),
        Default::default(),
    )
    .unwrap();
    assert_eq!(wire.operation_generation, 7);
    assert!(
        wire.source_selection
            .as_option()
            .unwrap()
            .secrets
            .as_option()
            .unwrap()
            .organization
    );
    let mut unavailable = test_environment("destroyed", true);
    unavailable.source_selection = None;
    assert!(
        proto_environment(
            unavailable,
            NetworkPolicyFlags::default(),
            Default::default()
        )
        .unwrap()
        .source_selection
        .is_unset()
    );
    for (outcome, expected) in [
        (
            EnvironmentSourcesUpdateOutcome::Unchanged,
            proto::EnvironmentSourcesUpdateOutcome::Unchanged,
        ),
        (
            EnvironmentSourcesUpdateOutcome::Stored,
            proto::EnvironmentSourcesUpdateOutcome::Stored,
        ),
        (
            EnvironmentSourcesUpdateOutcome::RestartRequired,
            proto::EnvironmentSourcesUpdateOutcome::RestartRequired,
        ),
    ] {
        let wire = proto_source_update(EnvironmentSourcesUpdate {
            environment_id: "environment".into(),
            operation_generation: 7,
            selection: Default::default(),
            outcome,
        });
        assert_eq!(wire.outcome.as_known(), Some(expected));
        assert_eq!(wire.operation_generation, 7);
        assert!(wire.selection.as_option().is_some());
    }
}

#[test]
fn create_round_trip_keeps_profile_revision_and_personal_confirmations_distinct() {
    let request = proto::CreateEnvironmentRequest {
        project_spec: Some(codewire_project_proto::to_proto(
            codewire_project::ProjectSpec::default(),
        ))
        .into(),
        expected_profile_revision: Some(3),
        confirm_personal_credentials: true,
        confirm_personal_secrets: false,
        omit_application_previews: true,
        ..Default::default()
    };
    let body = create_body(request).unwrap();
    assert_eq!(body.expected_profile_revision, Some(3));
    assert!(body.confirm_personal_credentials && !body.confirm_personal_secrets);
    // The wire never says which credential confirmed; the handler does.
    assert_eq!(
        body.confirmed_with,
        codewire_platform_credentials::ConfirmedWith::UserToken
    );
    assert!(body.omit_application_previews);
    let wire = proto_create_request(body, "organization");
    assert_eq!(wire.expected_profile_revision, Some(3));
    assert!(wire.confirm_personal_credentials && !wire.confirm_personal_secrets);
    assert!(wire.omit_application_previews);
}

#[test]
fn schema_states_round_trip_without_collapsing_unknown() {
    let states = [
        ("pending", proto::EnvironmentState::Pending),
        ("pending_build", proto::EnvironmentState::PendingBuild),
        ("building", proto::EnvironmentState::Building),
        ("build_failed", proto::EnvironmentState::BuildFailed),
        ("pulling_snapshot", proto::EnvironmentState::PullingSnapshot),
        ("creating", proto::EnvironmentState::Creating),
        ("starting", proto::EnvironmentState::Starting),
        ("running", proto::EnvironmentState::Running),
        ("stopping", proto::EnvironmentState::Stopping),
        ("stopped", proto::EnvironmentState::Stopped),
        ("archiving", proto::EnvironmentState::Archiving),
        ("archived", proto::EnvironmentState::Archived),
        ("restoring", proto::EnvironmentState::Restoring),
        ("resizing", proto::EnvironmentState::Resizing),
        ("destroying", proto::EnvironmentState::Destroying),
        ("destroyed", proto::EnvironmentState::Destroyed),
        ("error", proto::EnvironmentState::Error),
        ("unknown", proto::EnvironmentState::Unknown),
    ];

    for (stored, wire) in states {
        assert_eq!(proto_environment_state(stored).unwrap(), wire);
        assert_eq!(api_environment_state(wire.into()).unwrap(), stored);
    }
    assert_eq!(
        api_environment_state(proto::EnvironmentState::Unspecified.into()).unwrap(),
        ""
    );
}

#[test]
fn schema_desired_states_map_one_to_one() {
    for (stored, wire) in [
        ("started", proto::DesiredState::Started),
        ("stopped", proto::DesiredState::Stopped),
        ("destroyed", proto::DesiredState::Destroyed),
        ("archived", proto::DesiredState::Archived),
        ("resized", proto::DesiredState::Resized),
    ] {
        assert_eq!(proto_desired_state(stored).unwrap(), wire);
    }
}

#[test]
fn poll_interval_table_is_bounded_and_terminal_states_are_absent() {
    let changed_at = time::OffsetDateTime::parse(
        "2026-07-18T12:34:56Z",
        &time::format_description::well_known::Rfc3339,
    )
    .unwrap();
    let mut environment = test_environment("pending", false);

    // Fresh pending/creating environments get fast sub-second poll hints and
    // back off progressively to their steady-state ceilings.
    assert_eq!(
        environment_poll_interval(&environment, changed_at),
        Some(StdDuration::from_millis(100))
    );
    assert_eq!(
        environment_poll_interval(&environment, changed_at + time::Duration::seconds(5)),
        Some(StdDuration::from_millis(250))
    );
    assert_eq!(
        environment_poll_interval(&environment, changed_at + time::Duration::seconds(15)),
        Some(StdDuration::from_secs(1))
    );
    assert_eq!(
        environment_poll_interval(&environment, changed_at + time::Duration::seconds(45)),
        Some(StdDuration::from_secs(5))
    );

    environment.state = "creating".into();
    assert_eq!(
        environment_poll_interval(&environment, changed_at + time::Duration::seconds(1)),
        Some(StdDuration::from_millis(100))
    );
    assert_eq!(
        environment_poll_interval(&environment, changed_at + time::Duration::seconds(45)),
        Some(StdDuration::from_secs(3))
    );

    // Unparseable or future timestamps fall back to the fast initial hint.
    environment.state_changed_at = "not-a-timestamp".into();
    environment.created_at = "not-a-timestamp".into();
    assert_eq!(
        environment_poll_interval(&environment, changed_at),
        Some(StdDuration::from_millis(100))
    );
    environment.state_changed_at = "2026-07-18T12:34:56Z".into();
    assert_eq!(
        environment_poll_interval(&environment, changed_at - time::Duration::seconds(5)),
        Some(StdDuration::from_millis(100))
    );

    environment.state = "running".into();
    assert_eq!(
        environment_poll_interval(&environment, changed_at + time::Duration::seconds(1)),
        Some(StdDuration::from_millis(250))
    );
    assert_eq!(
        environment_poll_interval(&environment, changed_at + time::Duration::seconds(15)),
        Some(StdDuration::from_secs(1))
    );
    assert_eq!(
        environment_poll_interval(&environment, changed_at + time::Duration::seconds(45)),
        Some(StdDuration::from_secs(2))
    );
    environment.setup_complete = true;
    assert_eq!(environment_poll_interval(&environment, changed_at), None);

    for state in [
        "pending_build",
        "building",
        "build_failed",
        "pulling_snapshot",
        "starting",
        "stopping",
        "stopped",
        "archiving",
        "archived",
        "restoring",
        "resizing",
        "destroying",
        "destroyed",
        "error",
        "unknown",
    ] {
        environment.state = state.into();
        assert_eq!(
            environment_poll_interval(&environment, changed_at),
            None,
            "{state}"
        );
    }
}

#[test]
fn pagination_and_ttl_validation_render_invalid_argument_details() {
    assert!(validate_pagination("").is_ok());
    let pagination = validate_pagination("future").unwrap_err();
    assert_eq!(
        ConnectError::from_app_error(&pagination, None).code,
        ConnectCode::InvalidArgument
    );

    let ttl = validate_additional_seconds(59).unwrap_err();
    let rendered = ConnectError::from_app_error(&ttl, None);
    assert_eq!(rendered.code, ConnectCode::InvalidArgument);
    let ConnectErrorDetail::BadRequest(detail) = &rendered.details[0] else {
        panic!("expected BadRequest detail");
    };
    assert_eq!(detail.field_violations[0].field, "additional_seconds");
    assert!(validate_additional_seconds(60).is_ok());
    assert!(validate_additional_seconds(86_400).is_ok());
    assert!(validate_additional_seconds(86_401).is_err());
}

#[test]
fn start_outcomes_are_explicit() {
    assert_eq!(
        proto_start_outcome(StartOutcomeCore::Started),
        proto::StartOutcome::Started
    );
    assert_eq!(
        proto_start_outcome(StartOutcomeCore::Retried),
        proto::StartOutcome::Retried
    );
}

#[test]
fn daemon_state_mapping_preserves_every_contract_state() {
    use codewire_daemon_proto::daemon::v1::DaemonState as Internal;

    for (internal, public) in [
        (
            Internal::Unspecified,
            proto::EnvironmentDaemonState::Unspecified,
        ),
        (
            Internal::Unsupported,
            proto::EnvironmentDaemonState::Unsupported,
        ),
        (Internal::Starting, proto::EnvironmentDaemonState::Starting),
        (Internal::Ready, proto::EnvironmentDaemonState::Ready),
        (
            Internal::Unhealthy,
            proto::EnvironmentDaemonState::Unhealthy,
        ),
        (
            Internal::UpgradeRequired,
            proto::EnvironmentDaemonState::UpgradeRequired,
        ),
    ] {
        assert_eq!(proto_environment_daemon_state(internal), public);
    }
}

#[test]
fn access_timestamp_normalizes_postgres_text() {
    let timestamp = proto_postgres_timestamp("2026-07-18 12:34:56.123456").unwrap();
    assert_eq!(timestamp.nanos, 123_456_000);
}

#[test]
fn create_requires_and_round_trips_one_canonical_project_spec() {
    let error = create_body(proto::CreateEnvironmentRequest::default()).unwrap_err();
    assert!(matches!(
        error,
        AppError::Coded {
            status: axum::http::StatusCode::BAD_REQUEST,
            code: "project_spec_required",
            ..
        }
    ));

    let project_spec = codewire_project::parse_project_yaml(
        r#"
image: ghcr.io/example/workspace:1
repositories:
  - source: https://example.test/acme/repo.git
    destination: /workspace/repo
working_directory: /workspace/repo
environment: {RUST_LOG: info}
agents: {install: false, tools: [codex]}
ports: [{port: 8080, label: api, access: private}]
cpu: "2"
memory: "8Gi"
"#,
    )
    .unwrap()
    .spec;
    let body = create_body(proto::CreateEnvironmentRequest {
        org_id: "org_contract".into(),
        name: Some("canonical".into()),
        isolation_tier: proto::IsolationTier::Confidential.into(),
        project_spec: Some(codewire_project_proto::to_proto(project_spec.clone())).into(),
        ..Default::default()
    })
    .unwrap();
    assert_eq!(body.project_spec, project_spec);
    assert_eq!(body.isolation_tier, "confidential");

    let request = proto_create_request(body, "org_contract");
    let mapped = codewire_project_proto::from_proto(
        request
            .project_spec
            .into_option()
            .expect("project spec remains present"),
    )
    .unwrap();
    assert_eq!(mapped, project_spec);
}

#[test]
fn a_create_carries_its_labels_and_is_refused_whole_over_a_limit() {
    let request = |labels: Vec<(String, String)>| proto::CreateEnvironmentRequest {
        project_spec: Some(codewire_project_proto::to_proto(
            codewire_project::ProjectSpec::default(),
        ))
        .into(),
        labels: labels.into_iter().collect(),
        ..Default::default()
    };
    let body = create_body(request(vec![("team".into(), "search".into())])).unwrap();
    assert_eq!(
        body.labels.into_iter().collect::<Vec<_>>(),
        [("team".to_owned(), "search".to_owned())]
    );
    let over = (0..65).map(|i| (format!("k{i}"), String::new())).collect();
    let AppError::Validation { errors } = create_body(request(over)).unwrap_err() else {
        panic!("65 labels are a validation error");
    };
    assert!(errors[0].message.contains("64"), "{}", errors[0].message);

    let mut environment = test_environment("running", true);
    environment.labels.insert("team".into(), "search".into());
    let wire = proto_environment(
        environment,
        NetworkPolicyFlags::default(),
        Default::default(),
    )
    .unwrap();
    assert_eq!(wire.labels.get("team").map(String::as_str), Some("search"));
    assert_eq!(wire.labels.len(), 1);
}

#[test]
fn prepare_connect_stream_preserves_one_recorded_sequence() {
    let repo = "https://example.test/acme/repo";
    let events = [
        PrepareStreamEvent::Progress {
            phase: "repo_config".into(),
            message: "Checking saved configuration...".into(),
            total: None,
            repo: None,
        },
        PrepareStreamEvent::Progress {
            phase: "resolving".into(),
            message: "Resolving preset...".into(),
            total: None,
            repo: None,
        },
        PrepareStreamEvent::Complete(Box::new(PrepareResponse {
            draft: CreateEnvironmentBody {
                project_spec: codewire_project::parse_project_yaml(&format!(
                    "repositories: [{{source: {repo}}}]\n"
                ))
                .unwrap()
                .spec,
                ..Default::default()
            },
            resolved_preset: None,
            repo_config: None,
        })),
    ];
    let connect = events
        .iter()
        .cloned()
        .map(|event| proto_prepare_event(event, "org_contract").unwrap())
        .collect::<Vec<_>>();
    assert_eq!(connect.len(), events.len());

    use proto::watch_environment_create_response::Event;
    assert!(
        matches!(connect[0].event, Some(Event::Progress(ref event)) if
            event.phase == "repo_config" && event.message == "Checking saved configuration...")
    );
    assert!(
        matches!(connect[1].event, Some(Event::Progress(ref event)) if
            event.phase == "resolving" && event.message == "Resolving preset...")
    );
    assert!(
        matches!(connect[2].event, Some(Event::Complete(ref event)) if
            event.draft.org_id == "org_contract"
                && event.draft.project_spec.repositories[0].source == repo)
    );
}

#[test]
fn prepare_complete_maps_canonical_project_specs_at_every_boundary() {
    let draft_spec = codewire_project::parse_project_yaml(
        r#"
image: example.test/draft:latest
environment: {RUST_LOG: info}
agents: {install: true, tools: [codex]}
ports: [{port: 3000, label: web, access: public}]
"#,
    )
    .unwrap()
    .spec;
    let preset_spec = codewire_project::parse_project_yaml(
        "image: example.test/preset:latest\nmemory: \"4Gi\"\n",
    )
    .unwrap()
    .spec;
    let repo_spec = codewire_project::parse_project_yaml(
        "install_command: cargo build\nenvironment: {RUST_BACKTRACE: '1'}\n",
    )
    .unwrap()
    .spec;
    let complete = proto_prepare_complete(
        PrepareResponse {
            draft: CreateEnvironmentBody {
                name: Some("typed-draft".into()),
                isolation_tier: "confidential".into(),
                project_spec: draft_spec,
                ..Default::default()
            },
            resolved_preset: Some(crate::api::prepare::PresetWire {
                id: "preset_typed".into(),
                org_id: Some("org_contract".into()),
                name: "Typed".into(),
                slug: Some("typed".into()),
                language: Some("rust".into()),
                official: false,
                description: None,
                build_status: "ready".into(),
                build_error: None,
                default_ttl_seconds: Some(3_600),
                project_spec: preset_spec,
                created_at: "2026-07-18T12:34:56Z".into(),
            }),
            repo_config: Some(RepoConfig {
                id: "repo_config_typed".into(),
                org_id: "org_contract".into(),
                repo_url: "https://example.test/acme/typed".into(),
                project_spec: repo_spec,
                created_by: "usr_contract".into(),
                updated_at: "2026-07-18T12:34:56Z".into(),
            }),
        },
        "org_contract",
    )
    .unwrap();

    let json = serde_json::to_value(complete).unwrap();
    assert_eq!(json["draft"]["orgId"], "org_contract");
    assert_eq!(
        json["draft"]["isolationTier"],
        "ISOLATION_TIER_CONFIDENTIAL"
    );
    assert_eq!(
        json["draft"]["projectSpec"]["applicationPorts"][0]["port"],
        3000
    );
    assert_eq!(
        json["draft"]["projectSpec"]["environment"]["RUST_LOG"],
        "info"
    );
    assert!(json.get("detection").is_none());
    assert_eq!(json["resolvedPreset"]["id"], "preset_typed");
    assert_eq!(
        json["resolvedPreset"]["projectSpec"]["image"],
        "example.test/preset:latest"
    );
    assert_eq!(
        json["repoConfig"]["projectSpec"]["installCommand"],
        "cargo build"
    );
}

#[test]
fn log_events_map_metadata_timestamp_and_typed_heartbeat() {
    let log = proto_log_event(LogStreamEvent::Log(ApiEnvironmentLog {
        id: "log_1".into(),
        environment_id: "env_1".into(),
        phase: "setup".into(),
        status: "running".into(),
        message: "installing".into(),
        metadata: serde_json::value::RawValue::from_string(
            r#"{"step":2,"nested":{"ok":true}}"#.into(),
        )
        .ok(),
        created_at: "2026-07-18T21:00:00Z".into(),
    }))
    .unwrap();
    let json = serde_json::to_value(log).unwrap();
    assert_eq!(json["log"]["id"], "log_1");
    assert_eq!(json["log"]["metadata"]["step"], 2.0);
    assert_eq!(json["log"]["metadata"]["nested"]["ok"], true);
    assert_eq!(json["log"]["createdAt"], "2026-07-18T21:00:00Z");

    let sent_at =
        codewire_orchestration_core::time_util::parse_rfc3339_utc("2026-07-18T21:00:15.123456Z")
            .unwrap();
    let heartbeat = proto_log_event(LogStreamEvent::Heartbeat(sent_at)).unwrap();
    let json = serde_json::to_value(heartbeat).unwrap();
    assert_eq!(json["heartbeat"]["sentAt"], "2026-07-18T21:00:15.123456Z");

    let null_metadata = proto_environment_log(ApiEnvironmentLog {
        id: "log_null".into(),
        environment_id: "env_1".into(),
        phase: "setup".into(),
        status: "running".into(),
        message: String::new(),
        metadata: serde_json::value::RawValue::from_string("null".into()).ok(),
        created_at: "2026-07-18T21:00:00Z".into(),
    })
    .unwrap();
    assert!(null_metadata.metadata.is_unset());
}

#[test]
fn shutdown_deadline_round_trips_source_precision_through_environment_mapping() {
    for (value, expected_nanos) in [
        ("2026-09-17T00:43:17Z", 0),
        ("2026-09-17T00:43:17.753549Z", 753_549_000),
    ] {
        let source = codewire_orchestration_core::time_util::to_primitive_utc(
            codewire_orchestration_core::time_util::parse_rfc3339_utc(value).unwrap(),
        );
        let mut environment = test_environment("running", true);
        environment.shutdown_at = crate::api::environments::shutdown_deadline_string(Some(source));
        let mapped = proto_environment(
            environment,
            NetworkPolicyFlags::default(),
            Default::default(),
        )
        .unwrap();
        let timestamp = mapped.shutdown_at.as_option().unwrap();
        assert_eq!(timestamp.seconds, source.assume_utc().unix_timestamp());
        assert_eq!(timestamp.nanos, expected_nanos);
        let json = serde_json::to_value(&mapped).unwrap();
        assert_eq!(json["shutdownAt"], value);
    }
    let absent = proto_environment(
        test_environment("running", true),
        NetworkPolicyFlags::default(),
        Default::default(),
    )
    .unwrap();
    assert!(absent.shutdown_at.as_option().is_none());
}

/// An environment says whether this server stops idle Sandboxes, so a
/// timeout a server with the switch off keeps is never read as enforced
/// (#3384).
#[test]
fn an_environment_says_whether_idle_stop_is_enforced() {
    use crate::worker::idle_stop::IdleStop;
    for (switch, enforced) in [(IdleStop::Off, false), (IdleStop::On, true)] {
        let wire = proto_environment(
            test_environment("running", true),
            NetworkPolicyFlags::default(),
            switch,
        )
        .unwrap();
        assert_eq!(wire.idle_stop_enforced, Some(enforced));
    }
}

/// An unplanned restart reaches clients as when and why (#5997); a Sandbox
/// with none carries neither.
#[test]
fn an_unplanned_restart_carries_when_and_why() {
    let mut environment = test_environment("running", true);
    environment.restarted_at = Some("2026-11-22T12:00:00Z".into());
    environment.restart_cause = Some("runtime_replaced".into());
    let wire = proto_environment(
        environment,
        NetworkPolicyFlags::default(),
        Default::default(),
    )
    .unwrap();
    let restarted_at = wire.restarted_at.as_option().unwrap();
    assert_eq!(
        restarted_at.seconds,
        codewire_orchestration_core::time_util::parse_rfc3339_utc("2026-11-22T12:00:00Z")
            .unwrap()
            .unix_timestamp()
    );
    assert_eq!(wire.restart_cause, "runtime_replaced");

    let quiet = proto_environment(
        test_environment("running", true),
        NetworkPolicyFlags::default(),
        Default::default(),
    )
    .unwrap();
    assert!(quiet.restarted_at.as_option().is_none());
    assert!(quiet.restart_cause.is_empty());
}

#[test]
fn the_network_policy_shows_only_while_platform_policies_are_on() {
    let mut environment = test_environment("running", true);
    environment.network_policy = Some(crate::api::network_policies::EnvironmentPolicyView {
        reference: String::new(),
        name: "open".into(),
        revision: 0,
        digest: codewire_egress_policy::OPEN_POLICY_DIGEST.into(),
        enforcement: crate::api::network_policies::EnforcementView::Unconfirmed,
    });
    let off = proto_environment(
        environment.clone(),
        NetworkPolicyFlags::default(),
        Default::default(),
    )
    .unwrap();
    assert!(off.network_policy.as_option().is_none());
    // With hosted egress off it is not enforced; with it on and no fresh
    // report, unconfirmed (#3997).
    for (hosted_egress, expected) in [
        (
            false,
            proto::NetworkPolicyEnforcement::NETWORK_POLICY_ENFORCEMENT_NOT_ENFORCED,
        ),
        (
            true,
            proto::NetworkPolicyEnforcement::NETWORK_POLICY_ENFORCEMENT_UNCONFIRMED,
        ),
    ] {
        let on = proto_environment(
            environment.clone(),
            NetworkPolicyFlags {
                enabled: true,
                hosted_egress,
            },
            Default::default(),
        )
        .unwrap();
        let policy = on.network_policy.as_option().unwrap();
        assert_eq!(
            (policy.reference.as_str(), policy.name.as_str()),
            ("", "open")
        );
        assert_eq!(policy.enforcement.as_known(), Some(expected));
    }
    // An environment on a host has no platform policy: its host's own
    // network applies (#6397).
    environment.host = Some(crate::api::environments::EnvironmentHost {
        id: "00000000-0000-4000-8000-000000000002".into(),
        name: "build-box".into(),
    });
    let on_host = proto_environment(
        environment,
        NetworkPolicyFlags {
            enabled: true,
            hosted_egress: true,
        },
        Default::default(),
    )
    .unwrap();
    assert!(on_host.network_policy.as_option().is_none());
}

fn test_environment(state: &str, setup_complete: bool) -> Environment {
    Environment {
        id: "env_1".into(),
        org_id: "org_1".into(),
        created_by: "usr_1".into(),
        visibility: EnvironmentVisibility::Private,
        preset_id: None,
        env_type: "sandbox".into(),
        name: None,
        state: state.into(),
        desired_state: "started".into(),
        wait_stage: None,
        wait_reason: None,
        isolation_tier: "standard".into(),
        dedicated_cpu: false,
        nested_kvm: false,
        max_cost_nano_usd: None,
        budget_action: None,
        cumulative_cost_nano_usd: 0,
        budget_exceeded_at: None,
        desktop_wallpaper: Default::default(),
        cache_scope: None,
        volumes: Vec::new(),
        error_reason: None,
        error_code: None,
        stop_reason: None,
        idle_stop_seconds: 0,
        idle_stop_at: None,
        idle_suspend_seconds: 0,
        suspended_at: None,
        idle_hibernate_seconds: 0,
        hibernated_at: None,
        hibernate_reason: None,
        hibernate_fallback_reason: None,
        restarted_at: None,
        restart_cause: None,
        host: None,
        recoverable: false,
        state_changed_at: "2026-07-18T12:34:56Z".into(),
        retry_count: 0,
        setup_phase: 0,
        setup_complete,
        operation_generation: 7,
        source_selection: Some(Default::default()),
        setup_error: None,
        ttl_seconds: None,
        shutdown_at: None,
        cpu_millicores: 2_000,
        memory_mb: 4_096,
        disk_gb: 10,
        total_running_seconds: 0,
        created_at: "2026-07-18T12:34:56Z".into(),
        started_at: None,
        stopped_at: None,
        destroyed_at: None,
        protected: false,
        deletion_requested_at: None,
        deletion_grace_until: None,
        preset_name: None,
        network: None,
        network_state: None,
        network_failure: None,
        network_access: None,
        ports: Vec::new(),
        network_policy: None,
        tailscale: None,
        labels: Default::default(),
        parent_environment_id: None,
        root_environment_id: None,
        spawn_depth: 0,
        spawn_max_depth: 0,
        spawn_max_children: 0,
        region: "eu".to_owned(),
        cell_id: "eu-1".to_owned(),
        vmm: None,
    }
}

/// Sends `body` to `method` as `credential`, against a database that doesn't
/// exist, and returns the status and the Connect error's reason.
async fn send_as(
    method: &str,
    body: &str,
    credential: codewire_server_core::auth::CredentialContext,
) -> (axum::http::StatusCode, String) {
    use axum::body::{Body, to_bytes};
    use base64::Engine as _;
    use codewire_server_core::connect::connect_router;
    use tower::ServiceExt as _;

    let pool = sqlx::postgres::PgPoolOptions::new()
        .connect_lazy("postgres://synthetic@127.0.0.1:1/synthetic")
        .unwrap();
    let state = crate::api::test_state::offline(pool).await;
    let mut request =
        axum::http::Request::post(format!("/codewire.v1.EnvironmentService/{method}"))
            .header("content-type", "application/json")
            .header("connect-protocol-version", "1")
            .body(Body::from(body.to_owned()))
            .unwrap();
    request
        .extensions_mut()
        .insert(codewire_server_core::auth::AuthUser {
            user_id: "synthetic-user".into(),
            org_id: None,
            is_admin: false,
            via_api_key: false,
        });
    request.extensions_mut().insert(credential);
    let response = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        connect_router(router(state)).oneshot(request),
    )
    .await
    .expect("answered without waiting on the database")
    .unwrap();
    let status = response.status();
    let body = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
    let body: serde_json::Value = serde_json::from_slice(&body).unwrap_or_default();
    let reason = body["details"][0]["value"]
        .as_str()
        .and_then(|value| {
            base64::engine::general_purpose::STANDARD_NO_PAD
                .decode(value.trim_end_matches('='))
                .ok()
        })
        .map(|info| String::from_utf8_lossy(&info).into_owned())
        .unwrap_or_default();
    (status, reason)
}

/// A user token never confirms personal application secrets (#5688): a create
/// or a source update that asks for that is refused by its kind before any
/// read. Its profile confirmation isn't refused, and neither is a `cw login`
/// sign-in's secrets confirmation.
#[tokio::test]
async fn a_user_token_is_refused_only_the_personal_secrets_confirmation() {
    use codewire_server_core::auth::CredentialContext;
    let user_token = || CredentialContext::UserToken {
        token_id: "synthetic-token".into(),
        client_id: "codewire-cli".into(),
        scopes: vec!["codewire.api".into()],
    };
    let sign_in = || CredentialContext::OidcAccessToken {
        client_id: "codewire-cli".into(),
        scopes: vec!["codewire.api".into()],
    };
    let secrets = [
        (
            "CreateEnvironment",
            r#"{"orgId":"org-1","confirmPersonalSecrets":true}"#,
        ),
        (
            "UpdateEnvironmentSources",
            r#"{"orgId":"org-1","environmentId":"env-1","confirmPersonalSecrets":true}"#,
        ),
    ];
    for (method, body) in secrets {
        let (status, reason) = send_as(method, body, user_token()).await;
        assert_eq!(status, axum::http::StatusCode::FORBIDDEN, "{method} {body}");
        assert!(
            reason.contains("USER_TOKEN_NOT_ALLOWED"),
            "{method} {body}: {reason}"
        );
        let (_, reason) = send_as(method, body, sign_in()).await;
        assert!(
            !reason.contains("USER_TOKEN_NOT_ALLOWED"),
            "{method} {body}: {reason}"
        );
    }
    for (method, body) in [
        (
            "CreateEnvironment",
            r#"{"orgId":"org-1","confirmPersonalCredentials":true}"#,
        ),
        (
            "UpdateEnvironmentSources",
            r#"{"orgId":"org-1","environmentId":"env-1","confirmPersonalCredentials":true}"#,
        ),
    ] {
        let (_, reason) = send_as(method, body, user_token()).await;
        assert!(
            !reason.contains("USER_TOKEN_NOT_ALLOWED"),
            "{method} {body}: {reason}"
        );
    }
}

#[tokio::test]
async fn create_environment_failure_records_otel_span_and_prometheus_counter() {
    use codewire_server_core::auth::CredentialContext;
    use prometheus::{Encoder, TextEncoder};
    use tracing::Instrument as _;

    let capture =
        codewire_server_core::obs::test_support::SpanCapture::install("codewire-orchestration")
            .await;

    let read_counter = || -> u64 {
        let mut rendered = Vec::new();
        TextEncoder::new()
            .encode(&prometheus::gather(), &mut rendered)
            .unwrap();
        let text = String::from_utf8(rendered).unwrap();
        text.lines()
            .find_map(|line| {
                line.strip_prefix(
                    "codewire_sandbox_create_failures_total{code=\"permission_denied\",reason=\"user_token_not_allowed\",synthetic=\"false\"} ",
                )
            })
            .and_then(|value| value.parse().ok())
            .unwrap_or(0)
    };
    let before = read_counter();

    let server_span = tracing::debug_span!(
        "request",
        otel.name = "POST /codewire.v1.EnvironmentService/CreateEnvironment",
        otel.kind = "server",
    );
    let (status, reason) = send_as(
        "CreateEnvironment",
        r#"{"orgId":"org-1","confirmPersonalSecrets":true}"#,
        CredentialContext::UserToken {
            token_id: "synthetic-token".into(),
            client_id: "codewire-cli".into(),
            scopes: vec!["codewire.api".into()],
        },
    )
    .instrument(server_span)
    .await;
    assert_eq!(status, axum::http::StatusCode::FORBIDDEN);
    assert!(reason.contains("USER_TOKEN_NOT_ALLOWED"), "{reason}");

    assert_eq!(read_counter(), before + 1);

    let spans = capture.spans();
    let rpc_span = spans
        .iter()
        .find(|span| span.name == "create_environment_rpc")
        .expect("create_environment_rpc span must be exported");
    assert!(
        rpc_span.is_error(),
        "expected OTel Error status, got {}",
        rpc_span.status
    );
    assert_eq!(
        rpc_span.attr("rpc.connect.error_code"),
        Some("permission_denied")
    );
    assert_eq!(
        rpc_span.attr("codewire.error.reason"),
        Some("user_token_not_allowed")
    );
    assert_eq!(rpc_span.attr("codewire.synthetic"), Some("false"));
    assert_eq!(rpc_span.attr("org_id"), Some("org-1"));
    assert_eq!(rpc_span.attr("user_id"), Some("synthetic-user"));

    // Prometheus labels must stay strictly closed (never org_id or user_id).
    let mut rendered = Vec::new();
    TextEncoder::new()
        .encode(&prometheus::gather(), &mut rendered)
        .unwrap();
    let text = String::from_utf8(rendered).unwrap();
    for line in text
        .lines()
        .filter(|line| line.starts_with("codewire_sandbox_create_failures_total{"))
    {
        assert!(
            !line.contains("org_id=") && !line.contains("user_id="),
            "high-cardinality label leaked into Prometheus metric: {line}"
        );
    }
}

#[test]
fn create_environment_rpc_error_logs_org_and_user_correlation_without_secrets() {
    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex};

    use prometheus::{Encoder, TextEncoder};
    use tracing::field::{Field, Visit};
    use tracing_subscriber::layer::SubscriberExt as _;

    #[derive(Default)]
    struct FieldRecorder(BTreeMap<String, String>);

    impl Visit for FieldRecorder {
        fn record_str(&mut self, field: &Field, value: &str) {
            self.0.insert(field.name().to_owned(), value.to_owned());
        }

        fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
            self.0.insert(field.name().to_owned(), format!("{value:?}"));
        }
    }

    type CapturedEvents = Arc<Mutex<Vec<(tracing::Level, BTreeMap<String, String>)>>>;

    struct EventCapture(CapturedEvents);

    impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for EventCapture {
        fn on_event(
            &self,
            event: &tracing::Event<'_>,
            _ctx: tracing_subscriber::layer::Context<'_, S>,
        ) {
            let mut recorder = FieldRecorder::default();
            event.record(&mut recorder);
            self.0
                .lock()
                .unwrap()
                .push((*event.metadata().level(), recorder.0));
        }
    }

    let captured = Arc::new(Mutex::new(Vec::new()));
    let subscriber = tracing_subscriber::registry().with(EventCapture(Arc::clone(&captured)));

    let mut headers = axum::http::HeaderMap::new();
    headers.insert(
        axum::http::header::AUTHORIZATION,
        axum::http::HeaderValue::from_static("Bearer cw_secret_tok_do_not_log"),
    );
    headers.insert(
        axum::http::header::HeaderName::from_static("x-request-id"),
        axum::http::HeaderValue::from_static("req-corr-123"),
    );
    let ctx = RequestContext::new(headers);

    let mut metadata = BTreeMap::new();
    metadata.insert("organization_slug".to_owned(), "acme".to_owned());
    metadata.insert("plan_state".to_owned(), "none".to_owned());
    let err = AppError::CodedWithMetadata {
        status: axum::http::StatusCode::PAYMENT_REQUIRED,
        code: "plan_required",
        detail: std::borrow::Cow::Borrowed("synthetic detail should not leak raw bearer token"),
        metadata,
    };

    tracing::subscriber::with_default(subscriber, || {
        let span = tracing::debug_span!(
            "create_environment_rpc",
            otel.status_code = tracing::field::Empty,
            rpc.connect.error_code = tracing::field::Empty,
            codewire.error.reason = tracing::field::Empty,
            codewire.synthetic = tracing::field::Empty,
            org_id = tracing::field::Empty,
            user_id = tracing::field::Empty,
        );
        let _entered = span.enter();
        let _ = create_environment_rpc_error(&err, &ctx, Some("org-42"), Some("user-99"));
    });

    let events = captured.lock().unwrap();
    let (level, fields) = events
        .iter()
        .find(|(_, fields)| {
            fields
                .get("message")
                .is_some_and(|m| m.contains("create_environment_rpc failed"))
        })
        .expect("expected create_environment_rpc failed WARN event");
    assert_eq!(*level, tracing::Level::WARN);
    assert_eq!(fields.get("org_id").map(String::as_str), Some("org-42"));
    assert_eq!(fields.get("user_id").map(String::as_str), Some("user-99"));
    assert_eq!(
        fields.get("reason").map(String::as_str),
        Some("plan_required")
    );
    assert_eq!(
        fields.get("request_id").map(String::as_str),
        Some("req-corr-123")
    );
    for (key, value) in fields {
        assert!(
            !value.contains("cw_secret_tok_do_not_log"),
            "credential leaked into log field {key}: {value}"
        );
    }

    let mut rendered = Vec::new();
    TextEncoder::new()
        .encode(&prometheus::gather(), &mut rendered)
        .unwrap();
    let text = String::from_utf8(rendered).unwrap();
    for line in text
        .lines()
        .filter(|line| line.starts_with("codewire_sandbox_create_failures_total{"))
    {
        assert!(
            !line.contains("org-42")
                && !line.contains("user-99")
                && !line.contains("org_id=")
                && !line.contains("user_id="),
            "high-cardinality label leaked into Prometheus metric: {line}"
        );
    }
}

#[test]
fn create_body_validates_opt_in_cache_scope_and_rejects_protected_or_cross_user() {
    for valid in ["user", "shared", "shared/rust-sccache"] {
        let body = create_body(proto::CreateEnvironmentRequest {
            project_spec: Some(proto::ProjectSpec {
                schema_version: 1,
                working_directory: "/workspace".into(),
                ..Default::default()
            })
            .into(),
            cache_scope: Some(valid.to_owned()),
            ..Default::default()
        })
        .expect("valid cache_scope");
        assert_eq!(body.cache_scope.as_deref(), Some(valid));
    }

    for forbidden in [
        "main",
        "release",
        "user/other-user",
        "sandbox/env-1",
        "shared/../main",
        "shared/Upper",
        "shared/",
    ] {
        let err = create_body(proto::CreateEnvironmentRequest {
            project_spec: Some(proto::ProjectSpec {
                schema_version: 1,
                working_directory: "/workspace".into(),
                ..Default::default()
            })
            .into(),
            cache_scope: Some(forbidden.to_owned()),
            ..Default::default()
        })
        .unwrap_err();
        let response = axum::response::IntoResponse::into_response(err);
        assert_eq!(
            response.status(),
            axum::http::StatusCode::BAD_REQUEST,
            "forbidden cache_scope {forbidden:?} must be refused"
        );
    }
}

#[test]
fn preset_cache_scope_merges_when_unset_and_request_overrides() {
    let mut explicit = codewire_project::ProjectSpec::default();
    let preset_spec = codewire_project::ProjectSpec {
        cache_scope: Some("shared/rust".to_owned()),
        ..Default::default()
    };
    crate::api::create::merge_project_spec_defaults(&mut explicit, &preset_spec).unwrap();
    assert_eq!(explicit.cache_scope.as_deref(), Some("shared/rust"));

    let mut overridden = codewire_project::ProjectSpec {
        cache_scope: Some("user".to_owned()),
        ..Default::default()
    };
    crate::api::create::merge_project_spec_defaults(&mut overridden, &preset_spec).unwrap();
    assert_eq!(overridden.cache_scope.as_deref(), Some("user"));
}

#[test]
fn connect_create_body_wirevm_admission_contract_gates_external_orgs_and_keeps_ch_default() {
    use crate::api::create::wirevm::{
        CW_WIREVM_ALLOWED_ORGS_ENV, evaluate_wirevm_admission_with_env,
    };
    use codewire_server_core::connect_error::{ConnectCode, ConnectError, ConnectErrorDetail};

    let make_req = |vmm: Option<&str>| proto::CreateEnvironmentRequest {
        project_spec: Some(proto::ProjectSpec {
            schema_version: 1,
            working_directory: "/workspace".into(),
            ..Default::default()
        })
        .into(),
        vmm: vmm.map(str::to_owned),
        ..Default::default()
    };

    // 1. Default omitted vmm and explicit cloud-hypervisor pass create_body and
    //    wirevm admission for all orgs even with CW_WIREVM_ALLOWED_ORGS unset.
    for vmm in [None, Some("cloud-hypervisor")] {
        let body = create_body(make_req(vmm)).expect("default/ch create_body");
        evaluate_wirevm_admission_with_env(
            body.project_spec.vmm.as_deref(),
            &body.isolation_tier,
            "org-external-customer",
            Some("external-customer"),
            |_| None,
        )
        .expect("default/cloud-hypervisor unaffected for external orgs");
    }

    // 2. Opt-in wirevm parsed from Connect request fails closed when unset or
    //    when caller org is not allowlisted, mapping to Connect PermissionDenied.
    let wirevm_body = create_body(make_req(Some("wirevm"))).expect("wirevm create_body");
    assert_eq!(wirevm_body.project_spec.vmm.as_deref(), Some("wirevm"));

    let unset_err = evaluate_wirevm_admission_with_env(
        wirevm_body.project_spec.vmm.as_deref(),
        &wirevm_body.isolation_tier,
        "org-internal-1",
        Some("codewire"),
        |_| None,
    )
    .expect_err("wirevm must fail closed when CW_WIREVM_ALLOWED_ORGS is unset");
    let rendered = ConnectError::from_app_error(&unset_err, Some("req-wirevm-unset"));
    assert_eq!(rendered.code, ConnectCode::PermissionDenied);
    assert!(rendered.details.iter().any(|detail| matches!(
        detail,
        ConnectErrorDetail::ErrorInfo(info) if info.reason == "WIREVM_NOT_ENABLED"
    )));

    let allowlist = |key: &str| {
        (key == CW_WIREVM_ALLOWED_ORGS_ENV).then(|| "org-internal-1, codewire".to_owned())
    };
    evaluate_wirevm_admission_with_env(
        wirevm_body.project_spec.vmm.as_deref(),
        &wirevm_body.isolation_tier,
        "org-internal-1",
        Some("other-slug"),
        allowlist,
    )
    .expect("allowlisted org_id admitted for wirevm");
    evaluate_wirevm_admission_with_env(
        wirevm_body.project_spec.vmm.as_deref(),
        &wirevm_body.isolation_tier,
        "org-opaque-id",
        Some("codewire"),
        allowlist,
    )
    .expect("allowlisted org_slug admitted for wirevm");

    let ext_err = evaluate_wirevm_admission_with_env(
        wirevm_body.project_spec.vmm.as_deref(),
        &wirevm_body.isolation_tier,
        "org-external-customer",
        Some("external-customer"),
        allowlist,
    )
    .expect_err("non-allowlisted external org refused wirevm");
    assert_eq!(
        ConnectError::from_app_error(&ext_err, None).code,
        ConnectCode::PermissionDenied
    );

    // 3. Preset-merged vmm = "wirevm" is also gated identically after
    //    merge_project_spec_defaults.
    let mut merged = create_body(make_req(None)).expect("omitted vmm create_body");
    let preset_spec = codewire_project::ProjectSpec {
        vmm: Some("wirevm".to_owned()),
        ..Default::default()
    };
    crate::api::create::merge_project_spec_defaults(&mut merged.project_spec, &preset_spec)
        .expect("merge preset vmm");
    assert_eq!(merged.project_spec.vmm.as_deref(), Some("wirevm"));
    let preset_err = evaluate_wirevm_admission_with_env(
        merged.project_spec.vmm.as_deref(),
        &merged.isolation_tier,
        "org-external-customer",
        Some("external-customer"),
        allowlist,
    )
    .expect_err("preset-merged wirevm must fail closed for non-allowlisted org");
    assert_eq!(
        ConnectError::from_app_error(&preset_err, None).code,
        ConnectCode::PermissionDenied
    );
    evaluate_wirevm_admission_with_env(
        merged.project_spec.vmm.as_deref(),
        &merged.isolation_tier,
        "org-internal-1",
        None,
        allowlist,
    )
    .expect("preset-merged wirevm admitted for allowlisted org");
}
