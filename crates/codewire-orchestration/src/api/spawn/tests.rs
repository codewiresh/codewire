use super::*;
use crate::api::tailscale_connections::CreateEnvironmentTailscaleInput;

fn assert_sandbox_permission_denied(result: AppResult<()>, context: &str) {
    match result {
        Err(AppError::Coded {
            status,
            code: "sandbox_permission_denied",
            ..
        }) => assert_eq!(status, StatusCode::FORBIDDEN, "{context}"),
        other => panic!("expected sandbox_permission_denied for {context}, got {other:?}"),
    }
}

#[test]
fn human_spawn_config_defaults_and_bounds() {
    assert_eq!(
        resolve_human_spawn_config(false, None, None).unwrap(),
        SpawnConfig::default()
    );
    assert!(resolve_human_spawn_config(false, Some(1), None).is_err());
    assert!(resolve_human_spawn_config(false, None, Some(2)).is_err());

    let default_on = resolve_human_spawn_config(true, None, None).unwrap();
    assert_eq!(default_on.spawn_depth, 0);
    assert_eq!(default_on.spawn_max_depth, DEFAULT_SPAWN_MAX_DEPTH);
    assert_eq!(default_on.spawn_max_children, DEFAULT_SPAWN_MAX_CHILDREN);

    assert!(resolve_human_spawn_config(true, Some(0), None).is_err());
    assert!(resolve_human_spawn_config(true, Some(MAX_SPAWN_MAX_DEPTH + 1), None).is_err());
    assert!(resolve_human_spawn_config(true, None, Some(0)).is_err());
    assert!(resolve_human_spawn_config(true, None, Some(MAX_SPAWN_MAX_CHILDREN + 1)).is_err());
}

#[test]
fn egress_monotonicity_enforces_inheritance_and_blocks_widening() {
    assert_eq!(
        enforce_child_egress_policy(&ParentEgressPolicy::Locked, None).unwrap(),
        Some("locked".to_owned())
    );
    assert_eq!(
        enforce_child_egress_policy(&ParentEgressPolicy::Locked, Some("locked")).unwrap(),
        Some("locked".to_owned())
    );
    assert!(enforce_child_egress_policy(&ParentEgressPolicy::Locked, Some("open")).is_err());
    assert!(enforce_child_egress_policy(&ParentEgressPolicy::Locked, Some("custom")).is_err());

    let custom = ParentEgressPolicy::Custom {
        id: "pol-1".into(),
        name: "corp-allowlist".into(),
    };
    assert_eq!(
        enforce_child_egress_policy(&custom, None).unwrap(),
        Some("corp-allowlist".to_owned())
    );
    assert_eq!(
        enforce_child_egress_policy(&custom, Some("locked")).unwrap(),
        Some("locked".to_owned())
    );
    assert_eq!(
        enforce_child_egress_policy(&custom, Some("corp-allowlist")).unwrap(),
        Some("corp-allowlist".to_owned())
    );
    assert!(enforce_child_egress_policy(&custom, Some("open")).is_err());
    assert!(enforce_child_egress_policy(&custom, Some("other-policy")).is_err());

    assert_eq!(
        enforce_child_egress_policy(&ParentEgressPolicy::Open, None).unwrap(),
        None
    );
    assert_eq!(
        enforce_child_egress_policy(&ParentEgressPolicy::Open, Some("locked")).unwrap(),
        Some("locked".to_owned())
    );
}

#[test]
fn non_escalation_refuses_mesh_repositories_credentials_secrets_and_privileged_placements() {
    let baseline = CreateEnvironmentBody {
        project_spec: codewire_project::ProjectSpec {
            image: "debian:bookworm-slim".into(),
            ..Default::default()
        },
        ..Default::default()
    };
    validate_sandbox_spawn_non_escalation(&baseline).unwrap();

    // Mesh network escalation vectors (top-level network, network_access, project_spec.network).
    let mut with_network = baseline.clone();
    with_network.network = Some("team-mesh".into());
    assert_sandbox_permission_denied(
        validate_sandbox_spawn_non_escalation(&with_network),
        "body.network",
    );

    let mut with_network_access = baseline.clone();
    with_network_access.network_access = Some("commands".into());
    assert_sandbox_permission_denied(
        validate_sandbox_spawn_non_escalation(&with_network_access),
        "body.network_access",
    );

    let mut with_spec_network = baseline.clone();
    with_spec_network.project_spec.network = Some(codewire_project::NetworkBinding {
        policy: "open".into(),
    });
    assert_sandbox_permission_denied(
        validate_sandbox_spawn_non_escalation(&with_spec_network),
        "project_spec.network",
    );

    // Creator GitHub OAuth escalation via project_spec.repositories.
    let mut with_repo = baseline.clone();
    with_repo
        .project_spec
        .repositories
        .push(codewire_project::RepositorySpec {
            source: "https://github.com/org/private-repo.git".into(),
            destination: "/workspace/private-repo".into(),
            ..Default::default()
        });
    assert_sandbox_permission_denied(
        validate_sandbox_spawn_non_escalation(&with_repo),
        "project_spec.repositories",
    );

    // Secrets and credential profiles.
    let mut with_secrets = baseline.clone();
    with_secrets.project_spec.secrets.organization = true;
    assert_sandbox_permission_denied(
        validate_sandbox_spawn_non_escalation(&with_secrets),
        "project_spec.secrets",
    );

    let mut with_confirm_secrets = baseline.clone();
    with_confirm_secrets.confirm_personal_secrets = true;
    assert_sandbox_permission_denied(
        validate_sandbox_spawn_non_escalation(&with_confirm_secrets),
        "confirm_personal_secrets",
    );

    let mut with_credentials = baseline.clone();
    with_credentials.confirm_personal_credentials = true;
    assert_sandbox_permission_denied(
        validate_sandbox_spawn_non_escalation(&with_credentials),
        "confirm_personal_credentials",
    );

    let mut with_profile_rev = baseline.clone();
    with_profile_rev.expected_profile_revision = Some(1);
    assert_sandbox_permission_denied(
        validate_sandbox_spawn_non_escalation(&with_profile_rev),
        "expected_profile_revision",
    );

    // BYOM host, Tailscale, disk snapshots, and confidential isolation tier.
    let mut with_host = baseline.clone();
    with_host.placement_host = Some("my-host".into());
    assert_sandbox_permission_denied(
        validate_sandbox_spawn_non_escalation(&with_host),
        "placement_host",
    );

    let mut with_tailscale = baseline.clone();
    with_tailscale.tailscale = Some(CreateEnvironmentTailscaleInput::Connection {
        connection_id: "corp-ts".into(),
    });
    assert_sandbox_permission_denied(
        validate_sandbox_spawn_non_escalation(&with_tailscale),
        "tailscale",
    );

    let mut with_snapshot = baseline.clone();
    with_snapshot.source_snapshot_id = Some("snap-1".into());
    assert_sandbox_permission_denied(
        validate_sandbox_spawn_non_escalation(&with_snapshot),
        "source_snapshot_id",
    );

    let mut with_confidential = baseline;
    with_confidential.isolation_tier = "confidential".into();
    assert_sandbox_permission_denied(
        validate_sandbox_spawn_non_escalation(&with_confidential),
        "confidential tier",
    );
}
