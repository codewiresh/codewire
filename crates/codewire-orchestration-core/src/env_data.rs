//! Environment/backend row loads shared by the environment job handlers.
//! Runtime intent is persisted and consumed only as a validated `ProjectSpec`.

use codewire_project::{
    PlatformProjectionSelection, PlatformProjectionSelectionError, ProjectSpec,
};
use sqlx::PgPool;
use sqlx::Row;

mod projection;

/// Mirrors `worker.environmentRow`.
#[derive(Debug, Clone, PartialEq)]
pub struct EnvironmentRow {
    pub id: String,
    pub org_id: String,
    pub preset_id: Option<String>,
    pub env_type: String,
    pub state: String,
    pub desired_state: String,
    pub external_cleanup_completed_at: Option<time::PrimitiveDateTime>,
    pub cpu_millicores: i32,
    pub memory_mb: i32,
    pub disk_gb: i32,
    /// The hosted disk snapshot its workspace disk is restored from.
    pub source_snapshot_id: Option<String>,
    pub isolation_tier: String,
    /// The organization's sandboxes reserve a CPU per vCPU instead of sharing,
    /// read each time a Sandbox is rendered (#3635).
    pub dedicated_cpu: bool,
    /// A systemd workspace, as its create recorded it
    /// (docs/dev/SYSTEMD-WORKSPACE.md). Never rewritten after the insert.
    pub systemd_workspace: bool,
    /// The profile its create recorded, written once (#5602).
    pub runtime_profile: String,
    /// Workspace PVC layout recorded at creation (`filesystem` | `block`; #8023).
    pub storage_layout: crate::sandbox::template::StandardStorageLayout,
    /// The organization's systemd opt-in, read each time a Sandbox is
    /// rendered, so a Pod brought up after the flag goes off is refused.
    pub systemd_environments_enabled: bool,
    /// Per-organization opt-in for nested KVM on hosted Metal V2 sandboxes.
    /// Strictly `false` by default and never applied to confidential profiles.
    pub nested_kvm_enabled: bool,
    /// This is its first attempt and it has never been running or stopped, so
    /// it can hold nothing of the user's. `started_at` alone doesn't prove it:
    /// a failed write leaves that unset on a sandbox that ran.
    pub never_ran: bool,
    pub ttl_seconds: Option<i32>,
    pub project_spec: ProjectSpec,
    /// Existing lifecycle authority captured with this exact metadata read.
    pub operation_generation: i64,
    /// Rendering must require a valid selection and matching operation authority.
    /// Cleanup may still load a generation-zero row or an already-removed binding.
    pub projection_selection:
        Result<Option<PlatformProjectionSelection>, PlatformProjectionSelectionError>,
    /// Exact pinned profile slots from the same SQL capture, not provider DNS
    /// families or process-wide administrator configuration. GitHub is a
    /// managed client only while its owner's connection is active.
    pub managed_credential_clients:
        Result<codewire_access::ManagedCredentialClients, PlatformProjectionSelectionError>,
}

/// Inputs already known in memory immediately after a plain `insert_environment`
/// commits, used to construct a candidate [`EnvironmentRow`] at generation 1
/// without re-querying Postgres.
#[derive(Debug, Clone)]
pub struct PlainInlineEnvironmentInput {
    pub id: String,
    pub org_id: String,
    pub created_by: String,
    pub preset_id: Option<String>,
    pub env_type: String,
    pub state: String,
    pub desired_state: String,
    pub cpu_millicores: i32,
    pub memory_mb: i32,
    pub disk_gb: i32,
    pub isolation_tier: String,
    pub dedicated_cpu: bool,
    pub systemd_workspace: bool,
    pub runtime_profile: String,
    pub storage_layout: crate::sandbox::template::StandardStorageLayout,
    pub systemd_environments_enabled: bool,
    pub nested_kvm_enabled: bool,
    pub ttl_seconds: Option<i32>,
    pub project_spec: ProjectSpec,
}

/// Profile projection metadata captured during `prepare_create_sources_before_insert_in`
/// so credentialed inline creates can build a generation-1 [`EnvironmentRow`] in memory
/// without re-reading Postgres (`load_environment_in`).
#[derive(Debug, Clone)]
pub struct InlineProfileProjectionInput {
    pub profile_id: String,
    pub profile_revision: i64,
    pub profile_slots: Vec<String>,
    pub profile_slots_overflow: bool,
    pub github_connected: bool,
    pub anthropic_subscription_token: bool,
    pub anthropic_sign_in: bool,
}

impl EnvironmentRow {
    /// Constructs the generation-1 candidate [`EnvironmentRow`] in memory for
    /// a freshly inserted plain create (no snapshot, no profile binding, no
    /// project secrets, and no HTTPS `github.com` repository whose projection
    /// depends on a live `github_connected` lookup). Returns `None` whenever
    /// any live DB lookup is required so the caller falls back to
    /// [`load_environment_for_candidate_generation`].
    pub fn from_plain_inline_create(input: PlainInlineEnvironmentInput) -> Option<Self> {
        if input.project_spec.credentials.is_some()
            || !input.project_spec.secrets.project.is_empty()
            || projection::has_https_github_repository(&input.project_spec)
            || input.project_spec.validate().is_err()
        {
            return None;
        }
        let operation_generation = 1;
        let captured = projection::ProjectionCapture {
            creator: Some(input.created_by.clone()),
            profile_id: None,
            profile_revision: None,
            profile_revision_exists: false,
            profile_slots: Vec::new(),
            profile_slots_overflow: false,
            github_connected: false,
            anthropic_subscription_token: false,
            anthropic_sign_in: false,
        };
        Self::from_captured_inline_create(input, operation_generation, captured)
    }

    /// Constructs the generation-1 [`EnvironmentRow`] in memory for a freshly
    /// inserted credentialed (`--profile`, no secrets) create using the exact
    /// pinned profile revision and credential metadata already locked in `TX1`.
    pub fn from_credentialed_inline_create(
        input: PlainInlineEnvironmentInput,
        profile: InlineProfileProjectionInput,
    ) -> Option<Self> {
        if input.project_spec.credentials.is_none()
            || !input.project_spec.secrets.project.is_empty()
            || input.project_spec.validate().is_err()
        {
            return None;
        }
        let operation_generation = 1;
        let captured = projection::ProjectionCapture {
            creator: Some(input.created_by.clone()),
            profile_id: Some(profile.profile_id),
            profile_revision: Some(profile.profile_revision),
            profile_revision_exists: true,
            profile_slots: profile.profile_slots,
            profile_slots_overflow: profile.profile_slots_overflow,
            github_connected: profile.github_connected,
            anthropic_subscription_token: profile.anthropic_subscription_token,
            anthropic_sign_in: profile.anthropic_sign_in,
        };
        Self::from_captured_inline_create(input, operation_generation, captured)
    }

    fn from_captured_inline_create(
        input: PlainInlineEnvironmentInput,
        operation_generation: i64,
        captured: projection::ProjectionCapture,
    ) -> Option<Self> {
        let projection_selection =
            captured.selection(&input.project_spec, &input.org_id, operation_generation);
        let managed_credential_clients = projection_selection
            .as_ref()
            .map_err(|error| *error)
            .and_then(|_| captured.managed_credential_clients(&input.project_spec));
        Some(Self {
            id: input.id,
            org_id: input.org_id,
            preset_id: input.preset_id,
            env_type: input.env_type,
            state: input.state,
            desired_state: input.desired_state,
            external_cleanup_completed_at: None,
            cpu_millicores: input.cpu_millicores,
            memory_mb: input.memory_mb,
            disk_gb: input.disk_gb,
            source_snapshot_id: None,
            isolation_tier: input.isolation_tier,
            dedicated_cpu: input.dedicated_cpu,
            systemd_workspace: input.systemd_workspace,
            runtime_profile: input.runtime_profile,
            storage_layout: input.storage_layout,
            systemd_environments_enabled: input.systemd_environments_enabled,
            nested_kvm_enabled: input.nested_kvm_enabled,
            never_ran: true,
            ttl_seconds: input.ttl_seconds,
            project_spec: input.project_spec,
            operation_generation,
            projection_selection,
            managed_credential_clients,
        })
    }
}

fn decode_project_spec(value: serde_json::Value) -> anyhow::Result<ProjectSpec> {
    let spec: ProjectSpec = serde_json::from_value(value)
        .map_err(|error| anyhow::anyhow!("decode environment project_spec: {error}"))?;
    spec.validate()
        .map_err(|error| anyhow::anyhow!("invalid environment project_spec: {error}"))?;
    Ok(spec)
}

pub async fn load_environment(pool: &PgPool, env_id: &str) -> anyhow::Result<EnvironmentRow> {
    let row = sqlx::query(projection::ENVIRONMENT_QUERY)
        .bind(env_id)
        .fetch_one(pool)
        .await
        .map_err(|e| anyhow::anyhow!("load environment {env_id}: {e}"))?;
    decode_environment(row, None)
}

/// Loads an environment row evaluating its projection selection at
/// `generation_override` when the freshly inserted row still has generation 0.
/// Used only by the inline warm-create candidate check before
/// `ActivityAuthority::claim` allocates generation 1.
pub async fn load_environment_for_candidate_generation(
    pool: &PgPool,
    env_id: &str,
    generation_override: i64,
) -> anyhow::Result<EnvironmentRow> {
    let row = sqlx::query(projection::ENVIRONMENT_QUERY)
        .bind(env_id)
        .fetch_one(pool)
        .await
        .map_err(|e| anyhow::anyhow!("load environment {env_id}: {e}"))?;
    decode_environment(row, Some(generation_override))
}

/// The caller retains the existing environment authority row lock.
pub async fn load_environment_in(
    connection: &mut sqlx::PgConnection,
    env_id: &str,
) -> anyhow::Result<EnvironmentRow> {
    let row = sqlx::query(projection::ENVIRONMENT_QUERY)
        .bind(env_id)
        .fetch_one(connection)
        .await?;
    decode_environment(row, None)
}

/// Locks `environments` `FOR UPDATE` and loads the full [`EnvironmentRow`] in
/// one round trip. Caller must already hold the generation claim lock in the
/// same transaction.
pub async fn load_environment_for_update_in(
    connection: &mut sqlx::PgConnection,
    env_id: &str,
) -> anyhow::Result<Option<EnvironmentRow>> {
    let row = sqlx::query(projection::ENVIRONMENT_QUERY_FOR_UPDATE)
        .bind(env_id)
        .fetch_optional(connection)
        .await?;
    row.map(|row| decode_environment(row, None)).transpose()
}

/// Locks `environments` `FOR NO KEY UPDATE` and loads the full
/// [`EnvironmentRow`] in one round trip for external-mutation guards. Caller
/// must already hold the generation claim lock in the same transaction.
pub async fn load_environment_for_no_key_update_in(
    connection: &mut sqlx::PgConnection,
    env_id: &str,
) -> anyhow::Result<Option<EnvironmentRow>> {
    let row = sqlx::query(projection::ENVIRONMENT_QUERY_FOR_NO_KEY_UPDATE)
        .bind(env_id)
        .fetch_optional(connection)
        .await?;
    row.map(|row| decode_environment(row, None)).transpose()
}

fn decode_environment(
    row: sqlx::postgres::PgRow,
    generation_override: Option<i64>,
) -> anyhow::Result<EnvironmentRow> {
    let project_spec = decode_project_spec(row.try_get("project_spec")?)?;
    let org_id: String = row.try_get("org_id")?;
    let raw_generation: i64 = row.try_get("environment_operation_generation")?;
    let operation_generation = match generation_override {
        Some(override_gen) if raw_generation == 0 => override_gen,
        _ => raw_generation,
    };
    let captured = projection::ProjectionCapture {
        creator: row.try_get("created_by")?,
        profile_id: row.try_get("profile_id")?,
        profile_revision: row.try_get("profile_revision")?,
        profile_revision_exists: row.try_get("profile_revision_exists")?,
        profile_slots: row.try_get("profile_slots")?,
        profile_slots_overflow: row.try_get("profile_slots_overflow")?,
        github_connected: row.try_get("github_connected")?,
        anthropic_subscription_token: row.try_get("anthropic_subscription_token")?,
        anthropic_sign_in: row.try_get("anthropic_sign_in")?,
    };
    let projection_selection = captured.selection(&project_spec, &org_id, operation_generation);
    let managed_credential_clients = projection_selection
        .as_ref()
        .map_err(|error| *error)
        .and_then(|_| captured.managed_credential_clients(&project_spec));

    Ok(EnvironmentRow {
        id: row.try_get("id")?,
        org_id,
        preset_id: row.try_get("preset_id")?,
        env_type: row.try_get("type")?,
        state: row.try_get("state")?,
        desired_state: row.try_get("desired_state")?,
        external_cleanup_completed_at: row.try_get("external_cleanup_completed_at")?,
        cpu_millicores: row.try_get("cpu_millicores")?,
        memory_mb: row.try_get("memory_mb")?,
        disk_gb: row.try_get("disk_gb")?,
        source_snapshot_id: row.try_get("source_snapshot_id")?,
        isolation_tier: row.try_get("isolation_tier")?,
        dedicated_cpu: row
            .try_get::<Option<bool>, _>("dedicated_cpu")?
            .unwrap_or(false),
        systemd_workspace: row.try_get("systemd_workspace")?,
        runtime_profile: row.try_get("runtime_profile")?,
        storage_layout: {
            let raw: String = row.try_get("storage_layout")?;
            crate::sandbox::template::StandardStorageLayout::parse(&raw)
                .map_err(anyhow::Error::msg)?
        },
        systemd_environments_enabled: row
            .try_get::<Option<bool>, _>("systemd_environments_enabled")?
            .unwrap_or(false),
        nested_kvm_enabled: row
            .try_get::<Option<bool>, _>("nested_kvm_enabled")?
            .unwrap_or(false),
        never_ran: row.try_get("never_ran")?,
        ttl_seconds: row.try_get("ttl_seconds")?,
        project_spec,
        operation_generation,
        projection_selection,
        managed_credential_clients,
    })
}

/// Mirrors `worker.BackendRow`.
#[derive(Debug, Clone, Default)]
pub struct BackendRow {
    pub namespace: String,
    pub claim_name: String,
    pub claim_uid: String,
    pub pod_ip: String,
    pub pod_name: String,
    pub setup_phase: i32,
    pub setup_complete: bool,
    pub setup_error: String,
    /// The bound workspace Pod UID, set only by the generation-fenced binding
    /// writer (Program #2238 design §5.5) and cleared on release.
    pub pod_uid: Option<String>,
    /// The workspace PVC name recorded for direct warm-Pod environments (#7060).
    pub workspace_pvc_name: Option<String>,
    /// The workspace PVC UID recorded by its first resolution or a restore
    /// adoption (design §6, §12). The name is only a lookup key; this decides.
    pub workspace_pvc_uid: Option<String>,
    /// The worker node hosting this sandbox (`sandbox_environment_backend.node_name`),
    /// persisted on create and live migration so multi-node metal-v2 routing
    /// resolves the owning worker in O(1) without scanning (#8837).
    pub node_name: Option<String>,
}

/// The resolver anchor the backend row records for workspace storage.
pub fn workspace_pvc_anchor(backend: &BackendRow) -> crate::sandbox::client::WorkspacePvcAnchor {
    crate::sandbox::client::WorkspacePvcAnchor {
        claim_name: backend.claim_name.clone(),
        claim_uid: backend.claim_uid.clone(),
        recorded_pvc_name: backend.workspace_pvc_name.clone(),
        recorded_pvc_uid: backend.workspace_pvc_uid.clone(),
    }
}

/// Seed the runtime driver's O(1) worker route cache from a loaded backend row
/// when `node_name` is present (#8837).
pub fn hint_backend_node(
    runtime: &dyn crate::runtime::RuntimeDriver,
    environment_id: &str,
    backend: &BackendRow,
) {
    let Some(node_name) = backend
        .node_name
        .as_deref()
        .filter(|s| !s.trim().is_empty())
    else {
        return;
    };
    if backend.namespace.is_empty() {
        return;
    }
    let member_name = if !backend.pod_name.trim().is_empty() {
        backend.pod_name.as_str()
    } else {
        backend.claim_name.as_str()
    };
    runtime.hint_environment_node(
        &crate::runtime::Placement::new(&backend.namespace),
        environment_id,
        member_name,
        node_name,
    );
}

pub async fn load_backend_row(pool: &PgPool, env_id: &str) -> anyhow::Result<BackendRow> {
    let mut conn = pool.acquire().await?;
    load_backend_row_in(&mut conn, env_id).await
}

pub async fn load_backend_row_in(
    connection: &mut sqlx::PgConnection,
    env_id: &str,
) -> anyhow::Result<BackendRow> {
    let row = sqlx::query(
        r#"SELECT namespace, COALESCE(sandbox_claim_name, '') AS claim_name,
                  COALESCE(sandbox_claim_uid, '') AS claim_uid,
                  COALESCE(pod_ip, '') AS pod_ip, COALESCE(pod_name, '') AS pod_name,
                  COALESCE(setup_phase, 0) AS setup_phase,
                  COALESCE(setup_complete, false) AS setup_complete,
                  COALESCE(setup_error, '') AS setup_error,
                  pod_uid, workspace_pvc_name, workspace_pvc_uid, node_name
           FROM sandbox_environment_backend WHERE environment_id = $1"#,
    )
    .bind(env_id)
    .fetch_one(connection)
    .await?;
    Ok(BackendRow {
        namespace: row.try_get("namespace")?,
        claim_name: row.try_get("claim_name")?,
        claim_uid: row.try_get("claim_uid")?,
        pod_ip: row.try_get("pod_ip")?,
        pod_name: row.try_get("pod_name")?,
        setup_phase: row.try_get("setup_phase")?,
        setup_complete: row.try_get("setup_complete")?,
        setup_error: row.try_get("setup_error")?,
        pod_uid: row.try_get("pod_uid")?,
        workspace_pvc_name: row.try_get("workspace_pvc_name")?,
        workspace_pvc_uid: row.try_get("workspace_pvc_uid")?,
        node_name: row.try_get("node_name")?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn project_spec_is_validated_at_the_storage_boundary() {
        let project = decode_project_spec(serde_json::json!({
            "schema_version": 1,
            "working_directory": "/workspace/app",
            "repositories": [{
                "source": "https://github.com/org/app.git",
                "revision": "deadbeef",
                "destination": "/workspace/app"
            }],
            "credentials": {"profile": "user/work"}
        }))
        .unwrap();
        assert_eq!(project.schema_version, 1);
        assert_eq!(project.repositories[0].revision, "deadbeef");
        assert_eq!(
            project
                .credentials
                .expect("credential binding")
                .profile
                .to_string(),
            "user/work"
        );
    }

    #[test]
    fn legacy_setup_wrapper_is_rejected() {
        let error = decode_project_spec(serde_json::json!({
            "project_spec": {
                "schema_version": 1,
                "working_directory": "/workspace"
            }
        }))
        .unwrap_err();
        assert!(error.to_string().contains("unknown field"));
    }

    #[test]
    fn from_plain_inline_create_builds_generation_one_row_and_falls_back_when_db_projection_needed()
    {
        let base_input = |project_spec: ProjectSpec| PlainInlineEnvironmentInput {
            id: "env-1".into(),
            org_id: "org-1".into(),
            created_by: "user-1".into(),
            preset_id: None,
            env_type: "sandbox".into(),
            state: "pending".into(),
            desired_state: "started".into(),
            cpu_millicores: 1000,
            memory_mb: 1024,
            disk_gb: 20,
            isolation_tier: "standard".into(),
            dedicated_cpu: true,
            systemd_workspace: false,
            runtime_profile: "standard".into(),
            storage_layout: Default::default(),
            systemd_environments_enabled: true,
            nested_kvm_enabled: false,
            ttl_seconds: Some(1800),
            project_spec,
        };

        // Plain create with no credentials, project secrets, or GitHub repo succeeds in memory.
        let plain_spec = ProjectSpec {
            image: "ghcr.io/example/workspace:v1".into(),
            ..Default::default()
        };
        let row = EnvironmentRow::from_plain_inline_create(base_input(plain_spec))
            .expect("plain create builds EnvironmentRow in memory");
        assert_eq!(row.operation_generation, 1);
        assert!(row.never_ran);
        assert!(row.dedicated_cpu);
        assert!(row.systemd_environments_enabled);
        assert_eq!(row.projection_selection, Ok(None));
        assert_eq!(
            row.managed_credential_clients,
            Ok(codewire_access::ManagedCredentialClients::default())
        );

        // Org-secret create (no profile/project/GitHub repo) also computes exact selection in memory.
        let mut org_secret_spec = ProjectSpec::default();
        org_secret_spec.secrets.organization = true;
        let org_row = EnvironmentRow::from_plain_inline_create(base_input(org_secret_spec))
            .expect("org-secret plain create builds EnvironmentRow in memory");
        let selection = org_row
            .projection_selection
            .expect("valid selection")
            .expect("org secrets produce a projection selection");
        assert!(selection.organization_selected);
        assert_eq!(selection.creator, "user-1");

        // Credential profile, project secret, or HTTPS github.com repo must fall back to DB load.
        let with_creds = ProjectSpec {
            credentials: Some(codewire_project::CredentialBinding {
                profile: "platform:id:11111111-1111-4111-8111-111111111111".into(),
            }),
            ..Default::default()
        };
        assert!(EnvironmentRow::from_plain_inline_create(base_input(with_creds)).is_none());

        let mut with_project_secret = ProjectSpec::default();
        with_project_secret.secrets.project =
            "platform:id:22222222-2222-4222-8222-222222222222".into();
        assert!(
            EnvironmentRow::from_plain_inline_create(base_input(with_project_secret)).is_none()
        );

        let mut with_github_repo = ProjectSpec::default();
        with_github_repo
            .repositories
            .push(codewire_project::RepositorySpec {
                source: "https://github.com/org/repo.git".into(),
                destination: "/workspace/repo".into(),
                ..Default::default()
            });
        assert!(EnvironmentRow::from_plain_inline_create(base_input(with_github_repo)).is_none());
    }

    #[test]
    fn from_credentialed_inline_create_computes_projection_and_managed_clients_in_memory() {
        let profile_id = "11111111-1111-4111-8111-111111111111";
        let spec = ProjectSpec {
            image: "ghcr.io/example/workspace:v1".into(),
            credentials: Some(codewire_project::CredentialBinding {
                profile: format!("platform:id:{profile_id}"),
            }),
            ..Default::default()
        };
        let input = PlainInlineEnvironmentInput {
            id: "env-cred-1".into(),
            org_id: "org-1".into(),
            created_by: "user-1".into(),
            preset_id: None,
            env_type: "sandbox".into(),
            state: "creating".into(),
            desired_state: "started".into(),
            cpu_millicores: 2000,
            memory_mb: 4096,
            disk_gb: 20,
            isolation_tier: "standard".into(),
            dedicated_cpu: false,
            systemd_workspace: false,
            runtime_profile: "metal-v2".into(),
            storage_layout: Default::default(),
            systemd_environments_enabled: false,
            nested_kvm_enabled: false,
            ttl_seconds: Some(1800),
            project_spec: spec,
        };
        let row = EnvironmentRow::from_credentialed_inline_create(
            input.clone(),
            InlineProfileProjectionInput {
                profile_id: profile_id.into(),
                profile_revision: 3,
                profile_slots: vec!["anthropic".into(), "github".into()],
                profile_slots_overflow: false,
                github_connected: true,
                anthropic_subscription_token: true,
                anthropic_sign_in: false,
            },
        )
        .expect("credentialed create builds EnvironmentRow in memory");
        assert_eq!(row.operation_generation, 1);
        assert!(row.never_ran);
        let selection = row
            .projection_selection
            .expect("valid selection")
            .expect("profile produces a projection selection");
        assert_eq!(selection.profile, Some((profile_id.to_owned(), 3)));
        let clients = row
            .managed_credential_clients
            .expect("valid managed credential clients");
        let expected_clients =
            codewire_access::ManagedCredentialClients::from_profile_slots(["anthropic", "github"])
                .expect("expected slots")
                .with_anthropic_subscription_token()
                .expect("anthropic oauth");
        assert_eq!(clients, expected_clients);

        // Plain spec without credentials returns None.
        let mut plain_input = input;
        plain_input.project_spec.credentials = None;
        assert!(
            EnvironmentRow::from_credentialed_inline_create(
                plain_input,
                InlineProfileProjectionInput {
                    profile_id: profile_id.into(),
                    profile_revision: 3,
                    profile_slots: Vec::new(),
                    profile_slots_overflow: false,
                    github_connected: false,
                    anthropic_subscription_token: false,
                    anthropic_sign_in: false,
                },
            )
            .is_none()
        );
    }
}
