//! The organization, project and personal secret cores bind a secret only
//! for whoever may set it today, refuse a change that needs the value with
//! `secret_value_required` and a bound rename with `secret_bound_rename`,
//! leave no organization lease unresolved for a refusal, and list each
//! binding (#4003; docs/dev/SECRETS-AND-CREDENTIALS.md, "Host-bound
//! application secrets").

use std::sync::Arc;

use axum::http::StatusCode;
use codewire_access::{ReservedHosts, StoredBinding, StoredPresentation};
use codewire_protected_store::secret_envelope::TestKekProvider;
use codewire_server_core::AppError;
use codewire_server_core::auth::AuthUser;
use codewire_server_core::org_deletion::unresolved_organization_mutation_leases;
use uuid::Uuid;

use super::super::ApiState;
use super::super::environments::require_selected_secret_project_environment;
use super::super::secret_projects::{
    create_project_environment_core, delete_project_environment_core,
    delete_project_environment_secret_core, delete_secret_project_core,
    list_project_environment_secrets_core, list_project_environments_core,
    list_project_secrets_core, rename_project_environment_core,
    rename_project_environment_secret_core, rename_project_secret_core,
    set_project_environment_secret_core, set_project_secret_core,
};
use super::{
    SECRET_BINDING_UNAVAILABLE, SECRET_BOUND_RENAME, SECRET_VALUE_REQUIRED, list_secrets_core,
    list_user_secrets_core, preview_workload_secret_resolution_core, rename_secret_core,
    rename_user_secret_core, set_secret_core, set_user_secret_core,
};
use crate::worker::secrets::{BindingWrite, SecretStore};

const VALUE: &str = "synthetic-bound-core-value";
const RESERVED: &str = "openbao.sandbox.example.dev";

/// One organization with an owner, an admin and a member, and one secret
/// project. Every identifier is 32 lowercase hex digits, as stored IDs are,
/// so a secret here has a slot (#4003); they share the fixture's prefix.
struct Fixture {
    state: ApiState,
    id: String,
    project_id: String,
}

impl Fixture {
    async fn new() -> Self {
        let url = std::env::var("TEST_DATABASE_URL")
            .expect("secret binding core tests require the disposable TEST_DATABASE_URL");
        codewire_server_core::migrate::ensure_schema(&url)
            .await
            .unwrap();
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(5)
            .connect(&url)
            .await
            .unwrap();
        let mut state = super::super::test_state::offline(pool.clone()).await;
        state.secrets = Arc::new(
            SecretStore::new_for_test(pool.clone(), Arc::new(TestKekProvider))
                .with_reserved_for_test(ReservedHosts::new([RESERVED]).unwrap()),
        );
        let id = format!("{}000", fixture_prefix(&Uuid::new_v4()));
        for role in ["owner", "admin", "member"] {
            let user_id = user_id(&id, role);
            sqlx::query(
                "INSERT INTO users (id, email, name, email_verified) \
                 VALUES ($1, $2, 'Bound secret core test', true)",
            )
            .bind(&user_id)
            .bind(format!("{user_id}@example.test"))
            .execute(&pool)
            .await
            .unwrap();
        }
        sqlx::query(
            "INSERT INTO organizations (id, name, slug, created_by) \
             VALUES ($1, 'Bound secret core test', $1, $2)",
        )
        .bind(&id)
        .bind(user_id(&id, "owner"))
        .execute(&pool)
        .await
        .unwrap();
        for role in ["owner", "admin", "member"] {
            sqlx::query(
                "INSERT INTO org_members (id, org_id, user_id, role) VALUES ($3, $1, $3, $2)",
            )
            .bind(&id)
            .bind(role)
            .bind(user_id(&id, role))
            .execute(&pool)
            .await
            .unwrap();
        }
        let project_id: String = sqlx::query_scalar(
            "INSERT INTO secret_projects (org_id, name) VALUES ($1, 'bound') RETURNING id",
        )
        .bind(&id)
        .fetch_one(&pool)
        .await
        .unwrap();
        Self {
            state,
            id,
            project_id,
        }
    }

    fn user(&self, role: &str) -> AuthUser {
        AuthUser {
            user_id: user_id(&self.id, role),
            org_id: None,
            is_admin: false,
            via_api_key: false,
        }
    }

    async fn assert_no_unresolved_leases(&self) {
        let unresolved = unresolved_organization_mutation_leases(&self.state.pool, &self.id)
            .await
            .unwrap();
        assert!(unresolved.is_empty(), "{unresolved:?}");
    }

    async fn cleanup(self) {
        let pool = &self.state.pool;
        let mut paths = vec![
            format!("/org-secrets/{}", self.id),
            format!("/projects/{}/{}", self.id, self.project_id),
        ];
        paths.extend(
            ["owner", "admin", "member"].map(|role| format!("/users/{}", user_id(&self.id, role))),
        );
        for path in paths {
            self.state.secrets.delete_path(&path).await.unwrap();
        }
        for (table, column) in [
            ("organization_mutation_leases", "organization_id"),
            ("secret_projects", "org_id"),
            ("organizations", "id"),
        ] {
            sqlx::query(sqlx::AssertSqlSafe(format!(
                "DELETE FROM {table} WHERE {column} = $1"
            )))
            .bind(&self.id)
            .execute(pool)
            .await
            .unwrap();
        }
        sqlx::query("DELETE FROM users WHERE id = ANY($1)")
            .bind(["owner", "admin", "member"].map(|role| user_id(&self.id, role)))
            .execute(pool)
            .await
            .unwrap();
        pool.close().await;
    }
}

/// The first 29 hex digits of `seed`: the fixture's IDs add three more.
fn fixture_prefix(seed: &Uuid) -> String {
    seed.simple().to_string()[..29].to_owned()
}

/// The ID of the fixture's member with `role`, beside its organization `id`.
fn user_id(id: &str, role: &str) -> String {
    let suffix = match role {
        "owner" => "001",
        "admin" => "002",
        "member" => "003",
        _ => panic!("no fixture member {role}"),
    };
    format!("{}{suffix}", &id[..29])
}

fn binding(hosts: &[&str]) -> StoredBinding {
    StoredBinding {
        hosts: hosts.iter().map(|host| (*host).to_owned()).collect(),
        presentation: StoredPresentation::Header {
            headers: vec!["Authorization".into()],
            scheme: Some("Bearer".into()),
        },
        prefix: None,
        preset: None,
    }
}

fn bind(hosts: &[&str]) -> BindingWrite {
    BindingWrite::Bind(binding(hosts))
}

/// The status and code of a refusal, and its text.
fn refusal(result: Result<(), AppError>) -> (StatusCode, &'static str, String) {
    match result.unwrap_err() {
        AppError::Coded {
            status,
            code,
            detail,
        } => (status, code, detail.into_owned()),
        other => (other.status(), "", other.to_string()),
    }
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn db_organization_secrets_bind_for_owners_and_admins_only() {
    let fixture = Fixture::new().await;
    let state = &fixture.state;
    let (owner, admin, member) = (
        fixture.user("owner"),
        fixture.user("admin"),
        fixture.user("member"),
    );
    let org = fixture.id.as_str();
    let two_hosts = ["api.fancy.com", "uploads.fancy.com"];

    assert_eq!(
        refusal(set_secret_core(state, &member, org, "TOKEN", VALUE, bind(&two_hosts)).await).0,
        StatusCode::FORBIDDEN
    );
    set_secret_core(state, &owner, org, "TOKEN", VALUE, bind(&two_hosts))
        .await
        .unwrap();
    assert_eq!(
        refusal(set_secret_core(state, &member, org, "TOKEN", "", bind(&["api.fancy.com"])).await)
            .0,
        StatusCode::FORBIDDEN,
        "a member changes no binding, even one that needs no value"
    );
    set_secret_core(state, &admin, org, "TOKEN", "", bind(&["api.fancy.com"]))
        .await
        .unwrap();

    set_secret_core(state, &admin, org, "TOKEN", "", bind(&two_hosts))
        .await
        .unwrap();
    set_secret_core(state, &admin, org, "TOKEN", "", bind(&["api.fancy.com"]))
        .await
        .unwrap();

    let (status, code, detail) =
        refusal(set_secret_core(state, &admin, org, "TOKEN", "", BindingWrite::Plain).await);
    assert_eq!(
        (status, code),
        (StatusCode::BAD_REQUEST, SECRET_VALUE_REQUIRED)
    );
    assert_eq!(
        detail,
        "making a secret plain needs the secret's value again"
    );
    let (status, code, detail) =
        refusal(set_secret_core(state, &owner, org, "OTHER", VALUE, bind(&[RESERVED])).await);
    assert_eq!(
        (status, code),
        (StatusCode::BAD_REQUEST, "bound_host_reserved")
    );
    assert_eq!(
        detail,
        format!("{RESERVED} can't be bound: Codewire serves it itself")
    );
    let (status, code, detail) =
        refusal(rename_secret_core(state, &owner, org, "TOKEN", "RENAMED").await);
    assert_eq!(
        (status, code),
        (StatusCode::BAD_REQUEST, SECRET_BOUND_RENAME)
    );
    assert_eq!(
        detail,
        "a bound secret can't be renamed; set the new key with its value, then delete the old one"
    );
    fixture.assert_no_unresolved_leases().await;

    let listed = list_secrets_core(state, &member, org)
        .await
        .unwrap()
        .secrets;
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].key, "TOKEN");
    assert_eq!(listed[0].binding, Some(binding(&["api.fancy.com"])));
    assert_eq!(listed[0].binding_generation, 1);
    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn db_an_empty_value_for_a_plain_secret_is_refused_as_before() {
    let fixture = Fixture::new().await;
    let state = &fixture.state;
    let owner = fixture.user("owner");
    let org = fixture.id.as_str();
    set_secret_core(state, &owner, org, "PLAIN", VALUE, BindingWrite::Keep)
        .await
        .unwrap();
    for write in [BindingWrite::Keep, BindingWrite::Plain] {
        let (status, code, detail) =
            refusal(set_secret_core(state, &owner, org, "PLAIN", "", write).await);
        assert_eq!((status, code), (StatusCode::BAD_REQUEST, ""));
        assert!(
            detail.contains("secret value must be non-empty"),
            "{detail}"
        );
    }
    fixture.assert_no_unresolved_leases().await;
    let listed = list_secrets_core(state, &owner, org).await.unwrap().secrets;
    assert_eq!(
        (listed[0].binding.as_ref(), listed[0].binding_generation),
        (None, 0)
    );
    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn db_project_secrets_bind_for_owners_and_admins_only() {
    let fixture = Fixture::new().await;
    let state = &fixture.state;
    let (owner, member) = (fixture.user("owner"), fixture.user("member"));
    let (org, project) = (fixture.id.as_str(), fixture.project_id.as_str());
    let hosts = ["api.fancy.com"];

    assert_eq!(
        refusal(
            set_project_secret_core(state, &member, org, project, "TOKEN", VALUE, bind(&hosts))
                .await
        )
        .0,
        StatusCode::FORBIDDEN
    );
    let (_, code, _) = refusal(
        set_project_secret_core(state, &owner, org, project, "TOKEN", "", bind(&hosts)).await,
    );
    assert_eq!(code, SECRET_VALUE_REQUIRED);
    set_project_secret_core(state, &owner, org, project, "TOKEN", VALUE, bind(&hosts))
        .await
        .unwrap();
    let (_, code, _) = refusal(
        set_project_secret_core(
            state,
            &owner,
            org,
            project,
            "TOKEN",
            "",
            BindingWrite::Plain,
        )
        .await,
    );
    assert_eq!(
        code, SECRET_VALUE_REQUIRED,
        "making it plain needs the value"
    );
    let (_, code, _) =
        refusal(rename_project_secret_core(state, &owner, org, project, "TOKEN", "RENAMED").await);
    assert_eq!(code, SECRET_BOUND_RENAME);
    fixture.assert_no_unresolved_leases().await;

    let listed = list_project_secrets_core(state, &member, org, project)
        .await
        .unwrap()
        .secrets;
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].binding, Some(binding(&hosts)));
    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn db_a_personal_secret_binds_for_its_user() {
    let fixture = Fixture::new().await;
    let state = &fixture.state;
    let user = fixture.user("member");
    let hosts = ["api.fancy.com", "uploads.fancy.com"];

    let (_, code, _) = refusal(set_user_secret_core(state, &user, "TOKEN", "", bind(&hosts)).await);
    assert_eq!(code, SECRET_VALUE_REQUIRED);
    set_user_secret_core(state, &user, "TOKEN", VALUE, bind(&hosts))
        .await
        .unwrap();
    set_user_secret_core(state, &user, "TOKEN", "", bind(&["api.fancy.com"]))
        .await
        .unwrap();
    let (status, code, _) =
        refusal(set_user_secret_core(state, &user, "OTHER", VALUE, bind(&["github.com"])).await);
    assert_eq!(
        (status, code),
        (StatusCode::BAD_REQUEST, "bound_host_provider")
    );
    let (_, code, _) = refusal(rename_user_secret_core(state, &user, "TOKEN", "RENAMED").await);
    assert_eq!(code, SECRET_BOUND_RENAME);

    let listed = list_user_secrets_core(state, &user).await.unwrap().secrets;
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].binding, Some(binding(&["api.fancy.com"])));
    assert!(
        list_user_secrets_core(state, &fixture.user("owner"))
            .await
            .unwrap()
            .secrets
            .is_empty(),
        "another user sees none of it"
    );
    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn db_binding_is_refused_while_host_bound_secrets_are_off() {
    let mut fixture = Fixture::new().await;
    let pool = fixture.state.pool.clone();
    fixture.state.secrets = Arc::new(
        SecretStore::new_for_test(pool, Arc::new(TestKekProvider))
            .with_bound_secrets_for_test(false),
    );
    let state = &fixture.state;
    let owner = fixture.user("owner");
    let org = fixture.id.as_str();
    let (status, code, _) = refusal(
        set_secret_core(state, &owner, org, "TOKEN", VALUE, bind(&["api.fancy.com"])).await,
    );
    assert_eq!(
        (status, code),
        (StatusCode::BAD_REQUEST, SECRET_BINDING_UNAVAILABLE)
    );
    set_secret_core(state, &owner, org, "TOKEN", VALUE, BindingWrite::Keep)
        .await
        .unwrap();
    let listed = list_secrets_core(state, &owner, org).await.unwrap().secrets;
    assert_eq!(
        listed
            .iter()
            .find(|secret| secret.key == "TOKEN")
            .unwrap()
            .binding,
        None
    );
}

/// A set whose stored ID isn't its kind's spelling has no slot, so binding
/// one of its secrets is refused and changes nothing (#4003).
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn db_binding_is_refused_in_a_set_with_no_slot() {
    let fixture = Fixture::new().await;
    let state = &fixture.state;
    let seeded = AuthUser {
        user_id: format!("seeded-{}", fixture.id),
        org_id: None,
        is_admin: false,
        via_api_key: false,
    };
    sqlx::query(
        "INSERT INTO users (id, email, name, email_verified) \
         VALUES ($1, $1 || '@example.test', 'Seeded owner', true)",
    )
    .bind(&seeded.user_id)
    .execute(&state.pool)
    .await
    .unwrap();
    let (status, code, _) = refusal(
        set_user_secret_core(state, &seeded, "TOKEN", VALUE, bind(&["api.fancy.com"])).await,
    );
    assert_eq!(
        (status, code),
        (StatusCode::BAD_REQUEST, SECRET_BINDING_UNAVAILABLE)
    );
    assert!(
        list_user_secrets_core(state, &seeded)
            .await
            .unwrap()
            .secrets
            .is_empty(),
        "the refused bind stored nothing"
    );
    set_user_secret_core(state, &seeded, "TOKEN", VALUE, BindingWrite::Keep)
        .await
        .unwrap();
    state
        .secrets
        .delete_path(&format!("/users/{}", seeded.user_id))
        .await
        .unwrap();
    sqlx::query("DELETE FROM users WHERE id = $1")
        .bind(&seeded.user_id)
        .execute(&state.pool)
        .await
        .unwrap();
    fixture.cleanup().await;
}

/// Project environments CRUD, running-Sandbox delete guard, start refusal after
/// delete (`secrets_environment_missing`), preview precedence, and project
/// deletion cleaning `/environments/*` secrets (#6314).
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn db_project_environments_crud_precedence_guards_and_cascade_cleanup() {
    use codewire_workload_secrets::WorkloadSecretSource;

    let fixture = Fixture::new().await;
    let state = &fixture.state;
    let owner = fixture.user("owner");
    let member = fixture.user("member");
    let org = fixture.id.as_str();
    let project_id = fixture.project_id.as_str();

    // Member cannot create a project environment.
    let (status, _, _) = refusal(
        create_project_environment_core(state, &member, org, project_id, "prod")
            .await
            .map(|_| ()),
    );
    assert_eq!(status, StatusCode::FORBIDDEN);

    let prod = create_project_environment_core(state, &owner, org, project_id, "prod")
        .await
        .unwrap();
    assert_eq!(prod.name, "prod");
    assert_eq!(prod.secret_count, 0);

    // Case-insensitive duplicate is refused.
    let (status, _, _) = refusal(
        create_project_environment_core(state, &owner, org, project_id, "PROD")
            .await
            .map(|_| ()),
    );
    assert_eq!(status, StatusCode::CONFLICT);

    // Set secrets at every tier and check preview precedence:
    // Organization < Project < ProjectEnvironment < User < ExplicitEnvironment.
    set_secret_core(state, &owner, org, "ORG_ONLY", VALUE, BindingWrite::Keep)
        .await
        .unwrap();
    set_secret_core(state, &owner, org, "SHARED", VALUE, BindingWrite::Keep)
        .await
        .unwrap();
    set_project_secret_core(
        state,
        &owner,
        org,
        project_id,
        "PROJ_ONLY",
        VALUE,
        BindingWrite::Keep,
    )
    .await
    .unwrap();
    set_project_secret_core(
        state,
        &owner,
        org,
        project_id,
        "SHARED",
        VALUE,
        BindingWrite::Keep,
    )
    .await
    .unwrap();
    set_project_environment_secret_core(
        state,
        &owner,
        org,
        project_id,
        &prod.id,
        "SHARED",
        VALUE,
        BindingWrite::Keep,
    )
    .await
    .unwrap();
    set_project_environment_secret_core(
        state,
        &owner,
        org,
        project_id,
        &prod.id,
        "ENV_ONLY",
        VALUE,
        bind(&["api.env.example.com"]),
    )
    .await
    .unwrap();
    set_user_secret_core(state, &owner, "USER_WINS", VALUE, BindingWrite::Keep)
        .await
        .unwrap();
    set_project_environment_secret_core(
        state,
        &owner,
        org,
        project_id,
        &prod.id,
        "USER_WINS",
        VALUE,
        BindingWrite::Keep,
    )
    .await
    .unwrap();

    let preview = preview_workload_secret_resolution_core(
        state,
        &owner,
        org,
        true,
        Some(project_id),
        Some(&prod.id),
        true,
        &["EXPLICIT_WINS".into()],
    )
    .await
    .unwrap();
    let by_key: std::collections::BTreeMap<_, _> = preview
        .into_iter()
        .map(|entry| (entry.key.clone(), entry))
        .collect();
    assert_eq!(
        by_key["ORG_ONLY"].source,
        WorkloadSecretSource::Organization
    );
    assert_eq!(by_key["PROJ_ONLY"].source, WorkloadSecretSource::Project);
    assert_eq!(
        by_key["SHARED"].source,
        WorkloadSecretSource::ProjectEnvironment
    );
    assert_eq!(
        by_key["SHARED"].overridden_sources,
        vec![
            WorkloadSecretSource::Organization,
            WorkloadSecretSource::Project
        ]
    );
    assert_eq!(
        by_key["ENV_ONLY"].source,
        WorkloadSecretSource::ProjectEnvironment
    );
    assert_eq!(by_key["USER_WINS"].source, WorkloadSecretSource::User);
    assert_eq!(
        by_key["USER_WINS"].overridden_sources,
        vec![WorkloadSecretSource::ProjectEnvironment]
    );
    assert_eq!(
        by_key["EXPLICIT_WINS"].source,
        WorkloadSecretSource::ExplicitEnvironment
    );

    // Rename and list env secrets.
    rename_project_environment_secret_core(
        state,
        &owner,
        org,
        project_id,
        &prod.id,
        "SHARED",
        "SHARED_RENAMED",
    )
    .await
    .unwrap();
    let env_secrets =
        list_project_environment_secrets_core(state, &member, org, project_id, &prod.id)
            .await
            .unwrap()
            .secrets;
    assert!(env_secrets.iter().any(|s| s.key == "SHARED_RENAMED"));
    assert!(
        env_secrets
            .iter()
            .find(|s| s.key == "ENV_ONLY")
            .unwrap()
            .binding
            .is_some()
    );
    delete_project_environment_secret_core(state, &owner, org, project_id, &prod.id, "USER_WINS")
        .await
        .unwrap();

    // Rename the environment itself.
    let renamed =
        rename_project_environment_core(state, &owner, org, project_id, &prod.id, "production")
            .await
            .unwrap();
    assert_eq!(renamed.name, "production");

    // Seed a running Sandbox selecting this project environment.
    let preset_id = Uuid::new_v4().to_string();
    let sandbox_id = Uuid::new_v4().to_string();
    let project_spec = serde_json::json!({
        "schema_version": 1,
        "secrets": {
            "project": format!("platform:id:{project_id}"),
            "environment": format!("platform:id:{}", prod.id),
            "organization": false
        }
    });
    sqlx::query(
        "INSERT INTO environment_presets (id, org_id, name, build_status, project_spec) \
         VALUES ($1, $2, 'test-preset', 'ready', $3)",
    )
    .bind(&preset_id)
    .bind(org)
    .bind(&project_spec)
    .execute(&state.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO environments (id, org_id, created_by, preset_id, type, name, state, desired_state, project_spec) \
         VALUES ($1, $2, $3, $4, 'sandbox', 'api-prod', 'running', 'started', $5)",
    )
    .bind(&sandbox_id)
    .bind(org)
    .bind(&owner.user_id)
    .bind(&preset_id)
    .bind(&project_spec)
    .execute(&state.pool)
    .await
    .unwrap();

    // List reports selected_by = [api-prod] and secret_count = 2.
    let listed = list_project_environments_core(state, &member, org, project_id)
        .await
        .unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].name, "production");
    assert_eq!(listed[0].secret_count, 2);
    assert_eq!(listed[0].selected_by.len(), 1);
    assert_eq!(listed[0].selected_by[0].name, "api-prod");

    // Start guard passes while environment exists.
    require_selected_secret_project_environment(&state.pool, org, &sandbox_id)
        .await
        .unwrap();

    // Deleting without force is refused while a running Sandbox selects it.
    let (status, _, detail) = refusal(
        delete_project_environment_core(state, &owner, org, project_id, &prod.id, false).await,
    );
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(
        detail.contains("api-prod"),
        "detail should name running sandbox: {detail}"
    );

    // Deleting with force succeeds and removes its secret rows.
    delete_project_environment_core(state, &owner, org, project_id, &prod.id, true)
        .await
        .unwrap();

    // Start guard now refuses with secrets_environment_missing (412).
    let (status, code, _) =
        refusal(require_selected_secret_project_environment(&state.pool, org, &sandbox_id).await);
    assert_eq!(
        (status, code),
        (
            StatusCode::PRECONDITION_FAILED,
            "secrets_environment_missing"
        )
    );

    // Create a second environment, store a secret in it, then delete the whole
    // project and verify `/environments/*` tenant_secrets rows are cleaned up!
    let stg = create_project_environment_core(state, &owner, org, project_id, "stg")
        .await
        .unwrap();
    set_project_environment_secret_core(
        state,
        &owner,
        org,
        project_id,
        &stg.id,
        "STG_KEY",
        VALUE,
        BindingWrite::Keep,
    )
    .await
    .unwrap();
    // An orphan environment ref without a canonical `platform:id:` project ref
    // must fail closed even while the environment row exists.
    for orphan_spec in [
        serde_json::json!({
            "secrets": { "environment": format!("platform:id:{}", stg.id) }
        }),
        serde_json::json!({
            "secrets": {
                "project": "local:other",
                "environment": format!("platform:id:{}", stg.id)
            }
        }),
    ] {
        sqlx::query("UPDATE environments SET project_spec = $1 WHERE id = $2")
            .bind(orphan_spec)
            .bind(&sandbox_id)
            .execute(&state.pool)
            .await
            .unwrap();
        let (status, code, _) = refusal(
            require_selected_secret_project_environment(&state.pool, org, &sandbox_id).await,
        );
        assert_eq!(
            (status, code),
            (
                StatusCode::PRECONDITION_FAILED,
                "secrets_environment_missing"
            )
        );
    }
    sqlx::query("DELETE FROM environments WHERE id = $1")
        .bind(&sandbox_id)
        .execute(&state.pool)
        .await
        .unwrap();
    sqlx::query("DELETE FROM environment_presets WHERE id = $1")
        .bind(&preset_id)
        .execute(&state.pool)
        .await
        .unwrap();
    delete_secret_project_core(state, &owner, org, project_id)
        .await
        .unwrap();
    let remaining: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM tenant_secrets WHERE path LIKE $1")
            .bind(format!("/projects/{org}/{project_id}%"))
            .fetch_one(&state.pool)
            .await
            .unwrap();
    assert_eq!(
        remaining, 0,
        "deleting project must delete /environments/* secrets"
    );

    fixture.assert_no_unresolved_leases().await;
    fixture.cleanup().await;
}
