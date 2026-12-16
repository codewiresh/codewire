//! Multi-region placement, regional preview URLs, and cross-region snapshot/fork
//! locality verified against real PostgreSQL (#7668).

use std::time::Duration;

use axum::http::StatusCode;
use codewire_server_core::AppError;
use codewire_server_core::auth::AuthUser;

use crate::api::create::admit_source_snapshot;
use crate::api::environments::{
    EnvironmentVisibility, ListEnvironmentsQuery, get_environment_core, list_environments_core,
};
use crate::api::forks::{ForkEnvironmentBody, admit_fork_environment};
use crate::api::ports::list_ports_core;
use crate::api::regions::RegionRegistry;
use crate::api::runtime_lease_test_support::LeaseFixture;
use crate::api::test_state;

const BOUND: Duration = Duration::from_secs(30);

fn user(id: &str) -> AuthUser {
    AuthUser {
        user_id: id.to_owned(),
        org_id: None,
        is_admin: false,
        via_api_key: false,
    }
}

#[tokio::test]
#[ignore = "requires disposable TEST_DATABASE_URL; run by the database capability gate"]
async fn db_region_filtering_regional_previews_and_cross_region_rejections() {
    let db_url = std::env::var("TEST_DATABASE_URL").expect("TEST_DATABASE_URL is required");
    codewire_server_core::migrate::ensure_schema(&db_url)
        .await
        .expect("ensure schema");
    let fixture = LeaseFixture::seed("synthetic-region-model").await;
    let org_id = fixture.id.as_str();
    let owner = user(org_id);

    let mut state = test_state::offline(fixture.pool.clone()).await;
    state.preview_base_domain = "cwpreview.sh".to_owned();
    state.regions = RegionRegistry::with_eu_and_us("cwpreview.sh", "us.cwpreview.sh");

    // Seed one EU sandbox and one US sandbox with ports, snapshots, and a running
    // intercepted standard binding on the US sandbox so live fork admission can run.
    let eu_env_id = format!("euenv-{}", org_id);
    let us_env_id = format!("usenv-{}", org_id);
    let eu_snap_id = format!("eusnp-{}", org_id);
    let us_snap_id = format!("ussnp-{}", org_id);
    let eu_port_id = format!("euprt-{}", org_id);
    let us_port_id = format!("usprt-{}", org_id);

    sqlx::query(
        r#"INSERT INTO environments
               (id, org_id, created_by, preset_id, name, type, state, desired_state,
                cpu_millicores, memory_mb, disk_gb, isolation_tier, runtime_profile,
                project_spec, region, cell_id)
           VALUES
               ($1, $3, $3, $3, 'eu-box', 'sandbox', 'running', 'started',
                2000, 4096, 60, 'standard', 'standard',
                '{"schema_version":1,"working_directory":"/workspace"}'::jsonb,
                'eu', 'eu-1'),
               ($2, $3, $3, $3, 'us-box', 'sandbox', 'running', 'started',
                2000, 4096, 60, 'standard', 'standard',
                '{"schema_version":1,"working_directory":"/workspace"}'::jsonb,
                'us', 'us-1')"#,
    )
    .bind(&eu_env_id)
    .bind(&us_env_id)
    .bind(org_id)
    .execute(&fixture.pool)
    .await
    .unwrap();

    sqlx::query(
        r#"INSERT INTO environment_ports (id, environment_id, port, label, access)
           VALUES ($1, $3, 3000, 'web', 'public'),
                  ($2, $4, 3000, 'web', 'public')"#,
    )
    .bind(&eu_port_id)
    .bind(&us_port_id)
    .bind(&eu_env_id)
    .bind(&us_env_id)
    .execute(&fixture.pool)
    .await
    .unwrap();

    sqlx::query(
        r#"INSERT INTO hosted_snapshots
               (id, org_id, created_by, source_environment_id, name, state, size_bytes, region, cell_id)
           VALUES
               ($1, $3, $3, $4, 'eu-snap', 'ready', 64424509440, 'eu', 'eu-1'),
               ($2, $3, $3, $5, 'us-snap', 'ready', 64424509440, 'us', 'us-1')"#,
    )
    .bind(&eu_snap_id)
    .bind(&us_snap_id)
    .bind(org_id)
    .bind(&eu_env_id)
    .bind(&us_env_id)
    .execute(&fixture.pool)
    .await
    .unwrap();

    // 1. ListEnvironments filters by region.
    let us_only = tokio::time::timeout(
        BOUND,
        list_environments_core(
            &state,
            &owner,
            org_id,
            ListEnvironmentsQuery {
                env_type: String::new(),
                state: String::new(),
                include_destroyed: false,
                include_failed_creates: false,
                labels: Default::default(),
                descendant_of: None,
                region: "us".to_owned(),
            },
        ),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(us_only.len(), 1);
    assert_eq!(us_only[0].id, us_env_id);
    assert_eq!(us_only[0].region, "us");
    assert_eq!(us_only[0].cell_id, "us-1");

    // 2. Regional preview URLs: EU uses *.cwpreview.sh, US uses *.us.cwpreview.sh.
    let eu_env = get_environment_core(&state, &owner, org_id, &eu_env_id)
        .await
        .unwrap();
    let us_env = get_environment_core(&state, &owner, org_id, &us_env_id)
        .await
        .unwrap();
    assert_eq!(eu_env.region, "eu");
    assert_eq!(us_env.region, "us");
    assert!(
        eu_env.ports[0].preview_url.ends_with(".cwpreview.sh")
            && !eu_env.ports[0].preview_url.ends_with(".us.cwpreview.sh"),
        "EU preview URL must use EU base domain: {}",
        eu_env.ports[0].preview_url
    );
    assert!(
        us_env.ports[0].preview_url.ends_with(".us.cwpreview.sh"),
        "US preview URL must use US base domain: {}",
        us_env.ports[0].preview_url
    );
    let us_ports = list_ports_core(&state, &owner, org_id, &us_env_id)
        .await
        .unwrap();
    assert_eq!(us_ports[0].preview_url, us_env.ports[0].preview_url);

    // 3. Cross-region snapshot restore is rejected with 400; omitted region inherits US.
    {
        let mut tx = fixture.pool.begin().await.unwrap();
        let err =
            admit_source_snapshot(&mut tx, org_id, org_id, &eu_snap_id, 120, None, Some("us"))
                .await
                .unwrap_err();
        assert!(
            matches!(
                err,
                AppError::Coded {
                    status: StatusCode::BAD_REQUEST,
                    code: "cross_region_not_supported",
                    ..
                }
            ),
            "cross-region snapshot restore must return 400 cross_region_not_supported, got {err:?}"
        );
        tx.rollback().await.unwrap();
    }
    {
        let mut tx = fixture.pool.begin().await.unwrap();
        let admitted = admit_source_snapshot(&mut tx, org_id, org_id, &us_snap_id, 120, None, None)
            .await
            .unwrap();
        assert_eq!(admitted.region, "us");
        assert_eq!(admitted.cell_id, "us-1");
        tx.rollback().await.unwrap();
    }

    // 4. Fork locality: cross-region fork returns 400; default fork inherits (us, us-1).
    let pod_uid = uuid::Uuid::new_v4().to_string();
    let claim_uid = uuid::Uuid::new_v4().to_string();
    let sandbox_uid = uuid::Uuid::new_v4().to_string();
    sqlx::query(
        r#"INSERT INTO sandbox_workspace_bindings
               (environment_id, pod_uid, namespace, pod_name, claim_uid, sandbox_uid,
                operation_generation, managed_credential_clients, credential_scope, interception)
           VALUES ($1, $2, 'sandboxes', 'pod-us', $3, $4, 1, '', 'environment', true)"#,
    )
    .bind(&us_env_id)
    .bind(&pod_uid)
    .bind(&claim_uid)
    .bind(&sandbox_uid)
    .execute(&fixture.pool)
    .await
    .unwrap();
    sqlx::query(
        r#"INSERT INTO sandbox_environment_backend
               (environment_id, namespace, sandbox_claim_name, sandbox_claim_uid,
                pod_name, pod_uid, bound_at)
           VALUES ($1, 'sandboxes', 'claim-us', $2, 'pod-us', $3, now())"#,
    )
    .bind(&us_env_id)
    .bind(&claim_uid)
    .bind(&pod_uid)
    .execute(&fixture.pool)
    .await
    .unwrap();

    let cross_fork_err = admit_fork_environment(
        &fixture.pool,
        Default::default(),
        &owner,
        org_id,
        &ForkEnvironmentBody {
            source_environment_id: us_env_id.clone(),
            name: Some("cross-region-fork".to_owned()),
            ttl_seconds: None,
            project_spec: None,
            expected_profile_revision: None,
            confirm_personal_credentials: false,
            confirm_personal_secrets: false,
            confirmed_with: Default::default(),
            omit_application_previews: false,
            network: None,
            mesh_credential: None,
            network_policy: None,
            request_id: None,
            idle_stop_seconds: None,
            idle_suspend_seconds: None,
            idle_hibernate_seconds: None,
            labels: Default::default(),
            visibility: EnvironmentVisibility::Private,
            region: Some("eu".to_owned()),
        },
    )
    .await
    .unwrap_err();
    assert!(
        matches!(
            cross_fork_err,
            AppError::Coded {
                status: StatusCode::BAD_REQUEST,
                code: "cross_region_not_supported",
                ..
            }
        ),
        "cross-region fork must return 400 cross_region_not_supported, got {cross_fork_err:?}"
    );

    let (forked_env, capture_id, _source_name) = admit_fork_environment(
        &fixture.pool,
        Default::default(),
        &owner,
        org_id,
        &ForkEnvironmentBody {
            source_environment_id: us_env_id.clone(),
            name: Some("same-region-fork".to_owned()),
            ttl_seconds: None,
            project_spec: None,
            expected_profile_revision: None,
            confirm_personal_credentials: false,
            confirm_personal_secrets: false,
            confirmed_with: Default::default(),
            omit_application_previews: false,
            network: None,
            mesh_credential: None,
            network_policy: None,
            request_id: None,
            idle_stop_seconds: None,
            idle_suspend_seconds: None,
            idle_hibernate_seconds: None,
            labels: Default::default(),
            visibility: EnvironmentVisibility::Private,
            region: None,
        },
    )
    .await
    .unwrap();
    assert_eq!(forked_env.region, "us");
    assert_eq!(forked_env.cell_id, "us-1");
    let (cap_region, cap_cell): (String, String) =
        sqlx::query_as("SELECT region, cell_id FROM environment_fork_captures WHERE id = $1")
            .bind(&capture_id)
            .fetch_one(&fixture.pool)
            .await
            .unwrap();
    assert_eq!(cap_region, "us");
    assert_eq!(cap_cell, "us-1");

    sqlx::query("DELETE FROM environment_fork_captures WHERE org_id = $1")
        .bind(org_id)
        .execute(&fixture.pool)
        .await
        .unwrap();
    sqlx::query("DELETE FROM hosted_snapshots WHERE org_id = $1")
        .bind(org_id)
        .execute(&fixture.pool)
        .await
        .unwrap();
    sqlx::query("DELETE FROM environments WHERE org_id = $1")
        .bind(org_id)
        .execute(&fixture.pool)
        .await
        .unwrap();
    fixture.cleanup().await;
}
