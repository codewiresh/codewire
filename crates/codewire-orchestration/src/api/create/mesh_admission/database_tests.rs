//! Database-backed `create_environment_core` tests for server-side Mesh network
//! admission (#5639).

use axum::http::StatusCode;
use codewire_server_core::AppError;
use codewire_server_core::auth::AuthUser;

use super::PresentedMeshCredential;
use super::tests::{FakeMeshBehavior, FakeMeshServer};
use crate::api::create::{CreateEnvironmentBody, create_environment_core};
use crate::test_database_support::TestDatabase;

fn user(user_id: &str) -> AuthUser {
    AuthUser {
        user_id: user_id.to_owned(),
        org_id: None,
        is_admin: false,
        via_api_key: false,
    }
}

async fn seed_org_and_preset(db: &TestDatabase) -> anyhow::Result<()> {
    db.organization("mesh-org").await?;
    db.user("mesh-alice").await?;
    sqlx::query(
        "INSERT INTO org_members (id, org_id, user_id, role) \
         VALUES ($1, 'mesh-org', 'mesh-alice', 'member')",
    )
    .bind(uuid::Uuid::new_v4().to_string())
    .execute(&db.pool)
    .await?;
    sqlx::query(
        "INSERT INTO environment_presets (id, org_id, name, build_status, project_spec) VALUES \
         ('mesh-preset', 'mesh-org', 'Mesh Preset', 'ready', \
          '{\"schema_version\":1,\"working_directory\":\"/workspace\",\"image\":\"ghcr.io/example/dev:latest\"}'::jsonb)",
    )
    .execute(&db.pool)
    .await?;
    Ok(())
}

async fn environments_count(pool: &sqlx::PgPool) -> anyhow::Result<i64> {
    Ok(sqlx::query_scalar("SELECT count(*) FROM environments")
        .fetch_one(pool)
        .await?)
}

async fn attachments_count(pool: &sqlx::PgPool) -> anyhow::Result<i64> {
    Ok(
        sqlx::query_scalar("SELECT count(*) FROM environment_mesh_attachments")
            .fetch_one(pool)
            .await?,
    )
}

fn coded(
    result: Result<crate::api::environments::Environment, AppError>,
) -> (StatusCode, &'static str) {
    match result.expect_err("expected coded error") {
        AppError::Coded { status, code, .. } => (status, code),
        other => panic!("expected AppError::Coded, got {other:?}"),
    }
}

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_create_environment_refuses_nonexistent_non_member_and_unavailable_mesh_with_zero_writes()
-> anyhow::Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        seed_org_and_preset(&db).await?;
        let mesh =
            FakeMeshServer::start(FakeMeshBehavior::Networks(vec!["other-network".to_owned()]))
                .await;

        let mut state = crate::api::test_state::offline(db.pool.clone()).await;
        state.sandbox_cfg.mesh_public_url = "https://mesh.example.test".to_owned();
        state.mesh_network_admission = Some(mesh.client.clone());

        let alice = user("mesh-alice");
        let make_body = |network: &str, request_id: &str| CreateEnvironmentBody {
            preset_id: Some("mesh-preset".to_owned()),
            network: Some(network.to_owned()),
            request_id: Some(request_id.to_owned()),
            mesh_credential: Some(PresentedMeshCredential::Authorization(
                "Bearer cw_db_test_tok".to_owned(),
            )),
            ..Default::default()
        };

        // 1. Nonexistent network -> 404 network_not_found, zero DB rows.
        let err = Box::pin(create_environment_core(
            &state,
            &alice,
            "mesh-org",
            make_body("pentest-no-such-network", "req-mesh-nonexistent-001"),
        ))
        .await;
        assert_eq!(coded(err), (StatusCode::NOT_FOUND, "network_not_found"));
        assert_eq!(environments_count(&db.pool).await?, 0);
        assert_eq!(attachments_count(&db.pool).await?, 0);

        // 2. Caller not a member -> 404 network_not_found, zero DB rows.
        *mesh.behavior.lock().await = FakeMeshBehavior::Networks(vec![]);
        let err = Box::pin(create_environment_core(
            &state,
            &alice,
            "mesh-org",
            make_body("not-my-network", "req-mesh-nonmember-001"),
        ))
        .await;
        assert_eq!(coded(err), (StatusCode::NOT_FOUND, "network_not_found"));
        assert_eq!(environments_count(&db.pool).await?, 0);
        assert_eq!(attachments_count(&db.pool).await?, 0);

        // 3. Mesh unavailable -> 503 mesh_unavailable, zero DB rows.
        *mesh.behavior.lock().await =
            FakeMeshBehavior::Status(StatusCode::SERVICE_UNAVAILABLE, "unavailable");
        let err = Box::pin(create_environment_core(
            &state,
            &alice,
            "mesh-org",
            make_body("other-network", "req-mesh-unavailable-001"),
        ))
        .await;
        assert_eq!(
            coded(err),
            (StatusCode::SERVICE_UNAVAILABLE, "mesh_unavailable")
        );
        assert_eq!(environments_count(&db.pool).await?, 0);
        assert_eq!(attachments_count(&db.pool).await?, 0);

        // 4. Retry the same request_id after Mesh recovers and the network
        // exists: it asks Mesh again and persists the environment + attachment.
        *mesh.behavior.lock().await = FakeMeshBehavior::Networks(vec!["team-net".to_owned()]);
        let created = Box::pin(create_environment_core(
            &state,
            &alice,
            "mesh-org",
            make_body("team-net", "req-mesh-nonexistent-001"),
        ))
        .await;
        // Offline Temporal cannot start the workflow after the DB commit.
        if let Err(error) = created {
            let detail = error.to_string();
            anyhow::ensure!(
                detail.contains("failed to start environment lifecycle"),
                "expected offline temporal error after commit, got: {detail}"
            );
        }
        assert_eq!(environments_count(&db.pool).await?, 1);
        assert_eq!(attachments_count(&db.pool).await?, 1);
        let calls_after_create = mesh.calls.lock().await.len();
        assert_eq!(calls_after_create, 4);

        // 5. Idempotency replay of a succeeded create returns the stored
        // environment WITHOUT calling Mesh again.
        let replayed = Box::pin(create_environment_core(
            &state,
            &alice,
            "mesh-org",
            make_body("team-net", "req-mesh-nonexistent-001"),
        ))
        .await?;
        assert_eq!(replayed.network.as_deref(), Some("team-net"));
        assert_eq!(
            mesh.calls.lock().await.len(),
            calls_after_create,
            "idempotent replay must not call Mesh again"
        );

        Ok(())
    }
    .await;
    db.finish(result).await
}
