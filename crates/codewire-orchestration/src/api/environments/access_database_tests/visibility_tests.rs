//! Database proof for Sandbox visibility (`private` vs `organization`):
//! permission matrix, lifecycle billing gate, list filtering, visibility
//! updates, and stream revocation when switching `organization` to `private`.

use std::time::Duration;

use codewire_server_core::revocation::{Admitted, Fence, Revocation};

use super::super::*;
use crate::api::runtime_lease_test_support::LeaseFixture;

fn session(user_id: &str) -> AuthUser {
    AuthUser {
        user_id: user_id.to_string(),
        org_id: None,
        is_admin: false,
        via_api_key: false,
    }
}

async fn execute(pool: &PgPool, sql: &str, binds: &[&str]) {
    let mut query = sqlx::query(sqlx::AssertSqlSafe(sql));
    for value in binds {
        query = query.bind(*value);
    }
    query.execute(pool).await.unwrap();
}

async fn can_access(
    pool: &PgPool,
    user: &AuthUser,
    env_id: &str,
    org_id: &str,
    perm: &str,
) -> bool {
    match require_environment_access(pool, user, env_id, org_id, perm, "access denied").await {
        Ok(()) => true,
        Err(error) => {
            assert!(error.is_forbidden(), "unexpected error: {error:?}");
            false
        }
    }
}

async fn can_lifecycle(pool: &PgPool, user: &AuthUser, env_id: &str, org_id: &str) -> bool {
    match require_environment_lifecycle_access(pool, user, env_id, org_id, "access denied").await {
        Ok(()) => true,
        Err(error) => {
            assert!(error.is_forbidden(), "unexpected error: {error:?}");
            false
        }
    }
}

async fn can_cw_runtime_operator(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    env_id: &str,
) -> bool {
    let mut tx = state.pool.begin().await.unwrap();
    let res = lock_cw_runtime_operator_in(
        &mut tx,
        user,
        org_id,
        env_id,
        state.confidential_storage_flags,
    )
    .await;
    tx.rollback().await.unwrap();
    match res {
        Ok(()) => true,
        Err(error) => {
            assert!(error.is_forbidden(), "unexpected error: {error:?}");
            false
        }
    }
}

#[tokio::test]
#[ignore = "requires disposable TEST_DATABASE_URL; run by the database capability gate"]
async fn db_visibility_matrix_listing_mutation_and_stream_revocation() {
    let fixture = LeaseFixture::seed("synthetic-env-visibility").await;
    let id = fixture.id.clone();
    let org_id = id.as_str();
    let creator_id = id.as_str();
    let env_id = id.as_str();
    let admin_id = format!("{id}-admin");
    let member_id = format!("{id}-member");
    let other_env_id = format!("{id}-org-env");

    // Seed an org admin and a regular org member alongside the creator.
    for (uid, role) in [(admin_id.as_str(), "admin"), (member_id.as_str(), "member")] {
        execute(
            &fixture.pool,
            "INSERT INTO users (id, email, name, email_verified, enabled) \
             VALUES ($1, $1 || '@example.test', $1, true, true)",
            &[uid],
        )
        .await;
        execute(
            &fixture.pool,
            "INSERT INTO org_members (id, org_id, user_id, role) VALUES ($1, $2, $1, $3)",
            &[uid, org_id, role],
        )
        .await;
    }
    // Create a second Sandbox that starts as `organization`-visible.
    execute(
        &fixture.pool,
        "INSERT INTO environments (id, org_id, created_by, preset_id, name, type, state, \
            desired_state, project_spec, visibility) \
         VALUES ($1, $2, $3, $4, 'shared-box', 'sandbox', 'running', 'started', \
            '{\"schema_version\":1,\"working_directory\":\"/workspace\"}'::jsonb, 'organization')",
        &[other_env_id.as_str(), org_id, creator_id, id.as_str()],
    )
    .await;

    let creator = session(creator_id);
    let admin = session(&admin_id);
    let member = session(&member_id);
    let state = crate::api::test_state::offline(fixture.pool.clone()).await;

    // 1. Default (`private`) Sandbox matrix.
    for perm in ["viewer", "operator", "owner"] {
        assert!(can_access(&fixture.pool, &creator, env_id, org_id, perm).await);
        assert!(!can_access(&fixture.pool, &member, env_id, org_id, perm).await);
    }
    assert!(can_access(&fixture.pool, &admin, env_id, org_id, "viewer").await);
    assert!(!can_access(&fixture.pool, &admin, env_id, org_id, "operator").await);
    assert!(!can_access(&fixture.pool, &admin, env_id, org_id, "owner").await);
    // Org admin retains Stop/Delete lifecycle governance on Private Sandboxes,
    // but is fenced out of cw-runtime operator sessions.
    assert!(can_lifecycle(&fixture.pool, &admin, env_id, org_id).await);
    assert!(!can_lifecycle(&fixture.pool, &member, env_id, org_id).await);
    assert!(can_cw_runtime_operator(&state, &creator, org_id, env_id).await);
    assert!(!can_cw_runtime_operator(&state, &admin, org_id, env_id).await);
    assert!(!can_cw_runtime_operator(&state, &member, org_id, env_id).await);

    // 2. `organization` Sandbox matrix.
    for perm in ["viewer", "operator", "owner"] {
        assert!(can_access(&fixture.pool, &creator, &other_env_id, org_id, perm).await);
        assert!(can_access(&fixture.pool, &admin, &other_env_id, org_id, perm).await);
    }
    assert!(can_access(&fixture.pool, &member, &other_env_id, org_id, "viewer").await);
    assert!(can_access(&fixture.pool, &member, &other_env_id, org_id, "operator").await);
    assert!(!can_access(&fixture.pool, &member, &other_env_id, org_id, "owner").await);
    assert!(can_cw_runtime_operator(&state, &member, org_id, &other_env_id).await);
    assert!(can_cw_runtime_operator(&state, &admin, org_id, &other_env_id).await);

    // 3. List filtering: admin sees both, member sees only the organization Sandbox.
    let list_q = || ListEnvironmentsQuery {
        env_type: String::new(),
        state: String::new(),
        include_destroyed: false,
        include_failed_creates: false,
        labels: Default::default(),
        descendant_of: None,
        region: String::new(),
    };
    let admin_ids: Vec<String> = list_environments_core(&state, &admin, org_id, list_q())
        .await
        .unwrap()
        .into_iter()
        .map(|e| e.id)
        .collect();
    assert!(admin_ids.contains(&env_id.to_string()));
    assert!(admin_ids.contains(&other_env_id));

    let member_ids: Vec<String> = list_environments_core(&state, &member, org_id, list_q())
        .await
        .unwrap()
        .into_iter()
        .map(|e| e.id)
        .collect();
    assert!(!member_ids.contains(&env_id.to_string()));
    assert!(member_ids.contains(&other_env_id));

    // 4. Visibility mutation rules:
    // - Org admin CANNOT make another member's Private Sandbox Organization.
    let admin_promote = set_environment_visibility_core(
        &state,
        &admin,
        org_id,
        env_id,
        EnvironmentVisibility::Organization,
    )
    .await;
    assert!(admin_promote.unwrap_err().is_forbidden());

    // - Member CANNOT change visibility on either Sandbox.
    let member_change = set_environment_visibility_core(
        &state,
        &member,
        org_id,
        &other_env_id,
        EnvironmentVisibility::Private,
    )
    .await;
    assert!(member_change.unwrap_err().is_forbidden());

    // - Creator CAN switch Private -> Organization.
    let updated = set_environment_visibility_core(
        &state,
        &creator,
        org_id,
        env_id,
        EnvironmentVisibility::Organization,
    )
    .await
    .unwrap();
    assert_eq!(updated, EnvironmentVisibility::Organization);
    assert!(can_access(&fixture.pool, &member, env_id, org_id, "operator").await);

    // 5. Switching Organization -> Private ends active non-creator streams on
    //    that Sandbox immediately while keeping the creator's stream alive.
    let fence = Fence::new();
    let listener = fence.spawn_listener(fixture.pool.clone());
    let mut creator_watch = fence
        .admit(
            &fixture.pool,
            &Admitted::session(creator_id, "s-creator")
                .in_organization(org_id)
                .in_environment(&other_env_id),
            async { Ok(()) },
        )
        .await
        .unwrap();
    let mut member_watch = fence
        .admit(
            &fixture.pool,
            &Admitted::session(&member_id, "s-member")
                .in_organization(org_id)
                .in_environment(&other_env_id),
            async { Ok(()) },
        )
        .await
        .unwrap();
    let mut other_box_member_watch = fence
        .admit(
            &fixture.pool,
            &Admitted::session(&member_id, "s-member-other")
                .in_organization(org_id)
                .in_environment(env_id),
            async { Ok(()) },
        )
        .await
        .unwrap();

    // Org admin CAN restrict an Organization Sandbox back to Private.
    let locked_down = set_environment_visibility_core(
        &state,
        &admin,
        org_id,
        &other_env_id,
        EnvironmentVisibility::Private,
    )
    .await
    .unwrap();
    assert_eq!(locked_down, EnvironmentVisibility::Private);

    assert_eq!(
        tokio::time::timeout(Duration::from_secs(5), member_watch.revoked())
            .await
            .expect("member stream on restricted sandbox should be revoked"),
        Revocation::EnvironmentVisibility
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(50), creator_watch.revoked())
            .await
            .is_err(),
        "creator stream must stay alive"
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(50), other_box_member_watch.revoked())
            .await
            .is_err(),
        "member stream on a different sandbox must stay alive"
    );
    listener.abort();

    // Audit log recorded the visibility changes.
    let audit_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM audit_logs \
         WHERE action = 'environment.visibility.changed' \
           AND metadata->>'org_id' = $1",
    )
    .bind(org_id)
    .fetch_one(&fixture.pool)
    .await
    .unwrap();
    assert_eq!(audit_count, 2);

    // Cleanup extra rows before fixture cleanup.
    for (sql, binds) in [
        (
            "DELETE FROM credential_revocations WHERE org_id = $1",
            &[org_id][..],
        ),
        (
            "DELETE FROM audit_logs WHERE user_id IN ($1, $2, $3)",
            &[creator_id, admin_id.as_str(), member_id.as_str()][..],
        ),
        (
            "DELETE FROM environments WHERE id = $1",
            &[other_env_id.as_str()][..],
        ),
        (
            "DELETE FROM org_members WHERE id IN ($1, $2)",
            &[admin_id.as_str(), member_id.as_str()][..],
        ),
        (
            "DELETE FROM users WHERE id IN ($1, $2)",
            &[admin_id.as_str(), member_id.as_str()][..],
        ),
    ] {
        execute(&fixture.pool, sql, binds).await;
    }
    fixture.cleanup().await;
}
