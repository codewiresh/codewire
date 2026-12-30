//! `require_environment_access` grants access only to current members of the
//! environment's organization. Removing a member deletes only their membership
//! row, so the creator shortcut and any old grant must not outlive it (#3254).

use super::*;
use crate::api::runtime_lease_test_support::LeaseFixture;

mod region_tests;
mod visibility_tests;

fn session(user_id: &str) -> AuthUser {
    AuthUser {
        user_id: user_id.to_string(),
        org_id: None,
        is_admin: false,
        via_api_key: false,
    }
}

fn api_key(user_id: &str, org_id: &str) -> AuthUser {
    AuthUser {
        org_id: Some(org_id.to_string()),
        via_api_key: true,
        ..session(user_id)
    }
}

async fn allowed(fixture: &LeaseFixture, user: &AuthUser, min_permission: &str) -> bool {
    match require_environment_access(
        &fixture.pool,
        user,
        &fixture.id,
        &fixture.id,
        min_permission,
        "access denied",
    )
    .await
    {
        Ok(()) => true,
        Err(error) => {
            assert!(error.is_forbidden(), "unexpected error: {error:?}");
            false
        }
    }
}

async fn execute(fixture: &LeaseFixture, sql: &str, binds: &[&str]) {
    let mut query = sqlx::query(sqlx::AssertSqlSafe(sql));
    for value in binds {
        query = query.bind(*value);
    }
    query.execute(&fixture.pool).await.unwrap();
}

#[tokio::test]
#[ignore = "requires disposable TEST_DATABASE_URL; run by the database capability gate"]
async fn db_only_current_members_reach_an_environment() {
    // The fixture's user created the environment and owns the organization.
    // Its ID is also the organization's, the environment's and the
    // membership row's.
    let fixture = LeaseFixture::seed("synthetic-environment-access").await;
    let id = fixture.id.clone();
    let peer = format!("{id}-peer");
    let (id, peer) = (id.as_str(), peer.as_str());
    execute(
        &fixture,
        "INSERT INTO users (id, email, name, email_verified) \
         VALUES ($1, $1 || '@example.test', 'Environment access peer', true)",
        &[peer],
    )
    .await;
    let creator = [session(id), api_key(id, id)];

    // A creator who is a current member keeps the creator shortcut at any role.
    execute(
        &fixture,
        "UPDATE org_members SET role = 'viewer' WHERE id = $1",
        &[id],
    )
    .await;
    for user in &creator {
        assert!(allowed(&fixture, user, "owner").await);
    }

    // Once removed, the creator is denied over a session and an org-bound key,
    // even with a grant left behind.
    execute(&fixture, "DELETE FROM org_members WHERE id = $1", &[id]).await;
    execute(
        &fixture,
        "INSERT INTO environment_access (id, environment_id, user_id, permission, granted_by) \
         VALUES ($1 || '-creator-grant', $1, $1, 'owner', $2)",
        &[id, peer],
    )
    .await;
    for user in &creator {
        assert!(!allowed(&fixture, user, "viewer").await);
    }
    let reasons: Vec<String> = sqlx::query_scalar(
        "SELECT metadata->>'reason' FROM audit_logs \
         WHERE action = 'environment.access.denied' AND user_id = $1",
    )
    .bind(id)
    .fetch_all(&fixture.pool)
    .await
    .unwrap();
    assert_eq!(reasons, ["not a member", "not a member"]);

    // On a private environment (the default), a non-creator admin only gets
    // metadata (`viewer`) access and is refused `operator`/`owner`, while a
    // regular member needs an explicit grant.
    execute(
        &fixture,
        "INSERT INTO org_members (id, org_id, user_id, role) VALUES ($2, $1, $2, 'admin')",
        &[id, peer],
    )
    .await;
    let peer_key = api_key(peer, id);
    assert!(allowed(&fixture, &peer_key, "viewer").await);
    assert!(!allowed(&fixture, &peer_key, "operator").await);
    assert!(!allowed(&fixture, &peer_key, "owner").await);
    execute(
        &fixture,
        "UPDATE environments SET visibility = 'organization' WHERE id = $1",
        &[id],
    )
    .await;
    assert!(allowed(&fixture, &peer_key, "owner").await);
    execute(
        &fixture,
        "UPDATE environments SET visibility = 'private' WHERE id = $1",
        &[id],
    )
    .await;
    execute(
        &fixture,
        "UPDATE org_members SET role = 'member' WHERE id = $1",
        &[peer],
    )
    .await;
    assert!(!allowed(&fixture, &peer_key, "viewer").await);
    execute(
        &fixture,
        "INSERT INTO environment_access (id, environment_id, user_id, permission, granted_by) \
         VALUES ($2 || '-grant', $1, $2, 'operator', $1)",
        &[id, peer],
    )
    .await;
    assert!(allowed(&fixture, &peer_key, "operator").await);
    assert!(!allowed(&fixture, &peer_key, "owner").await);

    for (sql, binds) in [
        (
            "DELETE FROM environment_access WHERE environment_id = $1",
            &[id][..],
        ),
        ("DELETE FROM org_members WHERE id = $1", &[peer]),
        (
            "DELETE FROM audit_logs WHERE user_id IN ($1, $2)",
            &[id, peer],
        ),
        ("DELETE FROM users WHERE id = $1", &[peer]),
    ] {
        execute(&fixture, sql, binds).await;
    }
    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn db_operations_enforce_private_capture_isolation_no_oracle_and_resume_admission()
-> anyhow::Result<()> {
    use crate::api::operations::{
        cancel_operation_core, get_operation_core, list_operations_core, resume_operation_core,
    };
    use codewire_server_core::auth::AuthUser;
    use codewire_server_core::credit_enforcement::CreditEnforcement;

    fn auth_user(id: &str) -> AuthUser {
        AuthUser {
            user_id: id.to_owned(),
            org_id: None,
            is_admin: false,
            via_api_key: false,
        }
    }

    let db = crate::test_database_support::TestDatabase::create().await?;
    let pool = db.pool.clone();
    let result = async {
        let suffix = uuid::Uuid::new_v4().simple().to_string();
        let org_id = format!("org_ops_{suffix}");
        let creator_id = format!("user_creator_{suffix}");
        let operator_id = format!("user_oper_{suffix}");
        let admin_id = format!("user_admin_{suffix}");
        let shared_env = format!("env_shared_{suffix}");
        let private_env = format!("env_priv_{suffix}");
        let private_name = format!("secret-box-{}", &suffix[..8]);
        let snap_id = format!("snap_{suffix}");
        let snap_op_id = format!("op_snap_{suffix}");
        let hib_op_id = format!("op_hib_{suffix}");

        for uid in [&creator_id, &operator_id, &admin_id] {
            sqlx::query("INSERT INTO users (id, email) VALUES ($1, $2)")
                .bind(uid)
                .bind(format!("{uid}@example.test"))
                .execute(&pool)
                .await?;
        }
        sqlx::query(
            "INSERT INTO organizations (id, name, slug, created_by, rate_card, cloud_activated_at)
             VALUES ($1, $1, $2, $3, 'regular', NOW())",
        )
        .bind(&org_id)
        .bind(format!("ops-{}", &suffix[..8]))
        .bind(&creator_id)
        .execute(&pool)
        .await?;
        for (uid, role) in [
            (&creator_id, "member"),
            (&operator_id, "member"),
            (&admin_id, "admin"),
        ] {
            sqlx::query(
                "INSERT INTO org_members (id, org_id, user_id, role)
                 VALUES ($1, $2, $3, $4)",
            )
            .bind(format!("mem_{uid}"))
            .bind(&org_id)
            .bind(uid)
            .bind(role)
            .execute(&pool)
            .await?;
        }
        sqlx::query(
            "INSERT INTO environment_presets (id, org_id, name, build_status, project_spec)
             VALUES ($1, $1, 'Preset', 'ready', '{}'::jsonb)",
        )
        .bind(&org_id)
        .execute(&pool)
        .await?;

        // Shared sandbox visible to org; operator has explicit operator grant.
        sqlx::query(
            "INSERT INTO environments
                (id, org_id, name, created_by, visibility, type, preset_id, state, desired_state, project_spec)
             VALUES ($1, $2, $3, $4, 'organization', 'sandbox', $2, 'running', 'started', '{}'::jsonb)",
        )
        .bind(&shared_env)
        .bind(&org_id)
        .bind(format!("shared-{}", &suffix[..8]))
        .bind(&creator_id)
        .execute(&pool)
        .await?;
        sqlx::query(
            "INSERT INTO environment_access (id, environment_id, user_id, permission, granted_by)
             VALUES ($1, $2, $3, 'operator', $4)",
        )
        .bind(format!("grant_{operator_id}"))
        .bind(&shared_env)
        .bind(&operator_id)
        .bind(&creator_id)
        .execute(&pool)
        .await?;

        // Private sandbox owned by creator only.
        sqlx::query(
            "INSERT INTO environments
                (id, org_id, name, created_by, visibility, type, preset_id, state, desired_state, project_spec)
             VALUES ($1, $2, $3, $4, 'private', 'sandbox', $2, 'running', 'started', '{}'::jsonb)",
        )
        .bind(&private_env)
        .bind(&org_id)
        .bind(&private_name)
        .bind(&creator_id)
        .execute(&pool)
        .await?;

        // Failed private snapshot owned by creator on shared_env.
        sqlx::query(
            "INSERT INTO hosted_snapshots
                (id, org_id, created_by, source_environment_id, name, state, failure_code)
             VALUES ($1, $2, $3, $4, $5, 'failed', 'capture_raw_failed')",
        )
        .bind(&snap_id)
        .bind(&org_id)
        .bind(&creator_id)
        .bind(&shared_env)
        .bind(format!("snap-{}", &suffix[..8]))
        .execute(&pool)
        .await?;
        sqlx::query(
            "INSERT INTO orchestration_jobs
                (id, kind, subject_id, environment_id, state, step)
             VALUES ($1, 'snapshot_capture', $2, $3, 'failed', 'capture_raw')",
        )
        .bind(&snap_op_id)
        .bind(&snap_id)
        .bind(&shared_env)
        .execute(&pool)
        .await?;

        // Failed R2Hibernate operation on shared_env (requires owner role to mutate).
        sqlx::query(
            "INSERT INTO orchestration_jobs
                (id, kind, subject_id, environment_id, state, step)
             VALUES ($1, 'r2_hibernate', $2, $2, 'failed', 'execute')",
        )
        .bind(&hib_op_id)
        .bind(&shared_env)
        .execute(&pool)
        .await?;

        let mut state = crate::api::test_state::offline(pool.clone()).await;
        state.credit_enforcement = CreditEnforcement::On;
        let creator = auth_user(&creator_id);
        let operator = auth_user(&operator_id);
        let admin = auth_user(&admin_id);

        // 1. Neither shared-sandbox operator nor org admin may inspect, list,
        //    cancel, or resume another user's private snapshot capture.
        for other in [&operator, &admin] {
            let err = get_operation_core(&state, other, &org_id, &snap_op_id)
                .await
                .expect_err("non-creator must not get private capture op");
            assert!(
                format!("{err:?}").contains("operation_not_found"),
                "{err:?}"
            );

            let listed =
                list_operations_core(&state, other, &org_id, Some(&shared_env), 50).await?;
            assert!(
                !listed.iter().any(|op| op.id == snap_op_id),
                "private capture op must be filtered from non-creator list"
            );

            let err = cancel_operation_core(&state, other, &org_id, &snap_op_id)
                .await
                .expect_err("non-creator must not cancel private capture op");
            assert!(
                format!("{err:?}").contains("operation_not_found"),
                "{err:?}"
            );

            let err = resume_operation_core(&state, other, &org_id, &snap_op_id)
                .await
                .expect_err("non-creator must not resume private capture op");
            assert!(
                format!("{err:?}").contains("operation_not_found"),
                "{err:?}"
            );
        }

        // 2. Non-admin querying private sandbox name gets uniform 404 (no oracle).
        let priv_err = list_operations_core(&state, &operator, &org_id, Some(&private_name), 20)
            .await
            .expect_err("non-admin must get 404 for private sandbox name");
        let missing_err =
            list_operations_core(&state, &operator, &org_id, Some("does-not-exist"), 20)
                .await
                .expect_err("missing name must get 404");
        assert!(
            format!("{priv_err:?}").contains("environment_not_found"),
            "{priv_err:?}"
        );
        assert!(
            format!("{missing_err:?}").contains("environment_not_found"),
            "{missing_err:?}"
        );

        // 3. Operator (non-owner) must not resume or cancel R2Hibernate.
        let err = resume_operation_core(&state, &operator, &org_id, &hib_op_id)
            .await
            .expect_err("operator must not resume R2Hibernate");
        assert!(
            format!("{err:?}").contains("access denied")
                || format!("{err:?}").contains("Forbidden"),
            "{err:?}"
        );

        // 4. Creator resuming snapshot capture fails when org has 0 credit,
        //    when org is suspended, or when org is at MAX_SNAPSHOTS_PER_ORG (32).
        let credit_err = resume_operation_core(&state, &creator, &org_id, &snap_op_id)
            .await
            .expect_err("zero balance org must not resume snapshot capture");
        assert!(
            format!("{credit_err:?}").contains("credit_exhausted"),
            "{credit_err:?}"
        );

        state.credit_enforcement = CreditEnforcement::Off;
        sqlx::query("UPDATE organizations SET suspended_at = NOW() WHERE id = $1")
            .bind(&org_id)
            .execute(&pool)
            .await?;
        let susp_err = resume_operation_core(&state, &creator, &org_id, &snap_op_id)
            .await
            .expect_err("suspended org must not resume snapshot capture");
        assert!(
            format!("{susp_err:?}").contains("organization_suspended"),
            "{susp_err:?}"
        );

        sqlx::query("UPDATE organizations SET suspended_at = NULL WHERE id = $1")
            .bind(&org_id)
            .execute(&pool)
            .await?;
        for i in 0..32 {
            sqlx::query(
                "INSERT INTO hosted_snapshots
                    (id, org_id, created_by, source_environment_id, name, state)
                 VALUES ($1, $2, $3, $4, $5, 'ready')",
            )
            .bind(format!("snap_cap_{i}_{suffix}"))
            .bind(&org_id)
            .bind(&creator_id)
            .bind(&shared_env)
            .bind(format!("cap-{i}-{}", &suffix[..8]))
            .execute(&pool)
            .await?;
        }
        let cap_err = resume_operation_core(&state, &creator, &org_id, &snap_op_id)
            .await
            .expect_err("org at MAX_SNAPSHOTS_PER_ORG must not resume snapshot capture");
        assert!(
            format!("{cap_err:?}").contains("snapshot_limit_reached"),
            "{cap_err:?}"
        );

        Ok(())
    }
    .await;
    db.finish(result).await
}
