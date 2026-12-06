//! DB-backed proof for platform-admin organization deletion (#4541, journey
//! `org-admin-delete`).

use codewire_server_core::AppError;
use codewire_server_core::org_deletion::{
    OrganizationDeletionState, begin_admin_organization_deletion_in,
    finalize_organization_deletion_database, mark_organization_deletion_failed,
    organization_deletion_plan, pending_organization_deletion_operations,
};
use sqlx::PgPool;
use uuid::Uuid;

struct AdminOrgFixture {
    admin_id: String,
    disabled_admin_id: String,
    non_admin_id: String,
    owner_id: String,
    org_id: String,
    org_name: String,
    org_slug: String,
    api_key_id: String,
}

async fn seed_admin_org_fixture(pool: &PgPool) -> AdminOrgFixture {
    let namespace = Uuid::new_v4().simple().to_string();
    let admin_id = format!("u_admorg_{namespace}_admin");
    let disabled_admin_id = format!("u_admorg_{namespace}_disabled_admin");
    let non_admin_id = format!("u_admorg_{namespace}_non_admin");
    let owner_id = format!("u_admorg_{namespace}_owner");
    let org_id = format!("org_admorg_{namespace}");
    let org_name = format!("Admin Delete Org {namespace}");
    let org_slug = format!("admorg-{namespace}");
    let api_key_id = format!("ak_admorg_{namespace}");

    for (id, label, is_admin, enabled) in [
        (&admin_id, "admin", true, true),
        (&disabled_admin_id, "disabled-admin", true, false),
        (&non_admin_id, "non-admin", false, true),
        (&owner_id, "owner", false, true),
    ] {
        sqlx::query(
            r#"INSERT INTO users (id, email, name, email_verified, is_admin, enabled)
               VALUES ($1, $2, $3, true, $4, $5)"#,
        )
        .bind(id)
        .bind(format!("{namespace}-{label}@example.test"))
        .bind(format!("Admin org {label}"))
        .bind(is_admin)
        .bind(enabled)
        .execute(pool)
        .await
        .unwrap();
    }

    sqlx::query(
        r#"INSERT INTO organizations (id, name, slug, created_by)
           VALUES ($1, $2, $3, $4)"#,
    )
    .bind(&org_id)
    .bind(&org_name)
    .bind(&org_slug)
    .bind(&owner_id)
    .execute(pool)
    .await
    .unwrap();

    sqlx::query(
        r#"INSERT INTO org_members (id, org_id, user_id, role)
           VALUES ($1, $2, $3, 'owner')"#,
    )
    .bind(format!("om_admorg_{namespace}"))
    .bind(&org_id)
    .bind(&owner_id)
    .execute(pool)
    .await
    .unwrap();

    sqlx::query(
        r#"INSERT INTO api_keys (id, user_id, org_id, name, key_prefix, key_hash)
           VALUES ($1, $2, $3, 'org-key', 'cw_admorg', $4)"#,
    )
    .bind(&api_key_id)
    .bind(&owner_id)
    .bind(&org_id)
    .bind(format!("hash_admorg_{namespace}"))
    .execute(pool)
    .await
    .unwrap();

    AdminOrgFixture {
        admin_id,
        disabled_admin_id,
        non_admin_id,
        owner_id,
        org_id,
        org_name,
        org_slug,
        api_key_id,
    }
}

async fn insert_sandbox(pool: &PgPool, org_id: &str, created_by: &str, suffix: &str, state: &str) {
    let preset_id = format!("preset_{org_id}_{suffix}");
    let env_id = format!("env_{org_id}_{suffix}");
    let spec = r#"{"image":"ubuntu:24.04"}"#;
    sqlx::query(
        r#"INSERT INTO environment_presets (id, org_id, name, project_spec)
           VALUES ($1, $2, $3, $4::jsonb)"#,
    )
    .bind(&preset_id)
    .bind(org_id)
    .bind(format!("preset-{suffix}"))
    .bind(spec)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        r#"INSERT INTO environments
               (id, org_id, created_by, type, preset_id, state, desired_state,
                environment_operation_generation, project_spec)
           VALUES ($1, $2, $3, 'sandbox', $4, $5, 'started', 1, $6::jsonb)"#,
    )
    .bind(&env_id)
    .bind(org_id)
    .bind(created_by)
    .bind(&preset_id)
    .bind(state)
    .bind(spec)
    .execute(pool)
    .await
    .unwrap();
}

async fn cleanup_admin_org_fixture(pool: &PgPool, fixture: &AdminOrgFixture) {
    for statement in [
        "DELETE FROM environments WHERE org_id = $1",
        "DELETE FROM environment_presets WHERE org_id = $1",
        "DELETE FROM api_keys WHERE org_id = $1",
        "DELETE FROM org_members WHERE org_id = $1",
        "DELETE FROM organization_deletion_operations WHERE organization_id = $1",
        "DELETE FROM organizations WHERE id = $1",
        "DELETE FROM audit_logs WHERE metadata->>'organization_id' = $1",
    ] {
        sqlx::query(statement)
            .bind(&fixture.org_id)
            .execute(pool)
            .await
            .unwrap();
    }
    sqlx::query("DELETE FROM users WHERE id = ANY($1)")
        .bind([
            &fixture.admin_id,
            &fixture.disabled_admin_id,
            &fixture.non_admin_id,
            &fixture.owner_id,
        ])
        .execute(pool)
        .await
        .unwrap();
}

#[tokio::test]
async fn admin_organization_deletion_plan_counts_members_and_live_sandboxes() {
    let Some(pool) = super::pool().await else {
        return;
    };
    let fixture = seed_admin_org_fixture(&pool).await;
    insert_sandbox(&pool, &fixture.org_id, &fixture.owner_id, "live", "running").await;
    insert_sandbox(
        &pool,
        &fixture.org_id,
        &fixture.owner_id,
        "gone",
        "destroyed",
    )
    .await;

    let plan = organization_deletion_plan(&pool, &fixture.org_id)
        .await
        .unwrap();
    assert_eq!(plan.id, fixture.org_id);
    assert_eq!(plan.name, fixture.org_name);
    assert_eq!(plan.slug, fixture.org_slug);
    assert_eq!(plan.member_count, 1);
    assert_eq!(
        plan.sandbox_count, 1,
        "destroyed sandboxes are excluded from the live count"
    );
    assert_eq!(plan.deletion_state, OrganizationDeletionState::Active);
    assert_eq!(plan.deletion_operation_id, None);

    let missing = organization_deletion_plan(&pool, "org_does_not_exist_4541").await;
    assert!(matches!(missing, Err(AppError::NotFound(_))));

    cleanup_admin_org_fixture(&pool, &fixture).await;
}

#[tokio::test]
async fn admin_organization_deletion_deletes_unowned_org_and_cascades_cleanly() {
    let Some(pool) = super::pool().await else {
        return;
    };
    let fixture = seed_admin_org_fixture(&pool).await;

    // The admin is not a member of the target organization.
    let mut tx = pool.begin().await.unwrap();
    let operation = begin_admin_organization_deletion_in(
        &mut tx,
        &fixture.org_id,
        &fixture.admin_id,
        &format!("  {}  ", fixture.org_slug.to_uppercase()),
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();

    assert_eq!(operation.organization_id, fixture.org_id);
    assert_eq!(operation.requested_by, fixture.admin_id);
    assert_eq!(operation.generation, 1);
    assert_eq!(operation.state, "pending_start");
    assert_eq!(operation.phase, "write_fenced");

    let plan = organization_deletion_plan(&pool, &fixture.org_id)
        .await
        .unwrap();
    assert_eq!(plan.deletion_state, OrganizationDeletionState::Deleting);
    assert_eq!(
        plan.deletion_operation_id.as_deref(),
        Some(operation.id.as_str())
    );

    // Organization API keys are immediately disabled.
    let key_disabled: bool =
        sqlx::query_scalar("SELECT disabled_at IS NOT NULL FROM api_keys WHERE id = $1")
            .bind(&fixture.api_key_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(key_disabled, "organization API keys must be disabled");

    // Pending outbox discovers the operation so the existing worker starts the workflow.
    let pending = pending_organization_deletion_operations(&pool, 100)
        .await
        .unwrap();
    assert!(
        pending.iter().any(|item| item.id == operation.id),
        "admin-initiated deletion must enter the standard outbox"
    );

    // Audit records the admin actor and initiator = "admin".
    let (audit_user, audit_initiator): (Option<String>, Option<String>) = sqlx::query_as(
        r#"SELECT user_id, metadata->>'initiator'
           FROM audit_logs
           WHERE action = 'org.deletion_requested'
             AND metadata->>'operation_id' = $1"#,
    )
    .bind(&operation.id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(audit_user.as_deref(), Some(fixture.admin_id.as_str()));
    assert_eq!(audit_initiator.as_deref(), Some("admin"));

    // Repeating with the matching slug while deleting returns the same operation.
    let mut tx = pool.begin().await.unwrap();
    let repeated = begin_admin_organization_deletion_in(
        &mut tx,
        &fixture.org_id,
        &fixture.admin_id,
        &fixture.org_slug,
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(repeated.id, operation.id);
    assert_eq!(repeated.generation, 1);

    // Advance through the standard workflow phases and finalize database deletion.
    super::advance_to_control_plane_reconciled(&pool, &operation).await;
    let finalized = finalize_organization_deletion_database(
        &pool,
        &operation.id,
        &fixture.org_id,
        operation.generation,
    )
    .await
    .unwrap();
    assert_eq!(finalized.state, "completed");
    assert_eq!(finalized.phase, "completed");

    let org_exists: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM organizations WHERE id = $1)")
            .bind(&fixture.org_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(!org_exists, "finalized organization row must be deleted");

    cleanup_admin_org_fixture(&pool, &fixture).await;
}

#[tokio::test]
async fn admin_organization_deletion_fails_closed_for_unauthorized_actors_and_bad_confirmation() {
    let Some(pool) = super::pool().await else {
        return;
    };
    let fixture = seed_admin_org_fixture(&pool).await;

    for (label, actor_id) in [
        ("non-admin", fixture.non_admin_id.as_str()),
        ("disabled-admin", fixture.disabled_admin_id.as_str()),
        ("missing-actor", "u_admorg_nobody"),
    ] {
        let mut tx = pool.begin().await.unwrap();
        let error = begin_admin_organization_deletion_in(
            &mut tx,
            &fixture.org_id,
            actor_id,
            &fixture.org_slug,
        )
        .await
        .unwrap_err();
        tx.rollback().await.unwrap();
        assert!(
            matches!(error, AppError::Forbidden),
            "{label} must be refused with Forbidden, got {error:?}"
        );
    }

    let mut tx = pool.begin().await.unwrap();
    let missing_org = begin_admin_organization_deletion_in(
        &mut tx,
        "org_admorg_does_not_exist",
        &fixture.admin_id,
        &fixture.org_slug,
    )
    .await
    .unwrap_err();
    tx.rollback().await.unwrap();
    assert!(matches!(missing_org, AppError::NotFound(_)));

    let mut tx = pool.begin().await.unwrap();
    let wrong_slug = begin_admin_organization_deletion_in(
        &mut tx,
        &fixture.org_id,
        &fixture.admin_id,
        "wrong-slug",
    )
    .await
    .unwrap_err();
    tx.rollback().await.unwrap();
    assert!(matches!(wrong_slug, AppError::BadRequest(_)));

    // Organization and API key stay untouched after every refusal.
    let plan = organization_deletion_plan(&pool, &fixture.org_id)
        .await
        .unwrap();
    assert_eq!(plan.deletion_state, OrganizationDeletionState::Active);
    let key_disabled: bool =
        sqlx::query_scalar("SELECT disabled_at IS NOT NULL FROM api_keys WHERE id = $1")
            .bind(&fixture.api_key_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(!key_disabled);

    // Even when already deleting, a wrong slug still fails closed with BadRequest.
    let mut tx = pool.begin().await.unwrap();
    begin_admin_organization_deletion_in(
        &mut tx,
        &fixture.org_id,
        &fixture.admin_id,
        &fixture.org_slug,
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();

    let mut tx = pool.begin().await.unwrap();
    let wrong_while_deleting = begin_admin_organization_deletion_in(
        &mut tx,
        &fixture.org_id,
        &fixture.admin_id,
        "wrong-slug",
    )
    .await
    .unwrap_err();
    tx.rollback().await.unwrap();
    assert!(matches!(wrong_while_deleting, AppError::BadRequest(_)));

    cleanup_admin_org_fixture(&pool, &fixture).await;
}

#[tokio::test]
async fn admin_organization_deletion_retries_delete_failed_generation() {
    let Some(pool) = super::pool().await else {
        return;
    };
    let fixture = seed_admin_org_fixture(&pool).await;

    let mut tx = pool.begin().await.unwrap();
    let first = begin_admin_organization_deletion_in(
        &mut tx,
        &fixture.org_id,
        &fixture.admin_id,
        &fixture.org_slug,
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();

    mark_organization_deletion_failed(&pool, &first.id, first.generation, "temporal_start_failed")
        .await
        .unwrap();

    let failed_plan = organization_deletion_plan(&pool, &fixture.org_id)
        .await
        .unwrap();
    assert_eq!(
        failed_plan.deletion_state,
        OrganizationDeletionState::DeleteFailed
    );

    let mut tx = pool.begin().await.unwrap();
    let retry = begin_admin_organization_deletion_in(
        &mut tx,
        &fixture.org_id,
        &fixture.admin_id,
        &fixture.org_slug,
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();

    assert_eq!(retry.generation, 2);
    assert_eq!(retry.state, "pending_start");
    assert_eq!(retry.requested_by, fixture.admin_id);

    let retry_initiator: Option<String> = sqlx::query_scalar(
        r#"SELECT metadata->>'initiator'
           FROM audit_logs
           WHERE action = 'org.deletion_retry_requested'
             AND metadata->>'operation_id' = $1"#,
    )
    .bind(&retry.id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(retry_initiator.as_deref(), Some("admin"));

    cleanup_admin_org_fixture(&pool, &fixture).await;
}
