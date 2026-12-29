use anyhow::{Result, ensure};

use super::{
    approve_nested_kvm_access_request_core, deny_nested_kvm_access_request_core,
    get_organization_overview_core, list_nested_kvm_access_requests_core,
    revoke_organization_nested_kvm_access_core, set_organization_nested_kvm_core,
};
use crate::test_database_support::TestDatabase;

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn nested_kvm_access_request_approve_deny_revoke_lifecycle() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        let admin = "nested-kvm-lifecycle-admin";
        let requester = "nested-kvm-lifecycle-owner";
        let org = "nested-kvm-lifecycle-org";
        db.user(admin).await?;
        db.user(requester).await?;
        db.organization(org).await?;
        let pool = &db.pool;

        // Seed a pending request and verify deny flow.
        sqlx::query(
            "INSERT INTO nested_kvm_access_requests (id, org_id, requester_user_id, reason) \
             VALUES ('nk-req-1', $1, $2, 'Initial test workload')",
        )
        .bind(org)
        .bind(requester)
        .execute(pool)
        .await?;

        let pending = list_nested_kvm_access_requests_core(pool, Some("pending"), Some(org), 50)
            .await
            .map_err(|e| anyhow::anyhow!("{e:?}"))?;
        ensure!(pending.len() == 1 && pending[0].id == "nk-req-1");

        let denied = deny_nested_kvm_access_request_core(pool, admin, "nk-req-1", "Need more info")
            .await
            .map_err(|e| anyhow::anyhow!("{e:?}"))?;
        ensure!(denied.status == "denied");
        ensure!(denied.review_note.as_deref() == Some("Need more info"));
        let overview = get_organization_overview_core(pool, org)
            .await
            .map_err(|e| anyhow::anyhow!("{e:?}"))?;
        ensure!(!overview.nested_kvm);

        // Second request approved atomically enables organizations.nested_kvm_enabled.
        sqlx::query(
            "INSERT INTO nested_kvm_access_requests (id, org_id, requester_user_id, reason) \
             VALUES ('nk-req-2', $1, $2, 'Detailed CI microVM test suite')",
        )
        .bind(org)
        .bind(requester)
        .execute(pool)
        .await?;

        let approved =
            approve_nested_kvm_access_request_core(pool, admin, "nk-req-2", "Approved for CI")
                .await
                .map_err(|e| anyhow::anyhow!("{e:?}"))?;
        ensure!(approved.status == "approved");
        ensure!(approved.organization_nested_kvm_enabled);
        let overview = get_organization_overview_core(pool, org)
            .await
            .map_err(|e| anyhow::anyhow!("{e:?}"))?;
        ensure!(overview.nested_kvm);

        // Revoking atomically disables organizations.nested_kvm_enabled and marks request revoked.
        let prev = revoke_organization_nested_kvm_access_core(pool, admin, org, "Policy review")
            .await
            .map_err(|e| anyhow::anyhow!("{e:?}"))?;
        ensure!(prev);
        let overview = get_organization_overview_core(pool, org)
            .await
            .map_err(|e| anyhow::anyhow!("{e:?}"))?;
        ensure!(!overview.nested_kvm);

        let revoked = list_nested_kvm_access_requests_core(pool, Some("revoked"), Some(org), 50)
            .await
            .map_err(|e| anyhow::anyhow!("{e:?}"))?;
        ensure!(revoked.len() == 1 && revoked[0].id == "nk-req-2");

        let actions: Vec<String> = sqlx::query_scalar(
            "SELECT action FROM audit_logs \
              WHERE action LIKE 'admin.organization.nested_kvm%' \
              ORDER BY timestamp ASC",
        )
        .fetch_all(pool)
        .await?;
        ensure!(actions.contains(&"admin.organization.nested_kvm_request_denied".to_owned()));
        ensure!(actions.contains(&"admin.organization.nested_kvm_request_approved".to_owned()));
        ensure!(actions.contains(&"admin.organization.nested_kvm_revoked".to_owned()));
        Ok(())
    }
    .await;
    db.finish(result).await
}

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn nested_kvm_switch_defaults_off_and_changes_only_the_named_organization() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        let admin = "nested-kvm-admin";
        let first = "nested-kvm-org-one";
        let second = "nested-kvm-org-two";
        db.user(admin).await?;
        db.organization(first).await?;
        db.organization(second).await?;
        let pool = &db.pool;

        for organization in [first, second] {
            let overview = get_organization_overview_core(pool, organization)
                .await
                .map_err(|error| anyhow::anyhow!("{error:?}"))?;
            ensure!(!overview.nested_kvm);
        }
        for (enabled, previous) in [(true, false), (true, true), (false, true)] {
            let actual = set_organization_nested_kvm_core(pool, admin, first, enabled)
                .await
                .map_err(|error| anyhow::anyhow!("{error:?}"))?;
            ensure!(actual == previous);
            let flags: Vec<(String, bool)> = sqlx::query_as(
                "SELECT id, nested_kvm_enabled FROM organizations \
                 WHERE id IN ($1, $2) ORDER BY id",
            )
            .bind(first)
            .bind(second)
            .fetch_all(pool)
            .await?;
            ensure!(flags == [(first.to_owned(), enabled), (second.to_owned(), false)]);
        }
        let audit: Vec<(String, String, bool)> = sqlx::query_as(
            "SELECT user_id, metadata->>'organization_id', (metadata->>'nested_kvm')::boolean \
             FROM audit_logs WHERE action = 'admin.organization.nested_kvm_set' ORDER BY timestamp",
        )
        .fetch_all(pool)
        .await?;
        ensure!(
            audit
                == [
                    (admin.to_owned(), first.to_owned(), true),
                    (admin.to_owned(), first.to_owned(), false),
                ]
        );
        Ok(())
    }
    .await;
    db.finish(result).await
}
