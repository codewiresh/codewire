use anyhow::{Result, ensure};

use super::{get_organization_overview_core, set_organization_otel_export_core};
use crate::test_database_support::TestDatabase;

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn otel_export_switch_defaults_off_and_changes_only_the_named_organization() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        let admin = "otel-export-admin";
        let first = "otel-export-org-one";
        let second = "otel-export-org-two";
        db.user(admin).await?;
        db.organization(first).await?;
        db.organization(second).await?;
        let pool = &db.pool;

        for organization in [first, second] {
            let overview = get_organization_overview_core(pool, organization)
                .await
                .map_err(|error| anyhow::anyhow!("{error:?}"))?;
            ensure!(!overview.otel_export);
        }
        for (enabled, previous) in [(true, false), (true, true), (false, true)] {
            let actual = set_organization_otel_export_core(pool, admin, first, enabled)
                .await
                .map_err(|error| anyhow::anyhow!("{error:?}"))?;
            ensure!(actual == previous);
            let flags: Vec<(String, bool)> = sqlx::query_as(
                "SELECT id, otel_export_enabled FROM organizations \
                 WHERE id IN ($1, $2) ORDER BY id",
            )
            .bind(first)
            .bind(second)
            .fetch_all(pool)
            .await?;
            ensure!(flags == [(first.to_owned(), enabled), (second.to_owned(), false)]);
        }
        let audit: Vec<(String, String, bool)> = sqlx::query_as(
            "SELECT user_id, metadata->>'organization_id', (metadata->>'otel_export')::boolean \
             FROM audit_logs WHERE action = 'admin.organization.otel_export_set' ORDER BY timestamp",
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
