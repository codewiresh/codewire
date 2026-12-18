use anyhow::{Result, ensure};

use super::*;
use crate::test_database_support::TestDatabase;

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn resolve_org_otel_plan_eligibility_matches_subscription_and_rate_card_rules() -> Result<()>
{
    let db = TestDatabase::create().await?;
    let result = async {
        for (org_id, plan, status, exempt, rate_card) in [
            ("otel-free", "free", "none", false, "regular"),
            ("otel-payg", "payg", "active", false, "regular"),
            ("otel-pro", "pro", "active", false, "regular"),
            ("otel-max", "max", "active", false, "regular"),
            ("otel-ultra", "ultra", "past_due", false, "regular"),
            ("otel-unlim", "free", "none", false, "unlimited"),
            ("otel-exempt", "free", "none", true, "regular"),
            ("otel-deleting", "ultra", "active", true, "unlimited"),
        ] {
            db.organization(org_id).await?;
            sqlx::query(
                "UPDATE organizations \
                 SET billing_plan = $2, billing_status = $3, billing_exempt = $4, \
                     rate_card = $5 \
                 WHERE id = $1",
            )
            .bind(org_id)
            .bind(plan)
            .bind(status)
            .bind(exempt)
            .bind(rate_card)
            .execute(&db.pool)
            .await?;
        }
        sqlx::query(
            "UPDATE organizations \
             SET deletion_state = 'deleting', deletion_generation = 1, \
                 deletion_operation_id = 'op-otel-1', deletion_workflow_id = 'wf-otel-1', \
                 deletion_requested_at = NOW(), deletion_phase = 'write_fenced' \
             WHERE id = 'otel-deleting'",
        )
        .execute(&db.pool)
        .await?;

        ensure!(!resolve_org_otel_plan_eligibility(&db.pool, "otel-free").await?.eligible);
        ensure!(!resolve_org_otel_plan_eligibility(&db.pool, "otel-payg").await?.eligible);
        ensure!(!resolve_org_otel_plan_eligibility(&db.pool, "otel-pro").await?.eligible);

        let max = resolve_org_otel_plan_eligibility(&db.pool, "otel-max").await?;
        ensure!(max.eligible && max.current_plan_key == "max");

        let ultra = resolve_org_otel_plan_eligibility(&db.pool, "otel-ultra").await?;
        ensure!(ultra.eligible && ultra.current_plan_key == "ultra");

        let unlim = resolve_org_otel_plan_eligibility(&db.pool, "otel-unlim").await?;
        ensure!(unlim.eligible && unlim.current_plan_key == "unlimited");

        let exempt = resolve_org_otel_plan_eligibility(&db.pool, "otel-exempt").await?;
        ensure!(exempt.eligible && exempt.current_plan_key == "ultra");

        ensure!(!resolve_org_otel_plan_eligibility(&db.pool, "otel-deleting").await?.eligible);

        // org_subscriptions row overrides organizations.billing_plan (downgrade to pro).
        sqlx::query(
            "INSERT INTO org_subscriptions (id, org_id, plan, status, current_period_start, current_period_end) \
             VALUES ('sub-otel-max', 'otel-max', 'pro', 'active', NOW(), NOW() + INTERVAL '30 days')",
        )
        .execute(&db.pool)
        .await?;
        let downgraded = resolve_org_otel_plan_eligibility(&db.pool, "otel-max").await?;
        ensure!(!downgraded.eligible && downgraded.current_plan_key == "pro");

        Ok(())
    }
    .await;
    db.finish(result).await
}
