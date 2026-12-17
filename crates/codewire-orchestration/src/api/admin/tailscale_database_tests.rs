use anyhow::{Result, ensure};
use codewire_server_core::AppError;
use codewire_server_core::auth::AuthUser;

use super::{get_organization_overview_core, set_organization_tailscale_retired};
use crate::test_database_support::TestDatabase;

fn auth_user(user_id: &str, is_admin: bool) -> AuthUser {
    AuthUser {
        user_id: user_id.to_owned(),
        org_id: None,
        is_admin,
        via_api_key: false,
    }
}

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn tailscale_is_enabled_for_all_organizations_and_toggle_is_retired() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        let first = "tailscale-ga-org-one";
        let second = "tailscale-ga-org-two";
        db.organization(first).await?;
        db.organization(second).await?;
        let pool = &db.pool;

        // Even when organizations.tailscale_enabled is false in DB (legacy default),
        // every organization reports tailscale = true.
        for organization in [first, second] {
            let db_flag: bool =
                sqlx::query_scalar("SELECT tailscale_enabled FROM organizations WHERE id = $1")
                    .bind(organization)
                    .fetch_one(pool)
                    .await?;
            ensure!(!db_flag);
            let overview = get_organization_overview_core(pool, organization)
                .await
                .map_err(|error| anyhow::anyhow!("{error:?}"))?;
            ensure!(overview.tailscale);
        }

        // Retired admin toggle refuses non-admins with Forbidden and global admins
        // with tailscale_org_toggle_retired without writing audit logs.
        let non_admin = auth_user("tailscale-ga-member", false);
        ensure!(matches!(
            set_organization_tailscale_retired(&non_admin),
            AppError::Forbidden
        ));

        let global_admin = auth_user("tailscale-ga-admin", true);
        ensure!(matches!(
            set_organization_tailscale_retired(&global_admin),
            AppError::Coded {
                code: "tailscale_org_toggle_retired",
                ..
            }
        ));
        Ok(())
    }
    .await;
    db.finish(result).await
}
