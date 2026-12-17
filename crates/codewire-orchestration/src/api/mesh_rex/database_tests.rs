use anyhow::{Result, ensure};

use super::*;
use crate::api::admin::set_organization_rex_hub_core;
use crate::test_database_support::TestDatabase;

fn auth(user_id: &str) -> AuthUser {
    AuthUser {
        user_id: user_id.to_owned(),
        org_id: None,
        is_admin: false,
        via_api_key: false,
    }
}

async fn add_member(pool: &PgPool, org_id: &str, user_id: &str, role: &str) -> Result<()> {
    sqlx::query(
        "INSERT INTO org_members (id, org_id, user_id, role, created_at) \
         VALUES ($1, $2, $3, $4, NOW())",
    )
    .bind(format!("mem-{org_id}-{user_id}"))
    .bind(org_id)
    .bind(user_id)
    .bind(role)
    .execute(pool)
    .await?;
    Ok(())
}

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn mesh_rex_config_enforces_org_gate_role_and_cross_org_fks() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        let owner = "rex-owner";
        let member = "rex-member";
        let org_a = "rex-org-a";
        let org_b = "rex-org-b";
        db.user(owner).await?;
        db.user(member).await?;
        db.organization(org_a).await?;
        db.organization(org_b).await?;
        add_member(&db.pool, org_a, owner, "owner").await?;
        add_member(&db.pool, org_a, member, "member").await?;
        add_member(&db.pool, org_b, owner, "owner").await?;

        // 1. Fails closed with rex_hub_disabled before org opt-in.
        let err = get_mesh_rex_config(&db.pool, &auth(owner), org_a, "prod-ops")
            .await
            .unwrap_err();
        ensure!(matches!(
            err,
            AppError::Coded {
                code: "rex_hub_disabled",
                ..
            }
        ));

        // 2. Enable Rex Hub for org_a only.
        set_organization_rex_hub_core(&db.pool, owner, org_a, true)
            .await
            .map_err(|e| anyhow::anyhow!("{e:?}"))?;

        // Default config returned when no row exists yet.
        let default_cfg = get_mesh_rex_config(&db.pool, &auth(member), org_a, "prod-ops")
            .await
            .map_err(|e| anyhow::anyhow!("{e:?}"))?;
        ensure!(!default_cfg.enabled);
        ensure!(default_cfg.tailnet_hostname == "cw-prod-ops");
        ensure!(!default_cfg.allow_tailnet_members);
        ensure!(default_cfg.default_visibility == "private");

        // 3. Regular member cannot mutate config.
        let err = update_mesh_rex_config(
            &db.pool,
            &auth(member),
            org_a,
            "prod-ops",
            UpdateMeshRexConfigInput {
                enabled: true,
                tailscale_connection_id: None,
                tailnet_hostname: Some("cw-ops".into()),
                allow_tailnet_members: false,
                default_preset_id: None,
                default_credential_profile_id: None,
                default_visibility: Some("organization".into()),
            },
        )
        .await
        .unwrap_err();
        ensure!(matches!(
            err,
            AppError::Coded {
                status: StatusCode::FORBIDDEN,
                ..
            }
        ));

        // 4. Owner updates config cleanly.
        let updated = update_mesh_rex_config(
            &db.pool,
            &auth(owner),
            org_a,
            "prod-ops",
            UpdateMeshRexConfigInput {
                enabled: true,
                tailscale_connection_id: None,
                tailnet_hostname: Some("cw-ops".into()),
                allow_tailnet_members: true,
                default_preset_id: None,
                default_credential_profile_id: None,
                default_visibility: Some("organization".into()),
            },
        )
        .await
        .map_err(|e| anyhow::anyhow!("{e:?}"))?;
        ensure!(updated.enabled);
        ensure!(updated.tailnet_hostname == "cw-ops");
        ensure!(updated.allow_tailnet_members);
        ensure!(updated.default_visibility == "organization");

        // 5. List returns the saved config; org_b stays gated.
        let listed = list_mesh_rex_configs(&db.pool, &auth(member), org_a)
            .await
            .map_err(|e| anyhow::anyhow!("{e:?}"))?;
        ensure!(listed.len() == 1 && listed[0].network_id == "prod-ops");
        ensure!(
            list_mesh_rex_configs(&db.pool, &auth(owner), org_b)
                .await
                .is_err()
        );

        Ok(())
    }
    .await;
    db.finish(result).await
}
