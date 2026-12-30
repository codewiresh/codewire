use axum::http::{HeaderMap, StatusCode};
use codewire_server_core::auth::AuthUser;

use super::{authenticate_rex_caller_with_secret, is_rex_stream_still_authorized};

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn authenticate_and_stream_authz_reject_disabled_suspended_and_unverified_users()
-> anyhow::Result<()> {
    let db = crate::test_database_support::TestDatabase::create().await?;
    let result = async {
        let pool = &db.pool;
        let state = crate::api::test_state::offline(pool.clone()).await;
        let org_id = "rex-authz-org";
        let mesh_id = "rex-authz-mesh";
        let secret = "rex-internal-test-secret";

        db.organization(org_id).await?;
        sqlx::query("UPDATE organizations SET rex_hub_enabled = TRUE WHERE id = $1")
            .bind(org_id)
            .execute(pool)
            .await?;
        sqlx::query(
            "INSERT INTO mesh_rex_configs (org_id, network_id, enabled, allow_tailnet_members) \
             VALUES ($1, $2, TRUE, FALSE)",
        )
        .bind(org_id)
        .bind(mesh_id)
        .execute(pool)
        .await?;

        // Seed 4 org members with distinct account states.
        let cases = [
            ("rex-active", "active@rex.example.test", true, false, true),
            (
                "rex-disabled",
                "disabled@rex.example.test",
                false,
                false,
                true,
            ),
            (
                "rex-suspended",
                "suspended@rex.example.test",
                false,
                true,
                true,
            ),
            (
                "rex-unverified",
                "unverified@rex.example.test",
                true,
                false,
                false,
            ),
        ];
        for (uid, email, enabled, suspended, verified) in cases {
            sqlx::query(
                "INSERT INTO users (id, email, enabled, suspended_at, email_verified) \
                 VALUES ($1, $2, $3, CASE WHEN $4 THEN NOW() ELSE NULL END, $5)",
            )
            .bind(uid)
            .bind(email)
            .bind(enabled)
            .bind(suspended)
            .bind(verified)
            .execute(pool)
            .await?;
            sqlx::query(
                "INSERT INTO org_members (id, org_id, user_id, role, created_at) \
                 VALUES ($1, $2, $3, 'member', NOW())",
            )
            .bind(format!("mem-{uid}"))
            .bind(org_id)
            .bind(uid)
            .execute(pool)
            .await?;
        }

        let make_headers = |login: &str, presented_secret: &str| {
            let mut h = HeaderMap::new();
            h.insert("x-rex-gateway-secret", presented_secret.parse().unwrap());
            h.insert("x-tailscale-user-login", login.parse().unwrap());
            h
        };

        // Bad secret fails closed with 401.
        let bad_secret_err = authenticate_rex_caller_with_secret(
            &state,
            &make_headers("active@rex.example.test", "wrong"),
            secret,
            org_id,
            mesh_id,
            None,
        )
        .await
        .unwrap_err();
        anyhow::ensure!(bad_secret_err == StatusCode::UNAUTHORIZED);

        // Active, verified, non-suspended user succeeds on both auth and stream check.
        let authed = authenticate_rex_caller_with_secret(
            &state,
            &make_headers("active@rex.example.test", secret),
            secret,
            org_id,
            mesh_id,
            None,
        )
        .await
        .map_err(|s| anyhow::anyhow!("expected active user to succeed, got {s}"))?;
        anyhow::ensure!(authed.user_id == "rex-active");
        anyhow::ensure!(is_rex_stream_still_authorized(&state, &authed, org_id, mesh_id).await);

        // Disabled, suspended, and unverified users MUST be rejected with 403
        // on authenticate_rex_caller (both header and ext_user paths) and false
        // on is_rex_stream_still_authorized.
        for (uid, email) in [
            ("rex-disabled", "disabled@rex.example.test"),
            ("rex-suspended", "suspended@rex.example.test"),
            ("rex-unverified", "unverified@rex.example.test"),
        ] {
            let header_err = authenticate_rex_caller_with_secret(
                &state,
                &make_headers(email, secret),
                secret,
                org_id,
                mesh_id,
                None,
            )
            .await
            .unwrap_err();
            anyhow::ensure!(
                header_err == StatusCode::FORBIDDEN,
                "{uid} header path expected 403, got {header_err}"
            );

            let ext_user = AuthUser {
                user_id: uid.to_owned(),
                org_id: Some(org_id.to_owned()),
                is_admin: false,
                via_api_key: false,
            };
            let ext_err = authenticate_rex_caller_with_secret(
                &state,
                &HeaderMap::new(),
                secret,
                org_id,
                mesh_id,
                Some(ext_user.clone()),
            )
            .await
            .unwrap_err();
            anyhow::ensure!(
                ext_err == StatusCode::FORBIDDEN,
                "{uid} ext_user path expected 403, got {ext_err}"
            );
            anyhow::ensure!(
                !is_rex_stream_still_authorized(&state, &ext_user, org_id, mesh_id).await,
                "{uid} stream check must fail closed"
            );
        }

        Ok(())
    }
    .await;
    db.finish(result).await
}
