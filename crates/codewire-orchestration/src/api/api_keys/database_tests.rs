//! Database proofs for API-key lifecycle audit rows (#5688;
//! `docs/dev/AUTH-POLICY.md`, "API key permissions and expiry").

use std::time::Duration;

use codewire_server_core::auth::{ApiKeyPermission, AuthUser};
use serde_json::json;

use super::service::{self, CreateApiKeyParams, UpdateApiKeyParams};
use crate::api::organizations::delete_membership;
use crate::api::runtime_lease_test_support::LeaseFixture;

const HANG: Duration = Duration::from_secs(60);

#[derive(Debug, sqlx::FromRow)]
struct AuditRow {
    action: String,
    user_id: Option<String>,
    target_user_id: Option<String>,
    metadata: serde_json::Value,
    severity: String,
}

fn auth_user(user_id: &str) -> AuthUser {
    AuthUser {
        user_id: user_id.to_owned(),
        org_id: None,
        is_admin: false,
        via_api_key: false,
    }
}

async fn add_member(fixture: &LeaseFixture, user_id: &str, role: &str) {
    sqlx::query(
        "INSERT INTO users (id, email, name, email_verified) \
         VALUES ($1, $1 || '@example.test', 'Synthetic Member', true)",
    )
    .bind(user_id)
    .execute(&fixture.pool)
    .await
    .unwrap();
    sqlx::query("INSERT INTO org_members (id, org_id, user_id, role) VALUES ($2, $1, $2, $3)")
        .bind(&fixture.id)
        .bind(user_id)
        .bind(role)
        .execute(&fixture.pool)
        .await
        .unwrap();
}

async fn org_key_audit_rows(fixture: &LeaseFixture) -> Vec<AuditRow> {
    sqlx::query_as(
        "SELECT action, user_id, target_user_id, metadata, severity \
         FROM audit_logs \
         WHERE metadata->>'org_id' = $1 AND action LIKE 'api_key.%' \
         ORDER BY timestamp, id",
    )
    .bind(&fixture.id)
    .fetch_all(&fixture.pool)
    .await
    .unwrap()
}

async fn cleanup_member(fixture: &LeaseFixture, member: &str) {
    for (sql, bind) in [
        (
            "DELETE FROM audit_logs WHERE metadata->>'org_id' = $1",
            fixture.id.as_str(),
        ),
        (
            "DELETE FROM api_keys WHERE org_id = $1",
            fixture.id.as_str(),
        ),
        ("DELETE FROM org_members WHERE user_id = $1", member),
        ("DELETE FROM users WHERE id = $1", member),
    ] {
        sqlx::query(sql)
            .bind(bind)
            .execute(&fixture.pool)
            .await
            .unwrap();
    }
}

#[tokio::test]
#[ignore = "requires disposable TEST_DATABASE_URL; run by the database capability gate"]
async fn db_api_key_create_update_and_delete_write_audit_rows_without_secrets() {
    let fixture = LeaseFixture::seed("synthetic-api-key-audit-lifecycle").await;
    let owner = fixture.id.clone();
    let member = format!("{owner}-member");
    add_member(&fixture, &member, "member").await;

    tokio::time::timeout(HANG, async {
        let member_user = auth_user(&member);
        let owner_user = auth_user(&owner);

        // 1. Create with explicit permissions and expiry.
        let expiring = service::create(
            &fixture.pool,
            &member_user,
            &fixture.id,
            CreateApiKeyParams {
                name: "ci-deploy".into(),
                scopes: None,
                expires_in_days: Some(30),
                permissions: Some(vec![
                    ApiKeyPermission::WriteEnvironments,
                    ApiKeyPermission::DeleteEnvironments,
                ]),
            },
        )
        .await
        .unwrap();

        // 2. Create never-expiring key with empty permissions.
        let never_expiring = service::create(
            &fixture.pool,
            &owner_user,
            &fixture.id,
            CreateApiKeyParams {
                name: "runner-exec".into(),
                scopes: None,
                expires_in_days: None,
                permissions: Some(Vec::new()),
            },
        )
        .await
        .unwrap();

        // 3. Owner disables, re-enables, and deletes the member's key.
        service::update(
            &fixture.pool,
            &owner_user,
            &fixture.id,
            &expiring.record.id,
            UpdateApiKeyParams {
                disabled: Some(true),
            },
        )
        .await
        .unwrap();
        service::update(
            &fixture.pool,
            &owner_user,
            &fixture.id,
            &expiring.record.id,
            UpdateApiKeyParams {
                disabled: Some(false),
            },
        )
        .await
        .unwrap();
        service::delete(&fixture.pool, &owner_user, &fixture.id, &expiring.record.id)
            .await
            .unwrap();

        let rows = org_key_audit_rows(&fixture).await;
        assert_eq!(rows.len(), 5, "{rows:?}");

        // Created (expiring)
        assert_eq!(rows[0].action, "api_key.created");
        assert_eq!(rows[0].user_id.as_deref(), Some(member.as_str()));
        assert_eq!(rows[0].target_user_id, None);
        assert_eq!(rows[0].severity, "info");
        assert_eq!(rows[0].metadata["api_key_id"], json!(expiring.record.id));
        assert_eq!(rows[0].metadata["org_id"], json!(fixture.id));
        assert_eq!(
            rows[0].metadata["permissions"],
            json!(["write:environments", "delete:environments"])
        );
        assert!(rows[0].metadata["expires_at"].is_string());

        // Created (never expires, no permissions)
        assert_eq!(rows[1].action, "api_key.created");
        assert_eq!(rows[1].user_id.as_deref(), Some(owner.as_str()));
        assert_eq!(
            rows[1].metadata["api_key_id"],
            json!(never_expiring.record.id)
        );
        assert_eq!(rows[1].metadata["permissions"], json!([]));
        assert_eq!(rows[1].metadata["expires_at"], json!(null));

        // Disabled, enabled, deleted — all name the actor and key owner.
        for (row, expected_action) in [
            (&rows[2], "api_key.disabled"),
            (&rows[3], "api_key.enabled"),
            (&rows[4], "api_key.deleted"),
        ] {
            assert_eq!(row.action, expected_action);
            assert_eq!(row.user_id.as_deref(), Some(owner.as_str()));
            assert_eq!(row.target_user_id.as_deref(), Some(member.as_str()));
            assert_eq!(row.severity, "info");
            assert_eq!(
                row.metadata,
                json!({
                    "api_key_id": expiring.record.id,
                    "org_id": fixture.id,
                })
            );
        }

        // Neither the raw key nor its prefix appears in any audit row.
        let serialized = rows
            .iter()
            .map(|row| row.metadata.to_string())
            .collect::<Vec<_>>()
            .join("\n");
        for forbidden in [
            expiring.raw_key.as_str(),
            expiring.record.key_prefix.as_str(),
            never_expiring.raw_key.as_str(),
            never_expiring.record.key_prefix.as_str(),
        ] {
            assert!(
                !serialized.contains(forbidden),
                "audit metadata leaked secret material"
            );
        }
    })
    .await
    .expect("test finished within bound");

    cleanup_member(&fixture, &member).await;
    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires disposable TEST_DATABASE_URL; run by the database capability gate"]
async fn db_failed_api_key_mutations_write_no_audit_rows() {
    let fixture = LeaseFixture::seed("synthetic-api-key-audit-failed").await;
    let owner = fixture.id.clone();
    let member = format!("{owner}-member");
    add_member(&fixture, &member, "member").await;

    tokio::time::timeout(HANG, async {
        let member_user = auth_user(&member);
        let owner_user = auth_user(&owner);
        let key_caller = AuthUser {
            user_id: owner.clone(),
            org_id: Some(fixture.id.clone()),
            is_admin: false,
            via_api_key: true,
        };

        // Refused create: member lacks manage:members.
        assert!(
            service::create(
                &fixture.pool,
                &member_user,
                &fixture.id,
                CreateApiKeyParams {
                    name: "escalated".into(),
                    scopes: None,
                    expires_in_days: None,
                    permissions: Some(vec![ApiKeyPermission::ManageMembers]),
                },
            )
            .await
            .is_err()
        );
        // Refused create: API key caller cannot create keys.
        assert!(
            service::create(
                &fixture.pool,
                &key_caller,
                &fixture.id,
                CreateApiKeyParams {
                    name: "nested".into(),
                    scopes: None,
                    expires_in_days: None,
                    permissions: None,
                },
            )
            .await
            .is_err()
        );
        // 404 update and delete.
        assert!(
            service::update(
                &fixture.pool,
                &owner_user,
                &fixture.id,
                "missing-key-id",
                UpdateApiKeyParams {
                    disabled: Some(true),
                },
            )
            .await
            .is_err()
        );
        assert!(
            service::delete(&fixture.pool, &owner_user, &fixture.id, "missing-key-id")
                .await
                .is_err()
        );
        assert!(
            org_key_audit_rows(&fixture).await.is_empty(),
            "failed mutations must not write audit rows"
        );

        // Create one key for the member, then test forbidden delete by member
        // and forbidden re-enable after disabling the member's account.
        let created = service::create(
            &fixture.pool,
            &member_user,
            &fixture.id,
            CreateApiKeyParams {
                name: "member-key".into(),
                scopes: None,
                expires_in_days: None,
                permissions: Some(Vec::new()),
            },
        )
        .await
        .unwrap();
        assert!(
            service::delete(&fixture.pool, &member_user, &fixture.id, &created.record.id)
                .await
                .is_err()
        );
        sqlx::query("UPDATE users SET enabled = false WHERE id = $1")
            .bind(&member)
            .execute(&fixture.pool)
            .await
            .unwrap();
        assert!(
            service::update(
                &fixture.pool,
                &owner_user,
                &fixture.id,
                &created.record.id,
                UpdateApiKeyParams {
                    disabled: Some(false),
                },
            )
            .await
            .is_err()
        );

        let rows = org_key_audit_rows(&fixture).await;
        assert_eq!(
            rows.len(),
            1,
            "only the succeeded create is audited: {rows:?}"
        );
        assert_eq!(rows[0].action, "api_key.created");
    })
    .await
    .expect("test finished within bound");

    cleanup_member(&fixture, &member).await;
    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires disposable TEST_DATABASE_URL; run by the database capability gate"]
async fn db_departing_member_key_disablement_is_audited_with_actor() {
    let fixture = LeaseFixture::seed("synthetic-api-key-audit-departure").await;
    let owner = fixture.id.clone();
    let member = format!("{owner}-member");
    add_member(&fixture, &member, "member").await;

    tokio::time::timeout(HANG, async {
        let member_user = auth_user(&member);
        let active = service::create(
            &fixture.pool,
            &member_user,
            &fixture.id,
            CreateApiKeyParams {
                name: "active-key".into(),
                scopes: None,
                expires_in_days: None,
                permissions: Some(Vec::new()),
            },
        )
        .await
        .unwrap();
        let already_disabled = service::create(
            &fixture.pool,
            &member_user,
            &fixture.id,
            CreateApiKeyParams {
                name: "disabled-key".into(),
                scopes: None,
                expires_in_days: None,
                permissions: Some(Vec::new()),
            },
        )
        .await
        .unwrap();
        service::update(
            &fixture.pool,
            &member_user,
            &fixture.id,
            &already_disabled.record.id,
            UpdateApiKeyParams {
                disabled: Some(true),
            },
        )
        .await
        .unwrap();

        delete_membership(&fixture.pool, &fixture.id, &member, &owner)
            .await
            .unwrap();

        let rows = org_key_audit_rows(&fixture).await;
        let departure_rows: Vec<&AuditRow> = rows
            .iter()
            .filter(|row| {
                row.action == "api_key.disabled"
                    && row.metadata.get("reason") == Some(&json!("membership_ended"))
            })
            .collect();
        assert_eq!(departure_rows.len(), 1, "{rows:?}");
        assert_eq!(departure_rows[0].user_id.as_deref(), Some(owner.as_str()));
        assert_eq!(
            departure_rows[0].target_user_id.as_deref(),
            Some(member.as_str())
        );
        assert_eq!(
            departure_rows[0].metadata,
            json!({
                "api_key_id": active.record.id,
                "org_id": fixture.id,
                "reason": "membership_ended",
            })
        );
    })
    .await
    .expect("test finished within bound");

    cleanup_member(&fixture, &member).await;
    fixture.cleanup().await;
}
