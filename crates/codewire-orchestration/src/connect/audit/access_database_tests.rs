//! An access in the audit log (#6189, SPEC "What it records", `access`): an
//! exec folds per caller and address with the address the trusted proxies
//! report; a terminal is a session that closes when its guard drops; and a
//! process with no incarnation records the opening on its own.

use std::time::Duration;

use anyhow::{Result, ensure};
use axum::http::HeaderMap;
use codewire_server_core::auth::AuthUser;

use super::*;
use crate::test_database_support::TestDatabase;

const ORG: &str = "audit-access-org";
const ENV: &str = "550e8400-e29b-41d4-a716-446655446191";

fn owner() -> AuthUser {
    AuthUser {
        user_id: "fixture-admin".into(),
        org_id: None,
        is_admin: false,
        via_api_key: false,
    }
}

fn from(address: &str) -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(
        "x-forwarded-for",
        format!("10.0.0.9, {address}").parse().expect("a header"),
    );
    headers
}

async fn seed(database: &TestDatabase) -> Result<()> {
    database.organization(ORG).await?;
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "INSERT INTO environment_presets (id, org_id, name, slug, project_spec) \
         VALUES ('access-preset', '{ORG}', 'P', 'p', \
           '{{\"schema_version\":1,\"working_directory\":\"/workspace\"}}'::jsonb); \
         INSERT INTO environments (id, org_id, created_by, preset_id, name, type, state, \
           desired_state, project_spec) \
         VALUES ('{ENV}', '{ORG}', 'fixture-admin', 'access-preset', 'walk-audit', 'sandbox', \
           'running', 'started', \
           '{{\"schema_version\":1,\"working_directory\":\"/workspace\"}}'::jsonb); \
         SELECT codewire_ensure_sandbox_audit_partitions(now());"
    )))
    .execute(&database.pool)
    .await?;
    Ok(())
}

#[derive(sqlx::FromRow, Debug, PartialEq)]
struct Access {
    action: String,
    count: i64,
    actor_label: Option<String>,
    client_ip: Option<String>,
    closed: bool,
}

async fn pending(pool: &PgPool) -> Result<Vec<Access>> {
    Ok(sqlx::query_as(
        "SELECT action, count, actor_label, host(client_ip) AS client_ip, \
         last_at IS NOT NULL AS closed FROM sandbox_audit_pending ORDER BY action",
    )
    .fetch_all(pool)
    .await?)
}

#[tokio::test]
#[ignore = "requires checked-in disposable TEST_DATABASE_URL"]
async fn db_an_exec_folds_and_a_terminal_is_a_session_its_guard_closes() -> Result<()> {
    let database = TestDatabase::create().await?;
    let result = async {
        seed(&database).await?;
        let mut state = crate::api::test_state::offline(database.pool.clone()).await;
        let (holder, _fence) = crate::lease_owner::LeaseOwner::switchable();
        state.lease_owner = holder;
        sqlx::query("INSERT INTO lease_owner_heartbeats VALUES (7, LOCALTIMESTAMP)")
            .execute(&database.pool)
            .await?;
        for _ in 0..2 {
            drop(
                open_access(
                    &state,
                    None,
                    &owner(),
                    &from("203.0.113.7"),
                    ENV,
                    Surface::Exec,
                )
                .await,
            );
        }
        let terminal = open_access(
            &state,
            None,
            &owner(),
            &from("203.0.113.7"),
            ENV,
            Surface::Terminal,
        )
        .await;
        let open = pending(&database.pool).await?;
        ensure!(
            open == [
                Access {
                    action: "exec".into(),
                    count: 2,
                    actor_label: Some("fixture-admin@example.test".into()),
                    client_ip: Some("203.0.113.7".into()),
                    closed: true,
                },
                Access {
                    action: "terminal".into(),
                    count: 1,
                    actor_label: Some("fixture-admin@example.test".into()),
                    client_ip: Some("203.0.113.7".into()),
                    closed: false,
                },
            ],
            "{open:?}"
        );
        drop(terminal);
        let mut closed = false;
        for _ in 0..50 {
            tokio::time::sleep(Duration::from_millis(100)).await;
            closed = pending(&database.pool)
                .await?
                .iter()
                .any(|access| access.action == "terminal" && access.closed);
            if closed {
                break;
            }
        }
        ensure!(closed, "the dropped guard closes the terminal session");
        Ok(())
    }
    .await;
    database.finish(result).await
}

#[tokio::test]
#[ignore = "requires checked-in disposable TEST_DATABASE_URL"]
async fn db_with_no_incarnation_a_terminal_opening_is_recorded_on_its_own() -> Result<()> {
    let database = TestDatabase::create().await?;
    let result = async {
        seed(&database).await?;
        let state = crate::api::test_state::offline(database.pool.clone()).await;
        drop(open_access(&state, None, &owner(), &HeaderMap::new(), ENV, Surface::Terminal).await);
        let events: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM sandbox_audit_events WHERE action = 'terminal' AND client_ip IS NULL",
        )
        .fetch_one(&database.pool)
        .await?;
        ensure!(events == 1, "{events}");
        ensure!(pending(&database.pool).await?.is_empty());
        Ok(())
    }
    .await;
    database.finish(result).await
}
