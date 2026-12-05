//! Enable Agent Chat by default (0093): an upgrade from 0092 flips every
//! existing organization with `agent_chat = false` to `true`, sets the column
//! default to `true` for newly created organizations, keeps explicit
//! `agent_chat = false` overrides and the `NOT NULL` constraint intact, and
//! rollback restores the 0092 schema fingerprint.

use super::*;

async fn fingerprint(pool: &PgPool) -> anyhow::Result<String> {
    Ok(sqlx::query_scalar(include_str!(
        "../../../tests/data/application_schema_fingerprint.sql"
    ))
    .fetch_one(pool)
    .await?)
}

fn through(version: i64) -> sqlx::migrate::Migrator {
    sqlx::migrate::Migrator {
        migrations: std::borrow::Cow::Owned(
            MIGRATOR
                .iter()
                .filter(|migration| migration.version <= version)
                .cloned()
                .collect(),
        ),
        ..sqlx::migrate::Migrator::DEFAULT
    }
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn enable_agent_chat_default_upgrades_existing_orgs_and_rolls_back() -> anyhow::Result<()> {
    let db = TestDatabase::create(&std::env::var("TEST_DATABASE_URL")?).await?;
    let result = async {
        let mut connection = PgConnection::connect(&db.url).await?;
        through(92).run(&mut connection).await?;
        connection.close().await?;
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .connect(&db.url)
            .await?;
        seed_platform_credential_owners(&pool).await?;
        sqlx::raw_sql(
            "INSERT INTO organizations(id,name,slug,created_by,agent_chat) VALUES \
             ('agent-chat-0093-off','Off','agent-chat-0093-off','credential-user-a',false), \
             ('agent-chat-0093-on','On','agent-chat-0093-on','credential-user-a',true);",
        )
        .execute(&pool)
        .await?;
        let previous = fingerprint(&pool).await?;
        let disabled_before: i64 =
            sqlx::query_scalar("SELECT count(*) FROM organizations WHERE NOT agent_chat")
                .fetch_one(&pool)
                .await?;
        anyhow::ensure!(
            disabled_before > 0,
            "the upgrade needs existing organizations with agent_chat = false"
        );

        through(93).run(&pool).await?;
        let upgraded = fingerprint(&pool).await?;
        anyhow::ensure!(upgraded != previous);
        anyhow::ensure!(
            upgraded == ACCEPTED_APPLICATION_SCHEMA_FINGERPRINT,
            "0093 fingerprint {upgraded} differed from accepted {ACCEPTED_APPLICATION_SCHEMA_FINGERPRINT}"
        );

        let disabled_after: i64 =
            sqlx::query_scalar("SELECT count(*) FROM organizations WHERE NOT agent_chat")
                .fetch_one(&pool)
                .await?;
        anyhow::ensure!(
            disabled_after == 0,
            "{disabled_after} organizations still have agent_chat = false after 0093"
        );

        // New organizations default to agent_chat = true.
        sqlx::raw_sql(
            "INSERT INTO organizations(id,name,slug,created_by) \
             VALUES ('agent-chat-0093-new','New','agent-chat-0093-new','credential-user-a');",
        )
        .execute(&pool)
        .await?;
        let new_default: bool = sqlx::query_scalar(
            "SELECT agent_chat FROM organizations WHERE id='agent-chat-0093-new'",
        )
        .fetch_one(&pool)
        .await?;
        anyhow::ensure!(new_default, "new organizations must default agent_chat to true");

        // Admins can still explicitly disable agent_chat for a specific org.
        sqlx::query("UPDATE organizations SET agent_chat = false WHERE id = 'agent-chat-0093-new'")
            .execute(&pool)
            .await?;
        let explicitly_disabled: bool = sqlx::query_scalar(
            "SELECT agent_chat FROM organizations WHERE id='agent-chat-0093-new'",
        )
        .fetch_one(&pool)
        .await?;
        anyhow::ensure!(
            !explicitly_disabled,
            "explicit admin disable must persist agent_chat = false"
        );

        // NOT NULL remains enforced.
        let null = sqlx::query(
            "UPDATE organizations SET agent_chat = NULL WHERE id = 'agent-chat-0093-new'",
        )
        .execute(&pool)
        .await
        .expect_err("agent_chat is never null");
        anyhow::ensure!(
            null.as_database_error()
                .and_then(|error| error.code())
                .as_deref()
                == Some("23502")
        );

        // Rollback restores the exact 0092 schema fingerprint.
        sqlx::raw_sql(
            "DELETE FROM organizations WHERE id IN ('agent-chat-0093-off','agent-chat-0093-on','agent-chat-0093-new'); \
             ALTER TABLE public.organizations ALTER COLUMN agent_chat SET DEFAULT false;",
        )
        .execute(&pool)
        .await?;
        anyhow::ensure!(fingerprint(&pool).await? == previous);
        pool.close().await;
        Ok(())
    }
    .await;
    result.and(db.drop().await)
}
