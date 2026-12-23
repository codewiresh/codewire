//! `host_environments.ssh_host_key` length bound (0162).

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

async fn refused_by(pool: &PgPool, statement: &str, constraint: &str) -> anyhow::Result<bool> {
    Ok(
        match sqlx::query(sqlx::AssertSqlSafe(statement))
            .execute(pool)
            .await
        {
            Err(sqlx::Error::Database(error)) => error.constraint() == Some(constraint),
            Err(error) => return Err(error.into()),
            Ok(_) => false,
        },
    )
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn host_environments_ssh_host_key_check_sanitizes_enforces_and_rolls_back()
-> anyhow::Result<()> {
    let db = TestDatabase::create(&std::env::var("TEST_DATABASE_URL")?).await?;
    let result = async {
        let mut connection = PgConnection::connect(&db.url).await?;
        through(161).run(&mut connection).await?;
        connection.close().await?;
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .connect(&db.url)
            .await?;

        sqlx::query("INSERT INTO users (id, email) VALUES ('u-ssh-bound', 'u-ssh@example.test')")
            .execute(&pool)
            .await?;
        sqlx::query(
            "INSERT INTO organizations (id, name, slug, created_by) \
             VALUES ('org-ssh-bound', 'SSH Bound', 'ssh-bound', 'u-ssh-bound')",
        )
        .execute(&pool)
        .await?;
        let host_id: String = sqlx::query_scalar(
            "INSERT INTO hosts (org_id, owner_user_id, name, platform, capability_version, public_key) \
             VALUES ('org-ssh-bound', 'u-ssh-bound', 'bound-host', 'linux-x86_64-kvm', 2, \
                     decode(repeat('42', 32), 'hex')) \
             RETURNING id",
        )
        .fetch_one(&pool)
        .await?;

        // Preexisting valid, empty, and oversized rows before 0162.
        sqlx::query(
            "INSERT INTO host_environments \
                 (host_id, environment_id, local_environment_id, generation, state, ssh_host_key) \
             VALUES \
                 ($1, 'env-valid', '00000000-0000-4000-8000-000000000001', 1, 'running', \
                  'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIA=='), \
                 ($1, 'env-empty', '00000000-0000-4000-8000-000000000002', 1, 'running', ''), \
                 ($1, 'env-oversized', '00000000-0000-4000-8000-000000000003', 1, 'running', \
                  repeat('x', 1025))",
        )
        .bind(&host_id)
        .execute(&pool)
        .await?;

        let previous = fingerprint(&pool).await?;
        through(162).run(&pool).await?;
        anyhow::ensure!(fingerprint(&pool).await? != previous);

        let keys: Vec<(String, Option<String>)> = sqlx::query_as(
            "SELECT environment_id, ssh_host_key FROM host_environments \
              WHERE host_id = $1 ORDER BY environment_id",
        )
        .bind(&host_id)
        .fetch_all(&pool)
        .await?;
        anyhow::ensure!(
            keys == [
                ("env-empty".into(), None),
                ("env-oversized".into(), None),
                (
                    "env-valid".into(),
                    Some("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIA==".into())
                ),
            ],
            "{keys:?}"
        );

        // Empty and > 1024 byte keys are refused; 1024 bytes is accepted.
        for bad_expr in ["''", "repeat('k', 1025)"] {
            let stmt = format!(
                "UPDATE host_environments SET ssh_host_key = {bad_expr} \
                  WHERE host_id = '{host_id}' AND environment_id = 'env-valid'"
            );
            anyhow::ensure!(
                refused_by(&pool, &stmt, "host_environments_ssh_host_key_check").await?,
                "expected refusal for {bad_expr}"
            );
        }
        sqlx::query(
            "UPDATE host_environments SET ssh_host_key = repeat('k', 1024) \
              WHERE host_id = $1 AND environment_id = 'env-valid'",
        )
        .bind(&host_id)
        .execute(&pool)
        .await?;

        // Rollback removes only the constraint and restores the 0161 fingerprint.
        sqlx::query(
            "ALTER TABLE public.host_environments \
             DROP CONSTRAINT host_environments_ssh_host_key_check",
        )
        .execute(&pool)
        .await?;
        anyhow::ensure!(fingerprint(&pool).await? == previous);
        Ok(())
    }
    .await;
    db.drop().await?;
    result
}
