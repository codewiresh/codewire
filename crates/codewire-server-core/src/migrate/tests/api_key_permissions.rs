//! API key permissions (0081, #5688): the upgrade keeps every key and leaves
//! its permissions NULL, meaning every permission; a stored permission is one
//! of the known names; and the rollback restores the previous schema.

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

#[derive(sqlx::FromRow, Debug, PartialEq, Eq)]
struct KeyRow {
    id: String,
    name: String,
    scopes: Vec<String>,
}

#[derive(sqlx::FromRow, Debug, PartialEq, Eq)]
struct KeyPermissionsRow {
    id: String,
    permissions: Option<Vec<String>>,
}

async fn keys(pool: &PgPool) -> anyhow::Result<Vec<KeyRow>> {
    Ok(
        sqlx::query_as("SELECT id, name, scopes FROM api_keys ORDER BY id")
            .fetch_all(pool)
            .await?,
    )
}

async fn insert_key(pool: &PgPool, id: &str) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO api_keys (id, user_id, org_id, name, key_hash, key_prefix, scopes) \
         VALUES ($1, 'perm-user', 'perm-org', $1, $1, 'abcdef01', ARRAY['label'])",
    )
    .bind(id)
    .execute(pool)
    .await
    .map(|_| ())
}

async fn insert_key_with(pool: &PgPool, id: &str, permissions: &[&str]) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO api_keys (id, user_id, org_id, name, key_hash, key_prefix, permissions) \
         VALUES ($1, 'perm-user', 'perm-org', $1, $1, 'abcdef01', $2)",
    )
    .bind(id)
    .bind(permissions)
    .execute(pool)
    .await
    .map(|_| ())
}

fn check_violation(result: &Result<(), sqlx::Error>) -> bool {
    matches!(result, Err(sqlx::Error::Database(error))
        if error.code().as_deref() == Some("23514")
            && error.constraint() == Some("api_keys_permissions_known"))
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn existing_keys_keep_every_permission_and_only_known_names_are_stored() -> anyhow::Result<()>
{
    let db = TestDatabase::create(&std::env::var("TEST_DATABASE_URL")?).await?;
    let result = async {
        let mut connection = PgConnection::connect(&db.url).await?;
        through(80).run(&mut connection).await?;
        connection.close().await?;
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .connect(&db.url)
            .await?;
        for statement in [
            "INSERT INTO users (id, email) VALUES ('perm-user', 'perm-user@example.test')",
            "INSERT INTO organizations (id, name, slug, created_by) \
             VALUES ('perm-org', 'Permissions', 'permissions', 'perm-user')",
        ] {
            sqlx::query(statement).execute(&pool).await?;
        }
        for id in ["existing-a", "existing-b"] {
            insert_key(&pool, id).await?;
        }
        let rows = keys(&pool).await?;
        let previous = fingerprint(&pool).await?;

        through(81).run(&pool).await?;
        anyhow::ensure!(keys(&pool).await? == rows, "0081 keeps every key");
        anyhow::ensure!(fingerprint(&pool).await? != previous);
        let stored: Vec<KeyPermissionsRow> =
            sqlx::query_as("SELECT id, permissions FROM api_keys ORDER BY id")
                .fetch_all(&pool)
                .await?;
        anyhow::ensure!(
            stored
                == vec![
                    KeyPermissionsRow {
                        id: "existing-a".into(),
                        permissions: None,
                    },
                    KeyPermissionsRow {
                        id: "existing-b".into(),
                        permissions: None,
                    },
                ],
            "an existing key holds NULL, every permission: {stored:?}"
        );

        // Older code that never names the column still makes a key.
        insert_key(&pool, "older-writer").await?;
        insert_key_with(&pool, "none", &[]).await?;
        insert_key_with(
            &pool,
            "some",
            &["delete:environments", "manage:members", "manage:mesh"],
        )
        .await?;
        for (id, permissions) in [
            ("unknown", vec!["delete:everything"]),
            ("mixed", vec!["write:environments", "admin"]),
            ("case", vec!["Write:Environments"]),
            ("scope-label", vec!["label"]),
        ] {
            anyhow::ensure!(
                check_violation(&insert_key_with(&pool, id, &permissions).await),
                "{id} was not refused by api_keys_permissions_known"
            );
        }
        anyhow::ensure!(
            check_violation(
                &sqlx::query(
                    "UPDATE api_keys SET permissions = ARRAY['write:everything'] \
                     WHERE id = 'some'",
                )
                .execute(&pool)
                .await
                .map(|_| ())
            ),
            "an update to an unknown name was accepted"
        );
        anyhow::ensure!(
            check_violation(
                &sqlx::query(
                    "UPDATE api_keys SET permissions = ARRAY[NULL]::text[] WHERE id = 'some'",
                )
                .execute(&pool)
                .await
                .map(|_| ())
            ),
            "a NULL element was accepted"
        );

        // Rollback: the column goes and the previous schema returns.
        for id in ["older-writer", "none", "some"] {
            sqlx::query("DELETE FROM api_keys WHERE id = $1")
                .bind(id)
                .execute(&pool)
                .await?;
        }
        sqlx::query("ALTER TABLE public.api_keys DROP COLUMN permissions")
            .execute(&pool)
            .await?;
        anyhow::ensure!(keys(&pool).await? == rows);
        anyhow::ensure!(fingerprint(&pool).await? == previous);
        pool.close().await;
        Ok(())
    }
    .await;
    result.and(db.drop().await)
}
