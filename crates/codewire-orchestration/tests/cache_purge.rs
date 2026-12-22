#![allow(clippy::unwrap_used)]

use axum::http::StatusCode;
use codewire_orchestration::api::cache::{purge_cache_index_scope, purge_cache_scope};
use codewire_server_core::auth::AuthUser;
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use time::OffsetDateTime;
use uuid::Uuid;

#[derive(Debug, sqlx::FromRow)]
struct DeletionRow {
    org_id: String,
    blob_key: String,
    size_bytes: i64,
    reason: String,
}

#[derive(Debug, sqlx::FromRow)]
struct ObjectKeyRow {
    org_id: String,
    scope: String,
    protocol: String,
    cache_key: String,
}

fn db_base_url() -> Option<String> {
    std::env::var("TEST_DATABASE_URL")
        .or_else(|_| std::env::var("DATABASE_URL"))
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
}

struct ThrowawayDb {
    admin_url: String,
    db_name: String,
    db_url: String,
}

impl ThrowawayDb {
    async fn create(base_url: &str, prefix: &str) -> anyhow::Result<Self> {
        let db_name = format!("{prefix}_{}", Uuid::new_v4().simple());
        let mut parsed = url::Url::parse(base_url)?;
        parsed.set_path(&format!("/{db_name}"));
        let db_url = parsed.to_string();

        let admin = PgPoolOptions::new()
            .max_connections(1)
            .connect(base_url)
            .await?;
        sqlx::query(sqlx::AssertSqlSafe(format!(
            r#"CREATE DATABASE "{db_name}""#
        )))
        .execute(&admin)
        .await?;
        admin.close().await;

        Ok(Self {
            admin_url: base_url.to_owned(),
            db_name,
            db_url,
        })
    }

    async fn drop(self) -> anyhow::Result<()> {
        let admin = PgPoolOptions::new()
            .max_connections(1)
            .connect(&self.admin_url)
            .await?;
        sqlx::query(sqlx::AssertSqlSafe(format!(
            r#"DROP DATABASE IF EXISTS "{}" WITH (FORCE)"#,
            self.db_name
        )))
        .execute(&admin)
        .await?;
        admin.close().await;
        Ok(())
    }
}

async fn setup_cache_index_db(base_url: &str) -> anyhow::Result<(ThrowawayDb, PgPool)> {
    let db = ThrowawayDb::create(base_url, "cw_purge_cache_idx").await?;
    let pool = PgPoolOptions::new()
        .max_connections(4)
        .connect(&db.db_url)
        .await?;
    sqlx::raw_sql(include_str!(
        "../../codewire-cache/migrations/001_initial_cache_index.sql"
    ))
    .execute(&pool)
    .await?;
    sqlx::raw_sql(include_str!(
        "../../codewire-cache/migrations/002_gha_multipart_uploads.sql"
    ))
    .execute(&pool)
    .await?;
    Ok((db, pool))
}

struct SeedObject<'a> {
    org_id: &'a str,
    scope: &'a str,
    protocol: &'a str,
    cache_key: &'a str,
    blob_key: &'a str,
    size_bytes: i64,
    expires_at: Option<OffsetDateTime>,
}

async fn insert_cache_object(pool: &PgPool, obj: SeedObject<'_>) -> anyhow::Result<()> {
    sqlx::query(
        r#"INSERT INTO cache_objects
               (org_id, scope, protocol, cache_key, blob_key, size_bytes, expires_at)
           VALUES ($1, $2, $3, $4, $5, $6, $7)"#,
    )
    .bind(obj.org_id)
    .bind(obj.scope)
    .bind(obj.protocol)
    .bind(obj.cache_key)
    .bind(obj.blob_key)
    .bind(obj.size_bytes)
    .bind(obj.expires_at)
    .execute(pool)
    .await?;
    Ok(())
}

async fn seed_org_and_users(
    pool: &PgPool,
) -> anyhow::Result<(String, AuthUser, AuthUser, AuthUser)> {
    let suffix = Uuid::new_v4().simple().to_string();
    let org_id = format!("org_cache_purge_{suffix}");
    let admin_id = format!("u_admin_{suffix}");
    let member_id = format!("u_member_{suffix}");
    let outsider_id = format!("u_outsider_{suffix}");

    for (uid, email) in [
        (&admin_id, format!("admin-{suffix}@example.test")),
        (&member_id, format!("member-{suffix}@example.test")),
        (&outsider_id, format!("outsider-{suffix}@example.test")),
    ] {
        sqlx::query(
            r#"INSERT INTO users (id, email, name, email_verified, is_admin)
               VALUES ($1, $2, 'Cache Purge Test', true, false)"#,
        )
        .bind(uid)
        .bind(email)
        .execute(pool)
        .await?;
    }

    sqlx::query(
        r#"INSERT INTO organizations (id, name, slug, created_by)
           VALUES ($1, 'Cache Purge Org', $2, $3)"#,
    )
    .bind(&org_id)
    .bind(format!("cache-purge-{suffix}"))
    .bind(&admin_id)
    .execute(pool)
    .await?;

    sqlx::query(
        r#"INSERT INTO org_members (id, org_id, user_id, role)
           VALUES ($1, $2, $3, 'owner'), ($4, $2, $5, 'member')"#,
    )
    .bind(format!("om_admin_{suffix}"))
    .bind(&org_id)
    .bind(&admin_id)
    .bind(format!("om_member_{suffix}"))
    .bind(&member_id)
    .execute(pool)
    .await?;

    let mk_user = |user_id: String| AuthUser {
        user_id,
        is_admin: false,
        org_id: None,
        via_api_key: false,
    };

    Ok((
        org_id,
        mk_user(admin_id),
        mk_user(member_id),
        mk_user(outsider_id),
    ))
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL or DATABASE_URL pointing at a PostgreSQL server"]
async fn purge_cache_scope_deletes_index_rows_enqueues_tombstones_and_isolates_orgs_and_scopes()
-> anyhow::Result<()> {
    let Some(base_url) = db_base_url() else {
        anyhow::bail!("TEST_DATABASE_URL or DATABASE_URL must be set");
    };

    let control_db = ThrowawayDb::create(&base_url, "cw_purge_control").await?;
    let (cache_db, cache_pool) = setup_cache_index_db(&base_url).await?;

    let result: anyhow::Result<()> = async {
        codewire_server_core::migrate::ensure_schema(&control_db.db_url).await?;
        let control_pool = PgPoolOptions::new()
            .max_connections(4)
            .connect(&control_db.db_url)
            .await?;

        let (org_a, admin_a, member_a, outsider) = seed_org_and_users(&control_pool).await?;
        let org_b = format!("org_other_{}", Uuid::new_v4().simple());

        let now = OffsetDateTime::now_utc();
        let future = now + time::Duration::hours(2);
        let past = now - time::Duration::hours(1);

        // Seed cache_objects across orgs, scopes, protocols, prefixes, and expiry states.
        for obj in [
            SeedObject {
                org_id: &org_a,
                scope: "pr/99",
                protocol: "webdav",
                cache_key: "cargo_100%/a",
                blob_key: "orgs/org-a/blobs/01purge000000000000000001",
                size_bytes: 1_024,
                expires_at: Some(future),
            },
            SeedObject {
                org_id: &org_a,
                scope: "pr/99",
                protocol: "gha",
                cache_key: "cargo_100%/b",
                blob_key: "orgs/org-a/blobs/01purge000000000000000002",
                size_bytes: 2_048,
                expires_at: Some(past), // expired row still present until swept
            },
            // Key that would match unescaped SQL LIKE wildcards (`_` and `%`) if escaping were broken.
            SeedObject {
                org_id: &org_a,
                scope: "pr/99",
                protocol: "turbo",
                cache_key: "cargoX100XYZ/c",
                blob_key: "orgs/org-a/blobs/01purge000000000000000003",
                size_bytes: 4_096,
                expires_at: Some(future),
            },
            // Same org, different scope.
            SeedObject {
                org_id: &org_a,
                scope: "main",
                protocol: "webdav",
                cache_key: "cargo_100%/a",
                blob_key: "orgs/org-a/blobs/01purge000000000000000004",
                size_bytes: 8_192,
                expires_at: Some(future),
            },
            // Different org, same scope and key.
            SeedObject {
                org_id: &org_b,
                scope: "pr/99",
                protocol: "webdav",
                cache_key: "cargo_100%/a",
                blob_key: "orgs/org-b/blobs/01purge000000000000000005",
                size_bytes: 16_384,
                expires_at: Some(future),
            },
        ] {
            insert_cache_object(&cache_pool, obj).await?;
        }

        // Pre-insert one tombstone to verify ON CONFLICT (blob_key) DO NOTHING
        // still deletes the cache_objects row and reports accurate deleted_objects.
        sqlx::query(
            r#"INSERT INTO cache_blob_deletions
                   (org_id, blob_key, size_bytes, reason, enqueued_at, next_attempt_at)
               VALUES ($1, $2, $3, 'expired', $4, $4)"#,
        )
        .bind(&org_a)
        .bind("orgs/org-a/blobs/01purge000000000000000002")
        .bind(2_048_i64)
        .bind(past)
        .execute(&cache_pool)
        .await?;

        // Non-admin member is forbidden; outsider gets 404.
        let err = purge_cache_scope(
            &control_pool,
            Some(&cache_pool),
            &member_a,
            &org_a,
            "pr/99",
            "",
        )
        .await
        .expect_err("non-admin must be rejected");
        assert_eq!(err.status(), StatusCode::FORBIDDEN);

        let err = purge_cache_scope(
            &control_pool,
            Some(&cache_pool),
            &outsider,
            &org_a,
            "pr/99",
            "",
        )
        .await
        .expect_err("non-member must be rejected");
        assert_eq!(err.status(), StatusCode::NOT_FOUND);

        // Invalid scope and NUL prefix are rejected before touching either DB.
        let err = purge_cache_scope(
            &control_pool,
            Some(&cache_pool),
            &admin_a,
            &org_a,
            "../bad",
            "",
        )
        .await
        .expect_err("invalid scope must be rejected");
        assert_eq!(err.status(), StatusCode::BAD_REQUEST);

        let err = purge_cache_scope(
            &control_pool,
            Some(&cache_pool),
            &admin_a,
            &org_a,
            "pr/99",
            "bad\0prefix",
        )
        .await
        .expect_err("NUL prefix must be rejected");
        assert_eq!(err.status(), StatusCode::BAD_REQUEST);

        // 1. Prefix purge with SQL LIKE metacharacters (`_` and `%`):
        //    deletes exactly the 2 matching rows (including the expired one).
        let res1 = purge_cache_scope(
            &control_pool,
            Some(&cache_pool),
            &admin_a,
            &org_a,
            "pr/99",
            "cargo_100%/",
        )
        .await?;
        assert_eq!(res1.deleted_objects, 2);
        assert_eq!(res1.policy_version, 2);

        // 2. Whole-scope purge deletes the remaining 1 row in (org_a, pr/99).
        let res2 = purge_cache_scope(
            &control_pool,
            Some(&cache_pool),
            &admin_a,
            &org_a,
            "pr/99",
            "",
        )
        .await?;
        assert_eq!(res2.deleted_objects, 1);
        assert_eq!(res2.policy_version, 3);

        // 3. Repeat purge on now-empty scope deletes 0 rows and still bumps policy_version.
        let res3 = purge_cache_scope(
            &control_pool,
            Some(&cache_pool),
            &admin_a,
            &org_a,
            "pr/99",
            "",
        )
        .await?;
        assert_eq!(res3.deleted_objects, 0);
        assert_eq!(res3.policy_version, 4);

        // 4. Verify remaining cache_objects: only org_a/main and org_b/pr/99 survive.
        let remaining: Vec<ObjectKeyRow> = sqlx::query_as(
            "SELECT org_id, scope, protocol, cache_key \
               FROM cache_objects \
              ORDER BY org_id, scope, protocol, cache_key",
        )
        .fetch_all(&cache_pool)
        .await?;
        assert_eq!(remaining.len(), 2);
        assert_eq!(remaining[0].org_id, org_a);
        assert_eq!(remaining[0].scope, "main");
        assert_eq!(remaining[0].protocol, "webdav");
        assert_eq!(remaining[0].cache_key, "cargo_100%/a");
        assert_eq!(remaining[1].org_id, org_b);
        assert_eq!(remaining[1].scope, "pr/99");
        assert_eq!(remaining[1].protocol, "webdav");
        assert_eq!(remaining[1].cache_key, "cargo_100%/a");

        // 5. Verify cache_blob_deletions tombstones: all 3 purged org_a blobs queued.
        let deletions: Vec<DeletionRow> = sqlx::query_as(
            "SELECT org_id, blob_key, size_bytes, reason \
               FROM cache_blob_deletions \
              ORDER BY blob_key ASC",
        )
        .fetch_all(&cache_pool)
        .await?;
        assert_eq!(deletions.len(), 3);
        assert_eq!(deletions[0].org_id, org_a);
        assert_eq!(
            deletions[0].blob_key,
            "orgs/org-a/blobs/01purge000000000000000001"
        );
        assert_eq!(deletions[0].size_bytes, 1_024);
        assert_eq!(deletions[0].reason, "purged");

        // Pre-existing tombstone kept its original reason without failing the purge.
        assert_eq!(deletions[1].org_id, org_a);
        assert_eq!(
            deletions[1].blob_key,
            "orgs/org-a/blobs/01purge000000000000000002"
        );
        assert_eq!(deletions[1].reason, "expired");

        assert_eq!(deletions[2].org_id, org_a);
        assert_eq!(
            deletions[2].blob_key,
            "orgs/org-a/blobs/01purge000000000000000003"
        );
        assert_eq!(deletions[2].size_bytes, 4_096);
        assert_eq!(deletions[2].reason, "purged");

        // 6. When cache_index_pool is None, PurgeCacheScope bumps policy_version and returns 0.
        let res_no_index =
            purge_cache_scope(&control_pool, None, &admin_a, &org_a, "main", "").await?;
        assert_eq!(res_no_index.deleted_objects, 0);
        assert_eq!(res_no_index.policy_version, 5);

        // Confirm org_a/main row is still intact after None-index call, then purge directly via helper.
        let direct_deleted = purge_cache_index_scope(&cache_pool, &org_a, "main", "", now).await?;
        assert_eq!(direct_deleted, 1);

        control_pool.close().await;
        Ok(())
    }
    .await;

    cache_pool.close().await;
    let c1 = cache_db.drop().await;
    let c2 = control_db.drop().await;
    result?;
    c1?;
    c2?;
    Ok(())
}
