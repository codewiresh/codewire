//! An API key's permissions at the Connect auth layer (#5688;
//! `docs/dev/AUTH-POLICY.md`, "API key permissions and expiry"). The layer
//! wraps a router that answers every path, so a 200 means the request
//! passed the layer and a refusal is the layer's own.

use std::time::Duration;

use super::*;

const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

struct Keys {
    user_id: String,
    org_id: String,
    session_token: String,
    /// `permissions = '{}'`.
    none: String,
    write_environments_id: String,
    write_environments: String,
    delete_environments: String,
    /// NULL permissions: a key made before permissions existed.
    existing: String,
}

async fn insert_key(
    pool: &PgPool,
    id: &str,
    user_id: &str,
    org_id: &str,
    permissions: Option<&[&str]>,
) -> String {
    let key = generate_api_key();
    sqlx::query(
        "INSERT INTO api_keys (id, user_id, org_id, name, key_hash, key_prefix, permissions) \
         VALUES ($1, $2, $3, $1, $4, $5, $6)",
    )
    .bind(id)
    .bind(user_id)
    .bind(org_id)
    .bind(hash_api_key(&key))
    .bind(api_key_prefix(&key))
    .bind(permissions)
    .execute(pool)
    .await
    .unwrap();
    key
}

/// Seeds one owner, their organization, a sign-in and four keys under the
/// test's own `tag`, so parallel tests never share rows.
async fn seed_keys(pool: &PgPool, tag: &str) -> Keys {
    let ns = format!("perm-{tag}-{}", nanos());
    let user_id = format!("u_{ns}");
    let org_id = format!("org_{ns}");
    sqlx::query("INSERT INTO users (id, email, name, email_verified) VALUES ($1, $2, $1, true)")
        .bind(&user_id)
        .bind(format!("{ns}@example.com"))
        .execute(pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO organizations (id, name, slug, created_by) VALUES ($1, $1, $2, $3)")
        .bind(&org_id)
        .bind(&ns)
        .bind(&user_id)
        .execute(pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO org_members (id, org_id, user_id, role) VALUES ($1, $2, $1, 'owner')")
        .bind(&user_id)
        .bind(&org_id)
        .execute(pool)
        .await
        .unwrap();
    let session_token = format!("sess_{ns}");
    sqlx::query(
        "INSERT INTO sessions (id, user_id, token_hash, expires_at) \
         VALUES ($1, $2, $3, NOW() + interval '1 hour')",
    )
    .bind(format!("s_{ns}"))
    .bind(&user_id)
    .bind(hash_session_token(&session_token))
    .execute(pool)
    .await
    .unwrap();
    let write_environments_id = format!("ak_{ns}_write");
    Keys {
        session_token,
        none: insert_key(pool, &format!("ak_{ns}_none"), &user_id, &org_id, Some(&[])).await,
        write_environments: insert_key(
            pool,
            &write_environments_id,
            &user_id,
            &org_id,
            Some(&["write:environments"]),
        )
        .await,
        write_environments_id,
        delete_environments: insert_key(
            pool,
            &format!("ak_{ns}_delete"),
            &user_id,
            &org_id,
            Some(&["delete:environments"]),
        )
        .await,
        existing: insert_key(pool, &format!("ak_{ns}_existing"), &user_id, &org_id, None).await,
        user_id,
        org_id,
    }
}

struct Passthrough {
    addr: SocketAddr,
    client: reqwest::Client,
}

async fn start_passthrough(pool: PgPool) -> Passthrough {
    init_log_capture();
    let layer = ConnectAuthLayer::authenticated(AuthState { pool })
        .with_audit_write_timeout(REQUEST_TIMEOUT);
    let app = layer.apply(axum::Router::new().fallback(|| async { "passed" }));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ephemeral port");
    let addr = listener.local_addr().expect("local addr");
    tokio::spawn(codewire_server_core::serve_with_listener(app, listener));
    let client = reqwest::Client::builder()
        .timeout(REQUEST_TIMEOUT)
        .build()
        .unwrap();
    Passthrough { addr, client }
}

/// Calls `path` and returns the status and, for a refusal, the Connect code
/// and message.
async fn call(
    server: &Passthrough,
    path: &str,
    cookie: Option<&str>,
    bearer: Option<&str>,
) -> (u16, String, String) {
    let resp = tokio::time::timeout(
        REQUEST_TIMEOUT,
        post_ping(
            &server.client,
            &format!("http://{}{path}", server.addr),
            "{}",
            cookie,
            bearer,
        ),
    )
    .await
    .expect("the layer answers within its bound");
    let status = resp.status().as_u16();
    if status == 200 {
        assert_eq!(resp.text().await.unwrap(), "passed", "{path}");
        return (status, String::new(), String::new());
    }
    let body: serde_json::Value = resp.json().await.unwrap();
    (
        status,
        body["code"].as_str().unwrap_or_default().to_owned(),
        body["message"].as_str().unwrap_or_default().to_owned(),
    )
}

async fn database() -> Option<PgPool> {
    let Ok(url) = std::env::var("DATABASE_URL") else {
        eprintln!("DATABASE_URL unset — skipping API key permission test");
        return None;
    };
    // Keep two warm connections so `record_api_key_refused` does not race with
    // the detached `last_used_at` touch to open a cold connection, while
    // capping pool size across parallel `connect_auth` tests.
    Some(
        PgPoolOptions::new()
            .min_connections(2)
            .max_connections(5)
            .connect(&url)
            .await
            .expect("connect"),
    )
}

const DELETE_ENVIRONMENT: &str = "/codewire.v1.EnvironmentService/DeleteEnvironment";

#[tokio::test]
async fn a_key_is_refused_a_method_whose_permission_it_lacks_naming_it() {
    let Some(pool) = database().await else { return };
    let keys = seed_keys(&pool, "lacks").await;
    let server = start_passthrough(pool).await;

    let (status, code, message) = call(
        &server,
        DELETE_ENVIRONMENT,
        None,
        Some(&keys.write_environments),
    )
    .await;
    assert_eq!((status, code.as_str()), (403, "permission_denied"));
    assert!(message.contains("delete:environments"), "{message}");

    let (status, ..) = call(
        &server,
        DELETE_ENVIRONMENT,
        None,
        Some(&keys.delete_environments),
    )
    .await;
    assert_eq!(
        status, 200,
        "a key with delete:environments passes the layer"
    );

    let (status, ..) = call(
        &server,
        "/codewire.v1.EnvironmentService/StopEnvironment",
        None,
        Some(&keys.write_environments),
    )
    .await;
    assert_eq!(status, 200);
}

#[tokio::test]
async fn a_key_with_no_permissions_still_reads_and_uses_environments() {
    let Some(pool) = database().await else { return };
    let keys = seed_keys(&pool, "none").await;
    let server = start_passthrough(pool).await;

    for path in [
        "/codewire.v1.ExecService/Exec",
        "/codewire.v1.ExecService/StreamExec",
        "/codewire.v1.EnvironmentSessionService/AttachSession",
        "/codewire.v1.FileService/UploadFile",
        "/codewire.v1.EnvironmentService/ListEnvironments",
        "/codewire.v1.ApiKeyService/ListApiKeys",
    ] {
        let (status, code, message) = call(&server, path, None, Some(&keys.none)).await;
        assert_eq!(status, 200, "{path}: {code} {message}");
    }
    let (status, code, message) = call(
        &server,
        "/codewire.v1.EnvironmentService/CreateEnvironment",
        None,
        Some(&keys.none),
    )
    .await;
    assert_eq!((status, code.as_str()), (403, "permission_denied"));
    assert!(message.contains("write:environments"), "{message}");
}

#[tokio::test]
async fn a_key_made_before_permissions_passes_every_permission() {
    let Some(pool) = database().await else { return };
    let keys = seed_keys(&pool, "existing").await;
    let server = start_passthrough(pool).await;

    // One method for each of the twelve permissions.
    for path in [
        "/codewire.v1.EnvironmentService/CreateEnvironment",
        DELETE_ENVIRONMENT,
        "/codewire.v1.SnapshotService/CreateSnapshot",
        "/codewire.v1.SnapshotService/DeleteSnapshot",
        "/codewire.v1.PresetService/CreatePreset",
        "/codewire.v1.PresetService/DeletePreset",
        "/codewire.v1.NetworkPolicyService/CreateNetworkPolicy",
        "/codewire.v1.NetworkPolicyService/DeleteNetworkPolicy",
        "/codewire.v1.SecretService/SetSecret",
        "/codewire.v1.MeshNetworkService/CreateMeshNetwork",
        "/codewire.v1.HostService/EnrollHost",
        "/codewire.v1.OrganizationService/RemoveMember",
    ] {
        let (status, code, message) = call(&server, path, None, Some(&keys.existing)).await;
        assert_eq!(status, 200, "{path}: {code} {message}");
    }
}

#[tokio::test]
async fn no_key_makes_a_key_and_a_method_missing_from_the_table_is_refused_to_keys_only() {
    let Some(pool) = database().await else { return };
    let keys = seed_keys(&pool, "never").await;
    let server = start_passthrough(pool).await;

    for path in [
        "/codewire.v1.ApiKeyService/CreateApiKey",
        "/codewire.v1.ApiKeyService/NoSuchMethod",
        "/codewire.v1.NoSuchService/Anything",
    ] {
        let (status, code, message) = call(&server, path, None, Some(&keys.existing)).await;
        assert_eq!(
            (status, code.as_str()),
            (403, "permission_denied"),
            "{path}"
        );
        assert!(message.contains(path), "{path}: {message}");

        let (status, ..) = call(&server, path, Some(&keys.session_token), None).await;
        assert_eq!(status, 200, "a sign-in passes the layer for {path}");
    }
}

#[derive(Debug, sqlx::FromRow)]
struct RefusedAuditRow {
    user_id: Option<String>,
    metadata: serde_json::Value,
    severity: String,
}

#[tokio::test]
async fn a_refused_api_key_call_writes_one_audit_row_per_minute_per_key_and_method() {
    let Some(pool) = database().await else { return };
    let keys = seed_keys(&pool, "refused-audit").await;
    let server = start_passthrough(pool.clone()).await;

    // Two identical refusals within one minute write a single audit row.
    for _ in 0..2 {
        let (status, code, _) = call(
            &server,
            DELETE_ENVIRONMENT,
            None,
            Some(&keys.write_environments),
        )
        .await;
        assert_eq!((status, code.as_str()), (403, "permission_denied"));
    }

    // An allowed call writes no refusal row.
    let (status, ..) = call(
        &server,
        "/codewire.v1.EnvironmentService/StopEnvironment",
        None,
        Some(&keys.write_environments),
    )
    .await;
    assert_eq!(status, 200);

    // A different refused method writes its own row.
    let (status, code, _) = call(
        &server,
        "/codewire.v1.ApiKeyService/CreateApiKey",
        None,
        Some(&keys.write_environments),
    )
    .await;
    assert_eq!((status, code.as_str()), (403, "permission_denied"));

    // Distinct unclassified paths share one per-key bucket so bogus paths
    // cannot flood audit_logs within the minute window.
    for path in [
        "/codewire.v1.NoSuchService/Alpha",
        "/codewire.v1.NoSuchService/Beta",
    ] {
        let (status, code, _) = call(&server, path, None, Some(&keys.write_environments)).await;
        assert_eq!((status, code.as_str()), (403, "permission_denied"));
    }

    let fetch_rows = || async {
        sqlx::query_as::<_, RefusedAuditRow>(
            "SELECT user_id, metadata, severity FROM audit_logs \
             WHERE action = 'api_key.refused' AND metadata->>'api_key_id' = $1 \
             ORDER BY timestamp, id",
        )
        .bind(&keys.write_environments_id)
        .fetch_all(&pool)
        .await
        .unwrap()
    };

    let audit_error_logs = || {
        String::from_utf8_lossy(&init_log_capture().lock().unwrap())
            .lines()
            .filter(|line| line.contains(&keys.write_environments_id))
            .collect::<Vec<_>>()
            .join("\n")
    };

    let rows = fetch_rows().await;
    assert_eq!(
        rows.len(),
        3,
        "{rows:?}\naudit logs:\n{}",
        audit_error_logs()
    );

    assert_eq!(rows[0].user_id.as_deref(), Some(keys.user_id.as_str()));
    assert_eq!(rows[0].severity, "warn");
    assert_eq!(
        rows[0].metadata,
        serde_json::json!({
            "api_key_id": keys.write_environments_id,
            "org_id": keys.org_id,
            "method": DELETE_ENVIRONMENT,
            "missing_permission": "delete:environments",
            "reason": "missing_permission",
        })
    );

    assert_eq!(
        rows[1].metadata,
        serde_json::json!({
            "api_key_id": keys.write_environments_id,
            "org_id": keys.org_id,
            "method": "/codewire.v1.ApiKeyService/CreateApiKey",
            "missing_permission": null,
            "reason": "never_key",
        })
    );

    assert_eq!(
        rows[2].metadata,
        serde_json::json!({
            "api_key_id": keys.write_environments_id,
            "org_id": keys.org_id,
            "method": "/codewire.v1.NoSuchService/Alpha",
            "missing_permission": null,
            "reason": "unclassified",
        })
    );

    // Backdating the rate-limit window past 60 seconds admits a new row.
    let rl_key = format!(
        "api_key_refused:{}:{DELETE_ENVIRONMENT}",
        keys.write_environments_id
    );
    let updated =
        sqlx::query("UPDATE rate_limit SET last_request = last_request - 61000 WHERE key = $1")
            .bind(&rl_key)
            .execute(&pool)
            .await
            .unwrap();
    assert_eq!(updated.rows_affected(), 1);

    let (status, code, _) = call(
        &server,
        DELETE_ENVIRONMENT,
        None,
        Some(&keys.write_environments),
    )
    .await;
    assert_eq!((status, code.as_str()), (403, "permission_denied"));

    let rows = fetch_rows().await;
    assert_eq!(
        rows.len(),
        4,
        "{rows:?}\naudit logs:\n{}",
        audit_error_logs()
    );
    assert_eq!(rows[3].metadata["method"], DELETE_ENVIRONMENT);

    // Neither the raw key nor its prefix appears in any audit row.
    let prefix = api_key_prefix(&keys.write_environments);
    let serialized = rows
        .iter()
        .map(|row| row.metadata.to_string())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(!serialized.contains(&keys.write_environments));
    assert!(!serialized.contains(prefix));

    // Clean up test rate-limit and audit rows.
    let _ = sqlx::query("DELETE FROM rate_limit WHERE key LIKE $1")
        .bind(format!("api_key_refused:{}:%", keys.write_environments_id))
        .execute(&pool)
        .await;
    let _ = sqlx::query(
        "DELETE FROM audit_logs WHERE action = 'api_key.refused' AND metadata->>'api_key_id' = $1",
    )
    .bind(&keys.write_environments_id)
    .execute(&pool)
    .await;
}
