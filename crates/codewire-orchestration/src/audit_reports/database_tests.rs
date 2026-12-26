//! Filing reported credential uses against PostgreSQL (#6189): a use is filed
//! under the environment of orchestration's own binding of the reported Pod,
//! released or not, named as the credential's owner stored it. A Pod with no
//! binding, a credential its owner does not hold and a provider that is not
//! the credential's write nothing.

use anyhow::{Result, ensure};

use super::*;
use crate::test_database_support::TestDatabase;

const ORG: &str = "org-credential-uses";
const OWNER: &str = "org-credential-uses-owner";
const ENV: &str = "env-credential-uses";
const POD: &str = "0b8f6a52-0f6c-4a59-9f43-1b1f0c3a6189";
const UNBOUND_POD: &str = "0b8f6a52-0f6c-4a59-9f43-1b1f0c3a0000";
const OTHER_ORG: &str = "org-credential-uses-other";
const PROFILE: &str = "8d2e3f40-6189-4a6b-9c1d-0000000000a1";
/// The creator's two OpenAI credentials and one Anthropic one.
const PERSONAL: &str = "4c7a1f0e-6189-4a6b-9c1d-000000000001";
const PERSONAL_SECOND: &str = "4c7a1f0e-6189-4a6b-9c1d-000000000002";
const PERSONAL_ANTHROPIC: &str = "4c7a1f0e-6189-4a6b-9c1d-000000000003";
/// The environment's organization's credential, and another organization's.
const ORGANIZATION: &str = "4c7a1f0e-6189-4a6b-9c1d-000000000004";
const OTHER_ORGANIZATION: &str = "4c7a1f0e-6189-4a6b-9c1d-000000000005";

async fn bound_environment(db: &TestDatabase) -> Result<()> {
    db.organization(ORG).await?;
    sqlx::query("INSERT INTO users (id, email) VALUES ($1, $2) ON CONFLICT (id) DO NOTHING")
        .bind(OWNER)
        .bind(format!("{OWNER}@example.test"))
        .execute(&db.pool)
        .await?;
    sqlx::query(
        "INSERT INTO environment_presets (id, org_id, name, slug, project_spec) \
         VALUES ($1, $2, 'Preset', $1, '{\"schema_version\":1,\"working_directory\":\"/workspace\"}'::jsonb)",
    )
    .bind(format!("{ORG}-preset"))
    .bind(ORG)
    .execute(&db.pool)
    .await?;
    sqlx::query(
        "INSERT INTO environments \
         (id, org_id, created_by, preset_id, type, name, state, desired_state, project_spec) \
         VALUES ($1, $2, $3, $4, 'sandbox', $1, 'running', 'started', \
         '{\"schema_version\":1,\"working_directory\":\"/workspace\"}'::jsonb)",
    )
    .bind(ENV)
    .bind(ORG)
    .bind(OWNER)
    .bind(format!("{ORG}-preset"))
    .execute(&db.pool)
    .await?;
    sqlx::query(
        "INSERT INTO sandbox_workspace_bindings \
         (pod_uid,environment_id,namespace,pod_name,claim_uid,sandbox_uid, \
          operation_generation,managed_credential_clients,credential_scope) \
         VALUES ($1,$2,'dev-sandboxes','ws-0','c0ffee00-e29b-41d4-a716-446655440000', \
         '5a4db0c5-e29b-41d4-a716-446655440000',1,'','pod')",
    )
    .bind(POD)
    .bind(ENV)
    .execute(&db.pool)
    .await?;
    Ok(())
}

/// One active credential, owned by a user or an organization.
async fn credential(
    db: &TestDatabase,
    id: &str,
    owner: (Option<&str>, Option<&str>),
    provider: &str,
    name: &str,
) -> Result<()> {
    sqlx::query(
        "INSERT INTO platform_credentials (id, user_id, organization_id, provider, \
         authentication_kind, display_name, status, revocation_generation, material_generation) \
         VALUES ($1, $2, $3, $4, 'api_key', $5, 'active', 1, 1)",
    )
    .bind(id)
    .bind(owner.0)
    .bind(owner.1)
    .bind(provider)
    .bind(name)
    .execute(&db.pool)
    .await?;
    Ok(())
}

async fn credentials(db: &TestDatabase) -> Result<()> {
    db.organization(OTHER_ORG).await?;
    credential(db, PERSONAL, (Some(OWNER), None), "openai", "Ana's OpenAI").await?;
    credential(
        db,
        PERSONAL_SECOND,
        (Some(OWNER), None),
        "openai",
        "Ana's spare",
    )
    .await?;
    credential(
        db,
        PERSONAL_ANTHROPIC,
        (Some(OWNER), None),
        "anthropic",
        "Ana's Claude",
    )
    .await?;
    credential(db, ORGANIZATION, (None, Some(ORG)), "openai", "Team OpenAI").await?;
    credential(
        db,
        OTHER_ORGANIZATION,
        (None, Some(OTHER_ORG)),
        "openai",
        "Their OpenAI",
    )
    .await
}

/// Binds the environment to an organization profile, so its Sandbox leases
/// the organization's credentials, not its creator's.
async fn organization_profile(db: &TestDatabase) -> Result<()> {
    let mut tx = db.pool.begin().await?;
    sqlx::query(
        "INSERT INTO platform_access_profiles (id, organization_id, name, current_revision) \
         VALUES ($1, $2, 'Team', 1)",
    )
    .bind(PROFILE)
    .bind(ORG)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "INSERT INTO platform_access_profile_revisions (profile_id, revision) VALUES ($1, 1)",
    )
    .bind(PROFILE)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "INSERT INTO platform_environment_access_bindings (environment_id, profile_id, profile_revision) \
         VALUES ($1, $2, 1)",
    )
    .bind(ENV)
    .bind(PROFILE)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

#[derive(sqlx::FromRow, Debug, PartialEq, Eq)]
struct Pending {
    org_id: String,
    environment_id: String,
    kind: String,
    action: String,
    count: i64,
    actor_type: String,
    detail: serde_json::Value,
}

async fn pending(db: &TestDatabase) -> Result<Vec<Pending>> {
    Ok(sqlx::query_as(
        "SELECT org_id, environment_id, kind, action, count, actor_type, detail \
         FROM sandbox_audit_pending ORDER BY subject",
    )
    .fetch_all(&db.pool)
    .await?)
}

async fn events(db: &TestDatabase) -> Result<i64> {
    Ok(
        sqlx::query_scalar("SELECT count(*) FROM sandbox_audit_events")
            .fetch_one(&db.pool)
            .await?,
    )
}

/// Fixed hour-aligned UTC timestamp (2026-06-15T12:00:00Z) so tests never
/// cross a live wall-clock hour boundary when folding per hour.
fn fixed_hour_anchor() -> OffsetDateTime {
    codewire_orchestration_core::time_util::from_unix_timestamp_parts(1_781_524_800, 0).unwrap()
}

fn reported(credential: &str, provider: &str, host: &str, count: u64) -> ReportedUse {
    let now = fixed_hour_anchor();
    let ms =
        u64::try_from(codewire_orchestration_core::time_util::unix_timestamp_millis(now)).unwrap();
    let wire = CredentialUse {
        credential_id: credential.into(),
        provider: provider.into(),
        host: host.into(),
        first_unix_ms: ms,
        last_unix_ms: ms,
        count,
        ..Default::default()
    };
    parse_uses(&[wire], now).unwrap().remove(0)
}

async fn file(db: &TestDatabase, pod: &str, uses: &[ReportedUse]) -> Result<Filed> {
    let mut tx = db.pool.begin().await?;
    let filed = file_uses(&mut tx, pod, uses).await?;
    tx.commit().await?;
    Ok(filed)
}

fn detail(name: &str, host: &str) -> serde_json::Value {
    serde_json::json!({"provider": "openai", "name": name, "host": host})
}

macro_rules! database_case {
    ($name:ident, $db:ident, $body:block) => {
        #[tokio::test]
        #[ignore = "requires checked-in disposable TEST_DATABASE_URL"]
        async fn $name() -> Result<()> {
            let database = TestDatabase::create().await?;
            let result = async {
                bound_environment(&database).await?;
                credentials(&database).await?;
                let $db = &database;
                $body
                Ok(())
            }
            .await;
            database.finish(result).await
        }
    };
}

database_case!(
    db_a_use_is_filed_under_its_bindings_environment_and_stored_name,
    db,
    {
        let uses = [
            reported(PERSONAL, "openai", "api.openai.com", 3),
            reported(PERSONAL, "openai", "chatgpt.com", 1),
        ];
        ensure!(
            file(db, POD, &uses).await?
                == Filed::Uses {
                    written: 2,
                    foreign: 0
                }
        );
        // The next report of the same subject adds to its hour's fold.
        ensure!(
            file(db, POD, &uses[..1]).await?
                == Filed::Uses {
                    written: 1,
                    foreign: 0
                }
        );
        let rows = pending(db).await?;
        ensure!(rows.len() == 2, "{rows:?}");
        for row in &rows {
            ensure!(row.org_id == ORG && row.environment_id == ENV, "{row:?}");
            ensure!(row.kind == "credentials" && row.action == "used", "{row:?}");
            ensure!(row.actor_type == "sandbox", "{row:?}");
        }
        ensure!(rows[0].count == 6, "{rows:?}");
        ensure!(
            rows[0].detail == detail("Ana's OpenAI", "api.openai.com"),
            "{rows:?}"
        );
        ensure!(events(db).await? == 0);

        // A released binding still names its environment.
        sqlx::query("UPDATE sandbox_workspace_bindings SET released_at = now() WHERE pod_uid = $1")
            .bind(POD)
            .execute(&db.pool)
            .await?;
        ensure!(
            file(db, POD, &uses[1..]).await?
                == Filed::Uses {
                    written: 1,
                    foreign: 0
                }
        );
        ensure!(pending(db).await?[1].count == 2);
    }
);

database_case!(
    db_two_credentials_of_one_provider_at_one_host_stay_two_events,
    db,
    {
        let uses = [
            reported(PERSONAL, "openai", "api.openai.com", 2),
            reported(PERSONAL_SECOND, "openai", "api.openai.com", 5),
        ];
        ensure!(
            file(db, POD, &uses).await?
                == Filed::Uses {
                    written: 2,
                    foreign: 0
                }
        );
        let rows = pending(db).await?;
        ensure!(rows.len() == 2, "{rows:?}");
        let mut found: Vec<_> = rows
            .iter()
            .map(|row| (row.detail.clone(), row.count))
            .collect();
        found.sort_by_key(|(_, count)| *count);
        ensure!(
            found
                == [
                    (detail("Ana's OpenAI", "api.openai.com"), 2),
                    (detail("Ana's spare", "api.openai.com"), 5),
                ],
            "{rows:?}"
        );
    }
);

database_case!(
    db_a_credential_the_owner_does_not_hold_writes_nothing,
    db,
    {
        // Without a profile the Sandbox leases its creator's credentials: an
        // organization's, its own or another's, is not one of them.
        let foreign = [
            reported(OTHER_ORGANIZATION, "openai", "api.openai.com", 3),
            reported(ORGANIZATION, "openai", "api.openai.com", 2),
            reported(
                "4c7a1f0e-6189-4a6b-9c1d-0000000000ff",
                "openai",
                "api.openai.com",
                1,
            ),
        ];
        ensure!(
            file(db, POD, &foreign).await?
                == Filed::Uses {
                    written: 0,
                    foreign: 6
                }
        );
        ensure!(pending(db).await?.is_empty());

        // With an organization profile it leases the organization's credentials
        // only: the creator's own and another organization's write nothing.
        organization_profile(db).await?;
        let uses = [
            reported(ORGANIZATION, "openai", "api.openai.com", 4),
            reported(PERSONAL, "openai", "api.openai.com", 1),
            reported(OTHER_ORGANIZATION, "openai", "api.openai.com", 2),
        ];
        ensure!(
            file(db, POD, &uses).await?
                == Filed::Uses {
                    written: 1,
                    foreign: 3
                }
        );
        let rows = pending(db).await?;
        ensure!(rows.len() == 1, "{rows:?}");
        ensure!(
            rows[0].detail == detail("Team OpenAI", "api.openai.com"),
            "{rows:?}"
        );
        ensure!(rows[0].count == 4, "{rows:?}");
        ensure!(events(db).await? == 0);
    }
);

database_case!(
    db_a_provider_that_is_not_the_credentials_writes_nothing,
    db,
    {
        let uses = [
            reported(PERSONAL_ANTHROPIC, "openai", "api.openai.com", 3),
            reported(PERSONAL, "anthropic", "api.anthropic.com", 1),
        ];
        ensure!(
            file(db, POD, &uses).await?
                == Filed::Uses {
                    written: 0,
                    foreign: 4
                }
        );
        ensure!(pending(db).await?.is_empty());
        ensure!(events(db).await? == 0);
    }
);

database_case!(db_a_pod_with_no_binding_writes_nothing, db, {
    let uses = [reported(PERSONAL, "openai", "api.openai.com", 3)];
    ensure!(file(db, UNBOUND_POD, &uses).await? == Filed::Unbound);
    ensure!(pending(db).await?.is_empty());
    ensure!(events(db).await? == 0);
});

#[derive(sqlx::FromRow, Debug)]
struct PendingAccess {
    org_id: String,
    environment_id: String,
    action: String,
    pending: String,
    count: i64,
    actor_type: String,
    actor_id: Option<String>,
    actor_label: Option<String>,
    actor_role: Option<String>,
    client_ip: Option<String>,
    closed: bool,
}

async fn pending_access(db: &TestDatabase) -> Result<Vec<PendingAccess>> {
    Ok(sqlx::query_as(
        "SELECT org_id, environment_id, action, pending, count, actor_type, actor_id, \
         actor_label, actor_role, host(client_ip) AS client_ip, last_at IS NOT NULL AS closed \
         FROM sandbox_audit_pending WHERE kind = 'access' ORDER BY first_at, action",
    )
    .fetch_all(&db.pool)
    .await?)
}

async fn seed_coordinator_access_env(
    db: &TestDatabase,
) -> Result<(String, String, String, String)> {
    let env_id = Uuid::new_v4().to_string();
    let admin_id = format!("{ORG}-admin");
    let member_id = format!("{ORG}-member");
    let key_id = format!("{ORG}-key-1");
    let foreign_key_id = format!("{OTHER_ORG}-key-1");

    for (uid, email) in [
        (OWNER, format!("{OWNER}@example.test")),
        (&admin_id, "admin@example.test".into()),
        (&member_id, "member@example.test".into()),
    ] {
        sqlx::query("INSERT INTO users (id, email) VALUES ($1, $2) ON CONFLICT (id) DO NOTHING")
            .bind(uid)
            .bind(&email)
            .execute(&db.pool)
            .await?;
    }
    for (uid, role) in [
        (OWNER, "owner"),
        (&admin_id, "admin"),
        (&member_id, "member"),
    ] {
        sqlx::query(
            "INSERT INTO org_members (id, org_id, user_id, role) VALUES ($1, $2, $3, $4) \
             ON CONFLICT (org_id, user_id) DO NOTHING",
        )
        .bind(Uuid::new_v4().to_string())
        .bind(ORG)
        .bind(uid)
        .bind(role)
        .execute(&db.pool)
        .await?;
    }
    sqlx::query(
        "INSERT INTO environments \
         (id, org_id, created_by, preset_id, type, name, state, desired_state, project_spec) \
         VALUES ($1, $2, $3, $4, 'sandbox', 'coord-walk', 'running', 'started', \
         '{\"schema_version\":1,\"working_directory\":\"/workspace\"}'::jsonb)",
    )
    .bind(&env_id)
    .bind(ORG)
    .bind(OWNER)
    .bind(format!("{ORG}-preset"))
    .execute(&db.pool)
    .await?;
    // Member has an `operator` grant on the Sandbox; SPEC requires it to
    // record as a normal `member` role, never `staff`.
    sqlx::query(
        "INSERT INTO environment_access (environment_id, user_id, permission, granted_by) \
         VALUES ($1, $2, 'operator', $3)",
    )
    .bind(&env_id)
    .bind(&member_id)
    .bind(OWNER)
    .execute(&db.pool)
    .await?;
    for (kid, org, uid, name) in [
        (&key_id, ORG, OWNER, "CI deploy key"),
        (&foreign_key_id, OTHER_ORG, OWNER, "Other org key"),
    ] {
        sqlx::query(
            "INSERT INTO api_keys (id, user_id, org_id, name, key_hash, key_prefix) \
             VALUES ($1, $2, $3, $4, $5, 'cw_test')",
        )
        .bind(kid)
        .bind(uid)
        .bind(org)
        .bind(name)
        .bind(format!("hash-{kid}"))
        .execute(&db.pool)
        .await?;
    }
    Ok((env_id, admin_id, member_id, key_id))
}

database_case!(
    db_coordinator_terminal_ssh_and_api_key_access_open_and_close,
    db,
    {
        let (env_id, admin_id, member_id, key_id) = seed_coordinator_access_env(db).await?;
        let t0 = fixed_hour_anchor();
        let term_key = Uuid::new_v4().to_string();
        let ssh_key = Uuid::new_v4().to_string();
        let api_session_key = Uuid::new_v4().to_string();

        // Admin opens a terminal session from 192.0.2.44.
        let opened = ReportedAccessOpened {
            environment_id: env_id.clone(),
            surface: Surface::Terminal,
            actor: ReportedAccessActor::User {
                user_id: admin_id.clone(),
                role: Role::Admin,
            },
            client_ip: Some("192.0.2.44".parse().unwrap()),
            opened_at: t0,
            session_key: Some(term_key.clone()),
        };
        ensure!(
            file_coordinator_access_opened(&db.pool, Some(42), &opened).await?
                == FiledAccess::Recorded
        );
        // Member with `operator` grant opens SSH from 203.0.113.7.
        let ssh = ReportedAccessOpened {
            environment_id: env_id.clone(),
            surface: Surface::Ssh,
            actor: ReportedAccessActor::User {
                user_id: member_id.clone(),
                role: Role::Member,
            },
            client_ip: Some("203.0.113.7".parse().unwrap()),
            opened_at: t0 + time::Duration::seconds(1),
            session_key: Some(ssh_key.clone()),
        };
        ensure!(
            file_coordinator_access_opened(&db.pool, Some(42), &ssh).await?
                == FiledAccess::Recorded
        );
        // API key opens a terminal session.
        let api_term = ReportedAccessOpened {
            environment_id: env_id.clone(),
            surface: Surface::Terminal,
            actor: ReportedAccessActor::ApiKey {
                key_id: key_id.clone(),
            },
            client_ip: Some("198.51.100.9".parse().unwrap()),
            opened_at: t0 + time::Duration::seconds(2),
            session_key: Some(api_session_key.clone()),
        };
        ensure!(
            file_coordinator_access_opened(&db.pool, Some(42), &api_term).await?
                == FiledAccess::Recorded
        );

        let rows = pending_access(db).await?;
        ensure!(rows.len() == 3, "{rows:?}");
        ensure!(rows[0].org_id == ORG && rows[0].environment_id == env_id);
        ensure!(rows[0].action == "terminal" && rows[0].pending == "session");
        ensure!(rows[0].actor_type == "user");
        ensure!(rows[0].actor_id.as_deref() == Some(admin_id.as_str()));
        ensure!(rows[0].actor_label.as_deref() == Some("admin@example.test"));
        ensure!(rows[0].actor_role.as_deref() == Some("admin"));
        ensure!(rows[0].client_ip.as_deref() == Some("192.0.2.44"));
        ensure!(!rows[0].closed);

        ensure!(rows[1].action == "ssh" && rows[1].actor_role.as_deref() == Some("member"));
        ensure!(rows[1].client_ip.as_deref() == Some("203.0.113.7"));

        ensure!(rows[2].actor_type == "api_key");
        ensure!(rows[2].actor_id.as_deref() == Some(key_id.as_str()));
        ensure!(rows[2].actor_label.as_deref() == Some("CI deploy key"));
        ensure!(rows[2].client_ip.as_deref() == Some("198.51.100.9"));

        // Close the admin terminal session.
        let closed = file_coordinator_access_closed(
            &db.pool,
            &ReportedAccessClosed {
                environment_id: env_id.clone(),
                session_key: term_key,
                closed_at: t0 + time::Duration::seconds(30),
            },
        )
        .await?;
        ensure!(closed);
        let after = pending_access(db).await?;
        ensure!(after[0].closed && !after[1].closed && !after[2].closed);
    }
);

database_case!(
    db_coordinator_exec_access_folds_per_actor_ip_and_hour,
    db,
    {
        let (env_id, _, member_id, _) = seed_coordinator_access_env(db).await?;
        let t0 = fixed_hour_anchor();
        for offset in 0..3 {
            let exec = ReportedAccessOpened {
                environment_id: env_id.clone(),
                surface: Surface::Exec,
                actor: ReportedAccessActor::User {
                    user_id: member_id.clone(),
                    role: Role::Member,
                },
                client_ip: Some("203.0.113.7".parse().unwrap()),
                opened_at: t0 + time::Duration::seconds(offset),
                session_key: None,
            };
            ensure!(
                file_coordinator_access_opened(&db.pool, Some(42), &exec).await?
                    == FiledAccess::Recorded
            );
        }
        let rows = pending_access(db).await?;
        ensure!(rows.len() == 1, "{rows:?}");
        ensure!(rows[0].action == "exec" && rows[0].pending == "fold");
        ensure!(rows[0].count == 3, "{rows:?}");
        ensure!(rows[0].client_ip.as_deref() == Some("203.0.113.7"));
    }
);

database_case!(
    db_coordinator_access_for_unknown_env_or_foreign_actor_is_dropped,
    db,
    {
        let (env_id, _, member_id, _) = seed_coordinator_access_env(db).await?;
        let foreign_user = format!("{OTHER_ORG}-user");
        sqlx::query("INSERT INTO users (id, email) VALUES ($1, 'outsider@example.test')")
            .bind(&foreign_user)
            .execute(&db.pool)
            .await?;
        let now = fixed_hour_anchor();
        let cases = [
            // Unknown environment
            ReportedAccessOpened {
                environment_id: Uuid::new_v4().to_string(),
                surface: Surface::Terminal,
                actor: ReportedAccessActor::User {
                    user_id: member_id.clone(),
                    role: Role::Member,
                },
                client_ip: Some("203.0.113.7".parse().unwrap()),
                opened_at: now,
                session_key: Some(Uuid::new_v4().to_string()),
            },
            // User not a member of the environment's org
            ReportedAccessOpened {
                environment_id: env_id.clone(),
                surface: Surface::Terminal,
                actor: ReportedAccessActor::User {
                    user_id: foreign_user.clone(),
                    role: Role::Member,
                },
                client_ip: Some("203.0.113.7".parse().unwrap()),
                opened_at: now,
                session_key: Some(Uuid::new_v4().to_string()),
            },
            // Non-admin user claiming staff access
            ReportedAccessOpened {
                environment_id: env_id.clone(),
                surface: Surface::Terminal,
                actor: ReportedAccessActor::User {
                    user_id: foreign_user,
                    role: Role::Staff,
                },
                client_ip: Some("203.0.113.7".parse().unwrap()),
                opened_at: now,
                session_key: Some(Uuid::new_v4().to_string()),
            },
            // API key belonging to another organization
            ReportedAccessOpened {
                environment_id: env_id,
                surface: Surface::Exec,
                actor: ReportedAccessActor::ApiKey {
                    key_id: format!("{OTHER_ORG}-key-1"),
                },
                client_ip: Some("203.0.113.7".parse().unwrap()),
                opened_at: now,
                session_key: None,
            },
        ];
        for case in &cases {
            ensure!(
                file_coordinator_access_opened(&db.pool, Some(42), case).await?
                    == FiledAccess::Unmatched,
                "{case:?}"
            );
        }
        ensure!(pending_access(db).await?.is_empty());
        ensure!(events(db).await? == 0);
    }
);
