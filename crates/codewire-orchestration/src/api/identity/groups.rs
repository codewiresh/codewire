//! A Sandbox's identity groups (docs/dev/SANDBOX-IDENTITY.md, "Groups").
//!
//! Everyone who can run code in a Sandbox can use its groups, so setting one
//! delegates an admin's trust to all of them. That is why only an admin sets
//! them, why a fork keeps them only when an admin makes it, and why granting
//! `operator` or `owner` on a Sandbox with groups needs an admin.
//!
//! A groups row, once written, is never deleted while its Sandbox exists:
//! clearing leaves it empty with its version bumped, so a version is never
//! reused and the mint cache, keyed by it, always misses after a change.
//! Time-bounded (JIT) grants live in `environment_identity_group_grants` and
//! share the same monotonically increasing `version` in
//! `environment_identity_groups`.

use std::collections::HashSet;
use std::time::Duration;

use axum::http::StatusCode;
use codewire_server_core::auth::AuthUser;
use codewire_server_core::org_deletion::run_organization_database_mutation;
use codewire_server_core::{AppError, AppResult};
use sqlx::{PgConnection, PgPool};
use time::OffsetDateTime;

use super::{audit, environment_in_org, is_org_admin, member_role, require_org_admin};
use crate::api::environments::{coded, coded_owned, require_environment_access};
use crate::identity::groups::{GroupError, GroupGrantTtl, GroupName, GroupSet, MAX_GROUPS};

/// One active identity group grant on a Sandbox.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupGrantView {
    pub group: String,
    pub expires_at: Option<OffsetDateTime>,
    pub granted_by: String,
    pub granted_at: Option<OffsetDateTime>,
}

/// A Sandbox's active groups, sorted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupsView {
    pub environment_id: String,
    pub groups: Vec<String>,
    pub grants: Vec<GroupGrantView>,
    /// Zero, with no `updated_at`, for a Sandbox whose groups were never set.
    pub version: i64,
    pub updated_at: Option<OffsetDateTime>,
}

/// Why someone can run code in a Sandbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum CodeRunnerReason {
    Creator,
    OwnerGrant,
    OperatorGrant,
    OrganizationAdmin,
    OrganizationMember,
}

/// A member who can run code in a Sandbox, and so use its groups.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodeRunner {
    pub user_id: String,
    pub email: String,
    pub reason: CodeRunnerReason,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetGroupsOutcome {
    pub groups: GroupsView,
    pub previous: Vec<String>,
    /// False when the new set equals the old: nothing was written.
    pub changed: bool,
    pub can_run_code: Vec<CodeRunner>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantGroupOutcome {
    pub groups: GroupsView,
    pub grant: GroupGrantView,
    pub changed: bool,
    pub can_run_code: Vec<CodeRunner>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevokeGroupOutcome {
    pub groups: GroupsView,
    pub changed: bool,
}

#[derive(Clone, sqlx::FromRow)]
struct GroupsRow {
    groups: Vec<String>,
    version: i64,
    updated_by: String,
    updated_at: OffsetDateTime,
}

#[derive(Clone, sqlx::FromRow)]
struct ExpiringGrantRow {
    group_name: String,
    granted_by: String,
    granted_at: OffsetDateTime,
    expires_at: OffsetDateTime,
}

#[derive(sqlx::FromRow)]
struct CodeRunnerRow {
    user_id: String,
    email: String,
    reason: String,
}

fn whole_second_now() -> OffsetDateTime {
    let now = OffsetDateTime::now_utc();
    codewire_orchestration_core::time_util::from_unix_timestamp_parts(now.unix_timestamp(), 0)
        .unwrap_or(now)
}

fn invalid_groups(error: GroupError) -> AppError {
    let code = match error {
        GroupError::InvalidTtl => "invalid_identity_group_ttl",
        _ => "invalid_identity_group",
    };
    coded_owned(StatusCode::BAD_REQUEST, code, error.to_string())
}

async fn stored(
    connection: &mut PgConnection,
    environment_id: &str,
    lock: &str,
) -> AppResult<Option<GroupsRow>> {
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT groups, version, updated_by, updated_at FROM environment_identity_groups \
         WHERE environment_id = $1 {lock}"
    )))
    .bind(environment_id)
    .fetch_optional(&mut *connection)
    .await?)
}

async fn active_expiring_grants(
    connection: &mut PgConnection,
    environment_id: &str,
    now: OffsetDateTime,
) -> AppResult<Vec<ExpiringGrantRow>> {
    Ok(sqlx::query_as(
        "SELECT group_name, granted_by, granted_at, expires_at \
           FROM environment_identity_group_grants \
          WHERE environment_id = $1 AND expires_at > $2 \
          ORDER BY group_name",
    )
    .bind(environment_id)
    .bind(now)
    .fetch_all(&mut *connection)
    .await?)
}

async fn purge_expired_grants(
    connection: &mut PgConnection,
    environment_id: &str,
    now: OffsetDateTime,
) -> AppResult<()> {
    sqlx::query(
        "DELETE FROM environment_identity_group_grants \
          WHERE environment_id = $1 AND expires_at <= $2",
    )
    .bind(environment_id)
    .bind(now)
    .execute(&mut *connection)
    .await?;
    Ok(())
}

async fn upsert_groups_row(
    connection: &mut PgConnection,
    environment_id: &str,
    permanent_groups: &[String],
    actor_user_id: &str,
    now: OffsetDateTime,
) -> AppResult<GroupsRow> {
    Ok(sqlx::query_as(
        "INSERT INTO environment_identity_groups \
             (environment_id, groups, version, updated_by, updated_at) \
         VALUES ($1, $2, 1, $3, $4) \
         ON CONFLICT (environment_id) DO UPDATE \
            SET groups = EXCLUDED.groups, \
                version = environment_identity_groups.version + 1, \
                updated_by = EXCLUDED.updated_by, \
                updated_at = EXCLUDED.updated_at \
         RETURNING groups, version, updated_by, updated_at",
    )
    .bind(environment_id)
    .bind(permanent_groups)
    .bind(actor_user_id)
    .bind(now)
    .fetch_one(&mut *connection)
    .await?)
}

fn build_view(
    environment_id: &str,
    row: Option<GroupsRow>,
    expiring: Vec<ExpiringGrantRow>,
) -> GroupsView {
    let mut grants: Vec<GroupGrantView> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let (version, updated_at) = match row {
        Some(row) => {
            for group in row.groups {
                if seen.insert(group.clone()) {
                    grants.push(GroupGrantView {
                        group,
                        expires_at: None,
                        granted_by: row.updated_by.clone(),
                        granted_at: Some(row.updated_at),
                    });
                }
            }
            (row.version, Some(row.updated_at))
        }
        None => (0, None),
    };
    for grant in expiring {
        if seen.insert(grant.group_name.clone()) {
            grants.push(GroupGrantView {
                group: grant.group_name,
                expires_at: Some(grant.expires_at),
                granted_by: grant.granted_by,
                granted_at: Some(grant.granted_at),
            });
        }
    }
    grants.sort_by(|a, b| a.group.cmp(&b.group));
    let groups = grants.iter().map(|grant| grant.group.clone()).collect();
    GroupsView {
        environment_id: environment_id.to_owned(),
        groups,
        grants,
        version,
        updated_at,
    }
}

/// A Sandbox's active groups. An owner or admin reads any Sandbox's; anyone
/// else reads those they can access.
pub async fn get_groups(
    pool: &PgPool,
    user: &AuthUser,
    org_id: &str,
    environment_id: &str,
) -> AppResult<GroupsView> {
    let role = member_role(pool, user, org_id).await?;
    if !is_org_admin(pool, user, org_id, &role).await? {
        require_environment_access(
            pool,
            user,
            environment_id,
            org_id,
            "viewer",
            "you can't access this environment",
        )
        .await?;
    }
    let mut connection = pool.acquire().await?;
    environment_in_org(&mut connection, org_id, environment_id, "").await?;
    let row = stored(&mut connection, environment_id, "").await?;
    let expiring =
        active_expiring_grants(&mut connection, environment_id, OffsetDateTime::now_utc()).await?;
    Ok(build_view(environment_id, row, expiring))
}

/// Replace a Sandbox's groups; an empty set removes every permanent and
/// time-bounded group.
pub async fn set_groups(
    pool: &PgPool,
    user: &AuthUser,
    org_id: &str,
    environment_id: &str,
    names: &[String],
) -> AppResult<SetGroupsOutcome> {
    require_org_admin(pool, user, org_id).await?;
    let groups = GroupSet::parse(names).map_err(invalid_groups)?;
    run_organization_database_mutation(pool, org_id, async {
        let now = whole_second_now();
        let mut tx = pool.begin().await?;
        // Holds off a concurrent grant on this Sandbox, which reads its
        // groups under a share lock on the same row.
        environment_in_org(&mut tx, org_id, environment_id, "FOR NO KEY UPDATE").await?;
        let before = stored(&mut tx, environment_id, "FOR UPDATE").await?;
        purge_expired_grants(&mut tx, environment_id, now).await?;
        let expiring = active_expiring_grants(&mut tx, environment_id, now).await?;
        let before_view = build_view(environment_id, before.clone(), expiring.clone());
        let previous = before_view.groups.clone();
        let after = groups.names();
        if previous == after && expiring.is_empty() {
            let can_run_code = code_runners(&mut tx, org_id, environment_id).await?;
            tx.commit().await?;
            return Ok(SetGroupsOutcome {
                groups: before_view,
                previous,
                changed: false,
                can_run_code,
            });
        }
        sqlx::query("DELETE FROM environment_identity_group_grants WHERE environment_id = $1")
            .bind(environment_id)
            .execute(&mut *tx)
            .await?;
        let row = upsert_groups_row(&mut tx, environment_id, &after, &user.user_id, now).await?;
        let mut metadata = serde_json::json!({
            "org_id": org_id,
            "environment_id": environment_id,
            "before": previous,
            "after": after,
            "version": row.version,
        });
        if !expiring.is_empty() {
            let cleared: Vec<String> = expiring.into_iter().map(|g| g.group_name).collect();
            metadata["cleared_expiring_groups"] = serde_json::json!(cleared);
        }
        audit(&mut tx, "identity.groups.changed", &user.user_id, metadata).await?;
        let can_run_code = code_runners(&mut tx, org_id, environment_id).await?;
        tx.commit().await?;
        Ok(SetGroupsOutcome {
            groups: build_view(environment_id, Some(row), Vec::new()),
            previous,
            changed: true,
            can_run_code,
        })
    })
    .await
}

/// Grant one identity group to a Sandbox, permanently when `ttl` is `None` or
/// time-bounded (JIT) when `ttl` is `Some`.
pub async fn grant_group(
    pool: &PgPool,
    user: &AuthUser,
    org_id: &str,
    environment_id: &str,
    group_name: &str,
    ttl: Option<Duration>,
) -> AppResult<GrantGroupOutcome> {
    require_org_admin(pool, user, org_id).await?;
    let group = GroupName::parse(group_name).map_err(invalid_groups)?;
    let ttl = ttl
        .map(GroupGrantTtl::parse)
        .transpose()
        .map_err(invalid_groups)?;
    run_organization_database_mutation(pool, org_id, async {
        let now = whole_second_now();
        let mut tx = pool.begin().await?;
        environment_in_org(&mut tx, org_id, environment_id, "FOR NO KEY UPDATE").await?;
        let before = stored(&mut tx, environment_id, "FOR UPDATE").await?;
        purge_expired_grants(&mut tx, environment_id, now).await?;
        let expiring = active_expiring_grants(&mut tx, environment_id, now).await?;
        let before_view = build_view(environment_id, before.clone(), expiring.clone());
        let already_active = before_view.groups.iter().any(|name| name == group.as_str());
        if !already_active && before_view.groups.len() >= MAX_GROUPS {
            return Err(invalid_groups(GroupError::TooMany));
        }
        let mut permanent = before
            .as_ref()
            .map(|row| row.groups.clone())
            .unwrap_or_default();
        let had_permanent = permanent.iter().any(|name| name == group.as_str());
        let had_expiring = expiring
            .iter()
            .any(|grant| grant.group_name == group.as_str());
        let (grant_view, changed, after_row, after_expiring) = match ttl {
            Some(ttl) => {
                let expires_at = now + time::Duration::seconds(i64::from(ttl.seconds()));
                permanent.retain(|name| name != group.as_str());
                let row =
                    upsert_groups_row(&mut tx, environment_id, &permanent, &user.user_id, now)
                        .await?;
                sqlx::query(
                    "INSERT INTO environment_identity_group_grants \
                         (environment_id, group_name, granted_by, granted_at, expires_at) \
                     VALUES ($1, $2, $3, $4, $5) \
                     ON CONFLICT (environment_id, group_name) DO UPDATE \
                        SET granted_by = EXCLUDED.granted_by, \
                            granted_at = EXCLUDED.granted_at, \
                            expires_at = EXCLUDED.expires_at",
                )
                .bind(environment_id)
                .bind(group.as_str())
                .bind(&user.user_id)
                .bind(now)
                .bind(expires_at)
                .execute(&mut *tx)
                .await?;
                let after_expiring = active_expiring_grants(&mut tx, environment_id, now).await?;
                let view = GroupGrantView {
                    group: group.as_str().to_owned(),
                    expires_at: Some(expires_at),
                    granted_by: user.user_id.clone(),
                    granted_at: Some(now),
                };
                (view, true, Some(row), after_expiring)
            }
            None => {
                if had_permanent && !had_expiring {
                    let can_run_code = code_runners(&mut tx, org_id, environment_id).await?;
                    tx.commit().await?;
                    let existing = before_view
                        .grants
                        .iter()
                        .find(|item| item.group == group.as_str())
                        .cloned()
                        .unwrap_or(GroupGrantView {
                            group: group.as_str().to_owned(),
                            expires_at: None,
                            granted_by: user.user_id.clone(),
                            granted_at: before_view.updated_at,
                        });
                    return Ok(GrantGroupOutcome {
                        groups: before_view,
                        grant: existing,
                        changed: false,
                        can_run_code,
                    });
                }
                if !had_permanent {
                    permanent.push(group.as_str().to_owned());
                    permanent.sort();
                    permanent.dedup();
                }
                sqlx::query(
                    "DELETE FROM environment_identity_group_grants \
                      WHERE environment_id = $1 AND group_name = $2",
                )
                .bind(environment_id)
                .bind(group.as_str())
                .execute(&mut *tx)
                .await?;
                let row =
                    upsert_groups_row(&mut tx, environment_id, &permanent, &user.user_id, now)
                        .await?;
                let after_expiring = active_expiring_grants(&mut tx, environment_id, now).await?;
                let view = GroupGrantView {
                    group: group.as_str().to_owned(),
                    expires_at: None,
                    granted_by: user.user_id.clone(),
                    granted_at: Some(now),
                };
                (view, true, Some(row), after_expiring)
            }
        };
        let after_view = build_view(environment_id, after_row, after_expiring);
        audit(
            &mut tx,
            "identity.groups.changed",
            &user.user_id,
            serde_json::json!({
                "org_id": org_id,
                "environment_id": environment_id,
                "operation": "grant",
                "group": group.as_str(),
                "expires_at": grant_view.expires_at.map(codewire_orchestration_core::time_util::format_rfc3339),
                "ttl_seconds": ttl.map(GroupGrantTtl::seconds),
                "granted_by": user.user_id,
                "before": before_view.groups,
                "after": after_view.groups,
                "version": after_view.version,
            }),
        )
        .await?;
        let can_run_code = code_runners(&mut tx, org_id, environment_id).await?;
        tx.commit().await?;
        Ok(GrantGroupOutcome {
            groups: after_view,
            grant: grant_view,
            changed,
            can_run_code,
        })
    })
    .await
}

/// Revoke one identity group (permanent or time-bounded) from a Sandbox early.
pub async fn revoke_group(
    pool: &PgPool,
    user: &AuthUser,
    org_id: &str,
    environment_id: &str,
    group_name: &str,
) -> AppResult<RevokeGroupOutcome> {
    require_org_admin(pool, user, org_id).await?;
    let group = GroupName::parse(group_name).map_err(invalid_groups)?;
    run_organization_database_mutation(pool, org_id, async {
        let now = whole_second_now();
        let mut tx = pool.begin().await?;
        environment_in_org(&mut tx, org_id, environment_id, "FOR NO KEY UPDATE").await?;
        let before = stored(&mut tx, environment_id, "FOR UPDATE").await?;
        purge_expired_grants(&mut tx, environment_id, now).await?;
        let expiring = active_expiring_grants(&mut tx, environment_id, now).await?;
        let before_view = build_view(environment_id, before.clone(), expiring.clone());
        let mut permanent = before
            .as_ref()
            .map(|row| row.groups.clone())
            .unwrap_or_default();
        let had_permanent = permanent.iter().any(|name| name == group.as_str());
        let previous_expires_at = expiring
            .iter()
            .find(|grant| grant.group_name == group.as_str())
            .map(|grant| grant.expires_at);
        if !had_permanent && previous_expires_at.is_none() {
            tx.commit().await?;
            return Ok(RevokeGroupOutcome {
                groups: before_view,
                changed: false,
            });
        }
        permanent.retain(|name| name != group.as_str());
        sqlx::query(
            "DELETE FROM environment_identity_group_grants \
              WHERE environment_id = $1 AND group_name = $2",
        )
        .bind(environment_id)
        .bind(group.as_str())
        .execute(&mut *tx)
        .await?;
        let row =
            upsert_groups_row(&mut tx, environment_id, &permanent, &user.user_id, now).await?;
        let after_expiring = active_expiring_grants(&mut tx, environment_id, now).await?;
        let after_view = build_view(environment_id, Some(row), after_expiring);
        audit(
            &mut tx,
            "identity.groups.changed",
            &user.user_id,
            serde_json::json!({
                "org_id": org_id,
                "environment_id": environment_id,
                "operation": "revoke",
                "group": group.as_str(),
                "expires_at": previous_expires_at.map(codewire_orchestration_core::time_util::format_rfc3339),
                "granted_by": user.user_id,
                "before": before_view.groups,
                "after": after_view.groups,
                "version": after_view.version,
            }),
        )
        .await?;
        tx.commit().await?;
        Ok(RevokeGroupOutcome {
            groups: after_view,
            changed: true,
        })
    })
    .await
}

/// Everyone who can run code in the Sandbox: its creator, members granted
/// `operator` or `owner`, and — when the Sandbox has `organization`
/// visibility — the organization's admins as `can_admin` counts them (an owner
/// or admin role, or the `super_admin` assignment) and every other current
/// organization member, once each for the first reason that applies. On a
/// `private` Sandbox, organization admins hold only `viewer` + lifecycle
/// access and cannot run code unless they are the creator or hold an explicit
/// `owner`/`operator` grant.
async fn code_runners(
    connection: &mut PgConnection,
    org_id: &str,
    environment_id: &str,
) -> AppResult<Vec<CodeRunner>> {
    let rows: Vec<CodeRunnerRow> = sqlx::query_as(
        "SELECT u.id AS user_id, u.email, 'creator' AS reason \
           FROM environments e \
           JOIN org_members m ON m.org_id = e.org_id AND m.user_id = e.created_by \
           JOIN users u ON u.id = e.created_by \
          WHERE e.id = $1 AND e.org_id = $2 \
         UNION ALL \
         SELECT u.id, u.email, a.permission \
           FROM environment_access a \
           JOIN org_members m ON m.org_id = $2 AND m.user_id = a.user_id \
           JOIN users u ON u.id = a.user_id \
          WHERE a.environment_id = $1 AND a.permission IN ('owner', 'operator') \
         UNION ALL \
         SELECT u.id, u.email, 'organization_admin' \
           FROM environments e \
           JOIN org_members m ON m.org_id = e.org_id \
           JOIN users u ON u.id = m.user_id \
          WHERE e.id = $1 AND e.org_id = $2 AND e.visibility = 'organization' \
            AND (m.role IN ('owner', 'admin') OR EXISTS ( \
                 SELECT 1 FROM org_member_assignments a \
                  WHERE a.org_member_id = m.id AND a.assignment = 'super_admin')) \
         UNION ALL \
         SELECT u.id, u.email, 'organization_member' \
           FROM environments e \
           JOIN org_members m ON m.org_id = e.org_id \
           JOIN users u ON u.id = m.user_id \
          WHERE e.id = $1 AND e.org_id = $2 AND e.visibility = 'organization'",
    )
    .bind(environment_id)
    .bind(org_id)
    .fetch_all(&mut *connection)
    .await?;
    let mut runners = rows
        .into_iter()
        .map(|row| {
            let reason = match row.reason.as_str() {
                "creator" => CodeRunnerReason::Creator,
                "owner" => CodeRunnerReason::OwnerGrant,
                "operator" => CodeRunnerReason::OperatorGrant,
                "organization_admin" => CodeRunnerReason::OrganizationAdmin,
                _ => CodeRunnerReason::OrganizationMember,
            };
            CodeRunner {
                user_id: row.user_id,
                email: row.email,
                reason,
            }
        })
        .collect::<Vec<_>>();
    runners.sort_by(|a, b| (a.reason, &a.email).cmp(&(b.reason, &b.email)));
    let mut seen = HashSet::new();
    runners.retain(|runner| seen.insert(runner.user_id.clone()));
    Ok(runners)
}

/// A create from the hosted snapshot `snapshot_id` keeps its source
/// Sandbox's permanent groups only when `actor` is an owner or admin of the
/// organization; otherwise the new Sandbox starts with none. Time-bounded JIT
/// grants stay scoped to their original Sandbox and are never inherited. In the
/// create's transaction, which already holds the snapshot under a share lock.
/// `fork` is the organization, the snapshot and the new Sandbox.
pub(crate) async fn inherit_on_fork(
    connection: &mut PgConnection,
    pool: &PgPool,
    actor: &AuthUser,
    (org_id, snapshot_id, environment_id): (&str, &str, &str),
) -> AppResult<()> {
    let role = member_role(pool, actor, org_id).await?;
    if !is_org_admin(pool, actor, org_id, &role).await? {
        return Ok(());
    }
    #[derive(sqlx::FromRow)]
    struct Inherited {
        groups: Vec<String>,
        source_environment_id: String,
    }
    let inherited: Option<Inherited> = sqlx::query_as(
        "WITH source AS ( \
             SELECT e.id, g.groups FROM hosted_snapshots s \
               JOIN environments e ON e.id = s.source_environment_id AND e.org_id = s.org_id \
               JOIN environment_identity_groups g ON g.environment_id = e.id \
              WHERE s.id = $3 AND s.org_id = $4 AND cardinality(g.groups) > 0), \
         inserted AS ( \
             INSERT INTO environment_identity_groups (environment_id, groups, version, updated_by) \
             SELECT $1, groups, 1, $2 FROM source RETURNING groups) \
         SELECT inserted.groups, source.id AS source_environment_id FROM inserted, source",
    )
    .bind(environment_id)
    .bind(&actor.user_id)
    .bind(snapshot_id)
    .bind(org_id)
    .fetch_optional(&mut *connection)
    .await?;
    if let Some(inherited) = inherited {
        audit(
            connection,
            "identity.groups.changed",
            &actor.user_id,
            serde_json::json!({
                "org_id": org_id,
                "environment_id": environment_id,
                "before": Vec::<String>::new(),
                "after": inherited.groups,
                "version": 1,
                "source_environment_id": inherited.source_environment_id,
            }),
        )
        .await?;
    }
    Ok(())
}

/// Whether a grant of `permission` on `environment_id` may proceed: one of
/// `operator` or `owner` on a Sandbox that has any active permanent or
/// time-bounded group needs an owner or admin of the organization. Answers
/// whether the Sandbox has active groups. Takes the share lock that orders the
/// grant after any concurrent change of groups.
pub(crate) async fn admit_grant(
    connection: &mut PgConnection,
    pool: &PgPool,
    user: &AuthUser,
    org_id: &str,
    environment_id: &str,
    permission: &str,
) -> AppResult<bool> {
    environment_in_org(connection, org_id, environment_id, "FOR SHARE").await?;
    let has_permanent = stored(connection, environment_id, "")
        .await?
        .is_some_and(|row| !row.groups.is_empty());
    let has_expiring: bool = sqlx::query_scalar(
        "SELECT EXISTS ( \
             SELECT 1 FROM environment_identity_group_grants \
              WHERE environment_id = $1 AND expires_at > now() \
         )",
    )
    .bind(environment_id)
    .fetch_one(&mut *connection)
    .await?;
    let grouped = has_permanent || has_expiring;
    if grouped && matches!(permission, "operator" | "owner") {
        let role = member_role(pool, user, org_id).await?;
        if !is_org_admin(pool, user, org_id, &role).await? {
            return Err(coded(
                StatusCode::FORBIDDEN,
                "identity_groups_need_admin",
                "this environment has identity groups, so only an organization owner or admin \
                 can grant operator or owner on it",
            ));
        }
    }
    Ok(grouped)
}
