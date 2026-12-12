//! Phase 2 opt-in `sandbox:spawn` ancestry, bounds, egress monotonicity, and
//! descendant-only enforcement (#7192, `docs/dev/SANDBOX-API-AUTH.md`).

use axum::http::StatusCode;
use codewire_server_core::connect::sandbox_permission_denied;
use codewire_server_core::sandbox_api_token::{
    DEFAULT_SPAWN_MAX_CHILDREN, DEFAULT_SPAWN_MAX_DEPTH, MAX_SPAWN_MAX_CHILDREN,
    MAX_SPAWN_MAX_DEPTH, SandboxCapability, SandboxPrincipal,
};
use codewire_server_core::{AppError, AppResult};
use sqlx::{PgPool, Postgres, Transaction};

use super::create::CreateEnvironmentBody;
use super::environments::coded_owned;

/// Effective spawn ancestry and tree bounds persisted on `environments`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SpawnConfig {
    pub parent_environment_id: Option<String>,
    pub root_environment_id: Option<String>,
    pub spawn_depth: i32,
    pub spawn_max_depth: i32,
    pub spawn_max_children: i32,
}

/// Validates and resolves human-supplied `allow_spawn`, `spawn_max_depth`, and
/// `spawn_max_children` fields on `CreateEnvironmentRequest`.
pub(crate) fn resolve_human_spawn_config(
    allow_spawn: bool,
    requested_max_depth: Option<i32>,
    requested_max_children: Option<i32>,
) -> AppResult<SpawnConfig> {
    if !allow_spawn {
        if requested_max_depth.is_some() || requested_max_children.is_some() {
            return Err(coded_owned(
                StatusCode::BAD_REQUEST,
                "invalid_spawn_config",
                "spawn_max_depth and spawn_max_children require allow_spawn=true".into(),
            ));
        }
        return Ok(SpawnConfig::default());
    }

    let max_depth = requested_max_depth.unwrap_or(DEFAULT_SPAWN_MAX_DEPTH);
    if !(1..=MAX_SPAWN_MAX_DEPTH).contains(&max_depth) {
        return Err(coded_owned(
            StatusCode::BAD_REQUEST,
            "invalid_spawn_config",
            format!("spawn_max_depth must be between 1 and {MAX_SPAWN_MAX_DEPTH}"),
        ));
    }

    let max_children = requested_max_children.unwrap_or(DEFAULT_SPAWN_MAX_CHILDREN);
    if !(1..=MAX_SPAWN_MAX_CHILDREN).contains(&max_children) {
        return Err(coded_owned(
            StatusCode::BAD_REQUEST,
            "invalid_spawn_config",
            format!("spawn_max_children must be between 1 and {MAX_SPAWN_MAX_CHILDREN}"),
        ));
    }

    Ok(SpawnConfig {
        parent_environment_id: None,
        root_environment_id: None,
        spawn_depth: 0,
        spawn_max_depth: max_depth,
        spawn_max_children: max_children,
    })
}

/// Live parent sandbox facts loaded before admitting a sandbox-initiated create.
#[derive(Debug, Clone, sqlx::FromRow)]
struct ParentSpawnRow {
    id: String,
    root_environment_id: Option<String>,
    spawn_depth: i32,
    spawn_max_depth: i32,
    spawn_max_children: i32,
    policy_builtin: Option<String>,
    policy_id: Option<String>,
    policy_name: Option<String>,
}

/// Parent's effective egress policy classification for monotonicity checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ParentEgressPolicy {
    Open,
    Locked,
    Custom { id: String, name: String },
}

impl ParentEgressPolicy {
    fn from_row(
        builtin: Option<String>,
        policy_id: Option<String>,
        policy_name: Option<String>,
    ) -> Self {
        if builtin.as_deref() == Some("locked") {
            return Self::Locked;
        }
        if let (Some(id), Some(name)) = (policy_id, policy_name) {
            return Self::Custom { id, name };
        }
        Self::Open
    }
}

/// Enforces egress monotonicity (`child_egress <= parent_egress`):
/// - A `locked` parent forces `locked` (inheriting when omitted; refusing any other value).
/// - A custom-policy parent inherits its policy when omitted and allows only `locked` or the same policy.
/// - An `open` parent allows any policy.
pub(crate) fn enforce_child_egress_policy(
    parent: &ParentEgressPolicy,
    requested: Option<&str>,
) -> Result<Option<String>, AppError> {
    let trimmed = requested.map(str::trim).filter(|s| !s.is_empty());
    match parent {
        ParentEgressPolicy::Open => Ok(trimmed.map(str::to_owned)),
        ParentEgressPolicy::Locked => match trimmed {
            None => Ok(Some("locked".to_owned())),
            Some(policy) if policy.eq_ignore_ascii_case("locked") => Ok(Some("locked".to_owned())),
            Some(_) => Err(sandbox_permission_denied(
                "a locked sandbox can only spawn locked descendants; child egress cannot widen beyond parent",
            )),
        },
        ParentEgressPolicy::Custom { id, name } => match trimmed {
            None => Ok(Some(name.clone())),
            Some(policy) if policy.eq_ignore_ascii_case("locked") => Ok(Some("locked".to_owned())),
            Some(policy) if policy == name || policy == id => Ok(Some(policy.to_owned())),
            Some(_) => Err(sandbox_permission_denied(
                "child sandbox cannot widen network policy beyond its parent's policy",
            )),
        },
    }
}

/// Refuses privilege and credential escalation fields on a sandbox-initiated
/// `CreateEnvironmentBody`, both before database admission and after preset
/// default merging.
pub(crate) fn validate_sandbox_spawn_non_escalation(body: &CreateEnvironmentBody) -> AppResult<()> {
    if !body.project_spec.secrets.is_empty() || body.confirm_personal_secrets {
        return Err(sandbox_permission_denied(
            "a sandbox cannot attach secrets when spawning a descendant",
        ));
    }
    if body.project_spec.credentials.is_some()
        || body.confirm_personal_credentials
        || body.expected_profile_revision.is_some()
    {
        return Err(sandbox_permission_denied(
            "a sandbox cannot attach credential profiles when spawning a descendant",
        ));
    }
    if !body.project_spec.repositories.is_empty() {
        return Err(sandbox_permission_denied(
            "a sandbox cannot attach repositories when spawning a descendant",
        ));
    }
    if body.network.is_some()
        || body.network_access.is_some()
        || body.project_spec.network.is_some()
    {
        return Err(sandbox_permission_denied(
            "a sandbox cannot attach a Mesh network when spawning a descendant",
        ));
    }
    if body.placement_host.is_some() {
        return Err(sandbox_permission_denied(
            "a sandbox cannot place a descendant on an enrolled host",
        ));
    }
    if body.tailscale.is_some() {
        return Err(sandbox_permission_denied(
            "a sandbox cannot attach Tailscale when spawning a descendant",
        ));
    }
    if body.source_snapshot_id.is_some() {
        return Err(sandbox_permission_denied(
            "a sandbox cannot spawn a descendant from a disk snapshot",
        ));
    }
    if body
        .isolation_tier
        .trim()
        .eq_ignore_ascii_case("confidential")
    {
        return Err(sandbox_permission_denied(
            "a sandbox cannot spawn a confidential-tier descendant",
        ));
    }
    Ok(())
}

/// Validates and enriches a `CreateEnvironmentBody` submitted by a
/// [`SandboxPrincipal`] holding [`SandboxCapability::Spawn`].
pub(crate) async fn prepare_sandbox_spawn_create(
    pool: &PgPool,
    principal: &SandboxPrincipal,
    body: &mut CreateEnvironmentBody,
) -> AppResult<()> {
    if !principal.capabilities.allows(SandboxCapability::Spawn) {
        return Err(sandbox_permission_denied(
            "this sandbox does not have the sandbox:spawn capability",
        ));
    }

    validate_sandbox_spawn_non_escalation(body)?;

    let parent: Option<ParentSpawnRow> = sqlx::query_as(
        r#"SELECT e.id,
                  e.root_environment_id,
                  e.spawn_depth,
                  e.spawn_max_depth,
                  e.spawn_max_children,
                  penp.builtin AS policy_builtin,
                  penp.policy_id AS policy_id,
                  pnp.name AS policy_name
             FROM environments e
             LEFT JOIN platform_environment_network_policies penp
               ON penp.environment_id = e.id
             LEFT JOIN platform_network_policies pnp
               ON pnp.id = penp.policy_id
            WHERE e.id = $1
              AND e.org_id = $2
              AND e.state = 'running'"#,
    )
    .bind(&principal.environment_id)
    .bind(&principal.org_id)
    .fetch_optional(pool)
    .await?;

    let parent = parent.ok_or_else(|| {
        sandbox_permission_denied("parent sandbox is no longer running and cannot spawn")
    })?;

    if parent.spawn_max_depth <= 0 || parent.spawn_depth >= parent.spawn_max_depth {
        return Err(sandbox_permission_denied(format!(
            "sandbox spawn depth limit reached ({}/{})",
            parent.spawn_depth, parent.spawn_max_depth
        )));
    }

    // Enforce monotonic spawn bounds: a child cannot widen depth or child cap.
    let child_depth = parent.spawn_depth + 1;
    let child_max_depth = if body.spawn.spawn_max_depth > 0 {
        if body.spawn.spawn_max_depth > parent.spawn_max_depth {
            return Err(sandbox_permission_denied(format!(
                "child spawn_max_depth ({}) cannot exceed parent's ({})",
                body.spawn.spawn_max_depth, parent.spawn_max_depth
            )));
        }
        body.spawn.spawn_max_depth
    } else {
        parent.spawn_max_depth
    };
    let child_max_children = if body.spawn.spawn_max_children > 0 {
        if body.spawn.spawn_max_children > parent.spawn_max_children {
            return Err(sandbox_permission_denied(format!(
                "child spawn_max_children ({}) cannot exceed parent's ({})",
                body.spawn.spawn_max_children, parent.spawn_max_children
            )));
        }
        body.spawn.spawn_max_children
    } else {
        parent.spawn_max_children
    };

    let parent_egress =
        ParentEgressPolicy::from_row(parent.policy_builtin, parent.policy_id, parent.policy_name);
    body.network_policy =
        enforce_child_egress_policy(&parent_egress, body.network_policy.as_deref())?;

    let root_id = parent
        .root_environment_id
        .unwrap_or_else(|| parent.id.clone());
    body.spawn = SpawnConfig {
        parent_environment_id: Some(parent.id),
        root_environment_id: Some(root_id),
        spawn_depth: child_depth,
        spawn_max_depth: child_max_depth,
        spawn_max_children: child_max_children,
    };
    Ok(())
}

/// Atomically verifies inside the create transaction that active non-destroyed
/// descendants under `root_environment_id` stay strictly below `max_children`.
pub(crate) async fn enforce_root_child_cap_in(
    tx: &mut Transaction<'_, Postgres>,
    root_environment_id: &str,
    max_children: i32,
) -> AppResult<()> {
    // Serialize concurrent descendant creates under the same root even when
    // org-wide quota locks `organizations` with FOR SHARE.
    let root_active: Option<String> = sqlx::query_scalar(
        r#"SELECT id
             FROM environments
            WHERE id = $1
              AND state NOT IN ('destroyed', 'destroying')
            FOR UPDATE"#,
    )
    .bind(root_environment_id)
    .fetch_optional(&mut **tx)
    .await?;
    if root_active.is_none() {
        return Err(sandbox_permission_denied(
            "root sandbox is no longer active and cannot spawn descendants",
        ));
    }

    let active_descendants: i64 = sqlx::query_scalar(
        r#"SELECT COUNT(*)::bigint
             FROM environments
            WHERE root_environment_id = $1
              AND state NOT IN ('destroyed', 'destroying')"#,
    )
    .bind(root_environment_id)
    .fetch_one(&mut **tx)
    .await?;

    if active_descendants >= i64::from(max_children) {
        return Err(sandbox_permission_denied(format!(
            "sandbox descendant limit reached ({active_descendants}/{max_children})"
        )));
    }
    Ok(())
}

/// Resolves `target_ref` (exact ID or name) only if it is a strict descendant
/// of `ancestor_id` within `org_id`. Returns `Ok(Some(canonical_id))` on match.
pub(crate) async fn resolve_strict_descendant_id(
    pool: &PgPool,
    org_id: &str,
    ancestor_id: &str,
    target_ref: &str,
) -> AppResult<Option<String>> {
    let trimmed = target_ref.trim();
    if trimmed.is_empty() || trimmed == "self" || trimmed == ancestor_id {
        return Ok(None);
    }
    let found: Option<String> = sqlx::query_scalar(
        r#"WITH RECURSIVE descendants(id, name, state, depth) AS (
               SELECT e.id, e.name, e.state, 1
                 FROM environments e
                WHERE e.org_id = $1
                  AND e.parent_environment_id = $2
               UNION ALL
               SELECT c.id, c.name, c.state, d.depth + 1
                 FROM environments c
                 JOIN descendants d ON c.parent_environment_id = d.id
                WHERE c.org_id = $1
                  AND d.depth < $4
           )
           SELECT id
             FROM descendants
            WHERE id = $3
               OR (name = $3 AND state NOT IN ('destroyed', 'destroying'))
            ORDER BY CASE WHEN id = $3 THEN 0 ELSE 1 END
            LIMIT 1"#,
    )
    .bind(org_id)
    .bind(ancestor_id)
    .bind(trimmed)
    .bind(MAX_SPAWN_MAX_DEPTH + 1)
    .fetch_optional(pool)
    .await?;
    Ok(found)
}

/// Lists all strict descendants of `ancestor_id` in `org_id` that need
/// parent-bound cascade stop (`only_running = true`) or delete (`only_running = false`).
pub(crate) async fn list_descendants_for_cascade(
    pool: &PgPool,
    org_id: &str,
    ancestor_id: &str,
    only_running: bool,
) -> AppResult<Vec<String>> {
    let ids: Vec<String> = if only_running {
        sqlx::query_scalar(
            r#"WITH RECURSIVE descendants(id, state, depth) AS (
                   SELECT e.id, e.state, 1
                     FROM environments e
                    WHERE e.org_id = $1
                      AND e.parent_environment_id = $2
                   UNION ALL
                   SELECT c.id, c.state, d.depth + 1
                     FROM environments c
                     JOIN descendants d ON c.parent_environment_id = d.id
                    WHERE c.org_id = $1
                      AND d.depth < $3
               )
               SELECT id
                 FROM descendants
                WHERE state = 'running'
                ORDER BY depth DESC"#,
        )
        .bind(org_id)
        .bind(ancestor_id)
        .bind(MAX_SPAWN_MAX_DEPTH + 1)
        .fetch_all(pool)
        .await?
    } else {
        sqlx::query_scalar(
            r#"WITH RECURSIVE descendants(id, state, depth) AS (
                   SELECT e.id, e.state, 1
                     FROM environments e
                    WHERE e.org_id = $1
                      AND e.parent_environment_id = $2
                   UNION ALL
                   SELECT c.id, c.state, d.depth + 1
                     FROM environments c
                     JOIN descendants d ON c.parent_environment_id = d.id
                    WHERE c.org_id = $1
                      AND d.depth < $3
               )
               SELECT id
                 FROM descendants
                WHERE state NOT IN ('destroyed', 'destroying')
                ORDER BY depth DESC"#,
        )
        .bind(org_id)
        .bind(ancestor_id)
        .bind(MAX_SPAWN_MAX_DEPTH + 1)
        .fetch_all(pool)
        .await?
    };
    Ok(ids)
}

#[cfg(test)]
mod tests;
