//! Lightweight `(id, slug)` membership lookup for organization resolution on
//! `CreateEnvironment`, `ForkEnvironment`, and artifact routes (#3747).
//!
//! Avoids the `only_owner` `NOT EXISTS` subquery and `org_member_assignments`
//! array subquery that `list_memberships` executes for dashboard/CLI listings.

use codewire_server_core::auth::AuthUser;
use codewire_server_core::{AppError, AppResult};

#[derive(Debug, Clone, sqlx::FromRow)]
pub(super) struct OrgSelectorRow {
    pub(super) id: String,
    pub(super) slug: String,
}

pub(super) async fn list_membership_selectors(
    pool: &sqlx::PgPool,
    user: &AuthUser,
) -> AppResult<Vec<OrgSelectorRow>> {
    let scoped = user.via_api_key && user.org_id.as_deref().is_some_and(|o| !o.is_empty());
    let rows = if scoped {
        sqlx::query_as::<_, OrgSelectorRow>(
            r#"SELECT o.id, o.slug
                 FROM organizations o
                INNER JOIN org_members m ON m.org_id = o.id
                WHERE m.user_id = $1 AND o.id = $2
                ORDER BY o.created_at DESC"#,
        )
        .bind(&user.user_id)
        .bind(user.org_id.as_deref().unwrap_or_default())
        .fetch_all(pool)
        .await
    } else {
        sqlx::query_as::<_, OrgSelectorRow>(
            r#"SELECT o.id, o.slug
                 FROM organizations o
                INNER JOIN org_members m ON m.org_id = o.id
                WHERE m.user_id = $1
                ORDER BY o.created_at DESC"#,
        )
        .bind(&user.user_id)
        .fetch_all(pool)
        .await
    };
    rows.map_err(|error| {
        tracing::error!(%error, "organizations: selector lookup failed");
        AppError::InternalMsg("failed to list organizations".into())
    })
}

pub(super) fn select_org_id(orgs: &[OrgSelectorRow], selector: &str) -> AppResult<String> {
    let selector = selector.trim();
    let refused = |code, detail| {
        Err(crate::api::environments::coded(
            axum::http::StatusCode::CONFLICT,
            code,
            detail,
        ))
    };
    if !selector.is_empty() {
        return match orgs
            .iter()
            .find(|org| org.id == selector || org.slug == selector)
        {
            Some(org) => Ok(org.id.clone()),
            None => refused(
                "organization_not_available",
                "the organization is not available to the caller",
            ),
        };
    }
    match orgs {
        [] => refused("no_organizations", "the caller has no organizations"),
        [org] => Ok(org.id.clone()),
        _ => refused(
            "organization_not_selected",
            "the caller has several organizations and selected none",
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use codewire_server_core::AppError;

    fn row(id: &str, slug: &str) -> OrgSelectorRow {
        OrgSelectorRow {
            id: id.to_owned(),
            slug: slug.to_owned(),
        }
    }

    #[test]
    fn select_org_id_matches_id_slug_single_default_and_refuses_ambiguous() {
        let single = [row("org-1", "acme")];
        assert_eq!(select_org_id(&single, "").unwrap(), "org-1");
        assert_eq!(select_org_id(&single, "org-1").unwrap(), "org-1");
        assert_eq!(select_org_id(&single, "acme").unwrap(), "org-1");

        let multiple = [row("org-1", "acme"), row("org-2", "beta")];
        assert_eq!(select_org_id(&multiple, "beta").unwrap(), "org-2");
        assert!(matches!(
            select_org_id(&multiple, ""),
            Err(AppError::Coded {
                code: "organization_not_selected",
                ..
            })
        ));
        assert!(matches!(
            select_org_id(&multiple, "missing"),
            Err(AppError::Coded {
                code: "organization_not_available",
                ..
            })
        ));
        assert!(matches!(
            select_org_id(&[], ""),
            Err(AppError::Coded {
                code: "no_organizations",
                ..
            })
        ));
    }
}
