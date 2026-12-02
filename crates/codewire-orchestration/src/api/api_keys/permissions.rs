//! The permissions a new API key is made with.

use axum::http::StatusCode;
use codewire_server_core::auth::ApiKeyPermission;
use codewire_server_core::{AppError, AppResult};

/// The permissions a new key is made with (`docs/dev/AUTH-POLICY.md`, "API
/// key permissions and expiry"): those asked for, which may be none, or when
/// the request names no set, every one the creator's role allows. Only an owner or admin may give a
/// key `manage:members`; asking for it without that role refuses the whole
/// request rather than making a smaller key. Handlers keep their own role
/// checks at request time.
pub(crate) fn permissions_for_creator(
    asked: Option<&[ApiKeyPermission]>,
    creator_can_admin: bool,
) -> AppResult<Vec<ApiKeyPermission>> {
    let role_allows = |permission: &ApiKeyPermission| {
        creator_can_admin || *permission != ApiKeyPermission::ManageMembers
    };
    let Some(asked) = asked else {
        return Ok(ApiKeyPermission::ALL
            .into_iter()
            .filter(role_allows)
            .collect());
    };
    if let Some(refused) = asked.iter().find(|permission| !role_allows(permission)) {
        return Err(AppError::Coded {
            status: StatusCode::FORBIDDEN,
            code: "forbidden",
            detail: format!("only an owner or admin can make a key with the {refused} permission")
                .into(),
        });
    }
    let mut permissions = asked.to_vec();
    permissions.sort_unstable();
    permissions.dedup();
    Ok(permissions)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_an_owner_or_admin_may_give_a_key_manage_members() {
        let all = ApiKeyPermission::ALL.to_vec();
        let without_members: Vec<_> = ApiKeyPermission::ALL
            .into_iter()
            .filter(|permission| *permission != ApiKeyPermission::ManageMembers)
            .collect();
        assert_eq!(permissions_for_creator(None, true).unwrap(), all);
        assert_eq!(
            permissions_for_creator(None, false).unwrap(),
            without_members
        );
        assert_eq!(permissions_for_creator(Some(&all), true).unwrap(), all);
        // Asked for none, a key gets none, whatever the role.
        assert_eq!(permissions_for_creator(Some(&[]), true).unwrap(), []);
        assert_eq!(permissions_for_creator(Some(&[]), false).unwrap(), []);

        // Refused whole, never trimmed to what the role allows.
        let asked = [
            ApiKeyPermission::DeleteEnvironments,
            ApiKeyPermission::ManageMembers,
        ];
        let refused = permissions_for_creator(Some(&asked), false).expect_err("a member asked");
        assert!(matches!(
            &refused,
            AppError::Coded { status: StatusCode::FORBIDDEN, detail, .. }
                if detail.contains("manage:members")
        ));
        assert_eq!(
            permissions_for_creator(Some(&asked), true).unwrap(),
            asked.to_vec()
        );
        assert_eq!(
            permissions_for_creator(
                Some(&[
                    ApiKeyPermission::WriteSnapshots,
                    ApiKeyPermission::WriteEnvironments,
                    ApiKeyPermission::WriteSnapshots
                ]),
                false
            )
            .unwrap(),
            [
                ApiKeyPermission::WriteEnvironments,
                ApiKeyPermission::WriteSnapshots
            ]
        );
    }
}
