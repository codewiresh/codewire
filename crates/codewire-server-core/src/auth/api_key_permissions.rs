//! What an API key may change (`docs/dev/AUTH-POLICY.md`, "API key
//! permissions and expiry"). A key acts with the smaller of these and its
//! creator's role at the time of the request; the Connect auth layer checks
//! the permission and each handler keeps its own role check.

use std::collections::BTreeSet;
use std::fmt;

/// One permission a key can be made with. The names are the wire and
/// database spelling; migration 0057's CHECK accepts exactly these.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ApiKeyPermission {
    WriteEnvironments,
    DeleteEnvironments,
    WriteSnapshots,
    DeleteSnapshots,
    WritePresets,
    DeletePresets,
    WriteNetworkPolicies,
    DeleteNetworkPolicies,
    ManageSecrets,
    ManageMesh,
    ManageHosts,
    ManageMembers,
}

impl ApiKeyPermission {
    /// Every permission, in the order they are listed to people.
    pub const ALL: [Self; 12] = [
        Self::WriteEnvironments,
        Self::DeleteEnvironments,
        Self::WriteSnapshots,
        Self::DeleteSnapshots,
        Self::WritePresets,
        Self::DeletePresets,
        Self::WriteNetworkPolicies,
        Self::DeleteNetworkPolicies,
        Self::ManageSecrets,
        Self::ManageMesh,
        Self::ManageHosts,
        Self::ManageMembers,
    ];

    /// The permission's wire and database name.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::WriteEnvironments => "write:environments",
            Self::DeleteEnvironments => "delete:environments",
            Self::WriteSnapshots => "write:snapshots",
            Self::DeleteSnapshots => "delete:snapshots",
            Self::WritePresets => "write:presets",
            Self::DeletePresets => "delete:presets",
            Self::WriteNetworkPolicies => "write:network_policies",
            Self::DeleteNetworkPolicies => "delete:network_policies",
            Self::ManageSecrets => "manage:secrets",
            Self::ManageMesh => "manage:mesh",
            Self::ManageHosts => "manage:hosts",
            Self::ManageMembers => "manage:members",
        }
    }
}

impl fmt::Display for ApiKeyPermission {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// A name that is not a permission.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("unknown API key permission {0:?}")]
pub struct UnknownApiKeyPermission(pub String);

impl std::str::FromStr for ApiKeyPermission {
    type Err = UnknownApiKeyPermission;

    fn from_str(name: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|permission| permission.as_str() == name)
            .ok_or_else(|| UnknownApiKeyPermission(name.to_owned()))
    }
}

/// The permissions one key holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ApiKeyPermissions {
    /// Every permission: a key made before permissions existed, stored as
    /// NULL.
    All,
    /// Exactly these, possibly none.
    Only(BTreeSet<ApiKeyPermission>),
}

impl ApiKeyPermissions {
    /// Reads `api_keys.permissions`: NULL is every permission.
    pub fn from_stored(stored: Option<Vec<String>>) -> Result<Self, UnknownApiKeyPermission> {
        match stored {
            None => Ok(Self::All),
            Some(names) => names
                .iter()
                .map(|name| name.parse())
                .collect::<Result<_, _>>()
                .map(Self::Only),
        }
    }

    /// Whether the key holds `permission`.
    pub fn allows(&self, permission: ApiKeyPermission) -> bool {
        match self {
            Self::All => true,
            Self::Only(held) => held.contains(&permission),
        }
    }

    /// Every permission held, in [`ApiKeyPermission::ALL`] order.
    pub fn held(&self) -> Vec<ApiKeyPermission> {
        ApiKeyPermission::ALL
            .into_iter()
            .filter(|permission| self.allows(*permission))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_name_round_trips_and_nothing_else_parses() {
        for permission in ApiKeyPermission::ALL {
            assert_eq!(permission.as_str().parse(), Ok(permission));
        }
        for name in [
            "",
            "write",
            "Write:Environments",
            "write:environments ",
            "admin",
        ] {
            assert_eq!(
                name.parse::<ApiKeyPermission>(),
                Err(UnknownApiKeyPermission(name.to_owned()))
            );
        }
    }

    #[test]
    fn a_stored_null_is_every_permission_and_an_array_is_exactly_its_names() {
        let all = ApiKeyPermissions::from_stored(None).unwrap();
        assert!(
            ApiKeyPermission::ALL
                .into_iter()
                .all(|permission| all.allows(permission))
        );
        assert_eq!(all.held(), ApiKeyPermission::ALL);

        let none = ApiKeyPermissions::from_stored(Some(Vec::new())).unwrap();
        assert!(none.held().is_empty());

        let some = ApiKeyPermissions::from_stored(Some(vec![
            "manage:members".into(),
            "delete:environments".into(),
        ]))
        .unwrap();
        assert!(some.allows(ApiKeyPermission::DeleteEnvironments));
        assert!(!some.allows(ApiKeyPermission::WriteEnvironments));
        assert_eq!(
            some.held(),
            [
                ApiKeyPermission::DeleteEnvironments,
                ApiKeyPermission::ManageMembers
            ]
        );

        assert!(ApiKeyPermissions::from_stored(Some(vec!["admin".into()])).is_err());
    }
}
