//! API key permission metadata, form decoding, and dashboard presentation
//! models (`docs/dev/AUTH-POLICY.md`, "API key permissions and expiry").

use std::collections::BTreeSet;

use codewire_server_core::auth::ApiKeyPermission;
use serde::Deserialize;

use crate::view::OrganizationRow;

/// Shown on every dashboard API key creation form and permissions summary
/// (`docs/dev/AUTH-POLICY.md`, "API key permissions and expiry").
pub(crate) const EVERY_KEY_REACH: &str =
    "Every key can run commands, use files and run agents in the environments you can reach.";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ApiKeyPermissionOption {
    pub(crate) permission: ApiKeyPermission,
    pub(crate) field_name: &'static str,
    pub(crate) name: &'static str,
    pub(crate) description: &'static str,
    pub(crate) admin_only: bool,
}

/// Every selectable API key permission in [`ApiKeyPermission::ALL`] order.
pub(crate) const API_KEY_PERMISSION_OPTIONS: [ApiKeyPermissionOption; 12] = [
    ApiKeyPermissionOption {
        permission: ApiKeyPermission::WriteEnvironments,
        field_name: "perm_write_environments",
        name: "write:environments",
        description: "Create, update, start, stop, hibernate, resize and share environments.",
        admin_only: false,
    },
    ApiKeyPermissionOption {
        permission: ApiKeyPermission::DeleteEnvironments,
        field_name: "perm_delete_environments",
        name: "delete:environments",
        description: "Delete environments.",
        admin_only: false,
    },
    ApiKeyPermissionOption {
        permission: ApiKeyPermission::WriteSnapshots,
        field_name: "perm_write_snapshots",
        name: "write:snapshots",
        description: "Create and update snapshots.",
        admin_only: false,
    },
    ApiKeyPermissionOption {
        permission: ApiKeyPermission::DeleteSnapshots,
        field_name: "perm_delete_snapshots",
        name: "delete:snapshots",
        description: "Delete snapshots.",
        admin_only: false,
    },
    ApiKeyPermissionOption {
        permission: ApiKeyPermission::WritePresets,
        field_name: "perm_write_presets",
        name: "write:presets",
        description: "Create and update presets.",
        admin_only: false,
    },
    ApiKeyPermissionOption {
        permission: ApiKeyPermission::DeletePresets,
        field_name: "perm_delete_presets",
        name: "delete:presets",
        description: "Delete presets.",
        admin_only: false,
    },
    ApiKeyPermissionOption {
        permission: ApiKeyPermission::WriteNetworkPolicies,
        field_name: "perm_write_network_policies",
        name: "write:network_policies",
        description: "Create and update network policies.",
        admin_only: false,
    },
    ApiKeyPermissionOption {
        permission: ApiKeyPermission::DeleteNetworkPolicies,
        field_name: "perm_delete_network_policies",
        name: "delete:network_policies",
        description: "Delete network policies.",
        admin_only: false,
    },
    ApiKeyPermissionOption {
        permission: ApiKeyPermission::ManageSecrets,
        field_name: "perm_manage_secrets",
        name: "manage:secrets",
        description: "Manage organization secrets, projects and sandbox identities.",
        admin_only: false,
    },
    ApiKeyPermissionOption {
        permission: ApiKeyPermission::ManageMesh,
        field_name: "perm_manage_mesh",
        name: "manage:mesh",
        description: "Manage Mesh networks, groups, invites, nodes and key-value store.",
        admin_only: false,
    },
    ApiKeyPermissionOption {
        permission: ApiKeyPermission::ManageHosts,
        field_name: "perm_manage_hosts",
        name: "manage:hosts",
        description: "Enroll, rename and revoke hosts.",
        admin_only: false,
    },
    ApiKeyPermissionOption {
        permission: ApiKeyPermission::ManageMembers,
        field_name: "perm_manage_members",
        name: "manage:members",
        description: "Invite and remove members and change roles. Owners and admins only.",
        admin_only: true,
    },
];

/// Default checked permissions for a fresh create form. Non-admin keys start
/// with the 11 member-allowed permissions; admin forms on a fixed organization
/// also include `manage:members`.
pub(crate) fn default_permissions(include_admin: bool) -> Vec<ApiKeyPermission> {
    ApiKeyPermission::ALL
        .into_iter()
        .filter(|permission| include_admin || *permission != ApiKeyPermission::ManageMembers)
        .collect()
}

/// Validates a permission list returned by the API: every entry is a known
/// permission with no duplicates.
pub(crate) fn valid_permission_names(names: &[String]) -> bool {
    if names.len() > ApiKeyPermission::ALL.len() {
        return false;
    }
    let mut seen = BTreeSet::new();
    names.iter().all(|name| {
        name.parse::<ApiKeyPermission>()
            .is_ok_and(|permission| seen.insert(permission))
    })
}

/// Canonical wire names in [`ApiKeyPermission::ALL`] order for comparison
/// against an API acknowledgement.
pub(crate) fn canonical_permission_names(permissions: &[ApiKeyPermission]) -> Vec<String> {
    let selected: BTreeSet<_> = permissions.iter().copied().collect();
    ApiKeyPermission::ALL
        .into_iter()
        .filter(|permission| selected.contains(permission))
        .map(|permission| permission.as_str().to_owned())
        .collect()
}

/// Parses the explicit checkbox fields submitted by a Create API key form.
/// Returns `Ok(None)` when neither the sentinel nor any checkbox field was
/// submitted (legacy callers), `Ok(Some(vec![]))` when the form was submitted
/// with every box unchecked, or `Err(())` when any field carries an unexpected
/// value.
pub(crate) fn parse_permission_fields(
    configured: Option<&str>,
    fields: [(ApiKeyPermission, Option<&str>); 12],
) -> Result<Option<Vec<ApiKeyPermission>>, ()> {
    if configured.is_some_and(|value| value != "1") {
        return Err(());
    }
    let mut selected = Vec::new();
    for (permission, raw) in fields {
        if let Some(value) = raw {
            if value != "selected" {
                return Err(());
            }
            selected.push(permission);
        }
    }
    if configured == Some("1") || !selected.is_empty() {
        Ok(Some(selected))
    } else {
        Ok(None)
    }
}

#[derive(Debug)]
pub(crate) struct ApiKeyRow {
    pub(crate) id: String,
    pub(crate) name: String,
    pub(crate) prefix: String,
    pub(crate) created_by: String,
    pub(crate) created: String,
    pub(crate) expires: String,
    pub(crate) last_used: String,
    pub(crate) permissions: Vec<String>,
    pub(crate) status: &'static str,
    pub(crate) status_tone: &'static str,
    pub(crate) disabled: bool,
    pub(crate) expired: bool,
}

impl ApiKeyRow {
    pub(crate) fn permissions_summary(&self) -> String {
        match self.permissions.len() {
            0 => "None".to_owned(),
            1 => self.permissions[0].clone(),
            n if n == ApiKeyPermission::ALL.len() => format!("All ({n})"),
            n => format!("{n} permissions"),
        }
    }

    pub(crate) fn permissions_popover_title(&self) -> String {
        match self.permissions.len() {
            0 => "No extra permissions".to_owned(),
            1 => "1 permission".to_owned(),
            n if n == ApiKeyPermission::ALL.len() => format!("All {n} permissions"),
            n => format!("{n} permissions"),
        }
    }

    pub(crate) fn single_permission(&self) -> bool {
        self.permissions.len() == 1
    }

    pub(crate) fn permissions_sr_suffix(&self) -> &'static str {
        match self.permissions.len() {
            0 => " — permissions",
            1 => " permission",
            n if n == ApiKeyPermission::ALL.len() => " permissions",
            _ => "",
        }
    }
}

/// Search and status filters for an API-key inventory. Filtering only narrows
/// rows the owning read already authorized; it never widens an inventory.
#[derive(Debug, Default)]
pub(crate) struct ApiKeyFilterView {
    pub(crate) search: String,
    pub(crate) status: String,
    /// An organization ID the caller has validated, or empty for all.
    pub(crate) organization: String,
}

impl ApiKeyFilterView {
    pub(crate) fn new(search: &str, status: &str) -> Self {
        Self {
            search: search.trim().chars().take(128).collect(),
            status: match status {
                "active" | "disabled" | "expired" => status.to_owned(),
                _ => String::new(),
            },
            organization: String::new(),
        }
    }

    pub(crate) fn active(&self) -> bool {
        !self.search.is_empty() || !self.status.is_empty() || !self.organization.is_empty()
    }

    pub(crate) fn status_selected(&self, value: &str) -> bool {
        self.status == value
    }

    pub(crate) fn matches(&self, key: &ApiKeyRow) -> bool {
        let search = self.search.to_lowercase();
        (search.is_empty()
            || key.name.to_lowercase().contains(&search)
            || key.prefix.to_lowercase().contains(&search))
            && (self.status.is_empty() || key.status.eq_ignore_ascii_case(&self.status))
    }
}

#[derive(Debug, Default)]
pub(crate) struct ApiKeyFormView {
    pub(crate) name: String,
    pub(crate) expiration: String,
    pub(crate) permissions: Vec<ApiKeyPermission>,
    pub(crate) name_error: String,
    pub(crate) expiration_error: String,
    pub(crate) permissions_error: String,
    pub(crate) form_error: String,
    pub(crate) expanded: bool,
}

impl ApiKeyFormView {
    pub(crate) fn for_role(can_admin: bool) -> Self {
        Self {
            expiration: "never".to_owned(),
            permissions: default_permissions(can_admin),
            ..Default::default()
        }
    }

    pub(crate) fn has_errors(&self) -> bool {
        !self.name_error.is_empty()
            || !self.expiration_error.is_empty()
            || !self.permissions_error.is_empty()
            || !self.form_error.is_empty()
    }

    pub(crate) fn permission_selected(&self, permission: &ApiKeyPermission) -> bool {
        self.permissions.contains(permission)
    }
}

#[derive(Debug, Deserialize)]
pub(crate) struct ApiKeyCreateSubmission {
    #[serde(rename = "_csrf")]
    pub(crate) csrf: String,
    pub(crate) name: String,
    pub(crate) expiration: String,
    #[serde(default)]
    pub(crate) permissions_configured: Option<String>,
    #[serde(default)]
    pub(crate) perm_write_environments: Option<String>,
    #[serde(default)]
    pub(crate) perm_delete_environments: Option<String>,
    #[serde(default)]
    pub(crate) perm_write_snapshots: Option<String>,
    #[serde(default)]
    pub(crate) perm_delete_snapshots: Option<String>,
    #[serde(default)]
    pub(crate) perm_write_presets: Option<String>,
    #[serde(default)]
    pub(crate) perm_delete_presets: Option<String>,
    #[serde(default)]
    pub(crate) perm_write_network_policies: Option<String>,
    #[serde(default)]
    pub(crate) perm_delete_network_policies: Option<String>,
    #[serde(default)]
    pub(crate) perm_manage_secrets: Option<String>,
    #[serde(default)]
    pub(crate) perm_manage_mesh: Option<String>,
    #[serde(default)]
    pub(crate) perm_manage_hosts: Option<String>,
    #[serde(default)]
    pub(crate) perm_manage_members: Option<String>,
}

impl ApiKeyCreateSubmission {
    pub(crate) fn parsed_permissions(&self) -> Result<Option<Vec<ApiKeyPermission>>, ()> {
        parse_permission_fields(
            self.permissions_configured.as_deref(),
            [
                (
                    ApiKeyPermission::WriteEnvironments,
                    self.perm_write_environments.as_deref(),
                ),
                (
                    ApiKeyPermission::DeleteEnvironments,
                    self.perm_delete_environments.as_deref(),
                ),
                (
                    ApiKeyPermission::WriteSnapshots,
                    self.perm_write_snapshots.as_deref(),
                ),
                (
                    ApiKeyPermission::DeleteSnapshots,
                    self.perm_delete_snapshots.as_deref(),
                ),
                (
                    ApiKeyPermission::WritePresets,
                    self.perm_write_presets.as_deref(),
                ),
                (
                    ApiKeyPermission::DeletePresets,
                    self.perm_delete_presets.as_deref(),
                ),
                (
                    ApiKeyPermission::WriteNetworkPolicies,
                    self.perm_write_network_policies.as_deref(),
                ),
                (
                    ApiKeyPermission::DeleteNetworkPolicies,
                    self.perm_delete_network_policies.as_deref(),
                ),
                (
                    ApiKeyPermission::ManageSecrets,
                    self.perm_manage_secrets.as_deref(),
                ),
                (
                    ApiKeyPermission::ManageMesh,
                    self.perm_manage_mesh.as_deref(),
                ),
                (
                    ApiKeyPermission::ManageHosts,
                    self.perm_manage_hosts.as_deref(),
                ),
                (
                    ApiKeyPermission::ManageMembers,
                    self.perm_manage_members.as_deref(),
                ),
            ],
        )
    }
}

#[derive(Debug, Deserialize)]
pub(crate) struct ApiKeyToggleSubmission {
    #[serde(rename = "_csrf")]
    pub(crate) csrf: String,
    pub(crate) key_id: String,
    pub(crate) disabled: bool,
}

#[derive(Debug, Deserialize)]
pub(crate) struct ApiKeyIdSubmission {
    #[serde(rename = "_csrf")]
    pub(crate) csrf: String,
    pub(crate) key_id: String,
}

// Deliberately not Debug: this is the only presentation model allowed to own
// one-time API-key material, and derived diagnostics must never expose it.
pub(crate) struct ApiKeysPageView {
    pub(crate) keys: Vec<ApiKeyRow>,
    pub(crate) filter: ApiKeyFilterView,
    pub(crate) form: ApiKeyFormView,
    pub(crate) permission_options: &'static [ApiKeyPermissionOption],
    pub(crate) every_key_reach: &'static str,
    pub(crate) csrf_token: String,
    pub(crate) one_time_key: String,
    pub(crate) one_time_permissions: Vec<String>,
    pub(crate) one_time_expires: String,
    pub(crate) has_one_time_key: bool,
    pub(crate) message: String,
    pub(crate) error: String,
}

impl ApiKeysPageView {
    pub(crate) fn visible_count(&self) -> usize {
        self.keys
            .iter()
            .filter(|key| self.filter.matches(key))
            .count()
    }
}

#[derive(Debug)]
pub(crate) struct PersonalApiKeyRow {
    pub(crate) key: ApiKeyRow,
    pub(crate) expires: String,
}

#[derive(Debug)]
pub(crate) struct PersonalApiKeyGroupView {
    pub(crate) organization: OrganizationRow,
    pub(crate) keys: Vec<PersonalApiKeyRow>,
    pub(crate) available: bool,
    pub(crate) truncated: bool,
}

pub(crate) struct PersonalApiKeyFormView {
    pub(crate) org_id: String,
    pub(crate) name: String,
    pub(crate) expiration: String,
    pub(crate) permissions: Vec<ApiKeyPermission>,
    pub(crate) error: String,
    pub(crate) expanded: bool,
}

impl Default for PersonalApiKeyFormView {
    fn default() -> Self {
        Self {
            org_id: String::new(),
            name: String::new(),
            expiration: String::new(),
            permissions: default_permissions(false),
            error: String::new(),
            expanded: false,
        }
    }
}

impl PersonalApiKeyFormView {
    pub(crate) fn permission_selected(&self, permission: &ApiKeyPermission) -> bool {
        self.permissions.contains(permission)
    }
}

// Only a successful Create response can populate one_time_key. Never derive
// diagnostics for this model or persist it as navigation/history state.
pub(crate) struct PersonalApiKeysPageView {
    pub(crate) groups: Vec<PersonalApiKeyGroupView>,
    pub(crate) filter: ApiKeyFilterView,
    /// The validated organization-page cursor the filter form carries.
    pub(crate) cursor: String,
    pub(crate) organizations: Vec<OrganizationRow>,
    pub(crate) organizations_available: bool,
    pub(crate) account_id: String,
    pub(crate) csrf_token: String,
    pub(crate) form: PersonalApiKeyFormView,
    pub(crate) permission_options: &'static [ApiKeyPermissionOption],
    pub(crate) every_key_reach: &'static str,
    pub(crate) one_time_key: String,
    pub(crate) one_time_name: String,
    pub(crate) one_time_organization: String,
    pub(crate) one_time_permissions: Vec<String>,
    pub(crate) one_time_expires: String,
    pub(crate) message: String,
    pub(crate) error: String,
    pub(crate) action_query: String,
    pub(crate) reload_url: String,
    pub(crate) first_page_url: String,
    pub(crate) next_page_url: String,
}

impl Default for PersonalApiKeysPageView {
    fn default() -> Self {
        Self {
            groups: Vec::new(),
            filter: ApiKeyFilterView::default(),
            cursor: String::new(),
            organizations: Vec::new(),
            organizations_available: false,
            account_id: String::new(),
            csrf_token: String::new(),
            form: PersonalApiKeyFormView::default(),
            permission_options: &API_KEY_PERMISSION_OPTIONS,
            every_key_reach: EVERY_KEY_REACH,
            one_time_key: String::new(),
            one_time_name: String::new(),
            one_time_organization: String::new(),
            one_time_permissions: Vec::new(),
            one_time_expires: String::new(),
            message: String::new(),
            error: String::new(),
            action_query: String::new(),
            reload_url: String::new(),
            first_page_url: String::new(),
            next_page_url: String::new(),
        }
    }
}

impl PersonalApiKeysPageView {
    pub(crate) fn key_count(&self) -> usize {
        self.groups.iter().map(|group| group.keys.len()).sum()
    }

    pub(crate) fn group_visible(&self, group: &PersonalApiKeyGroupView) -> bool {
        self.filter.organization.is_empty() || self.filter.organization == group.organization.id
    }

    pub(crate) fn row_visible(
        &self,
        group: &PersonalApiKeyGroupView,
        entry: &PersonalApiKeyRow,
    ) -> bool {
        self.group_visible(group) && self.filter.matches(&entry.key)
    }

    pub(crate) fn visible_count(&self) -> usize {
        self.groups
            .iter()
            .map(|group| {
                group
                    .keys
                    .iter()
                    .filter(|entry| self.row_visible(group, entry))
                    .count()
            })
            .sum()
    }

    /// Delete is limited to organization owners and admins.
    pub(crate) fn delete_limited(&self) -> bool {
        self.groups
            .iter()
            .any(|group| !group.organization.can_admin && !group.keys.is_empty())
    }

    /// Whether the `manage:members` checkbox starts disabled on `/settings/api-keys/`:
    /// disabled when the selected organization lacks admin rights, or when the
    /// user is not an owner/admin in any organization.
    pub(crate) fn manage_members_disabled(&self) -> bool {
        if let Some(selected) = self
            .organizations
            .iter()
            .find(|organization| organization.id == self.form.org_id)
        {
            !selected.can_admin
        } else {
            !self
                .organizations
                .iter()
                .any(|organization| organization.can_admin)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(name: &str, prefix: &str, status: &'static str, permissions: &[&str]) -> ApiKeyRow {
        ApiKeyRow {
            id: name.to_owned(),
            name: name.to_owned(),
            prefix: prefix.to_owned(),
            created_by: "You".to_owned(),
            created: String::new(),
            expires: "Never".to_owned(),
            last_used: String::new(),
            permissions: permissions.iter().map(|item| (*item).to_owned()).collect(),
            status,
            status_tone: "success",
            disabled: status == "Disabled",
            expired: status == "Expired",
        }
    }

    #[test]
    fn options_match_server_core_permissions_in_exact_order() {
        let names: Vec<_> = API_KEY_PERMISSION_OPTIONS
            .iter()
            .map(|option| option.permission)
            .collect();
        assert_eq!(names, ApiKeyPermission::ALL);
        for option in API_KEY_PERMISSION_OPTIONS {
            assert_eq!(option.name, option.permission.as_str());
            assert_eq!(
                option.admin_only,
                option.permission == ApiKeyPermission::ManageMembers
            );
        }
    }

    #[test]
    fn permission_summaries_distinguish_none_single_partial_and_all() {
        let none = key("None key", "cw_00000000…", "Active", &[]);
        assert_eq!(none.permissions_summary(), "None");
        assert_eq!(none.permissions_popover_title(), "No extra permissions");
        assert!(!none.single_permission());

        let single = key("One key", "cw_11111111…", "Active", &["write:environments"]);
        assert_eq!(single.permissions_summary(), "write:environments");
        assert_eq!(single.permissions_popover_title(), "1 permission");
        assert!(single.single_permission());

        let partial = key(
            "Two key",
            "cw_22222222…",
            "Active",
            &["write:environments", "delete:environments"],
        );
        assert_eq!(partial.permissions_summary(), "2 permissions");
        assert_eq!(partial.permissions_popover_title(), "2 permissions");
        assert!(!partial.single_permission());

        let all_names: Vec<_> = ApiKeyPermission::ALL
            .iter()
            .map(|permission| permission.as_str())
            .collect();
        let all = key("All key", "cw_ffffffff…", "Active", &all_names);
        assert_eq!(all.permissions_summary(), "All (12)");
        assert_eq!(all.permissions_popover_title(), "All 12 permissions");
        assert!(!all.single_permission());
    }

    #[test]
    fn parse_permission_fields_handles_unset_empty_selected_and_invalid() {
        let empty = ApiKeyPermission::ALL.map(|permission| (permission, None));
        assert_eq!(parse_permission_fields(None, empty), Ok(None));
        assert_eq!(parse_permission_fields(Some("1"), empty), Ok(Some(vec![])));
        assert_eq!(parse_permission_fields(Some("2"), empty), Err(()));

        let mut picked = empty;
        picked[0].1 = Some("selected");
        picked[9].1 = Some("selected");
        assert_eq!(
            parse_permission_fields(Some("1"), picked),
            Ok(Some(vec![
                ApiKeyPermission::WriteEnvironments,
                ApiKeyPermission::ManageMesh,
            ]))
        );

        let mut bad = empty;
        bad[0].1 = Some("yes");
        assert_eq!(parse_permission_fields(Some("1"), bad), Err(()));
    }

    #[test]
    fn valid_permission_names_rejects_unknown_and_duplicate_entries() {
        assert!(valid_permission_names(&[]));
        assert!(valid_permission_names(&[
            "write:environments".into(),
            "manage:members".into(),
        ]));
        assert!(!valid_permission_names(&["admin".into()]));
        assert!(!valid_permission_names(&[
            "write:environments".into(),
            "write:environments".into(),
        ]));
    }

    #[test]
    fn search_matches_name_or_prefix_and_status_is_allowlisted() {
        let ci = key("CI pipeline", "cw_y-ci…", "Active", &[]);
        let old = key("Old deploy", "cw_-old…", "Expired", &[]);
        let filter = ApiKeyFilterView::new("  PIPE ", "");
        assert!(filter.active() && filter.matches(&ci) && !filter.matches(&old));
        assert!(ApiKeyFilterView::new("-old", "").matches(&old));
        let expired = ApiKeyFilterView::new("", "expired");
        assert!(expired.matches(&old) && !expired.matches(&ci));
        let unknown = ApiKeyFilterView::new(&"x".repeat(400), "revoked");
        assert!(unknown.status.is_empty() && unknown.search.chars().count() == 128);
        let none = ApiKeyFilterView::new("", "");
        assert!(!none.active() && none.matches(&ci) && none.matches(&old));
    }
}
