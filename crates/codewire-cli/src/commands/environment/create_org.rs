//! Organization resolution for a cloud `cw create`: left to the server unless
//! something needs it first, listed once, and formatted by name/slug rather than
//! raw UUID when shown to the user (#3747, #6837).

use super::*;

/// Human-readable label for an organization (`Name (slug)`, or whichever is set).
pub(crate) fn organization_display_label(org: &OrgWithRole) -> Option<String> {
    match (trimmed_str(&org.name), trimmed_str(&org.slug)) {
        (Some(name), Some(slug)) if name.eq_ignore_ascii_case(slug) => Some(name.to_owned()),
        (Some(name), Some(slug)) => Some(format!("{name} ({slug})")),
        (Some(name), None) => Some(name.to_owned()),
        (None, Some(slug)) => Some(slug.to_owned()),
        (None, None) => None,
    }
}

/// A create's organization: left to the server unless something needs it
/// first, and then listed once, with the listing's own refusals (#3747).
pub(crate) struct CreateOrganization<'a> {
    pub(super) platform: &'a config::ResolvedPlatformConfig,
    client: &'a OrganizationClient,
    /// `--org`, which wins over the saved default.
    pub(super) requested: Option<&'a str>,
    pub(super) id: tokio::sync::OnceCell<String>,
    label: tokio::sync::OnceCell<String>,
}

impl<'a> CreateOrganization<'a> {
    pub(crate) fn new(
        platform: &'a config::ResolvedPlatformConfig,
        client: &'a OrganizationClient,
        requested: Option<&'a str>,
    ) -> Self {
        let requested = requested.and_then(trimmed_str);
        Self {
            platform,
            client,
            requested,
            // An `--org` ID is used as given, as every other command does.
            id: tokio::sync::OnceCell::new_with(
                requested
                    .filter(|id| looks_like_org_id(id))
                    .map(str::to_owned),
            ),
            label: tokio::sync::OnceCell::new(),
        }
    }

    pub(crate) async fn id(&self) -> anyhow::Result<&str> {
        self.id
            .get_or_try_init(|| async {
                if let Some(socket) = self.platform.sandbox_api_socket.as_deref() {
                    let context =
                        crate::sandbox_api_client::fetch_sandbox_self_context(socket).await?;
                    return Ok(context.org_id);
                }
                let orgs = self.client.list_orgs().await.context("list orgs")?;
                let id = resolve_org_id(self.platform, &orgs, self.requested)?;
                if let Some(label) = orgs
                    .iter()
                    .find(|org| org.id == id)
                    .and_then(organization_display_label)
                {
                    // OnceCell::set fails only if already populated by a prior lookup.
                    let _ = self.label.set(label);
                }
                Ok(id)
            })
            .await
            .map(String::as_str)
    }

    /// The guided create shows its organization, and asks for one when none
    /// is chosen.
    pub(super) async fn for_setup(&self, globals: &Globals) -> anyhow::Result<&str> {
        self.id
            .get_or_try_init(|| async {
                let orgs = self.client.list_orgs().await.context("list orgs")?;
                let (id, label) = super::super::launch_setup::organization_for_setup_with_label(
                    globals,
                    self.platform,
                    self.client,
                    &orgs,
                    true,
                )
                .await?;
                if let Some(label) = label {
                    // OnceCell::set fails only if already populated by a prior lookup.
                    let _ = self.label.set(label);
                }
                Ok(id)
            })
            .await
            .map(String::as_str)
    }

    /// Human-readable organization label for the guided review card: name/slug
    /// from the listing, never a raw UUID when the organization is known.
    pub(super) async fn display_label(&self) -> anyhow::Result<String> {
        let id = self.id().await?;
        if let Some(label) = self.label.get() {
            return Ok(label.clone());
        }
        // `--org <uuid>` pre-populates `id` without listing orgs; fetch once
        // for the review card so the user sees the organization name/slug.
        if let Ok(orgs) = self.client.list_orgs().await
            && let Some(label) = orgs
                .iter()
                .find(|org| org.id == id)
                .and_then(organization_display_label)
        {
            // OnceCell::set fails only if already populated by a prior lookup.
            let _ = self.label.set(label.clone());
            return Ok(label);
        }
        Ok(id.to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use buffa::Message as _;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const LIST_ORGANIZATIONS_PATH: &str = "/codewire.v1.OrganizationService/ListOrganizations";
    const ORG_UUID: &str = "d4d1e543b21249ad9fdf7453b8796932";

    fn mock_platform(
        server: &MockServer,
        default_org: Option<&str>,
    ) -> config::ResolvedPlatformConfig {
        config::ResolvedPlatformConfig::static_token(
            server.uri(),
            "synthetic-create-token",
            true,
            default_org.map(str::to_owned),
        )
    }

    async fn mount_list_orgs(server: &MockServer, expected_calls: u64) {
        let body = codewire_client::ListOrganizationsResponse {
            organizations: vec![codewire_client::OrganizationMembership {
                organization: Some(codewire_client::Organization {
                    id: ORG_UUID.into(),
                    name: "Acme Corp".into(),
                    slug: "acme".into(),
                    ..Default::default()
                })
                .into(),
                role: codewire_client::OrgRole::Owner.into(),
                ..Default::default()
            }],
            ..Default::default()
        }
        .encode_to_vec();
        Mock::given(method("POST"))
            .and(path(LIST_ORGANIZATIONS_PATH))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "application/proto")
                    .set_body_bytes(body),
            )
            .expect(expected_calls)
            .mount(server)
            .await;
    }

    #[tokio::test]
    async fn create_organization_display_label_returns_human_name_without_extra_listing() {
        let server = MockServer::start().await;
        mount_list_orgs(&server, 1).await;
        let platform = mock_platform(&server, Some(ORG_UUID));
        let client = organization_client(&platform).unwrap();
        let org = CreateOrganization::new(&platform, &client, None);

        assert_eq!(org.id().await.unwrap(), ORG_UUID);
        let label = org.display_label().await.unwrap();
        assert_eq!(label, "Acme Corp (acme)");
        assert!(!label.contains(ORG_UUID));
    }

    #[tokio::test]
    async fn create_organization_display_label_resolves_explicit_uuid_flag_to_name() {
        let server = MockServer::start().await;
        mount_list_orgs(&server, 1).await;
        let platform = mock_platform(&server, None);
        let client = organization_client(&platform).unwrap();
        let org = CreateOrganization::new(&platform, &client, Some(ORG_UUID));

        // Explicit UUID avoids listing for `id()`, then resolves once for the review card.
        assert_eq!(org.id().await.unwrap(), ORG_UUID);
        let label = org.display_label().await.unwrap();
        assert_eq!(label, "Acme Corp (acme)");
        assert!(!label.contains(ORG_UUID));
    }
}
