//! Re-export stub for organization Tailscale / Headscale connections;
//! implementation lives in [`crate::tailscale_connections`] while API tests stay here.

#[cfg(test)]
use crate::identity::audience::AudienceDenylist;
pub use crate::tailscale_connections::*;
pub(crate) use crate::tailscale_connections::{
    environment_tailscale_cols, environment_tailscale_joins,
};
#[cfg(test)]
use codewire_server_core::AppError;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::identity::database_test_support::{organization, session};
    use crate::test_database_support::TestDatabase;

    #[test]
    fn validates_names_urls_client_ids_and_tags() {
        assert_eq!(validate_name("corp-tailnet").unwrap(), "corp-tailnet");
        assert!(validate_name("Bad Name").is_err());
        assert_eq!(
            normalize_https_control_url("https://headscale.example.com/", "/control_url").unwrap(),
            "https://headscale.example.com"
        );
        assert!(
            normalize_https_control_url("http://headscale.example.com", "/control_url").is_err()
        );
        assert_eq!(validate_client_id("k12345CNTRL").unwrap(), "k12345CNTRL");
        assert!(validate_client_id("k123?bad").is_err());
        assert_eq!(validate_tag("tag:cw-vm").unwrap(), "tag:cw-vm");
        assert!(validate_tag("cw-vm").is_err());
        assert_eq!(sanitize_hostname("API_Refactor 1!"), "api-refactor-1");
    }

    #[tokio::test]
    #[ignore = "requires TEST_DATABASE_URL"]
    async fn db_connection_crud_registers_oidc_audience_attaches_and_reports_status()
    -> anyhow::Result<()> {
        let db = TestDatabase::create().await?;
        let result = async {
            organization(&db, "ts-org").await?;
            let owner = session("ts-org-owner");
            let alice = session("ts-org-alice");
            let denylist = AudienceDenylist::for_deployment(
                "https://codewire.example",
                "preview.codewire.example",
                Some("https://id.codewire.example"),
            );

            // Managed Tailscale defaults off per organization until enabled by global admin.
            let list_off = list_connections(&db.pool, &owner, "ts-org")
                .await
                .expect_err("list_connections must refuse when org tailscale_enabled is false");
            assert!(matches!(
                list_off,
                AppError::Coded {
                    code: "tailscale_not_enabled",
                    ..
                }
            ));
            let create_off = create_connection(
                &db.pool,
                &denylist,
                &owner,
                "ts-org",
                CreateTailscaleConnectionInput {
                    name: "corp-tailnet".into(),
                    provider: TailscaleProvider::Tailscale,
                    control_url: None,
                    auth_mode: TailscaleAuthMode::OidcWif,
                    client_id: Some("k12345CNTRL".into()),
                    audience: None,
                    tag: Some("tag:cw-vm".into()),
                    required_group: None,
                    accept_routes: true,
                },
            )
            .await
            .expect_err("create_connection must refuse when org tailscale_enabled is false");
            assert!(matches!(
                create_off,
                AppError::Coded {
                    code: "tailscale_not_enabled",
                    ..
                }
            ));

            // Global admin enables managed Tailscale for ts-org.
            crate::api::admin::set_organization_tailscale_core(
                &db.pool,
                "ts-org-owner",
                "ts-org",
                true,
            )
            .await?;

            // Plain member cannot create an org Tailscale connection.
            let refused = create_connection(
                &db.pool,
                &denylist,
                &alice,
                "ts-org",
                CreateTailscaleConnectionInput {
                    name: "corp-tailnet".into(),
                    provider: TailscaleProvider::Tailscale,
                    control_url: None,
                    auth_mode: TailscaleAuthMode::OidcWif,
                    client_id: Some("k12345CNTRL".into()),
                    audience: None,
                    tag: Some("tag:cw-vm".into()),
                    required_group: None,
                    accept_routes: true,
                },
            )
            .await
            .expect_err("non-admin must be refused");
            assert!(matches!(refused, AppError::Coded { code: "not_org_admin", .. }));

            // Owner creates a Headscale OIDC WIF connection with default audience.
            let created = create_connection(
                &db.pool,
                &denylist,
                &owner,
                "ts-org",
                CreateTailscaleConnectionInput {
                    name: "staging-hs".into(),
                    provider: TailscaleProvider::Headscale,
                    control_url: Some("https://headscale.example.com/".into()),
                    auth_mode: TailscaleAuthMode::OidcWif,
                    client_id: Some("k99887CNTRL".into()),
                    audience: None,
                    tag: Some("tag:cw-staging".into()),
                    required_group: Some("infra".into()),
                    accept_routes: true,
                },
            )
            .await?;
            assert_eq!(
                created.control_url.as_deref(),
                Some("https://headscale.example.com")
            );
            assert_eq!(
                created.audience.as_deref(),
                Some("https://headscale.example.com/k99887CNTRL")
            );

            // Audience was automatically registered in identity_audiences with file_name = NULL.
            let registered: Option<(Option<Vec<String>>, Option<String>)> = sqlx::query_as(
                "SELECT visible_groups, file_name FROM identity_audiences \
                  WHERE org_id = $1 AND audience = $2",
            )
            .bind("ts-org")
            .bind("https://headscale.example.com/k99887CNTRL")
            .fetch_optional(&db.pool)
            .await?;
            assert_eq!(registered, Some((Some(vec!["infra".into()]), None)));

            // Create an environment, attach connection, verify WorkspaceTailscaleTarget & status report.
            sqlx::query(
                "INSERT INTO environments (id, org_id, created_by, type, name, state, desired_state, project_spec) \
                 VALUES ('ts-env-1', 'ts-org', 'ts-org-alice', 'sandbox', 'api-refactor', 'running', 'started', '{}'::jsonb)",
            )
            .execute(&db.pool)
            .await?;
            let mut tx = db.pool.begin().await?;
            attach_on_create(
                tx.as_mut(),
                "ts-org",
                "ts-env-1",
                &CreateEnvironmentTailscaleInput::Connection {
                    connection_id: created.id.clone(),
                },
            )
            .await?;
            tx.commit().await?;

            // Org member lists connections and sees environments_using = 1.
            let listed = list_connections(&db.pool, &alice, "ts-org").await?;
            assert_eq!(listed.len(), 1);
            assert_eq!(listed[0].environments_using, 1);

            let target = workspace_tailscale_target(&db.pool, "ts-env-1")
                .await?
                .expect("target present");
            assert_eq!(target.generation, 1);
            assert_eq!(target.hostname, "api-refactor");
            assert_eq!(
                target.audience.as_deref(),
                Some("https://headscale.example.com/k99887CNTRL")
            );

            // Report connected status from pod-1.
            let recorded = report_tailscale_status(
                &db.pool,
                "ts-env-1",
                "pod-1",
                &TailscaleStatusReport {
                    generation: 1,
                    status: TailscaleRuntimeStatus::Connected,
                    tailnet_name: Some("staging.example.com".into()),
                    tailscale_ip: Some("100.64.0.14".into()),
                    magic_dns: Some("api-refactor.staging.example.com".into()),
                    auth_url: None,
                    transport: Some("Direct".into()),
                    error_code: None,
                    error_message: None,
                },
            )
            .await?;
            assert!(recorded);

            // Disabling org opt-in refuses new connections while still allowing Disconnect.
            crate::api::admin::set_organization_tailscale_core(
                &db.pool,
                "ts-org-owner",
                "ts-org",
                false,
            )
            .await?;
            let connect_off = update_environment_tailscale(
                &db.pool,
                &alice,
                "ts-org",
                "ts-env-1",
                UpdateEnvironmentTailscaleInput::StartInteractive {
                    control_url: None,
                    accept_routes: false,
                },
            )
            .await
            .expect_err("connect must refuse when org tailscale_enabled is false");
            assert!(matches!(
                connect_off,
                AppError::Coded {
                    code: "tailscale_not_enabled",
                    ..
                }
            ));

            // Disconnect bumps generation to 2 and clears runtime fields even while disabled.
            let disconnected = update_environment_tailscale(
                &db.pool,
                &alice,
                "ts-org",
                "ts-env-1",
                UpdateEnvironmentTailscaleInput::Disconnect,
            )
            .await?;
            assert_eq!(disconnected.desired_state, TailscaleDesiredState::Disconnected);
            assert_eq!(disconnected.status, TailscaleRuntimeStatus::Disconnected);
            assert!(disconnected.tailscale_ip.is_none());

            // Re-enable so org admin can delete the connection and verify audience cleanup.
            crate::api::admin::set_organization_tailscale_core(
                &db.pool,
                "ts-org-owner",
                "ts-org",
                true,
            )
            .await?;
            // Deleting the connection cleans up the unused non-file identity_audiences row.
            delete_connection(&db.pool, &owner, "ts-org", &created.id).await?;
            let aud_count: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM identity_audiences WHERE org_id = $1 AND audience = $2",
            )
            .bind("ts-org")
            .bind("https://headscale.example.com/k99887CNTRL")
            .fetch_one(&db.pool)
            .await?;
            assert_eq!(aud_count, 0);
            Ok(())
        }
        .await;
        db.finish(result).await
    }
}
