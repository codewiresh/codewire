use anyhow::{Result, ensure};
use axum::http::StatusCode;
use codewire_server_core::AppError;
use codewire_server_core::auth::AuthUser;

use super::{get_organization_overview_core, set_organization_gvisor_environments_core};
use crate::api::create::require_gvisor_access;
use crate::egress::own_mode::HostedEgress;
use crate::sandbox::template::{GatewayPeer, HostedEgressTemplate};
use crate::test_database_support::TestDatabase;
use crate::worker::create::SandboxWorkerCfg;

fn member_user(user_id: &str) -> AuthUser {
    AuthUser {
        user_id: user_id.to_owned(),
        is_admin: false,
        org_id: None,
        via_api_key: false,
    }
}

fn sandbox_cfg(hosted_egress_enabled: bool) -> SandboxWorkerCfg {
    let mut cfg = SandboxWorkerCfg::default();
    if hosted_egress_enabled {
        cfg.hosted_egress = HostedEgress {
            enabled: true,
            broker: Some(HostedEgressTemplate {
                stream_addr: "10.96.15.5:8089".into(),
                binding_addr: "10.96.3.129:8087".into(),
                fence_revision: "rev-1".into(),
                gateway: GatewayPeer {
                    namespace: "envoy-gateway-system".into(),
                    gateway_name: "codewire-gateway".into(),
                    gateway_namespace: "dev".into(),
                    port: 8443,
                },
                derp_tls_port: 8443,
                gateway_addr: "10.96.1.20:443".into(),
                derp_addr: "derp.codewire.sh=10.96.4.10:8443".into(),
                cluster_dns_ip: "10.96.0.10".into(),
                udp_relay_peers: Vec::new(),
                oci_mirror_addr: None,
            }),
        };
    }
    cfg
}

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn gvisor_switch_defaults_off_audits_toggles_and_gates_creates() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        let admin = "gvisor-admin";
        let member = "gvisor-member";
        let first = "gvisor-org-one";
        let second = "gvisor-org-two";
        db.user(admin).await?;
        db.user(member).await?;
        db.organization(first).await?;
        db.organization(second).await?;
        let pool = &db.pool;
        for org in [first, second] {
            sqlx::query(
                "INSERT INTO org_members (id, org_id, user_id, role) VALUES ($1, $2, $3, 'member')",
            )
            .bind(format!("mem-{org}"))
            .bind(org)
            .bind(member)
            .execute(pool)
            .await?;
        }

        for organization in [first, second] {
            let overview = get_organization_overview_core(pool, organization)
                .await
                .map_err(|error| anyhow::anyhow!("{error:?}"))?;
            ensure!(!overview.gvisor_environments);
        }

        let user = member_user(member);
        let cfg_on = sandbox_cfg(true);
        let cfg_off = sandbox_cfg(false);

        // Disabled org is refused with failed_precondition (`gvisor_not_enabled`).
        let refused = require_gvisor_access(pool, &cfg_on, &user, first, "gvisor")
            .await
            .expect_err("disabled org must be refused");
        ensure!(matches!(
            refused,
            AppError::Coded {
                status: StatusCode::PRECONDITION_FAILED,
                code: "gvisor_not_enabled",
                ..
            }
        ));

        // Toggle on -> idempotent on -> off; only first org changes; audit logs match.
        for (enabled, previous) in [(true, false), (true, true), (false, true)] {
            let actual = set_organization_gvisor_environments_core(pool, admin, first, enabled)
                .await
                .map_err(|error| anyhow::anyhow!("{error:?}"))?;
            ensure!(actual == previous);
            let flags: Vec<(String, bool)> = sqlx::query_as(
                "SELECT id, gvisor_environments_enabled FROM organizations \
                 WHERE id IN ($1, $2) ORDER BY id",
            )
            .bind(first)
            .bind(second)
            .fetch_all(pool)
            .await?;
            ensure!(flags == [(first.to_owned(), enabled), (second.to_owned(), false)]);

            if enabled {
                require_gvisor_access(pool, &cfg_on, &user, first, "gvisor")
                    .await
                    .map_err(|error| anyhow::anyhow!("{error:?}"))?;
                // Hosted egress off still refuses with failed_precondition.
                let no_egress = require_gvisor_access(pool, &cfg_off, &user, first, "gvisor")
                    .await
                    .expect_err("gvisor requires hosted egress");
                ensure!(matches!(
                    no_egress,
                    AppError::Coded {
                        status: StatusCode::PRECONDITION_FAILED,
                        code: "gvisor_requires_hosted_egress",
                        ..
                    }
                ));
                // Second org stays refused.
                ensure!(
                    require_gvisor_access(pool, &cfg_on, &user, second, "gvisor")
                        .await
                        .is_err()
                );
            } else {
                ensure!(
                    require_gvisor_access(pool, &cfg_on, &user, first, "gvisor")
                        .await
                        .is_err()
                );
            }
        }

        let audit: Vec<(String, String, bool)> = sqlx::query_as(
            "SELECT user_id, metadata->>'organization_id', (metadata->>'gvisor_environments')::boolean \
             FROM audit_logs WHERE action = 'admin.organization.gvisor_environments_set' ORDER BY timestamp",
        )
        .fetch_all(pool)
        .await?;
        ensure!(
            audit == [
                (admin.to_owned(), first.to_owned(), true),
                (admin.to_owned(), first.to_owned(), false),
            ]
        );
        Ok(())
    }
    .await;
    db.finish(result).await
}
