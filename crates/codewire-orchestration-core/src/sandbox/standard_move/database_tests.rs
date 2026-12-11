//! Disposable-PostgreSQL proof for deployment-wide `standard` runtime default
//! and retired per-organization toggle RPCs (#6817): when `default_profile` is
//! `standard`, `list_core` lists all organizations regardless of the legacy
//! `standard_runtime_enabled` column; when `commodity`, it returns empty; and
//! `set_retired` refuses mutations without touching the database.

use anyhow::{Result, ensure};
use codewire_server_core::auth::AuthUser;

use super::*;
use crate::egress::own_mode::HostedEgress;
use crate::test_database_support::TestDatabase;

const ADMIN: &str = "standard-move-admin";
const ORG_A: &str = "standard-default-org-a";
const ORG_B: &str = "standard-default-org-b";

fn admin() -> AuthUser {
    AuthUser {
        user_id: ADMIN.into(),
        org_id: None,
        is_admin: true,
        via_api_key: false,
    }
}

/// A deployment with `standard` runtime configured and the given default profile.
fn cfg_with_default(default_profile: &str) -> SandboxWorkerCfg {
    let canonical = crate::sandbox::canonical_workspace_runtime_image();
    let (_, digest) = canonical.rsplit_once('@').unwrap();
    let runtime = StandardRuntime::parse(
        "registry.example.invalid/codewire/pod-runtime@sha256:1111111111111111111111111111111111111111111111111111111111111111",
        &format!(
            "registry.example.invalid/codewire/workspace-disk@sha256:2222222222222222222222222222222222222222222222222222222222222222 \
             3333333333333333333333333333333333333333333333333333333333333333 \
             44444444444444444444444444444444 \
             registry.example.invalid/codewire/workspace@{digest}"
        ),
    )
    .unwrap();
    SandboxWorkerCfg {
        runtime_profile: default_profile.into(),
        standard_runtime: runtime,
        hosted_egress: HostedEgress::on(crate::sandbox::template::HostedEgressTemplate {
            stream_addr: "10.44.0.89:8089".into(),
            binding_addr: "10.44.0.87:8087".into(),
            fence_revision: "4".into(),
            gateway: crate::sandbox::template::GatewayPeer {
                namespace: "gateway-proxies".into(),
                gateway_name: "public".into(),
                gateway_namespace: "gateway".into(),
                port: 10443,
            },
            derp_tls_port: 8443,
            gateway_addr: "10.44.0.43:443".into(),
            derp_addr: "derp.example.test=10.44.0.84:8443".into(),
            cluster_dns_ip: "10.44.0.10".into(),
            udp_relay_peers: Vec::new(),
            oci_mirror_addr: None,
        }),
        ..SandboxWorkerCfg::default()
    }
}

fn app_error(error: AppError) -> anyhow::Error {
    anyhow::anyhow!("{error:?}")
}

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_standard_default_applies_to_all_organizations_without_per_org_opt_in() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        db.user(ADMIN).await?;
        db.organization(ORG_A).await?;
        db.organization(ORG_B).await?;
        let pool = &db.pool;

        // Even with standard_runtime_enabled = false on both orgs, a standard-default
        // deployment reports every organization on standard.
        let standard_cfg = cfg_with_default(RUNTIME_PROFILE_STANDARD);
        let listed = list_core(pool, &standard_cfg, &admin())
            .await
            .map_err(app_error)?;
        let mut listed_ids: Vec<&str> = listed.iter().map(|o| o.organization_id.as_str()).collect();
        listed_ids.sort_unstable();
        ensure!(listed_ids == [ORG_A, ORG_B], "{listed:?}");

        // Even if a legacy row has standard_runtime_enabled = true, a commodity-default
        // deployment reports no per-org standard override.
        sqlx::query("UPDATE organizations SET standard_runtime_enabled = true WHERE id = $1")
            .bind(ORG_A)
            .execute(pool)
            .await?;
        let commodity_cfg = cfg_with_default(RUNTIME_PROFILE_COMMODITY);
        ensure!(
            list_core(pool, &commodity_cfg, &admin())
                .await
                .map_err(app_error)?
                .is_empty()
        );

        // The per-org toggle RPC is retired and leaves the database untouched.
        ensure!(matches!(
            set_retired(&admin()),
            AppError::Coded {
                code: "standard_runtime_org_toggle_retired",
                ..
            }
        ));
        Ok(())
    }
    .await;
    db.finish(result).await
}
