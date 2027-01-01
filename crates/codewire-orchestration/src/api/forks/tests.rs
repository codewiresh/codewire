use std::time::Duration;

use codewire_orchestration_core::runtime::RuntimeDriver;
use codewire_orchestration_core::runtime::fake::FakeRuntimeDriver;
use codewire_orchestration_core::runtime::metal::{MetalDriverConfig, MetalWorkerEndpoint};
use codewire_orchestration_core::runtime::routing::build_runtime_driver;
use codewire_orchestration_core::sandbox::template::{
    MetalV2OrgGate, RUNTIME_PROFILE_METAL_V2, RUNTIME_PROFILE_STANDARD,
};

use super::check_fork_runtime_configured;

fn routing_driver(allowed_orgs: &str) -> std::sync::Arc<dyn RuntimeDriver> {
    let primary = std::sync::Arc::new(FakeRuntimeDriver::default());
    let cfg = MetalDriverConfig {
        endpoints: vec![MetalWorkerEndpoint {
            node_name: "metal-fork-node".into(),
            base_url: "http://127.0.0.1:9443".into(),
        }],
        discovery: None,
        auth_token: "test-token".into(),
        default_golden_snapshot_id: None,
        org_gate: MetalV2OrgGate::parse(allowed_orgs).expect("parse allowlist"),
        request_timeout: Duration::from_secs(5),
        tls: None,
        epoch_authority: None,
        default_igvm_path: None,
        r2_gateway_url: None,
        confidential_render: None,
    };
    build_runtime_driver(Some(primary), Some(cfg))
        .expect("build routing driver")
        .expect("some driver")
}

#[test]
fn fork_runtime_gate_allows_csi_free_metal_v2_and_fails_closed_on_missing_or_disallowed() {
    let driver = routing_driver("org-metal");
    let primary = FakeRuntimeDriver::default();

    assert!(
        check_fork_runtime_configured(
            "",
            RUNTIME_PROFILE_METAL_V2,
            Some(driver.as_ref()),
            "org-metal",
        )
        .is_ok()
    );

    let unconfigured =
        check_fork_runtime_configured("", RUNTIME_PROFILE_METAL_V2, Some(&primary), "org-metal")
            .expect_err("metal-v2 fork without MetalDriver must fail closed");
    assert!(format!("{unconfigured:?}").contains("metal_v2_not_configured"));

    let disallowed = check_fork_runtime_configured(
        "",
        RUNTIME_PROFILE_METAL_V2,
        Some(driver.as_ref()),
        "org-other",
    )
    .expect_err("metal-v2 fork for non-opted-in org must fail closed");
    assert!(format!("{disallowed:?}").contains("metal_v2_not_enabled"));

    let standard_no_csi = check_fork_runtime_configured(
        "",
        RUNTIME_PROFILE_STANDARD,
        Some(driver.as_ref()),
        "org-metal",
    )
    .expect_err("standard fork without CSI snapshot class must be refused");
    assert!(format!("{standard_no_csi:?}").contains("forks_unavailable"));

    assert!(
        check_fork_runtime_configured(
            "csi-class",
            RUNTIME_PROFILE_STANDARD,
            Some(driver.as_ref()),
            "org-metal",
        )
        .is_ok()
    );
}

#[test]
fn fork_checkpoint_and_snapshot_futures_fit_within_2_mib_worker_stack() {
    use codewire_server_core::auth::AuthUser;

    use super::{ForkEnvironmentBody, fork_environment_core};
    use crate::api::checkpoints::{create_checkpoint_core, restore_checkpoint_core};
    use crate::api::snapshots::create_snapshot_core;

    const MAX_HANDLER_FUTURE_BYTES: usize = 16 * 1024;
    const TWO_MIB: usize = 2 * 1024 * 1024;

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .thread_stack_size(TWO_MIB)
        .enable_all()
        .build()
        .expect("build 2 MiB worker runtime");

    rt.block_on(async {
        let handle = tokio::spawn(async {
            let pool =
                sqlx::PgPool::connect_lazy("postgres://127.0.0.1:1/unused").expect("lazy pool");
            let state = crate::api::test_state::offline(pool).await;
            let user = AuthUser {
                user_id: "user-1".to_owned(),
                org_id: Some("other-org".to_owned()),
                is_admin: false,
                via_api_key: true,
            };

            let fork_fut =
                fork_environment_core(&state, &user, "org-1", ForkEnvironmentBody::default());
            assert!(
                std::mem::size_of_val(&fork_fut) <= MAX_HANDLER_FUTURE_BYTES,
                "fork_environment_core future grew to {} bytes",
                std::mem::size_of_val(&fork_fut)
            );
            // Poll on the 2 MiB tokio-rt-worker thread; mismatched API key org
            // short-circuits before Postgres while exercising the full
            // `fork_environment_core` + `#[tracing::instrument]` poll frames.
            assert!(Box::pin(fork_fut).await.is_err());

            let restore_fut =
                restore_checkpoint_core(&state, &user, "org-1", "env-1", "cp-1", true, false);
            assert!(
                std::mem::size_of_val(&restore_fut) <= MAX_HANDLER_FUTURE_BYTES,
                "restore_checkpoint_core future grew to {} bytes",
                std::mem::size_of_val(&restore_fut)
            );
            assert!(Box::pin(restore_fut).await.is_err());

            let checkpoint_fut = create_checkpoint_core(&state, &user, "org-1", "env-1", "cp-name");
            assert!(
                std::mem::size_of_val(&checkpoint_fut) <= MAX_HANDLER_FUTURE_BYTES,
                "create_checkpoint_core future grew to {} bytes",
                std::mem::size_of_val(&checkpoint_fut)
            );
            assert!(Box::pin(checkpoint_fut).await.is_err());

            let snapshot_fut = create_snapshot_core(&state, &user, "org-1", "env-1", "snap-name");
            assert!(
                std::mem::size_of_val(&snapshot_fut) <= MAX_HANDLER_FUTURE_BYTES,
                "create_snapshot_core future grew to {} bytes",
                std::mem::size_of_val(&snapshot_fut)
            );
            assert!(Box::pin(snapshot_fut).await.is_err());
        });
        handle
            .await
            .expect("2 MiB worker task must not overflow stack");
    });
}
