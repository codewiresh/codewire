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
