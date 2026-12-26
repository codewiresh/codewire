use super::*;
use crate::runtime::kubernetes::KubernetesDriver;
use crate::sandbox::template::{RUNTIME_PROFILE_GVISOR, RUNTIME_PROFILE_METAL_V2};
use codewire_project::ProjectSpec;

fn sample_env(runtime_profile: &str) -> EnvironmentRow {
    EnvironmentRow {
        id: "be31063a-8ec8-46d5-aa17-75cda1729370".into(),
        org_id: "org-metal-dev".into(),
        preset_id: None,
        env_type: "sandbox".into(),
        state: "creating".into(),
        desired_state: "started".into(),
        external_cleanup_completed_at: None,
        cpu_millicores: 4000,
        memory_mb: 8192,
        disk_gb: 40,
        source_snapshot_id: None,
        isolation_tier: "standard".into(),
        dedicated_cpu: false,
        systemd_workspace: false,
        systemd_environments_enabled: false,
        nested_kvm_enabled: false,
        runtime_profile: runtime_profile.into(),
        storage_layout: Default::default(),
        never_ran: false,
        ttl_seconds: None,
        project_spec: ProjectSpec::default(),
        operation_generation: 1,
        projection_selection: Ok(None),
        managed_credential_clients: Ok(Default::default()),
    }
}

#[test]
fn target_placement_namespace_routes_only_metal_v2_to_metal_namespace() {
    let cfg = SandboxWorkerCfg {
        sandbox_namespace: "codewire-sandboxes".into(),
        ..Default::default()
    };

    assert_eq!(
        target_placement_namespace(&cfg, &sample_env(RUNTIME_PROFILE_METAL_V2)),
        RUNTIME_PROFILE_METAL_V2
    );
    assert_eq!(
        target_placement_namespace(&cfg, &sample_env(RUNTIME_PROFILE_STANDARD)),
        "codewire-sandboxes"
    );
    assert_eq!(
        target_placement_namespace(&cfg, &sample_env(RUNTIME_PROFILE_GVISOR)),
        "codewire-sandboxes"
    );
}

#[test]
fn metal_v2_never_enters_kubernetes_direct_cold_or_warm_pool_paths() {
    let cfg = SandboxWorkerCfg {
        sandbox_namespace: "codewire-sandboxes".into(),
        runtime_profile: RUNTIME_PROFILE_STANDARD.into(),
        ..Default::default()
    };

    let env = sample_env(RUNTIME_PROFILE_METAL_V2);
    let image = "ghcr.io/codewiresh/workspace@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let intent = environment_rendering_intent(image, "workspace", &env, 1).expect("intent");

    assert!(!direct_cold::can_direct_cold_create(&cfg, &env, &intent));
    assert!(direct_warm::match_direct_warm_pool(&cfg, &env, image, &intent).is_none());
}

const TEST_WORKSPACE_IMAGE: &str = "ghcr.io/codewiresh/workspace@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

#[test]
fn environment_claim_opts_propagates_requested_resources_only_for_metal_v2() {
    let metal_env = sample_env(RUNTIME_PROFILE_METAL_V2);
    let metal_opts = environment_claim_opts(TEST_WORKSPACE_IMAGE, "workspace", &metal_env, 1);
    assert_eq!(metal_opts.cpu_millicores, 4000);
    assert_eq!(metal_opts.memory_mib, 8192);
    assert_eq!(metal_opts.disk_gib, 40);

    // Kubernetes claims keep zero resource overrides so SandboxClaim specs stay untouched.
    let std_env = sample_env(RUNTIME_PROFILE_STANDARD);
    let std_opts = environment_claim_opts(TEST_WORKSPACE_IMAGE, "workspace", &std_env, 1);
    assert_eq!(std_opts.cpu_millicores, 0);
    assert_eq!(std_opts.memory_mib, 0);
    assert_eq!(std_opts.disk_gib, 0);
}

#[tokio::test]
async fn kubernetes_driver_fails_closed_on_metal_v2_intents() {
    let service = tower::service_fn(|_req: axum::http::Request<kube::client::Body>| async {
        Ok::<_, std::convert::Infallible>(
            axum::http::Response::builder()
                .status(200)
                .body(kube::client::Body::empty())
                .expect("response"),
        )
    });
    let driver = KubernetesDriver::shared(
        kube::Client::new(service, "codewire-sandboxes"),
        KubernetesRenderConfig::default(),
    );
    let env = sample_env(RUNTIME_PROFILE_METAL_V2);
    let intent =
        environment_rendering_intent(TEST_WORKSPACE_IMAGE, "workspace", &env, 1).expect("intent");

    assert!(!driver.has_metal_driver());
    assert!(!driver.metal_v2_allowed_for_org("org-metal-dev"));
    let render_err = driver
        .check_rendering(&intent)
        .expect_err("KubernetesDriver must refuse metal-v2 rendering");
    assert!(render_err.to_string().contains("MetalDriver"));
    let profile_err = driver
        .check_runtime_profile(&intent)
        .expect_err("KubernetesDriver must refuse metal-v2 profile");
    assert!(profile_err.contains("MetalDriver"));
}

#[test]
fn environment_claim_opts_gates_nested_kvm_by_org_opt_in_and_forbids_confidential() {
    // Default off for metal-v2.
    let default_env = sample_env(RUNTIME_PROFILE_METAL_V2);
    assert!(!default_env.nested_kvm_enabled);
    let default_opts = environment_claim_opts(TEST_WORKSPACE_IMAGE, "workspace", &default_env, 1);
    assert!(!default_opts.nested_kvm);

    // Explicitly opted-in non-confidential metal-v2 receives nested_kvm = true.
    let mut opted_in_env = sample_env(RUNTIME_PROFILE_METAL_V2);
    opted_in_env.nested_kvm_enabled = true;
    let opted_in_opts = environment_claim_opts(TEST_WORKSPACE_IMAGE, "workspace", &opted_in_env, 1);
    assert!(opted_in_opts.nested_kvm);

    // Confidential SEV-SNP refuses nested_kvm even if the org is opted in.
    let mut conf_env = sample_env(RUNTIME_PROFILE_METAL_V2);
    conf_env.isolation_tier = "confidential".into();
    conf_env.nested_kvm_enabled = true;
    let conf_opts = environment_claim_opts(TEST_WORKSPACE_IMAGE, "workspace", &conf_env, 1);
    assert!(
        !conf_opts.nested_kvm,
        "confidential SEV-SNP environments must never receive nested_kvm"
    );

    // Non-metal-v2 profiles never receive nested_kvm even if the org is opted in.
    let mut std_env = sample_env(RUNTIME_PROFILE_STANDARD);
    std_env.nested_kvm_enabled = true;
    let std_opts = environment_claim_opts(TEST_WORKSPACE_IMAGE, "workspace", &std_env, 1);
    assert!(!std_opts.nested_kvm);
}
