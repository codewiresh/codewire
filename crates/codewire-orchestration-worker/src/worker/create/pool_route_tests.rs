//! Create routing to shared warm pools (Program #2238 C3).

use crate::sandbox::template::TemplateOpts;
use serde_json::json;

use super::*;
use crate::runtime::RenderingIntent;
use crate::sandbox::template::render_sandbox_template;
use crate::sandbox::template::{
    CredentialRuntimeTemplateConfig, DOCKER_MODE_PROFILE_DEFAULT, RUNTIME_PROFILE_GVISOR,
};
use crate::sandbox::warm_pool::WarmPoolObjects;
use crate::worker::create::{environment_rendering_intent, environment_template_opts};
use codewire_project::ProjectSpec;

const NAMESPACE: &str = "dev-sandboxes";

fn dev_cfg(shapes: &str) -> SandboxWorkerCfg {
    SandboxWorkerCfg {
        sandbox_namespace: NAMESPACE.into(),
        credential_runtime: Some(CredentialRuntimeTemplateConfig::synthetic(NAMESPACE)),
        daemon_image: "registry.example.invalid/codewire/daemon@sha256:2222222222222222222222222222222222222222222222222222222222222222".into(),
        dind_image: "docker.io/library/docker:29.7.1-dind@sha256:3333333333333333333333333333333333333333333333333333333333333333".into(),
        runtime_profile: RUNTIME_PROFILE_GVISOR.into(),
        docker_mode: DOCKER_MODE_PROFILE_DEFAULT.into(),
        workspace_storage_class: "linstor-local".into(),
        network_policy_management: "Managed".into(),
        kata_agent_policy_enabled: true,
        api_base_url: "https://codewire-dev.sh".into(),
        coordinator_url: "http://codewire-coordinator.dev.svc.cluster.local:8090".into(),
        pod_namespace: "dev".into(),
        warm_pool_shapes: shapes.into(),
        ..Default::default()
    }
}

const SHAPES: &str = "1000m/4096Mi/10Gi=2,2000m/8192Mi/10Gi=0";

fn environment(cpu: i32, memory: i32, disk: i32) -> EnvironmentRow {
    EnvironmentRow {
        id: "3d6bb495-efac-419f-bf3a-91696e7c7ca4".into(),
        org_id: "76169e1f-3bbf-46be-96e0-cac68e0ac910".into(),
        preset_id: None,
        env_type: "sandbox".into(),
        state: "creating".into(),
        desired_state: "started".into(),
        isolation_tier: "standard".into(),
        dedicated_cpu: false,
        systemd_workspace: false,
        systemd_environments_enabled: false,
        runtime_profile: "gvisor".into(),
        never_ran: false,
        external_cleanup_completed_at: None,
        cpu_millicores: cpu,
        memory_mb: memory,
        disk_gb: disk,
        source_snapshot_id: None,
        ttl_seconds: None,
        project_spec: ProjectSpec::default(),
        operation_generation: 7,
        projection_selection: Ok(None),
        managed_credential_clients: Ok(Default::default()),
    }
}

/// The environment's intent, which the configuration can render.
fn opts(cfg: &SandboxWorkerCfg, env: &EnvironmentRow, image: &str) -> RenderingIntent {
    let intent = environment_rendering_intent(image, "workspace", env, 7).unwrap();
    KubernetesRenderConfig::from(cfg)
        .environment(&intent)
        .unwrap();
    intent
}

fn candidate(cfg: &SandboxWorkerCfg, env: &EnvironmentRow) -> Result<WantedPool, ColdReason> {
    pool_candidate(
        cfg,
        env,
        canonical_workspace_runtime_image(),
        &opts(cfg, env, canonical_workspace_runtime_image()),
    )
}

/// The candidate pool as the driver renders it.
fn objects(cfg: &SandboxWorkerCfg, env: &EnvironmentRow) -> WarmPoolObjects {
    crate::runtime::kubernetes::warm_pools::render_pool(
        &cfg.into(),
        NAMESPACE,
        &candidate(cfg, env).unwrap(),
    )
    .unwrap()
    .objects
}

#[test]
fn only_an_exact_canonical_standard_binding_shape_is_a_pool_candidate() {
    let cfg = dev_cfg(SHAPES);
    let small = environment(1000, 4096, 10);
    let objects = objects(&cfg, &small);
    assert!(objects.name.starts_with("cw-pool-1000m-4096mi-10gi-"));

    for unconfigured in ["", "  ", "not-a-shape"] {
        assert_eq!(
            candidate(&dev_cfg(unconfigured), &small).err(),
            Some(ColdReason::Unconfigured)
        );
    }
    // A configured shape with no members, and every other exact shape.
    assert_eq!(
        candidate(&cfg, &environment(2000, 8192, 10)).err(),
        Some(ColdReason::Shape)
    );
    for (cpu, memory, disk) in [(1001, 4096, 10), (1000, 4095, 10), (1000, 4096, 11)] {
        assert_eq!(
            candidate(&cfg, &environment(cpu, memory, disk)).err(),
            Some(ColdReason::Shape),
            "{cpu}/{memory}/{disk}"
        );
    }
    // Only the standard tier pools (codewire#3626 condition 4): any other
    // tier, spelled any way, goes cold before anything else is read.
    for tier in [
        "confidential",
        "",
        "Standard",
        "standard ",
        " standard",
        "dedicated",
        "premium",
    ] {
        let mut other = small.clone();
        other.isolation_tier = tier.into();
        assert_eq!(
            pool_candidate(
                &cfg,
                &other,
                canonical_workspace_runtime_image(),
                &opts(&cfg, &small, canonical_workspace_runtime_image())
            )
            .err(),
            Some(ColdReason::Tier),
            "{tier:?}"
        );
    }
    // Only exactly the canonical image pools: never its public mirror,
    // another digest or tag of a first-party repository, or a custom image,
    // whose entrypoint would start beside the unbound daemon and could
    // listen on 7777 or 2222 before the bind (codewire#3626 condition 4).
    let canonical = canonical_workspace_runtime_image();
    let (repository, _) = canonical
        .split_once('@')
        .expect("canonical image is digest-pinned");
    let other_digest = format!(
        "{repository}@sha256:5555555555555555555555555555555555555555555555555555555555555555"
    );
    let tagged = format!("{repository}:latest");
    let suffixed = format!("{canonical}-custom");
    for image in [
        crate::sandbox::PUBLIC_CANONICAL_WORKSPACE_RUNTIME_IMAGE,
        "registry.example.invalid/custom/workspace@sha256:4444444444444444444444444444444444444444444444444444444444444444",
        "ghcr.io/codewiresh/workspace-node@sha256:4444444444444444444444444444444444444444444444444444444444444444",
        other_digest.as_str(),
        tagged.as_str(),
        suffixed.as_str(),
        "",
    ] {
        assert_ne!(image, canonical);
        assert_eq!(
            pool_candidate(&cfg, &small, image, &opts(&cfg, &small, image)).err(),
            Some(ColdReason::Image),
            "{image:?}"
        );
        // Whatever its own opts, a non-canonical image is refused even when
        // paired with the canonical rendering.
        assert_eq!(
            pool_candidate(&cfg, &small, image, &opts(&cfg, &small, canonical)).err(),
            Some(ColdReason::Image),
            "{image:?}"
        );
    }
    // A rendering that is not identity-free (a configuration without the
    // binding listener, which a sandbox worker refuses at startup) is never
    // pooled.
    let mut unbindable = cfg.clone();
    unbindable.pod_namespace.clear();
    assert_eq!(
        candidate(&unbindable, &small).err(),
        Some(ColdReason::Identity)
    );
}

/// #3635: while the deployment shares, a dedicated organization renders 1:1 and
/// goes cold under its own label. With sharing off, its rendering equals the
/// pool's, so it claims from the pool like any other.
#[test]
fn a_dedicated_organization_goes_cold_only_while_the_pools_share() {
    let shared = SandboxWorkerCfg {
        cpu_sharing_ratio: CpuSharingRatio::parse(Some("2")).unwrap(),
        ..dev_cfg(SHAPES)
    };
    let sharing = environment(1000, 4096, 10);
    let dedicated = EnvironmentRow {
        dedicated_cpu: true,
        never_ran: false,
        ..environment(1000, 4096, 10)
    };
    assert!(candidate(&shared, &sharing).is_ok());
    assert_eq!(
        candidate(&shared, &dedicated).unwrap_err(),
        ColdReason::DedicatedCpu
    );
    assert_eq!(ColdReason::DedicatedCpu.as_str(), "cold_dedicated_cpu");

    let off = dev_cfg(SHAPES);
    assert!(candidate(&off, &dedicated).is_ok());

    let workspace_cpu = |opts: &TemplateOpts| {
        let rendered = render_sandbox_template(NAMESPACE, opts);
        let containers = rendered["spec"]["podTemplate"]["spec"]["containers"].clone();
        let workspace = containers
            .as_array()
            .unwrap()
            .iter()
            .find(|container| container["name"] == "workspace")
            .unwrap()
            .clone();
        (
            workspace["resources"]["requests"]["cpu"].clone(),
            workspace["resources"]["limits"]["cpu"].clone(),
        )
    };
    let image = canonical_workspace_runtime_image();
    assert_eq!(
        workspace_cpu(
            &environment_template_opts(&shared, image, "workspace", &dedicated, 7).unwrap()
        ),
        (json!("1000m"), json!("1000m"))
    );
    assert_eq!(
        workspace_cpu(
            &environment_template_opts(&shared, image, "workspace", &sharing, 7).unwrap()
        ),
        (json!("500m"), json!("1000m"))
    );
}

#[test]
fn a_pool_claim_carries_only_the_pool_reference_and_identity_labels() {
    let cfg = dev_cfg(SHAPES);
    let env = environment(1000, 4096, 10);
    let objects = objects(&cfg, &env);
    let mut claim = crate::worker::create::environment_claim_opts(
        canonical_workspace_runtime_image(),
        "workspace",
        &env,
        7,
    );
    claim.warm_pool_ref = objects.name.clone();
    claim.template_ref = objects.name.clone();
    let rendered = crate::sandbox::render_sandbox_claim(NAMESPACE, &claim);
    let spec = rendered["spec"].as_object().unwrap();
    let mut keys: Vec<&str> = spec.keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(keys, ["additionalPodMetadata", "warmPoolRef"]);
    assert_eq!(
        rendered["spec"]["warmPoolRef"]["name"],
        objects.name.as_str()
    );
    let labels = rendered["spec"]["additionalPodMetadata"]["labels"]
        .as_object()
        .unwrap();
    let mut label_keys: Vec<&str> = labels.keys().map(String::as_str).collect();
    label_keys.sort_unstable();
    assert_eq!(
        label_keys,
        [
            "codewire.sh/environment-id",
            "codewire.sh/environment-operation-generation",
            "codewire.sh/org-id",
            "codewire.sh/type",
        ]
    );
}

/// Review M3 and L3: a definitive bind refusal or a failed readiness wait may
/// re-claim cold; a bare error or lost authority may not. Marking a wait
/// never changes how its error reads.
#[tokio::test]
async fn only_a_definitive_refusal_or_a_failed_readiness_wait_reclaims() {
    use crate::worker::activity_authority::AuthorityLost;
    use crate::worker::create::{readiness_wait, reclaim_eligible};
    use crate::worker::workspace_binding::BindRefused;

    let message = "timeout waiting for SandboxClaim sandbox-x to become Ready";
    let expired = readiness_wait(async { Err::<(), _>(anyhow::anyhow!(message)) })
        .await
        .unwrap_err();
    assert!(reclaim_eligible(&expired));
    assert_eq!(format!("{expired:#}"), message);
    let chained = readiness_wait(async {
        Err::<(), _>(anyhow::anyhow!("inner").context("credential gateway readiness"))
    })
    .await
    .unwrap_err();
    assert_eq!(
        format!("{chained:#}"),
        "credential gateway readiness: inner"
    );
    assert!(reclaim_eligible(&chained));
    assert!(!reclaim_eligible(&anyhow::anyhow!(message)));
    let lost = readiness_wait(async { Err::<(), _>(anyhow::Error::from(AuthorityLost)) })
        .await
        .unwrap_err();
    assert!(crate::worker::activity_authority::is_authority_lost(&lost));
    assert!(!reclaim_eligible(&lost));
    let unserved = readiness_wait(async {
        Err::<(), _>(
            crate::worker::create::front_door_hosts::FrontDoorHostsUnserved {
                hosts: vec!["api.example.com".into()],
            }
            .into(),
        )
    })
    .await
    .unwrap_err();
    assert!(!reclaim_eligible(&unserved));
    let bound_refused = readiness_wait(async {
        Err::<(), _>(
            crate::worker::create::front_door_hosts::BoundSecretsRefused {
                end: crate::lifecycle::FailedCreate::BoundHostConflict,
                reason: "conflict".into(),
            }
            .into(),
        )
    })
    .await
    .unwrap_err();
    assert!(!reclaim_eligible(&bound_refused));
    assert!(reclaim_eligible(&anyhow::Error::from(BindRefused::Denied(
        "pool rendering"
    ))));
    assert!(!reclaim_eligible(&anyhow::Error::from(
        BindRefused::NotConverged
    )));
    assert_eq!(
        readiness_wait(async { Ok::<_, anyhow::Error>(7) })
            .await
            .unwrap(),
        7
    );
}

#[test]
fn a_create_from_a_snapshot_never_takes_a_pool_member() {
    let cfg = dev_cfg(SHAPES);
    let mut env = environment(1000, 4096, 10);
    assert!(candidate(&cfg, &env).is_ok());
    env.source_snapshot_id = Some("11266ba6-274b-4e2b-b0ce-ff236d0cf2a3".into());
    assert_eq!(
        candidate(&cfg, &env).err(),
        Some(ColdReason::SourceSnapshot)
    );
    assert_eq!(ColdReason::SourceSnapshot.as_str(), "cold_source_snapshot");
}

#[test]
fn a_standard_systemd_pool_routes_the_systemd_disk_image_and_not_plain_workspace() {
    use crate::sandbox::runtime_images::RuntimeImages;
    use crate::sandbox::template::{RUNTIME_PROFILE_STANDARD, StandardRuntime};

    const SYSTEMD_REPO: &str = "registry.example.invalid/codewire/workspace-systemd";
    const SYSTEMD_IMAGE: &str = "registry.example.invalid/codewire/workspace-systemd@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let images = RuntimeImages::example()
        .with_systemd_workspace_repository(SYSTEMD_REPO)
        .unwrap();
    let systemd_rt = StandardRuntime::parse(
        "registry.example.invalid/codewire/pod-runtime@sha256:1111111111111111111111111111111111111111111111111111111111111111",
        &format!(
            "registry.example.invalid/codewire/workspace-disk@sha256:2222222222222222222222222222222222222222222222222222222222222222 \
             3333333333333333333333333333333333333333333333333333333333333333 \
             44444444444444444444444444444444 \
             {SYSTEMD_IMAGE}"
        ),
    )
    .unwrap()
    .map(|rt| rt.with_systemd_repository(&images));

    let cfg = SandboxWorkerCfg {
        runtime_profile: RUNTIME_PROFILE_STANDARD.into(),
        standard_runtime: systemd_rt,
        ..dev_cfg(SHAPES)
    };
    let small = environment(1000, 4096, 10);

    // Creates of the disk's systemd image match the warm pool.
    assert!(
        pool_candidate(
            &cfg,
            &small,
            SYSTEMD_IMAGE,
            &opts(&cfg, &small, SYSTEMD_IMAGE)
        )
        .is_ok()
    );
    // Plain canonical workspace creates go cold (they fall back to commodity).
    assert_eq!(
        pool_candidate(
            &cfg,
            &small,
            canonical_workspace_runtime_image(),
            &opts(&cfg, &small, canonical_workspace_runtime_image()),
        )
        .err(),
        Some(ColdReason::Image)
    );
}

#[test]
fn standard_and_gvisor_pools_route_independently_for_the_same_shape() {
    use crate::sandbox::runtime_config::{
        SandboxRuntimeConfig, WarmPoolEntryConfig, WarmPoolJsonConfig,
    };
    use crate::sandbox::template::{RUNTIME_PROFILE_GVISOR, RUNTIME_PROFILE_STANDARD};

    let mut cfg = dev_cfg("");
    cfg.runtime_profile = RUNTIME_PROFILE_STANDARD.into();
    let canonical = crate::sandbox::canonical_workspace_runtime_image();
    let (_, digest) = canonical.rsplit_once('@').unwrap();
    cfg.standard_runtime = crate::sandbox::template::StandardRuntime::parse(
        "registry.example.invalid/codewire/pod-runtime@sha256:1111111111111111111111111111111111111111111111111111111111111111",
        &format!(
            "registry.example.invalid/codewire/workspace-disk@sha256:2222222222222222222222222222222222222222222222222222222222222222 \
             3333333333333333333333333333333333333333333333333333333333333333 \
             44444444444444444444444444444444 \
             registry.example.invalid/codewire/workspace@{digest}"
        ),
    )
    .unwrap();
    cfg.hosted_egress =
        crate::egress::own_mode::HostedEgress::on(crate::sandbox::template::HostedEgressTemplate {
            stream_addr: "10.44.0.89:8089".into(),
            binding_addr: "10.44.0.87:8087".into(),
            fence_revision: "2".into(),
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
        });
    cfg.runtime_config = Some(SandboxRuntimeConfig {
        default_profile: RUNTIME_PROFILE_STANDARD.into(),
        standard: None,
        confidential: None,
        warm_pool: Some(WarmPoolJsonConfig {
            max_node_percent: Some(50),
            pools: vec![
                WarmPoolEntryConfig {
                    cpu_millicores: 1000,
                    memory_mib: 4096,
                    disk_gib: 10,
                    members: 2,
                    profile: None,
                    preload: None,
                },
                WarmPoolEntryConfig {
                    cpu_millicores: 1000,
                    memory_mib: 4096,
                    disk_gib: 10,
                    members: 2,
                    profile: Some(RUNTIME_PROFILE_GVISOR.into()),
                    preload: None,
                },
            ],
        }),
    });

    let mut standard = environment(1000, 4096, 10);
    standard.runtime_profile = RUNTIME_PROFILE_STANDARD.into();
    let mut gvisor = environment(1000, 4096, 10);
    gvisor.isolation_tier = "gvisor".into();
    gvisor.runtime_profile = RUNTIME_PROFILE_GVISOR.into();
    let mut confidential = environment(1000, 4096, 10);
    confidential.isolation_tier = "confidential".into();

    let standard_wanted = candidate(&cfg, &standard).expect("standard shape matches standard pool");
    assert_eq!(standard_wanted.profile, None);

    let gvisor_wanted = candidate(&cfg, &gvisor).expect("gvisor shape matches gvisor pool");
    assert_eq!(
        gvisor_wanted.profile.as_deref(),
        Some(RUNTIME_PROFILE_GVISOR)
    );

    assert_eq!(
        pool_candidate(
            &cfg,
            &confidential,
            canonical_workspace_runtime_image(),
            &opts(&cfg, &standard, canonical_workspace_runtime_image()),
        )
        .err(),
        Some(ColdReason::Tier)
    );
}

#[test]
fn route_decisions_map_to_closed_cold_start_reason_tokens() {
    use crate::worker::start_timing::{ColdStartReason, cold_start_reason_for_route};

    let canonical = canonical_workspace_runtime_image();
    let custom_image = "registry.example.invalid/custom/workspace@sha256:4444444444444444444444444444444444444444444444444444444444444444";
    let small = environment(1000, 4096, 10);
    let unpooled_size = environment(4000, 16384, 120);

    // 1. Warm pool turned off -> warm_pool_disabled.
    let disabled_cfg = dev_cfg("");
    let disabled_route = route_cold_for_direct_pool(
        &disabled_cfg,
        &small,
        canonical,
        &opts(&disabled_cfg, &small, canonical),
        false,
    );
    assert_eq!(
        cold_start_reason_for_route(&disabled_cfg, &disabled_route, false)
            .map(ColdStartReason::as_str),
        Some("warm_pool_disabled")
    );

    // 2. Warm pools enabled, custom image -> image_not_warm.
    let enabled_cfg = dev_cfg(SHAPES);
    let custom_route = route_cold_for_direct_pool(
        &enabled_cfg,
        &small,
        custom_image,
        &opts(&enabled_cfg, &small, custom_image),
        false,
    );
    assert_eq!(
        cold_start_reason_for_route(&enabled_cfg, &custom_route, false)
            .map(ColdStartReason::as_str),
        Some("image_not_warm")
    );

    // 3. Warm pools enabled, warm-eligible default image, unpooled shape -> no_ready_sandbox.
    let unpooled_route = route_cold_for_direct_pool(
        &enabled_cfg,
        &unpooled_size,
        canonical,
        &opts(&enabled_cfg, &unpooled_size, canonical),
        false,
    );
    assert_eq!(
        cold_start_reason_for_route(&enabled_cfg, &unpooled_route, false)
            .map(ColdStartReason::as_str),
        Some("no_ready_sandbox")
    );

    // 4. Warm pools enabled, matching shape, direct warm-Pod pool missed -> no_ready_sandbox.
    let empty_route = route_cold_for_direct_pool(
        &enabled_cfg,
        &small,
        canonical,
        &opts(&enabled_cfg, &small, canonical),
        false,
    );
    assert_eq!(
        cold_start_reason_for_route(&enabled_cfg, &empty_route, true).map(ColdStartReason::as_str),
        Some("no_ready_sandbox")
    );
}

#[test]
fn pool_candidate_isolates_browser_preload_pools_from_regular_sandboxes() {
    crate::egress::gateway_check::assume_verified();
    use crate::runtime::kubernetes::rendering::KubernetesRenderConfig;
    use crate::runtime::kubernetes::warm_pools;
    use crate::sandbox::runtime_config::{
        SandboxRuntimeConfig, WARM_POOL_PRELOAD_BROWSER, WarmPoolEntryConfig, WarmPoolJsonConfig,
    };
    use crate::sandbox::template::RUNTIME_PROFILE_STANDARD;

    let mut cfg = dev_cfg("");
    cfg.runtime_profile = RUNTIME_PROFILE_STANDARD.into();
    let canonical = canonical_workspace_runtime_image();
    let (_, digest) = canonical.rsplit_once('@').unwrap();
    cfg.standard_runtime = crate::sandbox::template::StandardRuntime::parse(
        "registry.example.invalid/codewire/pod-runtime@sha256:1111111111111111111111111111111111111111111111111111111111111111",
        &format!(
            "registry.example.invalid/codewire/workspace-disk@sha256:2222222222222222222222222222222222222222222222222222222222222222 \
             3333333333333333333333333333333333333333333333333333333333333333 \
             44444444444444444444444444444444 \
             registry.example.invalid/codewire/workspace@{digest}"
        ),
    )
    .unwrap();
    cfg.hosted_egress =
        crate::egress::own_mode::HostedEgress::on(crate::sandbox::template::HostedEgressTemplate {
            stream_addr: "10.44.0.89:8089".into(),
            binding_addr: "10.44.0.87:8087".into(),
            fence_revision: "2".into(),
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
        });
    cfg.runtime_config = Some(SandboxRuntimeConfig {
        default_profile: RUNTIME_PROFILE_STANDARD.into(),
        standard: None,
        confidential: None,
        warm_pool: Some(WarmPoolJsonConfig {
            max_node_percent: Some(50),
            pools: vec![
                WarmPoolEntryConfig {
                    cpu_millicores: 2000,
                    memory_mib: 8192,
                    disk_gib: 120,
                    members: 2,
                    profile: None,
                    preload: None,
                },
                WarmPoolEntryConfig {
                    cpu_millicores: 4000,
                    memory_mib: 4096,
                    disk_gib: 120,
                    members: 4,
                    profile: None,
                    preload: Some(WARM_POOL_PRELOAD_BROWSER.into()),
                },
            ],
        }),
    });

    let pooled_image = cfg
        .standard_runtime
        .as_ref()
        .unwrap()
        .workspace_image()
        .to_owned();
    let mut regular_4vcpu = environment(4000, 4096, 120);
    regular_4vcpu.runtime_profile = RUNTIME_PROFILE_STANDARD.into();

    // A regular Sandbox asking for 4000m/4096Mi MUST NOT match the browser-preload pool.
    let regular_intent = opts(&cfg, &regular_4vcpu, &pooled_image);
    assert!(!regular_intent.prewarm_browser);
    assert_eq!(
        pool_candidate(&cfg, &regular_4vcpu, &pooled_image, &regular_intent).unwrap_err(),
        ColdReason::Shape
    );

    // A prewarmed browser create asking for 4000m/4096Mi matches ONLY the browser-preload pool.
    let mut browser_intent = regular_intent.clone();
    browser_intent.prewarm_browser = true;
    let wanted = pool_candidate(&cfg, &regular_4vcpu, &pooled_image, &browser_intent).unwrap();
    assert!(wanted.prewarm_browser);
    assert_eq!(wanted.configured.shape.cpu_millicores, 4000);
    assert_eq!(wanted.configured.shape.memory_mib, 4096);

    // Rendered browser-preload pool carries CODEWIRE_PREWARM_BROWSER=true and a
    // distinct revision from a non-prewarm pool of the same 4000m/4096Mi shape.
    let render_cfg = KubernetesRenderConfig::from(&cfg);
    let browser_pool = warm_pools::render_pool(&render_cfg, NAMESPACE, &wanted).unwrap();
    let mut non_browser_wanted = wanted.clone();
    non_browser_wanted.prewarm_browser = false;
    let regular_pool =
        warm_pools::render_pool(&render_cfg, NAMESPACE, &non_browser_wanted).unwrap();
    assert_ne!(browser_pool.objects.revision, regular_pool.objects.revision);
    assert_ne!(browser_pool.objects.name, regular_pool.objects.name);
    let env_list =
        browser_pool.objects.template["spec"]["podTemplate"]["spec"]["containers"][0]["env"]
            .as_array()
            .unwrap();
    assert!(
        env_list.iter().any(|entry| {
            entry["name"] == "CODEWIRE_PREWARM_BROWSER" && entry["value"] == "true"
        })
    );

    // A prewarmed browser create asking for 2000m/8192Mi MUST NOT match the regular pool.
    let mut regular_2vcpu = environment(2000, 8192, 120);
    regular_2vcpu.runtime_profile = RUNTIME_PROFILE_STANDARD.into();
    let mut wrong_browser_intent = opts(&cfg, &regular_2vcpu, &pooled_image);
    wrong_browser_intent.prewarm_browser = true;
    assert_eq!(
        pool_candidate(&cfg, &regular_2vcpu, &pooled_image, &wrong_browser_intent).unwrap_err(),
        ColdReason::Shape
    );
}

#[test]
fn route_cold_for_direct_pool_never_routes_to_legacy_pool_and_preserves_cold_reasons() {
    use crate::worker::start_timing::{ColdStartReason, cold_start_reason_for_route};

    let canonical = canonical_workspace_runtime_image();
    let custom_image = "registry.example.invalid/custom/workspace@sha256:4444444444444444444444444444444444444444444444444444444444444444";
    let small = environment(1000, 4096, 10);
    let unpooled = environment(4000, 16384, 120);

    let disabled_cfg = dev_cfg("");
    let disabled_route = route_cold_for_direct_pool(
        &disabled_cfg,
        &small,
        canonical,
        &opts(&disabled_cfg, &small, canonical),
        false,
    );
    assert_eq!(disabled_route, Route::Cold(ColdReason::Unconfigured));
    assert_eq!(
        cold_start_reason_for_route(&disabled_cfg, &disabled_route, false),
        Some(ColdStartReason::WarmPoolDisabled)
    );

    let enabled_cfg = dev_cfg(SHAPES);
    let custom_route = route_cold_for_direct_pool(
        &enabled_cfg,
        &small,
        custom_image,
        &opts(&enabled_cfg, &small, custom_image),
        false,
    );
    assert_eq!(custom_route, Route::Cold(ColdReason::Image));
    assert_eq!(
        cold_start_reason_for_route(&enabled_cfg, &custom_route, false),
        Some(ColdStartReason::ImageNotWarm)
    );

    let unpooled_route = route_cold_for_direct_pool(
        &enabled_cfg,
        &unpooled,
        canonical,
        &opts(&enabled_cfg, &unpooled, canonical),
        false,
    );
    assert_eq!(unpooled_route, Route::Cold(ColdReason::Shape));
    assert_eq!(
        cold_start_reason_for_route(&enabled_cfg, &unpooled_route, false),
        Some(ColdStartReason::NoReadySandbox)
    );

    let missed_pool_route = route_cold_for_direct_pool(
        &enabled_cfg,
        &small,
        canonical,
        &opts(&enabled_cfg, &small, canonical),
        false,
    );
    assert_eq!(missed_pool_route, Route::Cold(ColdReason::Unavailable));
    assert_eq!(
        cold_start_reason_for_route(&enabled_cfg, &missed_pool_route, true),
        Some(ColdStartReason::NoReadySandbox)
    );

    let reclaimed_route = route_cold_for_direct_pool(
        &enabled_cfg,
        &small,
        canonical,
        &opts(&enabled_cfg, &small, canonical),
        true,
    );
    assert_eq!(reclaimed_route, Route::Cold(ColdReason::Reclaimed));
    assert_eq!(
        cold_start_reason_for_route(&enabled_cfg, &reclaimed_route, false),
        Some(ColdStartReason::NoReadySandbox)
    );
}
