//! Unit tests for typed JSON sandbox runtime configuration (#6735).

use std::collections::HashMap;

use serde_json::json;

use super::*;
use crate::egress::own_mode::HostedEgress;
use crate::runtime::kubernetes::rendering::KubernetesRenderConfig;
use crate::sandbox::runtime_images::RuntimeImages;
use crate::sandbox::template::{
    CredentialRuntimeTemplateConfig, DOCKER_MODE_PROFILE_DEFAULT, GatewayPeer,
    HostedEgressTemplate, TemplateOpts, render_sandbox_template,
};
use crate::worker_config::SandboxWorkerCfg;
use crate::worker_config::{Startup, WarmPoolConfig, startup};

const RUNTIME_IMAGE: &str = "registry.example.invalid/codewire/pod-runtime@sha256:9473fa96bd2649ccd795d707d13fc2c2ed7794ab6d0b06da2ad8ec964373856a";
const SYSTEMD_WORKSPACE_IMAGE: &str = "registry.example.invalid/codewire/workspace-systemd@sha256:6020ce5f068051e4cb18ffb30eadff9ef9e5a6a13a48c7ed74302a006980be63";
const PLAIN_WORKSPACE_IMAGE: &str = "registry.example.invalid/codewire/custom-base@sha256:1111111111111111111111111111111111111111111111111111111111111111";
const SYSTEMD_DISK_IMAGE: &str = "registry.example.invalid/codewire/workspace-disk@sha256:e554fdfa9f22e92b4c62fb94a2d0072fe90c15e05685614f2955e60e5018319c";
const PLAIN_DISK_IMAGE: &str = "registry.example.invalid/codewire/workspace-disk@sha256:2222222222222222222222222222222222222222222222222222222222222222";
const ROOT_HASH_A: &str = "20f98356de402cd9d494bd851b207f0f8b4f71407710b995f8aabb0320c21d13";
const SALT_A: &str = "792ed56f1c2e9862644840046ce6067d";
const ROOT_HASH_B: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const SALT_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn sample_json() -> String {
    json!({
        "default_profile": "standard",
        "standard": {
            "runtime_image": RUNTIME_IMAGE,
            "workspace_disks": [
                {
                    "workspace_image": SYSTEMD_WORKSPACE_IMAGE,
                    "disk_image": SYSTEMD_DISK_IMAGE,
                    "verity_root_hash": ROOT_HASH_A,
                    "verity_salt": SALT_A
                }
            ]
        },
        "warm_pool": {
            "max_node_percent": 30,
            "pools": [
                { "cpu_millicores": 1000, "memory_mib": 4096, "disk_gib": 120, "members": 2 },
                { "cpu_millicores": 2000, "memory_mib": 8192, "disk_gib": 120, "members": 3 },
                { "cpu_millicores": 2000, "memory_mib": 16384, "disk_gib": 120, "members": 1 }
            ]
        }
    })
    .to_string()
}

fn test_images() -> RuntimeImages {
    RuntimeImages::example()
        .with_systemd_workspace_repository("registry.example.invalid/codewire/workspace-systemd")
        .unwrap()
}

fn test_egress() -> HostedEgressTemplate {
    crate::egress::gateway_check::assume_verified();
    HostedEgressTemplate {
        stream_addr: "10.44.0.89:8089".into(),
        binding_addr: "10.44.0.87:8087".into(),
        fence_revision: "2".into(),
        gateway: GatewayPeer {
            namespace: "gateway-proxies".into(),
            gateway_name: "public".into(),
            gateway_namespace: "gateway".into(),
            port: 10443,
        },
        derp_tls_port: 8443,
        gateway_addr: "10.44.0.43:443".into(),
        derp_addr: "derp.codewire-dev.sh=10.44.0.84:8443".into(),
        cluster_dns_ip: "10.44.0.10".into(),
        udp_relay_peers: vec![],
        oci_mirror_addr: None,
    }
}

#[test]
fn parses_full_production_config_and_resolves_standard_and_warm_pools() {
    let config = SandboxRuntimeConfig::parse_json(&sample_json()).unwrap();
    assert_eq!(config.default_profile, "standard");

    let standard = config.standard_runtime(&test_images()).unwrap().unwrap();
    assert_eq!(standard.runtime_image(), RUNTIME_IMAGE);
    assert_eq!(standard.image_disk(), SYSTEMD_DISK_IMAGE);
    assert_eq!(standard.workspace_image(), SYSTEMD_WORKSPACE_IMAGE);
    assert!(standard.boots_systemd());
    assert!(standard.boots(SYSTEMD_WORKSPACE_IMAGE));
    assert!(!standard.boots(PLAIN_WORKSPACE_IMAGE));

    let pools = config.resolved_warm_pools().unwrap();
    assert_eq!(pools.max_node_percent, 30);
    assert_eq!(pools.pools.len(), 3);
    assert_eq!(
        pools.pools[0],
        ResolvedWarmPool {
            configured: ConfiguredShape {
                shape: WorkspaceShape {
                    cpu_millicores: 1000,
                    memory_mib: 4096,
                    disk_gib: 120,
                },
                members: 2,
            },
            profile: None,
            prewarm_browser: false,
        }
    );
    assert_eq!(pools.pools[1].configured.members, 3);
    assert_eq!(pools.pools[2].configured.shape.memory_mib, 16384);
    assert_eq!(pools.pools[2].configured.members, 1);
}

#[test]
fn denies_unknown_fields_at_every_schema_level() {
    let cases = [
        (
            "top-level",
            json!({ "default_profile": "commodity", "extra": true }),
        ),
        (
            "standard",
            json!({
                "default_profile": "commodity",
                "standard": {
                    "runtime_image": RUNTIME_IMAGE,
                    "workspace_disks": [{
                        "workspace_image": SYSTEMD_WORKSPACE_IMAGE,
                        "disk_image": SYSTEMD_DISK_IMAGE,
                        "verity_root_hash": ROOT_HASH_A,
                        "verity_salt": SALT_A
                    }],
                    "unknown_field": 1
                }
            }),
        ),
        (
            "workspace_disks entry",
            json!({
                "default_profile": "commodity",
                "standard": {
                    "runtime_image": RUNTIME_IMAGE,
                    "workspace_disks": [{
                        "workspace_image": SYSTEMD_WORKSPACE_IMAGE,
                        "disk_image": SYSTEMD_DISK_IMAGE,
                        "verity_root_hash": ROOT_HASH_A,
                        "verity_salt": SALT_A,
                        "extra": "nope"
                    }]
                }
            }),
        ),
        (
            "warm_pool",
            json!({
                "default_profile": "commodity",
                "warm_pool": {
                    "max_node_percent": 25,
                    "pools": [],
                    "unexpected": "x"
                }
            }),
        ),
        (
            "warm_pool.pools entry",
            json!({
                "default_profile": "commodity",
                "warm_pool": {
                    "pools": [{
                        "cpu_millicores": 1000,
                        "memory_mib": 4096,
                        "disk_gib": 120,
                        "members": 1,
                        "bogus": 42
                    }]
                }
            }),
        ),
    ];
    for (label, value) in cases {
        let error = SandboxRuntimeConfig::parse_json(&value.to_string()).unwrap_err();
        assert!(
            matches!(error, RuntimeConfigError::ParseJson(_)),
            "{label}: expected ParseJson for unknown field, got {error:?}"
        );
    }
}

#[test]
fn validates_profiles_standard_disks_and_warm_pool_bounds() {
    let invalid_cases = [
        ("empty profile", json!({ "default_profile": "" })),
        ("unknown profile", json!({ "default_profile": "kata" })),
        (
            "whitespace profile",
            json!({ "default_profile": " standard " }),
        ),
        (
            "standard profile without standard section",
            json!({ "default_profile": "standard" }),
        ),
        (
            "standard runtime_image without digest",
            json!({
                "default_profile": "commodity",
                "standard": {
                    "runtime_image": "registry.example.invalid/codewire/pod-runtime:latest",
                    "workspace_disks": [{
                        "workspace_image": SYSTEMD_WORKSPACE_IMAGE,
                        "disk_image": SYSTEMD_DISK_IMAGE,
                        "verity_root_hash": ROOT_HASH_A,
                        "verity_salt": SALT_A
                    }]
                }
            }),
        ),
        (
            "empty workspace_disks",
            json!({
                "default_profile": "standard",
                "standard": {
                    "runtime_image": RUNTIME_IMAGE,
                    "workspace_disks": []
                }
            }),
        ),
        (
            "short verity_root_hash",
            json!({
                "default_profile": "standard",
                "standard": {
                    "runtime_image": RUNTIME_IMAGE,
                    "workspace_disks": [{
                        "workspace_image": SYSTEMD_WORKSPACE_IMAGE,
                        "disk_image": SYSTEMD_DISK_IMAGE,
                        "verity_root_hash": "abcd",
                        "verity_salt": SALT_A
                    }]
                }
            }),
        ),
        (
            "uppercase verity_salt",
            json!({
                "default_profile": "standard",
                "standard": {
                    "runtime_image": RUNTIME_IMAGE,
                    "workspace_disks": [{
                        "workspace_image": SYSTEMD_WORKSPACE_IMAGE,
                        "disk_image": SYSTEMD_DISK_IMAGE,
                        "verity_root_hash": ROOT_HASH_A,
                        "verity_salt": SALT_A.to_ascii_uppercase()
                    }]
                }
            }),
        ),
        (
            "duplicate workspace_image manifest digest",
            json!({
                "default_profile": "standard",
                "standard": {
                    "runtime_image": RUNTIME_IMAGE,
                    "workspace_disks": [
                        {
                            "workspace_image": SYSTEMD_WORKSPACE_IMAGE,
                            "disk_image": SYSTEMD_DISK_IMAGE,
                            "verity_root_hash": ROOT_HASH_A,
                            "verity_salt": SALT_A
                        },
                        {
                            "workspace_image": "ghcr.io/codewiresh/workspace-systemd@sha256:6020ce5f068051e4cb18ffb30eadff9ef9e5a6a13a48c7ed74302a006980be63",
                            "disk_image": PLAIN_DISK_IMAGE,
                            "verity_root_hash": ROOT_HASH_B,
                            "verity_salt": SALT_B
                        }
                    ]
                }
            }),
        ),
        (
            "max_node_percent 0",
            json!({
                "default_profile": "commodity",
                "warm_pool": { "max_node_percent": 0, "pools": [] }
            }),
        ),
        (
            "max_node_percent 101",
            json!({
                "default_profile": "commodity",
                "warm_pool": { "max_node_percent": 101, "pools": [] }
            }),
        ),
        (
            "zero cpu",
            json!({
                "default_profile": "commodity",
                "warm_pool": {
                    "pools": [{ "cpu_millicores": 0, "memory_mib": 4096, "disk_gib": 120, "members": 1 }]
                }
            }),
        ),
        (
            "members above max",
            json!({
                "default_profile": "commodity",
                "warm_pool": {
                    "pools": [{ "cpu_millicores": 1000, "memory_mib": 4096, "disk_gib": 120, "members": 17 }]
                }
            }),
        ),
        (
            "negative members",
            json!({
                "default_profile": "commodity",
                "warm_pool": {
                    "pools": [{ "cpu_millicores": 1000, "memory_mib": 4096, "disk_gib": 120, "members": -1 }]
                }
            }),
        ),
        (
            "confidential pool via default_profile",
            json!({
                "default_profile": "confidential",
                "warm_pool": {
                    "pools": [{ "cpu_millicores": 1000, "memory_mib": 4096, "disk_gib": 120, "members": 1 }]
                }
            }),
        ),
        (
            "confidential pool via override",
            json!({
                "default_profile": "commodity",
                "warm_pool": {
                    "pools": [{ "cpu_millicores": 1000, "memory_mib": 4096, "disk_gib": 120, "members": 1, "profile": "confidential" }]
                }
            }),
        ),
        (
            "standard pool without standard section",
            json!({
                "default_profile": "commodity",
                "warm_pool": {
                    "pools": [{ "cpu_millicores": 1000, "memory_mib": 4096, "disk_gib": 120, "members": 1, "profile": "standard" }]
                }
            }),
        ),
        (
            "duplicate shape with different profiles",
            json!({
                "default_profile": "commodity",
                "standard": {
                    "runtime_image": RUNTIME_IMAGE,
                    "workspace_disks": [{
                        "workspace_image": SYSTEMD_WORKSPACE_IMAGE,
                        "disk_image": SYSTEMD_DISK_IMAGE,
                        "verity_root_hash": ROOT_HASH_A,
                        "verity_salt": SALT_A
                    }]
                },
                "warm_pool": {
                    "pools": [
                        { "cpu_millicores": 1000, "memory_mib": 4096, "disk_gib": 120, "members": 1 },
                        { "cpu_millicores": 1000, "memory_mib": 4096, "disk_gib": 120, "members": 1, "profile": "standard" }
                    ]
                }
            }),
        ),
        (
            "duplicate shape and profile",
            json!({
                "default_profile": "commodity",
                "warm_pool": {
                    "pools": [
                        { "cpu_millicores": 1000, "memory_mib": 4096, "disk_gib": 120, "members": 1 },
                        { "cpu_millicores": 1000, "memory_mib": 4096, "disk_gib": 120, "members": 2, "profile": "commodity" }
                    ]
                }
            }),
        ),
    ];

    for (label, value) in invalid_cases {
        let result = SandboxRuntimeConfig::parse_json_with_direct_pool(&value.to_string(), false);
        assert!(result.is_err(), "{label}: expected validation error");
    }

    // With direct warm-Pod pools enabled (#7060), the same shape may coexist
    // across distinct runtime profiles (e.g. `standard` + `gvisor`) and hold
    // Burst-100+ members (`<= 256`), while duplicate `(shape, profile)` is
    // still refused.
    let multi_profile_burst = json!({
        "default_profile": "standard",
        "standard": {
            "runtime_image": RUNTIME_IMAGE,
            "workspace_disks": [{
                "workspace_image": SYSTEMD_WORKSPACE_IMAGE,
                "disk_image": SYSTEMD_DISK_IMAGE,
                "verity_root_hash": ROOT_HASH_A,
                "verity_salt": SALT_A
            }]
        },
        "warm_pool": {
            "pools": [
                { "cpu_millicores": 1000, "memory_mib": 2048, "disk_gib": 5, "members": 4, "profile": "standard" },
                { "cpu_millicores": 1000, "memory_mib": 2048, "disk_gib": 5, "members": 128, "profile": "gvisor" }
            ]
        }
    });
    let parsed =
        SandboxRuntimeConfig::parse_json_with_direct_pool(&multi_profile_burst.to_string(), true)
            .expect(
                "direct warm pool accepts same shape across standard and gvisor with 128 members",
            );
    assert_eq!(parsed.resolved_warm_pools().unwrap().pools.len(), 2);

    let dup_same_profile = json!({
        "default_profile": "gvisor",
        "warm_pool": {
            "pools": [
                { "cpu_millicores": 1000, "memory_mib": 2048, "disk_gib": 5, "members": 10, "profile": "gvisor" },
                { "cpu_millicores": 1000, "memory_mib": 2048, "disk_gib": 5, "members": 20, "profile": "gvisor" }
            ]
        }
    });
    assert!(
        SandboxRuntimeConfig::parse_json_with_direct_pool(&dup_same_profile.to_string(), true)
            .is_err(),
        "duplicate (shape, profile) must still be refused"
    );
}

#[test]
fn defaults_max_node_percent_and_allows_minimal_configs() {
    let retired =
        SandboxRuntimeConfig::parse_json(r#"{"default_profile":"commodity"}"#).unwrap_err();
    assert!(
        retired.to_string().contains("commodity") && retired.to_string().contains("retired"),
        "{retired}"
    );
    let retired_pool = SandboxRuntimeConfig::parse_json(
        &json!({
            "default_profile": "gvisor",
            "warm_pool": {
                "pools": [
                    { "cpu_millicores": 1000, "memory_mib": 4096, "disk_gib": 120, "members": 1, "profile": "commodity" }
                ]
            }
        })
        .to_string(),
    )
    .unwrap_err();
    assert!(
        retired_pool.to_string().contains("commodity")
            && retired_pool.to_string().contains("retired"),
        "{retired_pool}"
    );

    let minimal = SandboxRuntimeConfig::parse_json(r#"{"default_profile":"gvisor"}"#).unwrap();
    assert_eq!(minimal.default_profile, "gvisor");
    assert!(minimal.standard_runtime(&test_images()).unwrap().is_none());
    assert!(!minimal.has_warm_pools());
    assert!(minimal.resolved_warm_pools().is_none());

    let default_percent = SandboxRuntimeConfig::parse_json(
        &json!({
            "default_profile": "gvisor",
            "warm_pool": {
                "pools": [
                    { "cpu_millicores": 1000, "memory_mib": 4096, "disk_gib": 120, "members": 1 }
                ]
            }
        })
        .to_string(),
    )
    .unwrap();
    assert_eq!(
        default_percent
            .resolved_warm_pools()
            .unwrap()
            .max_node_percent,
        DEFAULT_WARM_POOL_MAX_NODE_PERCENT
    );
}

#[test]
fn loads_from_env_json_or_mounted_file_and_refuses_both() {
    // Neither set: falls back to legacy env vars.
    let empty: HashMap<&str, String> = HashMap::new();
    assert_eq!(
        SandboxRuntimeConfig::from_env_with(|k| empty.get(k).cloned()).unwrap(),
        None
    );

    // Inline JSON env var.
    let mut inline = HashMap::new();
    inline.insert(SANDBOX_RUNTIME_CONFIG_JSON_ENV, sample_json());
    let loaded = SandboxRuntimeConfig::from_env_with(|k| inline.get(k).cloned())
        .unwrap()
        .unwrap();
    assert_eq!(loaded.default_profile, "standard");

    // Mounted JSON file.
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("sandbox-runtime.json");
    std::fs::write(&config_path, sample_json()).unwrap();
    let mut from_file = HashMap::new();
    from_file.insert(
        SANDBOX_RUNTIME_CONFIG_FILE_ENV,
        config_path.display().to_string(),
    );
    let loaded_file = SandboxRuntimeConfig::from_env_with(|k| from_file.get(k).cloned())
        .unwrap()
        .unwrap();
    assert_eq!(loaded_file, loaded);

    // Both set: fail closed.
    let mut both = HashMap::new();
    both.insert(SANDBOX_RUNTIME_CONFIG_JSON_ENV, sample_json());
    both.insert(
        SANDBOX_RUNTIME_CONFIG_FILE_ENV,
        config_path.display().to_string(),
    );
    let error = SandboxRuntimeConfig::from_env_with(|k| both.get(k).cloned()).unwrap_err();
    assert!(matches!(error, RuntimeConfigError::BothJsonAndFileSet));

    // Empty file: fail closed.
    let empty_path = dir.path().join("empty.json");
    std::fs::write(&empty_path, "   \n").unwrap();
    let mut empty_file = HashMap::new();
    empty_file.insert(
        SANDBOX_RUNTIME_CONFIG_FILE_ENV,
        empty_path.display().to_string(),
    );
    let error = SandboxRuntimeConfig::from_env_with(|k| empty_file.get(k).cloned()).unwrap_err();
    assert!(matches!(error, RuntimeConfigError::EmptyFile { .. }));

    // Missing file: fail closed.
    let mut missing = HashMap::new();
    missing.insert(
        SANDBOX_RUNTIME_CONFIG_FILE_ENV,
        dir.path().join("does-not-exist.json").display().to_string(),
    );
    let error = SandboxRuntimeConfig::from_env_with(|k| missing.get(k).cloned()).unwrap_err();
    assert!(matches!(error, RuntimeConfigError::ReadFile { .. }));
}

#[test]
fn multiple_workspace_disks_select_matching_disk_and_verity_metadata() {
    let config = SandboxRuntimeConfig::parse_json(
        &json!({
            "default_profile": "standard",
            "standard": {
                "runtime_image": RUNTIME_IMAGE,
                "workspace_disks": [
                    {
                        "workspace_image": SYSTEMD_WORKSPACE_IMAGE,
                        "disk_image": SYSTEMD_DISK_IMAGE,
                        "verity_root_hash": ROOT_HASH_A,
                        "verity_salt": SALT_A
                    },
                    {
                        "workspace_image": PLAIN_WORKSPACE_IMAGE,
                        "disk_image": PLAIN_DISK_IMAGE,
                        "verity_root_hash": ROOT_HASH_B,
                        "verity_salt": SALT_B
                    }
                ]
            }
        })
        .to_string(),
    )
    .unwrap();
    let runtime = config.standard_runtime(&test_images()).unwrap().unwrap();
    assert!(runtime.boots(SYSTEMD_WORKSPACE_IMAGE));
    assert!(runtime.boots(PLAIN_WORKSPACE_IMAGE));

    let base_opts = |image: &str| {
        TemplateOpts {
        name: "tmpl-multi-disk".into(),
        environment_id: "be31063a-8ec8-46d5-aa17-75cda1729370".into(),
        organization_id: "0b6f0c55-3a9e-4f3e-9c55-9f6a3c1d2e7f".into(),
        image: image.into(),
        support_image: "registry.example.invalid/codewire/daemon@sha256:3333333333333333333333333333333333333333333333333333333333333333".into(),
        runtime_profile: RUNTIME_PROFILE_STANDARD.into(),
        workspace_binding_url: "https://codewire-orchestration-workspace-binding.dev.svc.cluster.local:8087".into(),
        server_namespace: "dev".into(),
        cpu_millicores: 2000,
        memory_mib: 8192,
        disk_gib: 120,
        workspace_storage_class: "linstor-local".into(),
        hosted_egress: Some(test_egress()),
        standard_runtime: Some(runtime.clone()),
        ..Default::default()
    }
    };

    let systemd_pod = render_sandbox_template("dev-sandboxes", &base_opts(SYSTEMD_WORKSPACE_IMAGE));
    let plain_pod = render_sandbox_template("dev-sandboxes", &base_opts(PLAIN_WORKSPACE_IMAGE));

    assert_eq!(
        systemd_pod["spec"]["podTemplate"]["spec"]["volumes"][0]["image"]["reference"],
        SYSTEMD_DISK_IMAGE
    );
    assert_eq!(
        plain_pod["spec"]["podTemplate"]["spec"]["volumes"][0]["image"]["reference"],
        PLAIN_DISK_IMAGE
    );

    let env_value = |doc: &serde_json::Value, key: &str| -> String {
        doc["spec"]["podTemplate"]["spec"]["containers"][0]["env"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["name"] == key)
            .and_then(|entry| entry["value"].as_str())
            .unwrap()
            .to_owned()
    };
    assert_eq!(
        env_value(&systemd_pod, "CODEWIRE_WORKSPACE_INIT"),
        "systemd"
    );
    assert_eq!(
        env_value(&systemd_pod, "CODEWIRE_IMAGE_DISK_ID"),
        ROOT_HASH_A
    );
    assert_eq!(
        env_value(&systemd_pod, "CODEWIRE_IMAGE_DISK_BUILD_ID"),
        SALT_A
    );
    assert_eq!(env_value(&plain_pod, "CODEWIRE_WORKSPACE_INIT"), "image");
    assert_eq!(env_value(&plain_pod, "CODEWIRE_IMAGE_DISK_ID"), ROOT_HASH_B);
    assert_eq!(
        env_value(&plain_pod, "CODEWIRE_IMAGE_DISK_BUILD_ID"),
        SALT_B
    );
}

#[test]
fn standard_runtime_returns_err_instead_of_panicking_on_mutated_config() {
    let mut config = SandboxRuntimeConfig::parse_json(&sample_json()).unwrap();
    config.standard.as_mut().unwrap().runtime_image = "not-pinned:latest".into();
    let error = config.standard_runtime(&test_images()).unwrap_err();
    assert!(matches!(error, RuntimeConfigError::Validation(_)));
}

#[test]
fn per_pool_profile_override_renders_distinct_pools_for_distinct_shapes() {
    let config = SandboxRuntimeConfig::parse_json(
        &json!({
            "default_profile": "standard",
            "standard": {
                "runtime_image": RUNTIME_IMAGE,
                "workspace_disks": [{
                    "workspace_image": SYSTEMD_WORKSPACE_IMAGE,
                    "disk_image": SYSTEMD_DISK_IMAGE,
                    "verity_root_hash": ROOT_HASH_A,
                    "verity_salt": SALT_A
                }]
            },
            "warm_pool": {
                "max_node_percent": 40,
                "pools": [
                    { "cpu_millicores": 1000, "memory_mib": 4096, "disk_gib": 120, "members": 2 },
                    { "cpu_millicores": 2000, "memory_mib": 8192, "disk_gib": 120, "members": 1, "profile": "gvisor" }
                ]
            }
        })
        .to_string(),
    )
    .unwrap();

    let mut cfg = SandboxWorkerCfg {
        sandbox_namespace: "dev-sandboxes".into(),
        credential_runtime: Some(CredentialRuntimeTemplateConfig::synthetic("dev-sandboxes")),
        daemon_image: "registry.example.invalid/codewire/daemon@sha256:2222222222222222222222222222222222222222222222222222222222222222".into(),
        dind_image: "docker.io/library/docker:29.7.1-dind@sha256:3333333333333333333333333333333333333333333333333333333333333333".into(),
        docker_mode: DOCKER_MODE_PROFILE_DEFAULT.into(),
        workspace_storage_class: "linstor-local".into(),
        network_policy_management: "Managed".into(),
        kata_agent_policy_enabled: true,
        api_base_url: "https://codewire-dev.sh".into(),
        coordinator_url: "http://codewire-coordinator.dev.svc.cluster.local:8090".into(),
        pod_namespace: "dev".into(),
        hosted_egress: HostedEgress {
            enabled: true,
            broker: Some(test_egress()),
        },
        ..Default::default()
    };
    cfg.apply_runtime_config(config, &test_images()).unwrap();

    let warm = WarmPoolConfig::from_cfg(&cfg, None).unwrap().unwrap();
    assert_eq!(warm.wanted.max_host_percent, 40);
    assert_eq!(warm.wanted.pools.len(), 2);
    assert_eq!(warm.wanted.pools[0].profile, None);
    assert_eq!(warm.wanted.pools[1].profile.as_deref(), Some("gvisor"));

    let render_cfg = KubernetesRenderConfig::from(&cfg);
    let rendered =
        crate::runtime::kubernetes::warm_pools::render(&render_cfg, "dev-sandboxes", &warm.wanted)
            .unwrap();
    assert_eq!(rendered.pools.len(), 2);
    assert_eq!(
        rendered.pools[0].objects.template["spec"]["podTemplate"]["spec"]["runtimeClassName"],
        "standard"
    );
    assert_eq!(
        rendered.pools[1].objects.template["spec"]["podTemplate"]["spec"]["runtimeClassName"],
        "gvisor"
    );
    assert_ne!(
        rendered.pools[0].objects.name, rendered.pools[1].objects.name,
        "pools with different profiles must render distinct names and revisions"
    );
    assert!(matches!(startup(&cfg, Ok(None)), Startup::Reconcile(_)));
}

#[test]
fn standard_allow_arbitrary_images_defaults_false_and_parses_true() {
    let default_cfg = SandboxRuntimeConfig::parse_json(&sample_json()).unwrap();
    let default_rt = default_cfg
        .standard_runtime(&test_images())
        .unwrap()
        .unwrap();
    assert!(!default_rt.allows_arbitrary_images());
    assert!(!default_rt.uses_oci_pull("ubuntu:24.04"));

    let enabled_cfg = SandboxRuntimeConfig::parse_json(
        &json!({
            "default_profile": "standard",
            "standard": {
                "runtime_image": RUNTIME_IMAGE,
                "allow_arbitrary_images": true,
                "workspace_disks": [{
                    "workspace_image": SYSTEMD_WORKSPACE_IMAGE,
                    "disk_image": SYSTEMD_DISK_IMAGE,
                    "verity_root_hash": ROOT_HASH_A,
                    "verity_salt": SALT_A
                }]
            }
        })
        .to_string(),
    )
    .unwrap();
    let enabled_rt = enabled_cfg
        .standard_runtime(&test_images())
        .unwrap()
        .unwrap();
    assert!(enabled_rt.allows_arbitrary_images());
    assert!(enabled_rt.uses_oci_pull("ubuntu:24.04"));
    assert!(!enabled_rt.uses_oci_pull(SYSTEMD_WORKSPACE_IMAGE));
}

#[test]
fn unified_workspace_disk_boots_systemd_without_legacy_systemd_repository_env() {
    let unified_workspace = format!(
        "registry.example.invalid/codewire/workspace@sha256:{}",
        "9".repeat(64)
    );
    let config = SandboxRuntimeConfig::parse_json(
        &json!({
            "default_profile": "standard",
            "standard": {
                "runtime_image": RUNTIME_IMAGE,
                "workspace_disks": [{
                    "workspace_image": unified_workspace,
                    "disk_image": SYSTEMD_DISK_IMAGE,
                    "verity_root_hash": ROOT_HASH_A,
                    "verity_salt": SALT_A
                }]
            }
        })
        .to_string(),
    )
    .unwrap();
    // RuntimeImages::example() leaves CODEWIRE_SYSTEMD_WORKSPACE_IMAGE_REPOSITORY unset.
    let runtime = config
        .standard_runtime(&RuntimeImages::example())
        .unwrap()
        .unwrap();
    assert!(runtime.boots_systemd());
    assert_eq!(runtime.workspace_init(), "systemd");
    assert_eq!(runtime.workspace_image(), unified_workspace);
}

#[test]
fn confidential_pod_runtime_and_dm_verity_config_validate_cleanly() {
    let catalog_sha = "1".repeat(64);
    let dm_root_hash = "c".repeat(64);
    let valid = SandboxRuntimeConfig::parse_json(
        &json!({
            "default_profile": "standard",
            "standard": {
                "runtime_image": RUNTIME_IMAGE,
                "workspace_disks": [{
                    "workspace_image": SYSTEMD_WORKSPACE_IMAGE,
                    "disk_image": SYSTEMD_DISK_IMAGE,
                    "verity_root_hash": ROOT_HASH_A,
                    "verity_salt": SALT_A,
                    "dm_verity_root_hash": dm_root_hash,
                    "dm_verity_data_blocks": 524288
                }]
            },
            "confidential": {
                "cw_runtime_catalog_sha256": catalog_sha
            }
        })
        .to_string(),
    )
    .unwrap();
    assert_eq!(
        valid.confidential_cw_runtime_catalog_sha256(),
        Some(catalog_sha.as_str())
    );
    let runtime = valid.standard_runtime(&test_images()).unwrap().unwrap();
    let disk = runtime.disk_for(SYSTEMD_WORKSPACE_IMAGE).unwrap();
    assert_eq!(disk.dm_verity_root_hash(), Some(dm_root_hash.as_str()));
    assert_eq!(disk.dm_verity_data_blocks(), Some(524288));

    let invalid_cases = [
        (
            "confidential unknown field",
            json!({
                "default_profile": "commodity",
                "confidential": {
                    "cw_runtime_catalog_sha256": catalog_sha,
                    "extra": 1
                }
            }),
        ),
        (
            "confidential without standard section",
            json!({
                "default_profile": "commodity",
                "confidential": {
                    "cw_runtime_catalog_sha256": catalog_sha
                }
            }),
        ),
        (
            "confidential uppercase digest",
            json!({
                "default_profile": "standard",
                "standard": {
                    "runtime_image": RUNTIME_IMAGE,
                    "workspace_disks": [{
                        "workspace_image": SYSTEMD_WORKSPACE_IMAGE,
                        "disk_image": SYSTEMD_DISK_IMAGE,
                        "verity_root_hash": ROOT_HASH_A,
                        "verity_salt": SALT_A
                    }]
                },
                "confidential": {
                    "cw_runtime_catalog_sha256": "A".repeat(64)
                }
            }),
        ),
        (
            "dm_verity_root_hash without dm_verity_data_blocks",
            json!({
                "default_profile": "standard",
                "standard": {
                    "runtime_image": RUNTIME_IMAGE,
                    "workspace_disks": [{
                        "workspace_image": SYSTEMD_WORKSPACE_IMAGE,
                        "disk_image": SYSTEMD_DISK_IMAGE,
                        "verity_root_hash": ROOT_HASH_A,
                        "verity_salt": SALT_A,
                        "dm_verity_root_hash": dm_root_hash
                    }]
                }
            }),
        ),
        (
            "dm_verity_data_blocks without dm_verity_root_hash",
            json!({
                "default_profile": "standard",
                "standard": {
                    "runtime_image": RUNTIME_IMAGE,
                    "workspace_disks": [{
                        "workspace_image": SYSTEMD_WORKSPACE_IMAGE,
                        "disk_image": SYSTEMD_DISK_IMAGE,
                        "verity_root_hash": ROOT_HASH_A,
                        "verity_salt": SALT_A,
                        "dm_verity_data_blocks": 524288
                    }]
                }
            }),
        ),
        (
            "dm_verity_data_blocks below 2",
            json!({
                "default_profile": "standard",
                "standard": {
                    "runtime_image": RUNTIME_IMAGE,
                    "workspace_disks": [{
                        "workspace_image": SYSTEMD_WORKSPACE_IMAGE,
                        "disk_image": SYSTEMD_DISK_IMAGE,
                        "verity_root_hash": ROOT_HASH_A,
                        "verity_salt": SALT_A,
                        "dm_verity_root_hash": dm_root_hash,
                        "dm_verity_data_blocks": 1
                    }]
                }
            }),
        ),
        (
            "dm_verity_root_hash wrong length",
            json!({
                "default_profile": "standard",
                "standard": {
                    "runtime_image": RUNTIME_IMAGE,
                    "workspace_disks": [{
                        "workspace_image": SYSTEMD_WORKSPACE_IMAGE,
                        "disk_image": SYSTEMD_DISK_IMAGE,
                        "verity_root_hash": ROOT_HASH_A,
                        "verity_salt": SALT_A,
                        "dm_verity_root_hash": "abcd",
                        "dm_verity_data_blocks": 524288
                    }]
                }
            }),
        ),
    ];

    for (label, value) in invalid_cases {
        assert!(
            SandboxRuntimeConfig::parse_json(&value.to_string()).is_err(),
            "{label}: expected error"
        );
    }
}

#[test]
fn validates_browser_preload_warm_pool_rules() {
    let valid = json!({
        "default_profile": "standard",
        "standard": {
            "runtime_image": RUNTIME_IMAGE,
            "workspace_disks": [{
                "workspace_image": SYSTEMD_WORKSPACE_IMAGE,
                "disk_image": SYSTEMD_DISK_IMAGE,
                "verity_root_hash": ROOT_HASH_A,
                "verity_salt": SALT_A
            }]
        },
        "warm_pool": {
            "max_node_percent": 30,
            "pools": [
                { "cpu_millicores": 4000, "memory_mib": 4096, "disk_gib": 120, "members": 2 },
                { "cpu_millicores": 4000, "memory_mib": 4096, "disk_gib": 120, "members": 10, "preload": "browser" }
            ]
        }
    });
    let parsed = SandboxRuntimeConfig::parse_json_with_direct_pool(&valid.to_string(), true)
        .expect("standard direct warm pool with preload=browser should parse");
    let resolved = parsed.resolved_warm_pools().unwrap();
    assert_eq!(resolved.pools.len(), 2);
    assert!(!resolved.pools[0].prewarm_browser);
    assert!(resolved.pools[1].prewarm_browser);

    // Rejected when direct warm pools are disabled.
    assert!(SandboxRuntimeConfig::parse_json_with_direct_pool(&valid.to_string(), false).is_err());

    // Rejected on gvisor profile, unknown preload value, or duplicate (shape, profile, preload).
    let invalid_cases = [
        json!({
            "default_profile": "standard",
            "standard": {
                "runtime_image": RUNTIME_IMAGE,
                "workspace_disks": [{
                    "workspace_image": SYSTEMD_WORKSPACE_IMAGE,
                    "disk_image": SYSTEMD_DISK_IMAGE,
                    "verity_root_hash": ROOT_HASH_A,
                    "verity_salt": SALT_A
                }]
            },
            "warm_pool": {
                "pools": [
                    { "cpu_millicores": 4000, "memory_mib": 4096, "disk_gib": 120, "members": 2, "profile": "gvisor", "preload": "browser" }
                ]
            }
        }),
        json!({
            "default_profile": "standard",
            "standard": {
                "runtime_image": RUNTIME_IMAGE,
                "workspace_disks": [{
                    "workspace_image": SYSTEMD_WORKSPACE_IMAGE,
                    "disk_image": SYSTEMD_DISK_IMAGE,
                    "verity_root_hash": ROOT_HASH_A,
                    "verity_salt": SALT_A
                }]
            },
            "warm_pool": {
                "pools": [
                    { "cpu_millicores": 4000, "memory_mib": 4096, "disk_gib": 120, "members": 2, "preload": "desktop" }
                ]
            }
        }),
        json!({
            "default_profile": "standard",
            "standard": {
                "runtime_image": RUNTIME_IMAGE,
                "workspace_disks": [{
                    "workspace_image": SYSTEMD_WORKSPACE_IMAGE,
                    "disk_image": SYSTEMD_DISK_IMAGE,
                    "verity_root_hash": ROOT_HASH_A,
                    "verity_salt": SALT_A
                }]
            },
            "warm_pool": {
                "pools": [
                    { "cpu_millicores": 4000, "memory_mib": 4096, "disk_gib": 120, "members": 2, "preload": "browser" },
                    { "cpu_millicores": 4000, "memory_mib": 4096, "disk_gib": 120, "members": 4, "preload": "browser" }
                ]
            }
        }),
    ];
    for case in invalid_cases {
        assert!(
            SandboxRuntimeConfig::parse_json_with_direct_pool(&case.to_string(), true).is_err()
        );
    }
}
