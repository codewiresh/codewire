use super::*;
use crate::sandbox::shadow_warm_pool_name;
use crate::sandbox::template::{
    CpuSharingRatio, CredentialRuntimeTemplateConfig, DOCKER_MODE_GUEST_DIND, GatewayPeer,
    HostedEgressTemplate, MemorySharingRatio, RUNTIME_PROFILE_COMMODITY, RUNTIME_PROFILE_RUNC,
    RUNTIME_PROFILE_STANDARD, StandardRuntime,
};

const NAMESPACE: &str = "dev-sandboxes";
const WORKSPACE_IMAGE: &str = "registry.example.invalid/codewire/workspace@sha256:1111111111111111111111111111111111111111111111111111111111111111";
const SUPPORT_IMAGE: &str = "registry.example.invalid/codewire/daemon@sha256:2222222222222222222222222222222222222222222222222222222222222222";
const DIND_IMAGE: &str = "docker.io/library/docker:29.7.1-dind@sha256:3333333333333333333333333333333333333333333333333333333333333333";
const BINDING_URL: &str =
    "https://codewire-orchestration-workspace-binding.dev.svc.cluster.local:8087";

fn shape(cpu_millicores: i64, memory_mib: i64, disk_gib: i64) -> WorkspaceShape {
    WorkspaceShape {
        cpu_millicores,
        memory_mib,
        disk_gib,
    }
}

/// Owner shapes, 2026-10-02.
fn owner_shapes() -> [WorkspaceShape; 2] {
    [shape(1000, 4096, 10), shape(2000, 8192, 10)]
}

fn pool_opts() -> TemplateOpts {
    TemplateOpts {
        image: WORKSPACE_IMAGE.into(),
        support_image: SUPPORT_IMAGE.into(),
        dind_image: DIND_IMAGE.into(),
        runtime_profile: RUNTIME_PROFILE_COMMODITY.into(),
        docker_mode: DOCKER_MODE_GUEST_DIND.into(),
        credential_runtime: Some(CredentialRuntimeTemplateConfig::synthetic(NAMESPACE)),
        workspace_binding_url: BINDING_URL.into(),
        api_base_url: "https://codewire-dev.sh".into(),
        server_namespace: "dev".into(),
        cpu_millicores: 1000,
        memory_mib: 4096,
        disk_gib: 10,
        workspace_storage_class: "linstor-local".into(),
        ..Default::default()
    }
}

/// #3635: a ratio change is a new revision, and with it a new pool beside the
/// old one (#3572), for the same shape.
#[test]
fn a_cpu_sharing_change_is_a_new_pool_revision_of_the_same_shape() {
    let dedicated = pool_opts();
    let shared = TemplateOpts {
        cpu_sharing: CpuSharingRatio::parse(Some("2")).unwrap(),
        ..pool_opts()
    };
    assert_eq!(WorkspaceShape::of(&dedicated), WorkspaceShape::of(&shared));
    let (dedicated, shared) = (render(&dedicated), render(&shared));
    assert_ne!(dedicated.revision, shared.revision);
    assert_ne!(dedicated.name, shared.name);
    let workspace = &shared.template["spec"]["podTemplate"]["spec"]["containers"][0];
    assert_eq!(workspace["name"], "workspace");
    assert_eq!(workspace["resources"]["requests"]["cpu"], "500m");
    assert_eq!(workspace["resources"]["limits"]["cpu"], "1000m");
}

fn render(opts: &TemplateOpts) -> WarmPoolObjects {
    render_warm_pool(NAMESPACE, opts, false).unwrap()
}

fn key(shape: WorkspaceShape, storage_class: &str, sandbox: &str, server: &str) -> WarmPoolKey {
    WarmPoolKey::new(shape, storage_class, sandbox, server).unwrap()
}

/// Any template revision; the name hashes it with the placement.
const REVISION: &str = "24783b75950cd80a796fab88ea9514f59f8d2753fb7de7158998739b76e09c73";

#[test]
fn pool_names_are_the_exact_shape_and_a_placement_and_revision_hash() {
    let [small, large] = owner_shapes();
    let name = key(small, "linstor-local", NAMESPACE, "dev").name(REVISION);
    let suffix = name
        .strip_prefix("cw-pool-1000m-4096mi-10gi-")
        .expect("shape in the name");
    assert_eq!(suffix.len(), 8);
    assert!(
        suffix
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    );
    assert!(is_warm_pool_name(&name));
    assert_eq!(
        name,
        key(small, "linstor-local", NAMESPACE, "dev").name(REVISION)
    );
    assert!(
        key(large, "linstor-local", NAMESPACE, "dev")
            .name(REVISION)
            .starts_with("cw-pool-2000m-8192mi-10gi-")
    );

    // Each placement input and the revision change the hash; the shape alone
    // does not (#3572).
    let placements = [
        key(small, "linstor-local", NAMESPACE, "dev").name("another revision"),
        key(small, "linstor-local", NAMESPACE, "dev").name(REVISION),
        key(small, "local-path", NAMESPACE, "dev").name(REVISION),
        key(small, "linstor-local", "prod-sandboxes", "dev").name(REVISION),
        key(small, "linstor-local", NAMESPACE, "prod").name(REVISION),
    ];
    let hashes: std::collections::BTreeSet<_> = placements
        .iter()
        .map(|name| &name[name.len() - 8..])
        .collect();
    assert_eq!(hashes.len(), placements.len());
    let hash = |name: String| name[name.len() - 8..].to_owned();
    assert_eq!(
        hash(key(small, "linstor-local", NAMESPACE, "dev").name(REVISION)),
        hash(key(large, "linstor-local", NAMESPACE, "dev").name(REVISION)),
    );

    // The longest valid name fits a Kubernetes label value.
    let max = i64::from(i32::MAX);
    let longest = key(shape(max, max, max), "linstor-local", NAMESPACE, "dev").name(REVISION);
    assert!(longest.len() <= 63, "{longest}");
    assert!(is_warm_pool_name(&longest));
}

#[test]
fn pool_shapes_and_placements_are_validated() {
    let valid = shape(1000, 4096, 10);
    for bad in [
        shape(0, 4096, 10),
        shape(1000, 0, 10),
        shape(1000, 4096, 0),
        shape(-1, 4096, 10),
        shape(i64::from(i32::MAX) + 1, 4096, 10),
    ] {
        assert!(
            WarmPoolKey::new(bad, "linstor-local", NAMESPACE, "dev").is_err(),
            "{bad:?}"
        );
    }
    for (storage_class, sandbox, server) in [
        ("", NAMESPACE, "dev"),
        ("linstor-local", "", "dev"),
        ("linstor-local", NAMESPACE, ""),
        ("Linstor", NAMESPACE, "dev"),
        ("linstor-local", "dev sandboxes", "dev"),
        ("linstor-local", NAMESPACE, "-dev"),
    ] {
        assert!(WarmPoolKey::new(valid, storage_class, sandbox, server).is_err());
    }
}

/// Old releases named their shared pools `sandbox-warmpool-workspace*`, and
/// environment claims use `shadow-pool-*`. Neither family can
/// be a warm pool name, and no warm pool name is in either family.
#[test]
fn pool_names_are_disjoint_from_shadow_and_legacy_pools() {
    for shape in owner_shapes() {
        let name = key(shape, "linstor-local", NAMESPACE, "dev").name(REVISION);
        assert!(!name.starts_with("shadow-pool-"));
        assert!(!name.starts_with("sandbox-warmpool-"));
        assert!(!is_warm_pool_name(&shadow_warm_pool_name(&name)));
    }
    for other in [
        "shadow-pool-workspace-3d6bb495-efac-419f-bf3a-91696e7c7ca4",
        "sandbox-warmpool-workspace-5513aec3",
        "sandbox-warmpool-workspace-2000m-4096mib-10gib-e1354543",
        "workspace-3d6bb495-efac-419f-bf3a-91696e7c7ca4",
    ] {
        assert!(!is_warm_pool_name(other), "{other}");
    }
    for malformed in [
        "cw-pool-1000m-4096mi-10gi",
        "cw-pool-1000m-4096mi-10gi-0123456",
        "cw-pool-1000m-4096mi-10gi-012345678",
        "cw-pool-1000m-4096mi-10gi-0123456G",
        "cw-pool-1000m-4096mi-10gi-0123ABCD",
        "cw-pool-01000m-4096mi-10gi-01234567",
        "cw-pool-0m-4096mi-10gi-01234567",
        "cw-pool-1000-4096mi-10gi-01234567",
        "cw-pool-1000m-4096mib-10gib-01234567",
        "cw-pool-1000m-4096mi-10gi-extra-01234567",
        "cw-pool-2147483648m-4096mi-10gi-01234567",
        "xcw-pool-1000m-4096mi-10gi-01234567",
    ] {
        assert!(!is_warm_pool_name(malformed), "{malformed}");
    }
}

#[test]
fn pool_template_carries_name_revision_and_identity_free_labels() {
    let objects = render(&pool_opts());
    let template = &objects.template;
    assert_eq!(objects.name, objects.key.name(&objects.revision));
    assert_eq!(template["kind"], "SandboxTemplate");
    assert_eq!(template["metadata"]["name"], objects.name);
    assert_eq!(template["metadata"]["namespace"], NAMESPACE);
    assert_eq!(
        template["metadata"]["labels"],
        json!({
            "app.kubernetes.io/managed-by": "codewire",
            "codewire.sh/type": "workspace-pool",
        })
    );
    assert_eq!(
        template["metadata"]["annotations"],
        json!({ POOL_REVISION_ANNOTATION: objects.revision })
    );
    assert_eq!(objects.revision, pool_revision(&template["spec"]));
    assert_eq!(objects.revision.len(), 64);
    let text = format!("{template}");
    assert!(!text.contains("codewire.sh/environment-id"));
    assert!(!text.contains("codewire.sh/org-id"));
}

/// The pool template is the per-environment identity-free rendering of the
/// same shape: only the environment's own name differs (invariant 10).
#[test]
fn pool_spec_equals_each_environment_rendering_of_its_shape() {
    for shape in owner_shapes() {
        let opts = TemplateOpts {
            cpu_millicores: shape.cpu_millicores,
            memory_mib: shape.memory_mib,
            disk_gib: shape.disk_gib,
            ..pool_opts()
        };
        let pool = render(&opts);
        for environment in [
            TemplateOpts {
                name: "workspace-3d6bb495-efac-419f-bf3a-91696e7c7ca4".into(),
                environment_id: "3d6bb495-efac-419f-bf3a-91696e7c7ca4".into(),
                organization_id: "76169e1f-3bbf-46be-96e0-cac68e0ac910".into(),
                operation_generation: 7,
                ..opts.clone()
            },
            TemplateOpts {
                name: "workspace-1d2e3f4a-5b6c-4d7e-8f90-a1b2c3d4e5f6".into(),
                environment_id: "1d2e3f4a-5b6c-4d7e-8f90-a1b2c3d4e5f6".into(),
                organization_id: "org-other".into(),
                operation_generation: 12,
                projection_selection_sha256: Some([0x11; 32]),
                managed_credential_clients:
                    codewire_access::ManagedCredentialClients::from_profile_slots([
                        "codex",
                        "openai",
                        "anthropic",
                        "ssh",
                        "github",
                    ])
                    .unwrap(),
                ..opts.clone()
            },
        ] {
            let rendered = render_sandbox_template(NAMESPACE, &environment);
            assert_eq!(
                rendered["spec"],
                without_revision_marker(&pool.template["spec"])
            );
            assert_eq!(pool_revision(&rendered["spec"]), pool.revision);
            assert_eq!(rendered["metadata"]["labels"], json!({}));
        }
    }
}

#[test]
fn each_image_digest_changes_the_revision() {
    let base = render(&pool_opts()).revision;
    let digest = "4444444444444444444444444444444444444444444444444444444444444444";
    let changed = [
        TemplateOpts {
            image: format!("registry.example.invalid/codewire/workspace@sha256:{digest}"),
            ..pool_opts()
        },
        TemplateOpts {
            dind_image: format!("docker.io/library/docker:29.7.1-dind@sha256:{digest}"),
            ..pool_opts()
        },
        TemplateOpts {
            support_image: format!("registry.example.invalid/codewire/daemon@sha256:{digest}"),
            ..pool_opts()
        },
    ];
    let mut revisions = std::collections::BTreeSet::from([base.clone()]);
    for opts in changed {
        let objects = render(&opts);
        assert_ne!(objects.revision, base);
        // A new revision is a new pool beside the old one, of the same shape
        // (#3572).
        let previous = render(&pool_opts());
        assert_ne!(objects.name, previous.name);
        assert_eq!(
            warm_pool_name_shape(&objects.name),
            warm_pool_name_shape(&previous.name)
        );
        revisions.insert(objects.revision);
    }
    assert_eq!(revisions.len(), 4);

    // The runc profile copies the daemon with an init container; its image
    // is the support image too.
    let runc = TemplateOpts {
        runtime_profile: RUNTIME_PROFILE_RUNC.into(),
        ..pool_opts()
    };
    let runc_changed = TemplateOpts {
        support_image: format!("registry.example.invalid/codewire/daemon@sha256:{digest}"),
        ..runc.clone()
    };
    assert_ne!(render(&runc).revision, render(&runc_changed).revision);
}

#[test]
fn revision_ignores_key_order() {
    let mut forward = serde_json::Map::new();
    forward.insert("a".into(), json!(1));
    forward.insert("b".into(), json!({ "y": 2, "x": 3 }));
    let mut backward = serde_json::Map::new();
    backward.insert("b".into(), json!({ "x": 3, "y": 2 }));
    backward.insert("a".into(), json!(1));
    assert_eq!(
        pool_revision(&Value::Object(forward)),
        pool_revision(&Value::Object(backward))
    );
}

#[test]
fn pool_inputs_carry_no_environment_identity() {
    assert!(validate_pool_template_opts(&pool_opts()).is_ok());
    let base = pool_opts;
    let environment_state = [
        TemplateOpts {
            name: "workspace-env".into(),
            ..base()
        },
        TemplateOpts {
            environment_id: "3d6bb495-efac-419f-bf3a-91696e7c7ca4".into(),
            ..base()
        },
        TemplateOpts {
            organization_id: "org".into(),
            ..base()
        },
        TemplateOpts {
            operation_generation: 7,
            ..base()
        },
        TemplateOpts {
            projection_selection_sha256: Some([0x11; 32]),
            ..base()
        },
        TemplateOpts {
            managed_credential_clients:
                codewire_access::ManagedCredentialClients::from_profile_slots(["github"]).unwrap(),
            ..base()
        },
        TemplateOpts {
            confidential_storage_manifest_uri: "kbs:///synthetic".into(),
            ..base()
        },
        // Without a binding listener there is nothing to bind a member to.
        TemplateOpts {
            workspace_binding_url: String::new(),
            ..base()
        },
    ];
    for opts in environment_state {
        assert!(
            render_warm_pool(NAMESPACE, &opts, false).is_err(),
            "{opts:?}"
        );
    }
}

#[test]
fn confidential_is_never_pooled() {
    let confidential = TemplateOpts {
        runtime_profile: RUNTIME_PROFILE_CONFIDENTIAL.into(),
        ..pool_opts()
    };
    let error = render_warm_pool(NAMESPACE, &confidential, true).unwrap_err();
    assert!(error.to_string().contains("confidential"), "{error}");
}

#[test]
fn pool_images_must_be_digest_pinned_outside_diagnostic_runtimes() {
    let tagged = [
        TemplateOpts {
            image: "registry.example.invalid/codewire/workspace:main".into(),
            ..pool_opts()
        },
        TemplateOpts {
            dind_image: "docker.io/library/docker:29.7.1-dind".into(),
            ..pool_opts()
        },
        TemplateOpts {
            support_image: "registry.example.invalid/codewire/daemon:main-4b5b65d".into(),
            ..pool_opts()
        },
        TemplateOpts {
            support_image: "registry.example.invalid/codewire/daemon@sha256:short".into(),
            ..pool_opts()
        },
        TemplateOpts {
            runtime_profile: RUNTIME_PROFILE_RUNC.into(),
            support_image: "git.example.com/codewire/daemon:local".into(),
            ..pool_opts()
        },
    ];
    for opts in tagged {
        let error = render_warm_pool(NAMESPACE, &opts, false).unwrap_err();
        assert!(error.to_string().contains("digest-pinned"), "{error}");
        assert!(render_warm_pool(NAMESPACE, &opts, true).is_ok());
    }
    // A tag plus digest is pinned.
    let tag_and_digest = TemplateOpts {
        support_image: format!(
            "registry.example.invalid/codewire/daemon:main-4b5b65d@sha256:{}",
            "5".repeat(64)
        ),
        ..pool_opts()
    };
    assert!(render_warm_pool(NAMESPACE, &tag_and_digest, false).is_ok());
}

#[test]
fn warm_pool_shapes_parse_exact_shapes_and_member_counts() {
    assert_eq!(parse_warm_pool_shapes("").unwrap(), []);
    assert_eq!(parse_warm_pool_shapes("  ").unwrap(), []);
    assert_eq!(
        parse_warm_pool_shapes(" 1000m/4096Mi/10Gi=2 , 2000m/8192Mi/10Gi=0").unwrap(),
        [
            ConfiguredShape {
                shape: shape(1000, 4096, 10),
                members: 2,
            },
            ConfiguredShape {
                shape: shape(2000, 8192, 10),
                members: 0,
            },
        ]
    );
    assert_eq!(
        parse_warm_pool_shapes("500m/1024Mi/5Gi=16").unwrap()[0].members,
        MAX_POOL_MEMBERS
    );
    for invalid in [
        "1000m/4096Mi/10Gi",
        "1000m/4096Mi/10Gi=",
        "1000m/4096Mi/10Gi=257",
        "1000m/4096Mi/10Gi=-1",
        "1000m/4096Mi/10Gi=02",
        "1/4096Mi/10Gi=1",
        "1000m/4Gi/10Gi=1",
        "1000m/4096Mi/10G=1",
        "1000m/4096Mi=1",
        "1000m/4096Mi/10Gi/1Gi=1",
        "0m/4096Mi/10Gi=1",
        "01000m/4096Mi/10Gi=1",
        "1000m/4096Mi/0Gi=1",
        "1000m/4096Mi/10Gi=1,",
        "1000m/4096Mi/10Gi=1,1000m/4096Mi/10Gi=2",
        "4294967296m/4096Mi/10Gi=1",
        "1000m / 4096Mi / 10Gi=1",
    ] {
        assert!(
            parse_warm_pool_shapes(invalid).is_err(),
            "{invalid:?} must be refused"
        );
    }
}

#[test]
fn shape_labels_and_pool_names_round_trip() {
    let [small, large] = owner_shapes();
    assert_eq!(shape_label(small), "1000m-4096mi-10gi");
    for shape in [small, large] {
        let name = key(shape, "linstor-local", NAMESPACE, "dev").name(REVISION);
        assert_eq!(warm_pool_name_shape(&name), Some(shape));
    }
    assert_eq!(warm_pool_name_shape("shadow-pool-workspace-env"), None);
    assert_eq!(warm_pool_name_shape("cw-pool-1000m-4096mi-10gi"), None);
}

#[test]
fn pool_labels_select_only_codewire_pools() {
    use std::collections::BTreeMap;
    assert_eq!(
        pool_label_selector(),
        "app.kubernetes.io/managed-by=codewire,codewire.sh/type=workspace-pool"
    );
    let labels = |pairs: &[(&str, &str)]| -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
            .collect()
    };
    let pool = labels(&[
        ("app.kubernetes.io/managed-by", "codewire"),
        ("codewire.sh/type", "workspace-pool"),
        (TEMPLATE_REF_HASH_LABEL, "0f0f0f0f"),
    ]);
    assert!(has_pool_labels(Some(&pool)));
    assert!(!has_pool_labels(Some(&labels(&[(
        "codewire.sh/type",
        "workspace-pool"
    )]))));
    assert!(!has_pool_labels(None));
}

/// mount-workspace's state is exactly the two the renderer emits, and a
/// standard pool member's VM state the one it emits, so a later edit cannot
/// widen either silently.
#[test]
fn the_admission_policy_admits_only_the_rendered_states() {
    let policy = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../deployments/k8s/orchestration/warm-pool-authz.yaml"
    ))
    .expect("warm-pool admission policy");
    // The removed whole-volume layout's states are not admitted (#4026, #4960).
    use crate::sandbox::template::WorkspaceVolume;
    let states = format!(
        "c.command[4] in ['{}', '{}'] && !has(c.args)",
        WorkspaceVolume::New.argument(),
        WorkspaceVolume::Existing.argument()
    );
    assert_eq!(
        states,
        "c.command[4] in ['new-subfolder', 'existing-subfolder'] && !has(c.args)"
    );
    assert!(policy.contains(&states), "policy lost {states}");
    // A standard pool member's VM is new (#5602): that one clause is the
    // only 'new' the policy may hold.
    let vm_state = "e.name == 'CODEWIRE_VM_STATE' && has(e.value) && e.value == 'new'";
    for (removed, allowed) in [
        ("'new'", policy.matches(vm_state).count()),
        ("'existing'", 0),
    ] {
        assert_eq!(
            policy.matches(removed).count(),
            allowed,
            "the policy admits the removed state {removed}"
        );
    }
}

/// The admission policies pin what this renderer produces; drift in either
/// fails here first.
#[test]
fn the_admission_policy_pins_the_renderer() {
    let policy = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../deployments/k8s/orchestration/warm-pool-authz.yaml"
    ))
    .expect("warm-pool admission policy");
    for fragment in [
        format!("object.spec.replicas <= {MAX_POOL_MEMBERS}"),
        format!("'{POOL_REVISION_ANNOTATION}' in object.metadata.annotations"),
        format!("object.metadata.labels['codewire.sh/type'] == '{WARM_POOL_TYPE}'"),
        format!("request.name.startsWith('{WARM_POOL_NAME_PREFIX}')"),
        "object.spec.updateStrategy.type == 'Recreate'".to_owned(),
        format!(
            "variables.pod.runtimeClassName != '{}'",
            crate::sandbox::template::RUNTIME_CLASS_CONFIDENTIAL
        ),
        // Confidential claims, whatever their class, are never pooled
        // (codewire#2321); a Block claim is commodity's (codewire#3718).
        "(!has(t.spec.accessModes) || !('ReadWriteOncePod' in t.spec.accessModes))".to_owned(),
        format!(
            "c.name == '{}' && size(c.volumeDevices) == 1",
            crate::sandbox::template::MOUNT_WORKSPACE_CONTAINER
        ),
    ] {
        assert!(policy.contains(&fragment), "policy lost {fragment}");
    }
    // The policy's name pattern accepts exactly the names the renderer emits.
    let pattern = "^cw-pool-[1-9][0-9]{0,9}m-[1-9][0-9]{0,9}mi-[1-9][0-9]{0,9}gi-[0-9a-f]{8}$";
    assert!(policy.contains(pattern));
    for shape in owner_shapes() {
        let name = key(shape, "linstor-local", NAMESPACE, "dev").name(REVISION);
        assert!(is_warm_pool_name(&name));
        let (_, hash) = name.rsplit_once('-').unwrap();
        assert_eq!(hash.len(), 8);
    }
    let rendered = render(&pool_opts());
    // A pool claim is never the confidential shape the policy refuses: a
    // commodity Block volume, ReadWriteOnce (codewire#3718).
    let claims = rendered.template["spec"]["volumeClaimTemplates"]
        .as_array()
        .expect("pool workspace claim");
    assert!(!claims.is_empty());
    for claim in claims {
        assert_eq!(claim["spec"]["volumeMode"], "Block");
        assert_eq!(
            claim["spec"]["accessModes"],
            serde_json::json!(["ReadWriteOnce"])
        );
    }
    // The policy runs mount-workspace only as its rendered script
    // (codewire#3718): the two must stay byte-for-byte equal.
    let script = serde_saphyr::from_multiple::<serde_json::Value>(&policy)
        .unwrap()
        .into_iter()
        .filter(|document| {
            document["kind"] == "ValidatingAdmissionPolicy"
                && document["metadata"]["name"] == "codewire-orchestration-warm-pool-template"
        })
        .flat_map(|document| document["spec"]["variables"].as_array().cloned().unwrap())
        .find(|variable| variable["name"] == "mountWorkspaceScript")
        .and_then(|variable| variable["expression"].as_str().map(str::to_owned))
        .expect("the policy names mount-workspace's script");
    assert_eq!(
        script,
        format!(
            "r'''{}'''",
            crate::sandbox::template::MOUNT_WORKSPACE_SCRIPT
        )
    );
    assert!(policy.contains("c.command[2] == variables.mountWorkspaceScript"));
    // Only mount-workspace holds the device, as the policy requires.
    let pod_spec = &rendered.template["spec"]["podTemplate"]["spec"];
    assert!(
        pod_spec["containers"]
            .as_array()
            .unwrap()
            .iter()
            .all(|container| container.get("volumeDevices").is_none())
    );
    let holders: Vec<_> = pod_spec["initContainers"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|init| init.get("volumeDevices").is_some())
        .map(|init| (init["name"].clone(), init["volumeDevices"].clone()))
        .collect();
    assert_eq!(
        holders,
        [(
            serde_json::json!(crate::sandbox::template::MOUNT_WORKSPACE_CONTAINER),
            serde_json::json!([{
                "name": "workspace",
                "devicePath": crate::sandbox::template::MOUNT_WORKSPACE_DEVICE_PATH,
            }]),
        )]
    );
    assert_eq!(
        rendered.template["spec"]["podTemplate"]["spec"]["serviceAccountName"],
        "codewire-sandbox"
    );
    assert_eq!(
        rendered.template["spec"]["podTemplate"]["spec"]["automountServiceAccountToken"],
        false
    );
    // codewire#3626: exactly one rule, orchestration's identity in one AND-ed
    // peer, on TCP 7777 and 2222 only. Previews and world UDP stay in the
    // per-environment policies.
    assert_eq!(
        rendered.template["spec"]["networkPolicy"]["ingress"],
        serde_json::json!([{
            "from": [{
                "namespaceSelector": { "matchLabels": { "kubernetes.io/metadata.name": "dev" } },
                "podSelector": { "matchLabels": {
                    "app.kubernetes.io/name": "codewire",
                    "app.kubernetes.io/component": "orchestration",
                } },
            }],
            "ports": [
                { "protocol": "TCP", "port": 7777 },
                { "protocol": "TCP", "port": 2222 },
            ],
        }])
    );
    // Review M2: the template policy is an allowlist, so everything the
    // renderer emits must be on it.
    let pod = &rendered.template["spec"]["podTemplate"]["spec"];
    assert_eq!(pod["runtimeClassName"], "commodity");
    // Every commodity memory tier a pool can render.
    assert!(policy.contains(r#"expression: "['commodity', 'commodity-32g']""#));
    for (memory_mib, class) in [(16 * 1024, "commodity"), (32 * 1024, "commodity-32g")] {
        assert_eq!(
            crate::sandbox::template::commodity_runtime_class(memory_mib),
            class
        );
    }
    let containers = pod["containers"]
        .as_array()
        .unwrap()
        .iter()
        .chain(pod["initContainers"].as_array().into_iter().flatten());
    for container in containers {
        for entry in container["env"].as_array().into_iter().flatten() {
            let name = entry["name"].as_str().unwrap();
            assert!(policy.contains(&format!("'{name}'")), "policy lacks {name}");
        }
    }
    assert!(policy.contains(&format!("'{POOL_REVISION_ENV}'")));
    for volume in pod["volumes"].as_array().unwrap() {
        let source = volume
            .as_object()
            .unwrap()
            .keys()
            .find(|key| *key != "name")
            .unwrap();
        assert!(
            ["image", "emptyDir", "configMap", "projected"].contains(&source.as_str()),
            "policy refuses {source}"
        );
        for projected in volume["projected"]["sources"]
            .as_array()
            .into_iter()
            .flatten()
        {
            let audience = projected["serviceAccountToken"]["audience"]
                .as_str()
                .unwrap();
            assert!(
                policy.contains(&format!("'{audience}'")),
                "policy lacks {audience}"
            );
        }
    }
}

/// codewire#3318: the template admission policy binds egress to an
/// allowlist. Every rule the renderer can emit for a warm pool (all optional
/// peers on, hosted and Kind ingress) must be on it, spelled exactly as the
/// policy builds its `namespace|label=value|PROTOCOL/port` keys.
#[test]
fn the_admission_policy_admits_every_rendered_egress_rule() {
    let policy = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../deployments/k8s/orchestration/warm-pool-authz.yaml"
    ))
    .expect("warm-pool admission policy");
    let kind_e2e = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../tests/e2e/kind/kustomization.yaml"
    ))
    .expect("Kind e2e kustomization");
    let full = |ingress_namespace: &str, ingress_pod_name: &str| TemplateOpts {
        udp_relay_allocator_egress_enabled: true,
        kata_coco_kbs_url: "https://codewire-trustee-kbs.codewire-trustee.svc.cluster.local:8080"
            .into(),
        ingress_namespace: ingress_namespace.into(),
        ingress_pod_name: ingress_pod_name.into(),
        ..pool_opts()
    };
    // Warm-pool egress admits no Trustee peer. The policy names the KBS once,
    // in `kbsPeer`, which only a per-environment confidential template's rule
    // reads (#5002); the Kind proof refuses it on a pool.
    assert_eq!(
        policy.matches("codewire-trustee").count(),
        1,
        "the Trustee is named only as kbsPeer"
    );
    assert!(
        policy.contains("- name: kbsPeer\n      expression: \"['codewire-trustee', 'TCP/8080']\"")
    );
    assert!(policy.contains(
        "(variables.environmentTemplate && has(variables.pod.runtimeClassName) && \
         variables.pod.runtimeClassName == 'confidential' &&"
    ));
    // Without Pod labels in kbsPeer the KBS rule is namespace-only; with
    // them it names exactly those labels (#4000).
    assert!(policy.contains("(size(variables.kbsPeer) == 2 ? !has(r.to[0].podSelector) :"));
    assert!(
        policy.contains("size(r.to[0].podSelector.matchLabels) == size(variables.kbsPeer) - 2 &&")
    );
    for (opts, ingress_source) in [
        (full("", ""), &policy),
        (full("ingress-nginx", "ingress-nginx"), &kind_e2e),
    ] {
        let rendered = render(&opts);
        let egress = rendered.template["spec"]["networkPolicy"]["egress"]
            .as_array()
            .expect("template egress");
        let mut peers = 0;
        for rule in egress {
            let Some(ports) = rule.get("ports").and_then(Value::as_array) else {
                for peer in rule["to"].as_array().unwrap() {
                    for except in peer["ipBlock"]["except"].as_array().unwrap() {
                        let except = except.as_str().unwrap();
                        assert!(
                            policy.contains(&format!("'{except}'")),
                            "policy lacks {except}"
                        );
                    }
                }
                continue;
            };
            for peer in rule["to"].as_array().unwrap() {
                let namespace =
                    peer["namespaceSelector"]["matchLabels"]["kubernetes.io/metadata.name"]
                        .as_str()
                        .unwrap();
                let labels = peer["podSelector"]["matchLabels"].as_object();
                assert!(labels.is_none_or(|labels| labels.len() == 1), "{peer}");
                let label = labels
                    .and_then(|labels| labels.iter().next())
                    .map(|(key, value)| format!("{key}={}", value.as_str().unwrap()))
                    .unwrap_or_default();
                for port in ports {
                    assert!(port.get("endPort").is_none(), "{port}");
                    let port = format!("{}/{}", port["protocol"].as_str().unwrap(), port["port"]);
                    peers += 1;
                    let admitted = if namespace == opts.server_namespace {
                        policy.contains(&format!("variables.serverNamespace + '|{label}|{port}'"))
                    } else if label.starts_with("app.kubernetes.io/name=") {
                        ingress_source.contains(&format!("'{namespace}|{label}'"))
                            && policy.contains(&format!("variables.ingressPeer + '|{port}'"))
                    } else {
                        policy.contains(&format!("'{namespace}|{label}|{port}'"))
                    };
                    assert!(admitted, "policy refuses {namespace}|{label}|{port}");
                }
            }
        }
        // KBS is configured, but a warm pool is never confidential, so it
        // never renders a Trustee peer and the policy admits none (#3332).
        assert_eq!(peers, 7, "every optional peer rendered");
        assert!(
            !egress
                .iter()
                .any(|rule| rule.to_string().contains("codewire-trustee"))
        );
    }
}

/// Verbatim `v0.4.98` normalized-spec `pool_rollout_family` hash, frozen here
/// to prove that `previous_pool_rollout_family` produces the exact SHA-256
/// stored in live `v0.4.98` Production `warm_pool_slots.rollout_family` rows.
fn v0498_pool_rollout_family(template_spec: &Value, runtime_profile: &str, epoch: &str) -> String {
    let mut spec = without_revision_marker(template_spec);
    let is_standard = runtime_profile == RUNTIME_PROFILE_STANDARD;

    if is_standard
        && let Some(vcts) = spec
            .get_mut("volumeClaimTemplates")
            .and_then(Value::as_array_mut)
    {
        for vct in vcts {
            if vct.pointer("/metadata/name").and_then(Value::as_str) == Some("workspace")
                && let Some(vct_spec) = vct.get_mut("spec").and_then(Value::as_object_mut)
            {
                vct_spec.remove("accessModes");
                vct_spec.remove("volumeMode");
                vct_spec.remove("storageClassName");
                if let Some(requests) = vct_spec
                    .get_mut("resources")
                    .and_then(|r| r.get_mut("requests"))
                    .and_then(Value::as_object_mut)
                {
                    requests.remove("storage");
                }
            }
        }
    }

    if let Some(pod_spec) = spec.pointer_mut("/podTemplate/spec") {
        for field in ["containers", "initContainers"] {
            if let Some(containers) = pod_spec.get_mut(field).and_then(Value::as_array_mut) {
                for container in containers {
                    if let Some(img) = container.get("image").and_then(Value::as_str) {
                        container["image"] = Value::String(strip_image_digest(img).to_owned());
                    }
                    if container.get("name").and_then(Value::as_str) == Some("workspace") {
                        if let Some(requests) = container
                            .pointer_mut("/resources/requests")
                            .and_then(Value::as_object_mut)
                        {
                            requests.remove("cpu");
                            requests.remove("memory");
                        }
                        if is_standard {
                            if let Some(mounts) = container
                                .get_mut("volumeMounts")
                                .and_then(Value::as_array_mut)
                            {
                                for mount in mounts {
                                    if mount.get("name").and_then(Value::as_str)
                                        == Some("runtime-state")
                                        && mount.get("mountPath").and_then(Value::as_str)
                                            == Some(POD_RUNTIME_STATE_MOUNT_PATH)
                                    {
                                        mount["name"] = Value::String("workspace".to_owned());
                                    }
                                }
                            }
                            let is_standard_block_device = container
                                .get("volumeDevices")
                                .and_then(Value::as_array)
                                .is_some_and(|devices| {
                                    devices.len() == 1
                                        && devices[0].get("name").and_then(Value::as_str)
                                            == Some("workspace")
                                        && devices[0].get("devicePath").and_then(Value::as_str)
                                            == Some(POD_RUNTIME_WORKSPACE_BLOCK_DEVICE_PATH)
                                });
                            if is_standard_block_device && let Some(obj) = container.as_object_mut()
                            {
                                obj.remove("volumeDevices");
                            }
                        }
                        if let Some(env) = container.get_mut("env").and_then(Value::as_array_mut) {
                            let is_image_disk = env
                                .iter()
                                .any(|entry| entry["name"] == POD_RUNTIME_IMAGE_DISK_ID_ENV);
                            env.retain(|entry| {
                                !matches!(
                                    entry["name"].as_str(),
                                    Some(name)
                                        if name == POD_RUNTIME_IMAGE_DISK_ID_ENV
                                            || name == POD_RUNTIME_IMAGE_DISK_BUILD_ID_ENV
                                            || name == POD_RUNTIME_IMAGE_DIGEST_ENV
                                            || (is_standard
                                                && name == POD_RUNTIME_WORKSPACE_BLOCK_DEVICE_ENV)
                                )
                            });
                            if is_image_disk {
                                for entry in env.iter_mut() {
                                    if entry["name"] == POD_RUNTIME_WORKSPACE_IMAGE_ENV
                                        && let Some(val) =
                                            entry.get("value").and_then(Value::as_str)
                                    {
                                        entry["value"] =
                                            Value::String(strip_image_digest(val).to_owned());
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        if let Some(volumes) = pod_spec.get_mut("volumes").and_then(Value::as_array_mut) {
            if is_standard {
                volumes.retain(|v| v.get("name").and_then(Value::as_str) != Some("runtime-state"));
            }
            for volume in volumes {
                if volume.get("name").and_then(Value::as_str) == Some("image-disk")
                    && let Some(reference) =
                        volume.pointer("/image/reference").and_then(Value::as_str)
                {
                    volume["image"]["reference"] =
                        Value::String(strip_image_digest(reference).to_owned());
                }
            }
        }
        if let Some(pod_obj) = pod_spec.as_object_mut() {
            for field in [
                "priorityClassName",
                "preemptionPolicy",
                "tolerations",
                "topologySpreadConstraints",
                "terminationGracePeriodSeconds",
            ] {
                pod_obj.remove(field);
            }
        }
    }

    let payload = json!({
        "epoch": epoch,
        "spec": spec,
    });
    hex(&Sha256::digest(
        serde_json::to_vec(&payload).expect("v0.4.98 payload serializes"),
    ))
}

#[test]
fn pool_rollout_family_uses_explicit_deterministic_key() {
    let base_key = RolloutFamilyKey {
        shape: shape(2000, 8192, 120),
        runtime_profile: RUNTIME_PROFILE_STANDARD,
        preload: None,
        seeded_image_ref: None,
        security_epoch: "v1",
    };
    let fam_base = pool_rollout_family(&base_key);
    assert_eq!(fam_base.len(), 64);
    assert!(fam_base.bytes().all(|b| b.is_ascii_hexdigit()));
    assert_eq!(fam_base, pool_rollout_family(&base_key));

    // Whitespace around optional fields or epoch normalizes identically.
    assert_eq!(
        fam_base,
        pool_rollout_family(&RolloutFamilyKey {
            preload: Some("   "),
            seeded_image_ref: Some(""),
            security_epoch: " v1 ",
            ..base_key
        })
    );

    // Every compatibility-defining dimension produces a distinct family.
    assert_ne!(
        fam_base,
        pool_rollout_family(&RolloutFamilyKey {
            shape: shape(4000, 8192, 120),
            ..base_key
        })
    );
    assert_ne!(
        fam_base,
        pool_rollout_family(&RolloutFamilyKey {
            shape: shape(2000, 4096, 120),
            ..base_key
        })
    );
    assert_ne!(
        fam_base,
        pool_rollout_family(&RolloutFamilyKey {
            shape: shape(2000, 8192, 200),
            ..base_key
        })
    );
    assert_ne!(
        fam_base,
        pool_rollout_family(&RolloutFamilyKey {
            runtime_profile: "gvisor",
            ..base_key
        })
    );
    assert_ne!(
        fam_base,
        pool_rollout_family(&RolloutFamilyKey {
            preload: Some(crate::sandbox::runtime_config::WARM_POOL_PRELOAD_BROWSER),
            ..base_key
        })
    );
    let oci_ubuntu = pool_rollout_family(&RolloutFamilyKey {
        seeded_image_ref: Some("docker.io/library/ubuntu:24.04"),
        ..base_key
    });
    let oci_alpine = pool_rollout_family(&RolloutFamilyKey {
        seeded_image_ref: Some("docker.io/library/alpine:3.21"),
        ..base_key
    });
    assert_ne!(fam_base, oci_ubuntu);
    assert_ne!(oci_ubuntu, oci_alpine);

    // Bumping security_epoch separates families for isolation/security cutover.
    assert_ne!(
        fam_base,
        pool_rollout_family(&RolloutFamilyKey {
            security_epoch: "v2",
            ..base_key
        })
    );

    // "strict" / "off" / empty / confidential disable rollout fallback completely.
    assert_eq!(
        pool_rollout_family(&RolloutFamilyKey {
            security_epoch: "strict",
            ..base_key
        }),
        ""
    );
    assert_eq!(
        pool_rollout_family(&RolloutFamilyKey {
            security_epoch: "off",
            ..base_key
        }),
        ""
    );
    assert_eq!(
        pool_rollout_family(&RolloutFamilyKey {
            security_epoch: "",
            ..base_key
        }),
        ""
    );
    assert_eq!(
        pool_rollout_family(&RolloutFamilyKey {
            runtime_profile: RUNTIME_PROFILE_CONFIDENTIAL,
            ..base_key
        }),
        ""
    );
}

/// Regression test (#7979 / #8068): render real `standard` warm-pool templates
/// and verify that:
/// (a) non-breaking Pod spec edits (digests, sharing ratios, Filesystem -> Block
///     cutover, annotations, env vars, scheduling metadata) change `pool_revision`
///     while keeping the explicit `pool_rollout_family` identical;
/// (b) `previous_pool_rollout_family` matches live `v0.4.98` legacy-hashed Ready
///     slots byte-for-byte on both Filesystem and Block `v0.4.99` templates; and
/// (c) bumping `security_epoch` rotates both `pool_rollout_family` and
///     `previous_pool_rollout_family`.
#[test]
fn pool_rollout_family_matches_rendered_standard_template_and_v0498_transition() {
    crate::egress::gateway_check::assume_verified();
    let egress = HostedEgressTemplate {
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
        derp_addr: "derp.example.invalid=10.44.0.84:8443".into(),
        cluster_dns_ip: "10.44.0.10".into(),
        udp_relay_peers: vec!["198.51.100.35:41641".into()],
        oci_mirror_addr: None,
    };
    let runtime_v1 = StandardRuntime::parse(
        "registry.example.invalid/codewire/pod-runtime@sha256:1111111111111111111111111111111111111111111111111111111111111111",
        "registry.example.invalid/codewire/workspace-disk@sha256:2222222222222222222222222222222222222222222222222222222222222222 3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a 4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b registry.example.invalid/codewire/workspace@sha256:5555555555555555555555555555555555555555555555555555555555555555",
    )
    .unwrap()
    .unwrap();
    let runtime_v2 = StandardRuntime::parse(
        "registry.example.invalid/codewire/pod-runtime@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "registry.example.invalid/codewire/workspace-disk@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc dddddddddddddddddddddddddddddddd registry.example.invalid/codewire/workspace@sha256:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
    )
    .unwrap()
    .unwrap();

    let base_opts = TemplateOpts {
        image: "registry.example.invalid/codewire/workspace@sha256:5555555555555555555555555555555555555555555555555555555555555555".into(),
        support_image: SUPPORT_IMAGE.into(),
        dind_image: DIND_IMAGE.into(),
        runtime_profile: RUNTIME_PROFILE_STANDARD.into(),
        credential_runtime: Some(CredentialRuntimeTemplateConfig::synthetic(NAMESPACE)),
        workspace_binding_url: BINDING_URL.into(),
        api_base_url: "https://example.invalid".into(),
        server_namespace: "dev".into(),
        cpu_millicores: 2000,
        memory_mib: 8192,
        disk_gib: 120,
        workspace_storage_class: "linstor-local".into(),
        hosted_egress: Some(egress),
        standard_runtime: Some(runtime_v1),
        ..Default::default()
    };

    // 1. Routine pod-runtime + workspace-disk + daemon digest bump.
    let digest_bumped_opts = TemplateOpts {
        image: "registry.example.invalid/codewire/workspace@sha256:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee".into(),
        support_image: "registry.example.invalid/codewire/daemon@sha256:9999999999999999999999999999999999999999999999999999999999999999".into(),
        standard_runtime: Some(runtime_v2),
        ..base_opts.clone()
    };

    // 2. Host cpu_sharing / memory_sharing ratio tuning.
    let sharing_tuned_opts = TemplateOpts {
        cpu_sharing: CpuSharingRatio::parse(Some("2")).unwrap(),
        memory_sharing: MemorySharingRatio::parse(Some("2")).unwrap(),
        ..digest_bumped_opts.clone()
    };

    // 3. Filesystem -> Block cutover (`hostUsers` omitted, `ephemeral-storage` scaled to Mi).
    let block_opts = TemplateOpts {
        standard_storage_layout: crate::sandbox::template::StandardStorageLayout::Block,
        workspace_storage_class: "linstor-standard-block".into(),
        ..sharing_tuned_opts.clone()
    };

    let base_pool = render(&base_opts);
    let digest_pool = render(&digest_bumped_opts);
    let sharing_pool = render(&sharing_tuned_opts);
    let block_pool = render(&block_opts);

    assert_ne!(base_pool.revision, digest_pool.revision);
    assert_ne!(digest_pool.revision, sharing_pool.revision);
    assert_ne!(sharing_pool.revision, block_pool.revision);

    // The explicit rollout_family key is completely invariant to every Pod spec edit above.
    let explicit_family = |opts: &TemplateOpts, epoch: &str| {
        pool_rollout_family(&RolloutFamilyKey {
            shape: WorkspaceShape::of(opts),
            runtime_profile: RUNTIME_PROFILE_STANDARD,
            preload: opts
                .prewarm_browser
                .then_some(crate::sandbox::runtime_config::WARM_POOL_PRELOAD_BROWSER),
            seeded_image_ref: None,
            security_epoch: epoch,
        })
    };
    let fam_base = explicit_family(&base_opts, "v1");
    assert_eq!(fam_base, explicit_family(&digest_bumped_opts, "v1"));
    assert_eq!(fam_base, explicit_family(&sharing_tuned_opts, "v1"));
    assert_eq!(fam_base, explicit_family(&block_opts, "v1"));

    // Exact v0.4.98 legacy hash of the Filesystem template matches
    // `previous_pool_rollout_family` on BOTH Filesystem and Block v0.4.99 templates.
    let v0498_live_hash =
        v0498_pool_rollout_family(&base_pool.template["spec"], RUNTIME_PROFILE_STANDARD, "v1");
    assert_eq!(v0498_live_hash.len(), 64);
    assert_ne!(
        v0498_live_hash, fam_base,
        "explicit key must be domain-separated from the legacy v0.4.98 spec hash"
    );
    assert_eq!(
        previous_pool_rollout_family(
            &digest_pool.template["spec"],
            RUNTIME_PROFILE_STANDARD,
            "v1"
        ),
        v0498_live_hash,
        "v0.4.99 Filesystem previous_pool_rollout_family must match live v0.4.98 slots"
    );
    assert_eq!(
        previous_pool_rollout_family(
            &sharing_pool.template["spec"],
            RUNTIME_PROFILE_STANDARD,
            "v1"
        ),
        v0498_live_hash,
        "v0.4.99 sharing-tuned previous_pool_rollout_family must match live v0.4.98 slots"
    );
    assert_eq!(
        previous_pool_rollout_family(&block_pool.template["spec"], RUNTIME_PROFILE_STANDARD, "v1"),
        v0498_live_hash,
        "v0.4.99 Block cutover previous_pool_rollout_family must match live v0.4.98 Filesystem slots"
    );

    // Bumping security_epoch rotates BOTH explicit and legacy previous hashes so
    // v0.4.98 v1 slots cannot be leased across a security epoch bump.
    assert_ne!(fam_base, explicit_family(&base_opts, "v2"));
    assert_ne!(
        v0498_live_hash,
        previous_pool_rollout_family(&block_pool.template["spec"], RUNTIME_PROFILE_STANDARD, "v2")
    );
    assert_eq!(
        previous_pool_rollout_family(
            &base_pool.template["spec"],
            RUNTIME_PROFILE_STANDARD,
            "strict"
        ),
        ""
    );
    assert_eq!(
        previous_pool_rollout_family(
            &base_pool.template["spec"],
            RUNTIME_PROFILE_CONFIDENTIAL,
            "v1"
        ),
        ""
    );
}

fn extract_balanced_parens(text: &str, open_idx: usize) -> Option<&str> {
    let bytes = text.as_bytes();
    if bytes.get(open_idx) != Some(&b'(') {
        return None;
    }
    let mut depth = 0usize;
    let mut in_quote: Option<u8> = None;
    let mut idx = open_idx;
    while idx < bytes.len() {
        let ch = bytes[idx];
        if let Some(q) = in_quote {
            if ch == b'\\' && q == b'"' {
                idx += 2;
                continue;
            }
            if ch == q {
                if q == b'\'' && bytes.get(idx + 1) == Some(&b'\'') {
                    idx += 2;
                    continue;
                }
                in_quote = None;
            }
            idx += 1;
            continue;
        }
        match ch {
            b'\'' | b'"' => in_quote = Some(ch),
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(&text[open_idx + 1..idx]);
                }
            }
            _ => {}
        }
        idx += 1;
    }
    None
}

fn split_cel_top_level_or(expr: &str) -> Vec<&str> {
    let bytes = expr.as_bytes();
    let mut parts = Vec::new();
    let mut depth = 0usize;
    let mut in_quote: Option<u8> = None;
    let mut start = 0usize;
    let mut idx = 0usize;
    while idx < bytes.len() {
        let ch = bytes[idx];
        if let Some(q) = in_quote {
            if ch == b'\\' && q == b'"' {
                idx += 2;
                continue;
            }
            if ch == q {
                if q == b'\'' && bytes.get(idx + 1) == Some(&b'\'') {
                    idx += 2;
                    continue;
                }
                in_quote = None;
            }
            idx += 1;
            continue;
        }
        match ch {
            b'\'' | b'"' => in_quote = Some(ch),
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth = depth.saturating_sub(1),
            b'|' if depth == 0 && bytes.get(idx + 1) == Some(&b'|') => {
                parts.push(expr[start..idx].trim());
                start = idx + 2;
                idx += 2;
                continue;
            }
            _ => {}
        }
        idx += 1;
    }
    parts.push(expr[start..].trim());
    parts
}

fn strip_outer_parens(mut expr: &str) -> &str {
    expr = expr.trim();
    while expr.starts_with('(') && expr.ends_with(')') {
        if let Some(inner) = extract_balanced_parens(expr, 0)
            && inner.len() == expr.len() - 2
        {
            expr = inner.trim();
            continue;
        }
        break;
    }
    expr
}

fn cel_variable_string_list(manifest: &str, var_name: &str) -> Vec<String> {
    let marker = format!("- name: {var_name}");
    let Some(pos) = manifest.find(&marker) else {
        return Vec::new();
    };
    let tail = &manifest[pos + marker.len()..];
    let expr_line = tail
        .lines()
        .find(|line| line.trim_start().starts_with("expression:"))
        .unwrap_or("");
    let mut items = Vec::new();
    let mut rest = expr_line;
    while let Some(start) = rest.find('\'') {
        rest = &rest[start + 1..];
        let Some(end) = rest.find('\'') else {
            break;
        };
        items.push(rest[..end].to_string());
        rest = &rest[end + 1..];
    }
    items
}

fn cel_volume_name_guard_matches(expr: &str, volume_name: &str) -> bool {
    for (op, expected_match) in [("v.name == '", true), ("v.name != '", false)] {
        let mut rest = expr;
        while let Some(pos) = rest.find(op) {
            rest = &rest[pos + op.len()..];
            let Some(end) = rest.find('\'') else {
                break;
            };
            let literal = &rest[..end];
            if (volume_name == literal) != expected_match {
                return false;
            }
            rest = &rest[end + 1..];
        }
    }
    true
}

fn vap_manifest_permits_projected_volume(
    manifest: &str,
    volume_name: &str,
    audience: &str,
) -> bool {
    let compacted = manifest.split_whitespace().collect::<Vec<_>>().join(" ");
    let audiences = cel_variable_string_list(manifest, "audiences");
    let broker_audiences = cel_variable_string_list(manifest, "brokerAudiences");
    let marker = "(!has(v.projected) ||";
    let Some(pos) = compacted.find(marker) else {
        return false;
    };
    let Some(inner) = extract_balanced_parens(&compacted, pos) else {
        return false;
    };
    let projected_clause =
        strip_outer_parens(inner.strip_prefix("!has(v.projected) ||").unwrap_or(""));
    let sources_marker = "v.projected.sources.all(";
    for branch in split_cel_top_level_or(projected_clause) {
        let branch = strip_outer_parens(branch);
        let Some(marker_pos) = branch.find(sources_marker) else {
            continue;
        };
        if !cel_volume_name_guard_matches(&branch[..marker_pos], volume_name) {
            continue;
        }
        let paren_pos = marker_pos + "v.projected.sources.all".len();
        let Some(all_args) = extract_balanced_parens(branch, paren_pos) else {
            continue;
        };
        let Some((_, sources_body)) = all_args.split_once(',') else {
            continue;
        };
        for arm in split_cel_top_level_or(strip_outer_parens(sources_body)) {
            let arm = strip_outer_parens(arm);
            if !cel_volume_name_guard_matches(arm, volume_name) {
                continue;
            }
            if arm.contains(&format!("s.serviceAccountToken.audience == '{audience}'")) {
                return true;
            }
            if arm.contains("s.serviceAccountToken.audience in variables.audiences")
                && audiences.iter().any(|item| item == audience)
            {
                return true;
            }
            if arm.contains("s.serviceAccountToken.audience in variables.brokerAudiences")
                && broker_audiences.iter().any(|item| item == audience)
            {
                return true;
            }
        }
    }
    false
}

fn collect_projected_volumes(pod_spec: &serde_json::Value) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for volume in pod_spec["volumes"].as_array().into_iter().flatten() {
        if volume.get("projected").is_none() {
            continue;
        }
        let name = volume["name"].as_str().expect("projected volume name");
        for source in volume["projected"]["sources"]
            .as_array()
            .expect("projected sources")
        {
            let audience = source["serviceAccountToken"]["audience"]
                .as_str()
                .expect("serviceAccountToken audience");
            out.push((name.to_string(), audience.to_string()));
        }
    }
    out
}

const VAP_MANIFEST_PATHS: [(&str, &str); 4] = [
    (
        "kustomize direct-warm-pool",
        concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../deployments/k8s/orchestration/direct-warm-pool-authz.yaml"
        ),
    ),
    (
        "kustomize warm-pool-template",
        concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../deployments/k8s/orchestration/warm-pool-authz.yaml"
        ),
    ),
    (
        "helm direct-warm-pool",
        concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../deployments/helm/codewire/templates/orchestration-direct-warm-pool-authz.yaml"
        ),
    ),
    (
        "helm warm-pool-template",
        concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../deployments/helm/codewire/templates/orchestration-warm-pool-authz.yaml"
        ),
    ),
];

/// Structural CI guard (#8587 / follow-up to #8669 & #8678): every projected
/// volume name & audience emitted by standard, warm-pool, and direct-pool
/// (warm and cold `cw-dpool-*`) Pod builders must be explicitly permitted by
/// BOTH Kustomize and Helm `codewire-orchestration-direct-warm-pool` and
/// `codewire-orchestration-warm-pool-template` VAP manifests.
#[test]
fn every_emitted_projected_volume_is_admitted_by_kustomize_and_helm_vaps() {
    use crate::sandbox::direct_pool::{
        StartIdentity, cold_pool_name, render_direct_cold_slot_objects, render_direct_slot_objects,
        slot_name,
    };
    use crate::sandbox::template::{RUNTIME_PROFILE_GVISOR, render_sandbox_template};

    crate::egress::gateway_check::assume_verified();
    let egress = HostedEgressTemplate {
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
        derp_addr: "derp.example.invalid=10.44.0.84:8443".into(),
        cluster_dns_ip: "10.44.0.10".into(),
        udp_relay_peers: vec!["198.51.100.35:41641".into()],
        oci_mirror_addr: None,
    };
    let standard_runtime = StandardRuntime::parse(
        "registry.example.invalid/codewire/pod-runtime@sha256:1111111111111111111111111111111111111111111111111111111111111111",
        "registry.example.invalid/codewire/workspace-disk@sha256:2222222222222222222222222222222222222222222222222222222222222222 3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a 4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b registry.example.invalid/codewire/workspace@sha256:5555555555555555555555555555555555555555555555555555555555555555",
    )
    .unwrap()
    .unwrap();
    let standard_opts = TemplateOpts {
        image: "registry.example.invalid/codewire/workspace@sha256:5555555555555555555555555555555555555555555555555555555555555555".into(),
        runtime_profile: RUNTIME_PROFILE_STANDARD.into(),
        standard_runtime: Some(standard_runtime.clone()),
        hosted_egress: Some(egress.clone()),
        ..pool_opts()
    };
    let standard_oci_opts = TemplateOpts {
        image: "registry.example.invalid/codewire/custom@sha256:6666666666666666666666666666666666666666666666666666666666666666".into(),
        ..standard_opts.clone()
    };
    let gvisor_opts = TemplateOpts {
        runtime_profile: RUNTIME_PROFILE_GVISOR.into(),
        hosted_egress: Some(egress.clone()),
        ..pool_opts()
    };
    let commodity_opts = TemplateOpts {
        hosted_egress: Some(egress.clone()),
        ..pool_opts()
    };
    let test_pem = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n";
    let confidential_opts = TemplateOpts {
        runtime_profile: RUNTIME_PROFILE_CONFIDENTIAL.into(),
        environment_id: "11111111-1111-4111-8111-111111111111".into(),
        confidential_storage_manifest_uri:
            "kbs:///codewire/env/11111111-1111-4111-8111-111111111111/storage-manifest".into(),
        measured_binding_roots: test_pem.into(),
        standard_runtime: Some(standard_runtime),
        hosted_egress: Some(egress),
        kata_coco_kbs_url: "https://kbs.codewire-trustee.svc.cluster.local:8080".into(),
        kata_coco_kbs_ca_pem: test_pem.into(),
        ..pool_opts()
    };

    let identity = StartIdentity {
        environment_id: "11111111-1111-4111-8111-111111111111",
        organization_id: "org-1",
        operation_generation: 1,
    };

    let mut rendered_specs: Vec<(&str, serde_json::Value)> = Vec::new();
    for (label, opts) in [
        ("standard env template", &standard_opts),
        ("standard oci-pull template", &standard_oci_opts),
        ("commodity template", &commodity_opts),
        ("gvisor template", &gvisor_opts),
        ("confidential template", &confidential_opts),
    ] {
        let tpl = render_sandbox_template(NAMESPACE, opts);
        rendered_specs.push((label, tpl["spec"]["podTemplate"]["spec"].clone()));
    }

    let std_pool = render(&standard_opts);
    rendered_specs.push((
        "standard warm-pool template",
        std_pool.template["spec"]["podTemplate"]["spec"].clone(),
    ));
    let std_warm_slot = slot_name(&std_pool.name, "a1b2c3d4").unwrap();
    let std_warm_pod = render_direct_slot_objects(
        NAMESPACE,
        &std_pool.name,
        &std_pool.revision,
        &std_warm_slot,
        &std_pool.template,
        None,
    )
    .unwrap();
    rendered_specs.push((
        "standard direct-pool warm Pod",
        serde_json::to_value(&std_warm_pod.pod.spec).unwrap(),
    ));

    let std_cold_tpl = render_sandbox_template(NAMESPACE, &standard_opts);
    let std_cold_rev = pool_revision(&std_cold_tpl["spec"]);
    let std_cold_pool = cold_pool_name(WorkspaceShape::of(&standard_opts), &std_cold_rev).unwrap();
    let std_cold_slot = slot_name(&std_cold_pool, "deadbeef").unwrap();
    let std_cold_pod = render_direct_cold_slot_objects(
        NAMESPACE,
        &std_cold_pool,
        &std_cold_rev,
        &std_cold_slot,
        &std_cold_tpl,
        identity.clone(),
    )
    .unwrap();
    rendered_specs.push((
        "standard direct-cold Pod",
        serde_json::to_value(&std_cold_pod.pod.spec).unwrap(),
    ));

    let oci_cold_tpl = render_sandbox_template(NAMESPACE, &standard_oci_opts);
    let oci_cold_rev = pool_revision(&oci_cold_tpl["spec"]);
    let oci_cold_pool =
        cold_pool_name(WorkspaceShape::of(&standard_oci_opts), &oci_cold_rev).unwrap();
    let oci_cold_slot = slot_name(&oci_cold_pool, "cafebabe").unwrap();
    let oci_cold_pod = render_direct_cold_slot_objects(
        NAMESPACE,
        &oci_cold_pool,
        &oci_cold_rev,
        &oci_cold_slot,
        &oci_cold_tpl,
        identity,
    )
    .unwrap();
    rendered_specs.push((
        "standard oci-pull direct-cold Pod",
        serde_json::to_value(&oci_cold_pod.pod.spec).unwrap(),
    ));

    let gvisor_pool = render(&gvisor_opts);
    let gvisor_slot = slot_name(&gvisor_pool.name, "12345678").unwrap();
    let gvisor_pod = render_direct_slot_objects(
        NAMESPACE,
        &gvisor_pool.name,
        &gvisor_pool.revision,
        &gvisor_slot,
        &gvisor_pool.template,
        None,
    )
    .unwrap();
    rendered_specs.push((
        "gvisor direct-pool warm Pod",
        serde_json::to_value(&gvisor_pod.pod.spec).unwrap(),
    ));

    let manifests: Vec<(&str, String)> = VAP_MANIFEST_PATHS
        .iter()
        .map(|(label, path)| (*label, std::fs::read_to_string(path).expect(label)))
        .collect();

    let mut seen_sandbox_api_proxy = false;
    for (builder_label, spec) in &rendered_specs {
        let projected = collect_projected_volumes(spec);
        for (vol_name, audience) in &projected {
            if vol_name == "sandbox-api-proxy-identity" {
                seen_sandbox_api_proxy = true;
            }
            for (vap_label, manifest) in &manifests {
                assert!(
                    vap_manifest_permits_projected_volume(manifest, vol_name, audience),
                    "{vap_label} does not permit projected volume {vol_name:?} (audience {audience:?}) emitted by {builder_label}"
                );
            }
        }
    }
    assert!(
        seen_sandbox_api_proxy,
        "test must exercise standard Pods emitting sandbox-api-proxy-identity"
    );
}

#[test]
fn vap_projected_volume_checker_rejects_unpermitted_volume_or_audience() {
    for (vap_label, path) in VAP_MANIFEST_PATHS {
        let manifest = std::fs::read_to_string(path).expect(vap_label);
        assert!(
            !vap_manifest_permits_projected_volume(
                &manifest,
                "unpermitted-token-identity",
                "codewire.internal.unpermitted.v1"
            ),
            "{vap_label} must reject an unpermitted projected volume"
        );
        assert!(
            !vap_manifest_permits_projected_volume(
                &manifest,
                "sandbox-api-proxy-identity",
                "codewire.internal.workspace-binding.v1"
            ),
            "{vap_label} must reject wrong audience on sandbox-api-proxy-identity"
        );
        if vap_label.contains("direct-warm-pool") {
            assert!(
                !vap_manifest_permits_projected_volume(
                    &manifest,
                    "renamed-egress-identity",
                    "codewire.internal.egress.v1"
                ),
                "{vap_label} must reject renamed egress projected volume"
            );
        }
        let broken = manifest.replace(
            "codewire.internal.sandbox-api-proxy.v1",
            "codewire.internal.other.v1",
        );
        assert_ne!(broken, manifest);
        assert!(
            !vap_manifest_permits_projected_volume(
                &broken,
                "sandbox-api-proxy-identity",
                "codewire.internal.sandbox-api-proxy.v1"
            ),
            "{vap_label} with sandbox-api-proxy audience removed must fail"
        );
    }
}
