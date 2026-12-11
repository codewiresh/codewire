use serde_json::Value;

use super::gvisor::{
    EGRESS_TRUST_MOUNT_PATH, EGRESS_TRUST_VOLUME, EGRESS_TUNNEL_COMMAND, EGRESS_TUNNEL_CONTAINER,
};
use super::{
    DOCKER_MODE_GUEST_DIND, DOCKER_MODE_NONE, GatewayPeer, HostedEgressTemplate,
    RUNTIME_CLASS_GVISOR, RUNTIME_PROFILE_GVISOR, TemplateOpts, render_sandbox_template,
    runtime_profile_spec, validate_managed_runtime_profile,
};

fn egress_template() -> HostedEgressTemplate {
    HostedEgressTemplate {
        stream_addr: "10.96.15.5:8089".into(),
        binding_addr: "10.96.3.129:8087".into(),
        fence_revision: "rev-1".into(),
        gateway: GatewayPeer {
            namespace: "envoy-gateway-system".into(),
            gateway_name: "codewire-gateway".into(),
            gateway_namespace: "prod".into(),
            port: 8443,
        },
        derp_tls_port: 8443,
        gateway_addr: "10.96.1.20:443".into(),
        derp_addr: "derp.codewire.sh=10.96.4.10:8443".into(),
        cluster_dns_ip: "10.96.0.10".into(),
        udp_relay_peers: Vec::new(),
        oci_mirror_addr: None,
    }
}

fn gvisor_opts() -> TemplateOpts {
    TemplateOpts {
        name: "cw-tpl-gvisor".into(),
        image: "registry.example.invalid/codewire/workspace@sha256:5555555555555555555555555555555555555555555555555555555555555555".into(),
        support_image: super::TEST_SUPPORT_IMAGE.into(),
        cpu_millicores: 2000,
        memory_mib: 4096,
        disk_gib: 50,
        runtime_profile: RUNTIME_PROFILE_GVISOR.into(),
        docker_mode: "profile-default".into(),
        hosted_egress: Some(egress_template()),
        ..Default::default()
    }
}

#[test]
fn gvisor_profile_policy_disallows_docker() {
    let default_spec = runtime_profile_spec(RUNTIME_PROFILE_GVISOR, "profile-default", false);
    assert_eq!(default_spec.runtime_class_name, RUNTIME_CLASS_GVISOR);
    assert_eq!(default_spec.docker_mode, DOCKER_MODE_NONE);
    assert!(validate_managed_runtime_profile(&default_spec, false).is_ok());

    let dind_spec = runtime_profile_spec(RUNTIME_PROFILE_GVISOR, DOCKER_MODE_GUEST_DIND, false);
    assert!(validate_managed_runtime_profile(&dind_spec, false).is_err());
}

#[test]
fn gvisor_validation_requires_hosted_egress_and_refuses_systemd() {
    let mut no_egress = gvisor_opts();
    no_egress.hosted_egress = None;
    assert!(no_egress.validate_environment_template().is_err());

    let mut with_systemd = gvisor_opts();
    with_systemd.systemd_workspace = true;
    assert!(with_systemd.validate_environment_template().is_err());
}

#[test]
fn gvisor_pod_shape_fences_workspace_and_isolates_egress_token() {
    let opts = gvisor_opts();
    let tpl = render_sandbox_template("prod-sandboxes", &opts);
    let pod_spec = tpl.pointer("/spec/podTemplate/spec").expect("pod spec");

    assert_eq!(pod_spec["runtimeClassName"], RUNTIME_CLASS_GVISOR);
    assert_eq!(pod_spec["dnsPolicy"], "None");
    assert_eq!(
        pod_spec["dnsConfig"]["nameservers"],
        serde_json::json!(["192.0.2.1"])
    );
    assert_eq!(pod_spec["automountServiceAccountToken"], false);
    assert_eq!(pod_spec["enableServiceLinks"], false);

    // Exactly one container (`workspace`), no `dind`, rootless, drop ALL, no KVM, no egress JWT.
    let containers = pod_spec["containers"].as_array().expect("containers");
    assert_eq!(containers.len(), 1);
    let ws = &containers[0];
    assert_eq!(ws["name"], "workspace");
    assert_eq!(ws["securityContext"]["runAsUser"], 1000);
    assert_eq!(ws["securityContext"]["runAsNonRoot"], true);
    assert_eq!(ws["securityContext"]["allowPrivilegeEscalation"], false);
    assert_eq!(
        ws["securityContext"]["capabilities"]["drop"],
        serde_json::json!(["ALL"])
    );
    assert!(ws.pointer("/resources/limits/codewire.sh~1kvm").is_none());

    let ws_mounts = ws["volumeMounts"].as_array().expect("workspace mounts");
    assert!(
        !ws_mounts
            .iter()
            .any(|m| m["name"] == "workspace-egress-identity" || m["name"] == "egress-devnet"),
        "workspace must never mount egress JWT or /dev/net"
    );
    assert!(ws_mounts.iter().any(|m| {
        m["name"] == EGRESS_TRUST_VOLUME
            && m["mountPath"] == EGRESS_TRUST_MOUNT_PATH
            && m["readOnly"] == Value::Bool(true)
    }));

    let ws_env = ws["env"].as_array().expect("workspace env");
    assert!(
        ws_env
            .iter()
            .any(|e| e["name"] == "CODEWIRE_EGRESS_SIDECAR" && e["value"] == "1")
    );

    // Pinned `egress-tunnel` native sidecar: CAP_NET_ADMIN only, never privileged, owns egress JWT.
    let init = pod_spec["initContainers"]
        .as_array()
        .expect("initContainers");
    let tunnel = init
        .iter()
        .find(|c| c["name"] == EGRESS_TUNNEL_CONTAINER)
        .expect("egress-tunnel native sidecar");
    assert_eq!(tunnel["restartPolicy"], "Always");
    assert_eq!(tunnel["command"], serde_json::json!(EGRESS_TUNNEL_COMMAND));
    assert_eq!(tunnel["securityContext"]["allowPrivilegeEscalation"], false);
    assert_eq!(tunnel["securityContext"]["readOnlyRootFilesystem"], true);
    assert!(tunnel["securityContext"].get("privileged").is_none());
    assert_eq!(
        tunnel["securityContext"]["capabilities"],
        serde_json::json!({ "drop": ["ALL"], "add": ["NET_ADMIN"] })
    );
    let tunnel_mounts = tunnel["volumeMounts"].as_array().expect("tunnel mounts");
    assert_eq!(tunnel_mounts.len(), 2);
    assert!(tunnel_mounts.iter().any(|m| {
        m["name"] == "workspace-egress-identity"
            && m["mountPath"] == "/var/run/secrets/codewire/egress"
            && m["readOnly"] == Value::Bool(true)
    }));
    assert!(tunnel_mounts.iter().any(|m| {
        m["name"] == EGRESS_TRUST_VOLUME
            && m["mountPath"] == EGRESS_TRUST_MOUNT_PATH
            && m.get("readOnly").is_none()
    }));
    let tunnel_env = tunnel["env"].as_array().expect("tunnel env");
    assert_eq!(tunnel_env.len(), 3);
    assert!(
        tunnel_env
            .iter()
            .any(|e| e["name"] == "CODEWIRE_EGRESS_STREAM_ADDR")
    );
    assert!(
        tunnel_env
            .iter()
            .any(|e| e["name"] == "CODEWIRE_CLUSTER_DNS_IP")
    );
    assert!(tunnel_env.iter().any(|e| {
        e["name"] == "CODEWIRE_POD_UID"
            && e.pointer("/valueFrom/fieldRef/fieldPath")
                == Some(&Value::String("metadata.uid".into()))
    }));

    // Pinned `codewire-daemon-init`: matches `egress-tunnel` image, no escalation, only bin/run mounts.
    let daemon_init = init
        .iter()
        .find(|c| c["name"] == "codewire-daemon-init")
        .expect("codewire-daemon-init");
    assert_eq!(daemon_init["image"], tunnel["image"]);
    assert!(daemon_init.get("restartPolicy").is_none());
    assert!(daemon_init.get("args").is_none());
    assert!(daemon_init.get("env").is_none());
    assert!(daemon_init.get("envFrom").is_none());
    assert_eq!(
        daemon_init["securityContext"]["allowPrivilegeEscalation"],
        false
    );
    let init_mounts = daemon_init["volumeMounts"]
        .as_array()
        .expect("daemon-init mounts");
    assert_eq!(init_mounts.len(), 2);
    assert!(
        init_mounts
            .iter()
            .any(|m| m["name"] == "codewire-bin" && m["mountPath"] == "/codewire/bin")
    );
    assert!(
        init_mounts
            .iter()
            .any(|m| m["name"] == "codewire-run" && m["mountPath"] == "/codewire/run")
    );

    // No `egress-devnet` volume in Pod spec, `egress-trust` is Memory/1Mi emptyDir, and PVC carries exact user `disk_gib`.
    let volumes = pod_spec["volumes"].as_array().expect("volumes");
    assert!(!volumes.iter().any(|v| v["name"] == "egress-devnet"));
    let trust_vol = volumes
        .iter()
        .find(|v| v["name"] == EGRESS_TRUST_VOLUME)
        .expect("egress-trust volume");
    assert_eq!(trust_vol["emptyDir"]["medium"], "Memory");
    assert_eq!(trust_vol["emptyDir"]["sizeLimit"], "1Mi");
    assert_eq!(
        tpl.pointer("/spec/volumeClaimTemplates/0/spec/resources/requests/storage"),
        Some(&Value::String("50Gi".into()))
    );
}
