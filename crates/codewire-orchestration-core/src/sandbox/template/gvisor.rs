//! The `gvisor` runtime profile's Pod rendering (#6935; `SPEC.md` section 4
//! and `docs/dev/CODEWIRE-GUARD-RUNTIME-PROFILES.md`, "The `gvisor` profile").
//!
//! A `gvisor` Pod runs on `runtimeClassName: gvisor` (`runsc` user-space
//! Sentry kernel) with no `/dev/kvm`, no Docker (`docker_mode: none`), no
//! `systemd`, and no `/dev/net` emptyDir mount. A pinned `egress-tunnel`
//! native sidecar (`CAP_NET_ADMIN` only, `readOnlyRootFilesystem: true`) owns
//! `cwegress0` and the `workspace-egress-identity` JWT, while the rootless
//! `workspace` container (`uid 1000`, `drop: ["ALL"]`) mounts
//! `/codewire/run/egress-trust` read-only and never sees the egress JWT.

use serde_json::{Map, Value, json};

use codewire_daemon_proto::{
    CLUSTER_DNS_IP_ENV, EGRESS_SIDECAR_ENV, EGRESS_STREAM_ADDR_ENV, HOSTED_EGRESS_TRUST_READY_PATH,
    WORKSPACE_POD_UID_ENV,
};

use super::hosted_egress;
use super::identity;
use super::runtime_policy::{DOCKER_MODE_NONE, RUNTIME_CLASS_GVISOR};
use super::workspace::{
    DAEMON_VOLUME, apply_daemon_ready_probes, build_workspace_env,
    custom_workspace_supervisor_command, daemon_init_container,
    managed_workspace_supervisor_command, run_volume, shell_quote,
};
use super::{
    HostedEgressTemplate, SANDBOX_SERVICE_ACCOUNT, TemplateOpts, WORKSPACE_DAEMON_PORT,
    WORKSPACE_EPHEMERAL_STORAGE_GI,
};

/// Native sidecar name that owns `cwegress0` and the egress JWT in a `gvisor` Pod.
pub(crate) const EGRESS_TUNNEL_CONTAINER: &str = "egress-tunnel";
/// Memory-backed volume carrying the interception CA published by `egress-tunnel`
/// (rw in `egress-tunnel`, read-only in `workspace`).
pub(crate) const EGRESS_TRUST_VOLUME: &str = "egress-trust";
pub(crate) const EGRESS_TRUST_MOUNT_PATH: &str = "/codewire/run/egress-trust";
pub(crate) const EGRESS_TRUST_SIZE_LIMIT: &str = "1Mi";
/// Fixed command pinned by admission and Kyverno for `egress-tunnel`.
pub(crate) const EGRESS_TUNNEL_COMMAND: [&str; 2] = ["/usr/local/bin/cw", "__gvisor-egress-tunnel"];
const TERMINATION_GRACE_SECONDS: i64 = 60;
const EGRESS_TUNNEL_STARTUP_FAILURE_THRESHOLD: i64 = 30;

const ENSURE_USER_CMD: &str = "user_shell=/bin/bash; [ -x /bin/bash ] || user_shell=/bin/sh; grep -q '^[^:]*:[^:]*:1000:' /etc/passwd || echo \"codewire:x:1000:1000:codewire:/home/codewire:${user_shell}\" >> /etc/passwd; grep -q '^[^:]*:[^:]*:1000:' /etc/group || echo 'codewire:x:1000:' >> /etc/group;";
const WAIT_DAEMON_CMD: &str = "while [ ! -x /codewire/bin/cw ]; do sleep 0.1; done;";
const HOSTED_DAEMON_CMD: &str = "/codewire/bin/cw __hosted-daemon";

/// Validate every invariant of a `gvisor` template before rendering or writing.
pub(super) fn validate(opts: &TemplateOpts) -> anyhow::Result<()> {
    let runtime_spec = opts.runtime_profile_spec();
    anyhow::ensure!(
        runtime_spec.docker_mode == DOCKER_MODE_NONE,
        "the gvisor runtime profile does not support Docker; Docker mode {:?} is refused",
        runtime_spec.docker_mode
    );
    anyhow::ensure!(
        !opts.systemd_workspace,
        "the gvisor runtime profile does not support systemd workspaces"
    );
    anyhow::ensure!(
        opts.hosted_egress.is_some(),
        "the gvisor runtime profile requires hosted egress (CODEWIRE_HOSTED_EGRESS_ENABLED=true)"
    );
    Ok(())
}

/// Render the `gvisor` PodSpec: pinned `egress-tunnel` native sidecar +
/// `codewire-daemon-init` + rootless `workspace`.
pub(super) fn pod_spec(opts: &TemplateOpts, egress: &HostedEgressTemplate) -> Value {
    let runtime_spec = opts.runtime_profile_spec();
    let support_image = opts.effective_support_image();

    let ws_command: Vec<Value> = if !opts.image_command.is_empty() {
        let entrypoint = opts
            .image_command
            .iter()
            .map(|argument| shell_quote(argument))
            .collect::<Vec<_>>()
            .join(" ");
        vec![
            "sh".into(),
            "-c".into(),
            custom_workspace_supervisor_command(
                ENSURE_USER_CMD,
                WAIT_DAEMON_CMD,
                HOSTED_DAEMON_CMD,
                &entrypoint,
            )
            .into(),
        ]
    } else {
        vec![
            "sh".into(),
            "-c".into(),
            managed_workspace_supervisor_command(
                ENSURE_USER_CMD,
                WAIT_DAEMON_CMD,
                HOSTED_DAEMON_CMD,
            )
            .into(),
        ]
    };

    let mut ws = json!({
        "name": "workspace",
        "image": opts.image,
        "command": ws_command,
        "env": build_workspace_env(opts),
        "ports": [
            { "name": "daemon", "containerPort": WORKSPACE_DAEMON_PORT, "protocol": "TCP" },
        ],
        "resources": {
            "requests": {
                "cpu": format!("{}m", opts.cpu_sharing.request_millicores(opts.cpu_millicores)),
                "memory": format!("{}Mi", opts.memory_mib),
                "ephemeral-storage": format!("{WORKSPACE_EPHEMERAL_STORAGE_GI}Gi"),
            },
            "limits": {
                "cpu": format!("{}m", opts.cpu_millicores),
                "memory": format!("{}Mi", opts.memory_mib),
                "ephemeral-storage": format!("{WORKSPACE_EPHEMERAL_STORAGE_GI}Gi"),
            },
        },
        "resizePolicy": [
            { "resourceName": "cpu", "restartPolicy": "NotRequired" },
            { "resourceName": "memory", "restartPolicy": "NotRequired" },
        ],
        "securityContext": {
            "runAsUser": 1000,
            "runAsGroup": 1000,
            "runAsNonRoot": true,
            "allowPrivilegeEscalation": false,
            "capabilities": { "drop": ["ALL"] },
        },
        "volumeMounts": [
            { "name": "workspace", "mountPath": "/home/codewire" },
            { "name": "workspace", "mountPath": "/workspace" },
            { "name": DAEMON_VOLUME, "mountPath": "/codewire/bin", "readOnly": true },
            { "name": "codewire-run", "mountPath": "/codewire/run" },
            egress_trust_mount(true),
        ],
    });

    let mut volumes = vec![
        json!({ "name": DAEMON_VOLUME, "emptyDir": {} }),
        run_volume(),
        egress_trust_volume(),
        hosted_egress::egress_token_volume(),
    ];
    if opts.disk_gib == 0 {
        volumes.insert(0, json!({ "name": "workspace", "emptyDir": {} }));
    }
    // Mount literal broker addresses into `workspace`, NEVER the egress JWT or `/dev/net`.
    identity::mount_identity(opts, &mut ws, &mut volumes, hosted_egress::mount_addresses);
    ws["env"]
        .as_array_mut()
        .expect("workspace env")
        .push(json!({ "name": EGRESS_SIDECAR_ENV, "value": "1" }));
    apply_daemon_ready_probes(&mut ws, &runtime_spec);

    let mut daemon_init = daemon_init_container(support_image, &runtime_spec.profile);
    daemon_init["securityContext"]["allowPrivilegeEscalation"] = json!(false);
    let init_containers = vec![egress_tunnel_sidecar(support_image, egress), daemon_init];

    let mut spec = Map::new();
    spec.insert("restartPolicy".into(), "Never".into());
    spec.insert("serviceAccountName".into(), SANDBOX_SERVICE_ACCOUNT.into());
    spec.insert("automountServiceAccountToken".into(), false.into());
    spec.insert("enableServiceLinks".into(), false.into());
    spec.insert(
        "securityContext".into(),
        json!({
            "runAsUser": 1000,
            "runAsGroup": 1000,
            "fsGroup": 1000,
            "fsGroupChangePolicy": "OnRootMismatch",
            "seccompProfile": { "type": "RuntimeDefault" },
        }),
    );
    hosted_egress::resolver(&mut spec);
    spec.insert("runtimeClassName".into(), RUNTIME_CLASS_GVISOR.into());
    spec.insert(
        "terminationGracePeriodSeconds".into(),
        TERMINATION_GRACE_SECONDS.into(),
    );
    spec.insert("initContainers".into(), Value::Array(init_containers));
    spec.insert("containers".into(), json!([ws]));
    spec.insert("volumes".into(), Value::Array(volumes));
    Value::Object(spec)
}

fn egress_tunnel_sidecar(support_image: &str, egress: &HostedEgressTemplate) -> Value {
    json!({
        "name": EGRESS_TUNNEL_CONTAINER,
        "image": support_image,
        "restartPolicy": "Always",
        "command": EGRESS_TUNNEL_COMMAND,
        "env": [
            { "name": EGRESS_STREAM_ADDR_ENV, "value": egress.stream_addr },
            { "name": CLUSTER_DNS_IP_ENV, "value": egress.cluster_dns_ip },
            {
                "name": WORKSPACE_POD_UID_ENV,
                "valueFrom": { "fieldRef": { "fieldPath": "metadata.uid" } },
            },
        ],
        "resources": {
            "requests": { "cpu": "50m", "memory": "32Mi" },
            "limits": { "cpu": "500m", "memory": "128Mi" },
        },
        "securityContext": {
            "runAsUser": 0,
            "runAsGroup": 0,
            "allowPrivilegeEscalation": false,
            "readOnlyRootFilesystem": true,
            "capabilities": {
                "drop": ["ALL"],
                "add": ["NET_ADMIN"],
            },
        },
        "startupProbe": {
            "exec": {
                "command": ["sh", "-ec", format!("test -f {HOSTED_EGRESS_TRUST_READY_PATH}")],
            },
            "periodSeconds": 1,
            "failureThreshold": EGRESS_TUNNEL_STARTUP_FAILURE_THRESHOLD,
        },
        "volumeMounts": [
            hosted_egress::egress_token_mount(),
            egress_trust_mount(false),
        ],
    })
}

pub(crate) fn egress_trust_volume() -> Value {
    json!({
        "name": EGRESS_TRUST_VOLUME,
        "emptyDir": { "medium": "Memory", "sizeLimit": EGRESS_TRUST_SIZE_LIMIT },
    })
}

pub(crate) fn egress_trust_mount(read_only: bool) -> Value {
    if read_only {
        json!({
            "name": EGRESS_TRUST_VOLUME,
            "mountPath": EGRESS_TRUST_MOUNT_PATH,
            "readOnly": true,
        })
    } else {
        json!({
            "name": EGRESS_TRUST_VOLUME,
            "mountPath": EGRESS_TRUST_MOUNT_PATH,
        })
    }
}
