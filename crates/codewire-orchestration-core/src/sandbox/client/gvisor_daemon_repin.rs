//! Atomic daemon image re-pinning for `gvisor` Sandboxes on start, resume, or
//! Pod replacement.
//!
//! A `gvisor` Pod runs `egress-tunnel` and `codewire-daemon-init` as init
//! containers from the deployment's digest-pinned `SANDBOX_DAEMON_IMAGE`, and
//! admission (`warm-pool-authz.yaml`) requires both to name the exact same
//! image. Both entries are therefore tested and replaced together in one JSON
//! Patch.

use kube::api::DynamicObject;
use serde_json::{Value, json};

use super::{DaemonImageKept, DaemonImageRepin, daemon_named_entry, image_repository};
use crate::sandbox::template::{
    DAEMON_INIT_CONTAINER, GVISOR_EGRESS_TUNNEL_CONTAINER, RUNTIME_CLASS_GVISOR,
};

#[derive(Debug, PartialEq, Eq)]
pub(super) enum GvisorDaemonPlan {
    Current,
    Repin(DaemonImageRepin),
    Kept(DaemonImageKept),
}

pub(super) fn is_gvisor_sandbox(sandbox: &Value) -> bool {
    sandbox
        .pointer("/spec/podTemplate/spec/runtimeClassName")
        .and_then(Value::as_str)
        == Some(RUNTIME_CLASS_GVISOR)
}

pub(super) fn plan(
    sandbox: &DynamicObject,
    support_image: &str,
) -> anyhow::Result<GvisorDaemonPlan> {
    let spec_path = "/spec/podTemplate/spec";
    let Some(pod_spec) = sandbox.data.pointer(spec_path) else {
        return Ok(GvisorDaemonPlan::Kept(DaemonImageKept::NoDaemonSource));
    };
    let daemon_init = daemon_named_entry(pod_spec, "initContainers", DAEMON_INIT_CONTAINER)?;
    let egress_tunnel =
        daemon_named_entry(pod_spec, "initContainers", GVISOR_EGRESS_TUNNEL_CONTAINER)?;
    let (Some((daemon_index, daemon_container)), Some((tunnel_index, tunnel_container))) =
        (daemon_init, egress_tunnel)
    else {
        return Ok(GvisorDaemonPlan::Kept(DaemonImageKept::NoDaemonSource));
    };
    let daemon_from = daemon_container
        .get("image")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let tunnel_from = tunnel_container
        .get("image")
        .and_then(Value::as_str)
        .unwrap_or_default();
    anyhow::ensure!(
        !daemon_from.is_empty() && !tunnel_from.is_empty(),
        "gvisor workspace daemon image is malformed"
    );
    if daemon_from == support_image && tunnel_from == support_image {
        return Ok(GvisorDaemonPlan::Current);
    }
    if !super::super::warm_pool::digest_pinned(support_image) {
        return Ok(GvisorDaemonPlan::Kept(
            DaemonImageKept::UnpinnedSupportImage,
        ));
    }
    let target_repo = image_repository(support_image);
    if image_repository(daemon_from) != target_repo || image_repository(tunnel_from) != target_repo
    {
        return Ok(GvisorDaemonPlan::Kept(DaemonImageKept::UnlistedRepository));
    }

    let mut entries = [
        (tunnel_index, GVISOR_EGRESS_TUNNEL_CONTAINER, tunnel_from),
        (daemon_index, DAEMON_INIT_CONTAINER, daemon_from),
    ];
    entries.sort_by_key(|(index, _, _)| *index);

    let mut operations = Vec::with_capacity(6);
    for (index, name, from) in entries {
        if from == support_image {
            continue;
        }
        let path = format!("{spec_path}/initContainers/{index}");
        operations.push(json!({"op": "test", "path": format!("{path}/name"), "value": name}));
        operations.push(json!({"op": "test", "path": format!("{path}/image"), "value": from}));
        operations.push(
            json!({"op": "replace", "path": format!("{path}/image"), "value": support_image}),
        );
    }

    Ok(GvisorDaemonPlan::Repin(DaemonImageRepin {
        from: daemon_from.to_owned(),
        operations,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    const OLD_DAEMON: &str = "registry.example.invalid/codewire/daemon@sha256:1111111111111111111111111111111111111111111111111111111111111111";
    const NEW_DAEMON: &str = "registry.example.invalid/codewire/daemon@sha256:2222222222222222222222222222222222222222222222222222222222222222";

    fn gvisor_sandbox(tunnel_image: &str, daemon_image: &str) -> DynamicObject {
        serde_json::from_value(json!({
            "apiVersion": "agents.x-k8s.io/v1beta1",
            "kind": "Sandbox",
            "metadata": {
                "name": "sbx-gvisor-1",
                "namespace": "dev-sandboxes",
                "uid": "uid-g1",
                "resourceVersion": "9"
            },
            "spec": {
                "operatingMode": "Suspended",
                "podTemplate": {
                    "spec": {
                        "runtimeClassName": "gvisor",
                        "initContainers": [
                            { "name": "egress-tunnel", "image": tunnel_image },
                            { "name": "codewire-daemon-init", "image": daemon_image }
                        ],
                        "containers": [
                            { "name": "workspace", "image": "registry.example.invalid/codewire/workspace@sha256:3333333333333333333333333333333333333333333333333333333333333333" }
                        ]
                    }
                }
            }
        }))
        .unwrap()
    }

    #[test]
    fn repins_both_egress_tunnel_and_daemon_init_atomically_and_noops_when_current() {
        let stale = gvisor_sandbox(OLD_DAEMON, OLD_DAEMON);
        let GvisorDaemonPlan::Repin(repin) = plan(&stale, NEW_DAEMON).unwrap() else {
            panic!("stale gvisor sandbox must be re-pinned");
        };
        assert_eq!(repin.from, OLD_DAEMON);
        assert_eq!(
            repin.operations,
            vec![
                json!({"op": "test", "path": "/spec/podTemplate/spec/initContainers/0/name", "value": "egress-tunnel"}),
                json!({"op": "test", "path": "/spec/podTemplate/spec/initContainers/0/image", "value": OLD_DAEMON}),
                json!({"op": "replace", "path": "/spec/podTemplate/spec/initContainers/0/image", "value": NEW_DAEMON}),
                json!({"op": "test", "path": "/spec/podTemplate/spec/initContainers/1/name", "value": "codewire-daemon-init"}),
                json!({"op": "test", "path": "/spec/podTemplate/spec/initContainers/1/image", "value": OLD_DAEMON}),
                json!({"op": "replace", "path": "/spec/podTemplate/spec/initContainers/1/image", "value": NEW_DAEMON}),
            ]
        );

        let current = gvisor_sandbox(NEW_DAEMON, NEW_DAEMON);
        assert_eq!(
            plan(&current, NEW_DAEMON).unwrap(),
            GvisorDaemonPlan::Current
        );
    }

    #[test]
    fn refuses_unpinned_or_cross_repository_gvisor_repins() {
        let stale = gvisor_sandbox(OLD_DAEMON, OLD_DAEMON);
        assert_eq!(
            plan(&stale, "registry.example.invalid/codewire/daemon:latest").unwrap(),
            GvisorDaemonPlan::Kept(DaemonImageKept::UnpinnedSupportImage)
        );
        assert_eq!(
            plan(
                &stale,
                "other.example.invalid/codewire/daemon@sha256:2222222222222222222222222222222222222222222222222222222222222222"
            )
            .unwrap(),
            GvisorDaemonPlan::Kept(DaemonImageKept::UnlistedRepository)
        );
    }
}
