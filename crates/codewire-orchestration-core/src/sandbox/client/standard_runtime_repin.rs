//! Re-pinning a `standard` Sandbox's `pod-runtime` container image and
//! `CODEWIRE_STANDARD_RUNTIME_IMAGE_DIGEST` on start, wake, or Pod replacement
//! (#7066). Mirrors [`super::plan_daemon_image`] for `commodity`/`runc`
//! Sandboxes so Stop -> Start and stale-digest hibernate fallback boot the new
//! Pod on the cluster's current `pod-runtime` pin while preserving the
//! `/workspace` PVC (`CODEWIRE_VM_STATE=existing`) and image disk.

use codewire_daemon_proto::POD_RUNTIME_IMAGE_DIGEST_ENV;
use kube::api::DynamicObject;
use serde_json::{Value, json};

use super::{image_repository, workspace_container, workspace_environment};
use crate::sandbox::template::RUNTIME_CLASS_STANDARD;

/// Fenced JSON Patch operations that advance a `standard` Sandbox's
/// `workspace` container image and `CODEWIRE_STANDARD_RUNTIME_IMAGE_DIGEST`
/// env var to the cluster's current `pod-runtime` pin.
pub(super) struct StandardRuntimeImageRepin {
    pub(super) from: String,
    pub(super) operations: Vec<Value>,
}

fn sha256_digest_suffix(image: &str) -> Option<&str> {
    let (_, digest) = image.rsplit_once('@')?;
    let hex = digest.strip_prefix("sha256:")?;
    let valid = hex.len() == 64
        && hex
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte));
    valid.then_some(digest)
}

/// Plans a fenced JSON Patch re-pin for a `standard` Sandbox's `pod-runtime`
/// image, returning `Ok(None)` for non-`standard` Sandboxes, unpinned targets,
/// mismatched image repositories, or Sandboxes already on `target_image`.
pub(super) fn plan(
    sandbox: &DynamicObject,
    target_image: Option<&str>,
) -> anyhow::Result<Option<StandardRuntimeImageRepin>> {
    let Some(target_image) = target_image.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let spec_path = "/spec/podTemplate/spec";
    let Some(pod_spec) = sandbox.data.pointer(spec_path) else {
        return Ok(None);
    };
    if pod_spec.get("runtimeClassName").and_then(Value::as_str) != Some(RUNTIME_CLASS_STANDARD) {
        return Ok(None);
    }
    let Some(target_digest) = sha256_digest_suffix(target_image) else {
        return Ok(None);
    };
    let containers = pod_spec
        .get("containers")
        .and_then(Value::as_array)
        .ok_or_else(|| anyhow::anyhow!("standard Sandbox has no containers"))?;
    let (container_index, workspace) = workspace_container(containers)?;
    let from = workspace
        .get("image")
        .and_then(Value::as_str)
        .filter(|image| !image.is_empty())
        .ok_or_else(|| anyhow::anyhow!("standard Sandbox workspace image is malformed"))?;
    let name = sandbox.metadata.name.as_deref().unwrap_or_default();
    if image_repository(from) != image_repository(target_image) {
        tracing::warn!(
            sandbox = name,
            from,
            target_image,
            "standard Sandbox runtime image is in another repository; keeping existing image"
        );
        return Ok(None);
    }

    let env_present = workspace.get("env").is_some();
    let env_entries = workspace_environment(workspace)?;
    let mut digest_matches = env_entries.iter().enumerate().filter(|(_, entry)| {
        entry.get("name").and_then(Value::as_str) == Some(POD_RUNTIME_IMAGE_DIGEST_ENV)
    });
    let existing_digest = digest_matches.next();
    anyhow::ensure!(
        digest_matches.next().is_none(),
        "standard Sandbox {POD_RUNTIME_IMAGE_DIGEST_ENV} entry is duplicated"
    );

    let current_digest = match existing_digest {
        Some((_, entry)) => Some(entry.get("value").and_then(Value::as_str).ok_or_else(|| {
            anyhow::anyhow!("standard Sandbox {POD_RUNTIME_IMAGE_DIGEST_ENV} value is malformed")
        })?),
        None => None,
    };

    let image_needs_update = from != target_image;
    let digest_needs_update = current_digest != Some(target_digest);
    if !image_needs_update && !digest_needs_update {
        return Ok(None);
    }

    let container_path = format!("{spec_path}/containers/{container_index}");
    let mut operations = vec![json!({
        "op": "test",
        "path": format!("{container_path}/name"),
        "value": "workspace",
    })];
    if image_needs_update {
        operations.push(json!({
            "op": "test",
            "path": format!("{container_path}/image"),
            "value": from,
        }));
        operations.push(json!({
            "op": "replace",
            "path": format!("{container_path}/image"),
            "value": target_image,
        }));
    }
    if digest_needs_update {
        match existing_digest {
            Some((env_index, _)) => {
                let env_path = format!("{container_path}/env/{env_index}");
                operations.push(json!({
                    "op": "test",
                    "path": format!("{env_path}/name"),
                    "value": POD_RUNTIME_IMAGE_DIGEST_ENV,
                }));
                operations.push(json!({
                    "op": "test",
                    "path": format!("{env_path}/value"),
                    "value": current_digest.expect("validated above"),
                }));
                operations.push(json!({
                    "op": "replace",
                    "path": format!("{env_path}/value"),
                    "value": target_digest,
                }));
            }
            None if env_present => {
                operations.push(json!({
                    "op": "add",
                    "path": format!("{container_path}/env/-"),
                    "value": {
                        "name": POD_RUNTIME_IMAGE_DIGEST_ENV,
                        "value": target_digest,
                    },
                }));
            }
            None => {
                operations.push(json!({
                    "op": "add",
                    "path": format!("{container_path}/env"),
                    "value": [{
                        "name": POD_RUNTIME_IMAGE_DIGEST_ENV,
                        "value": target_digest,
                    }],
                }));
            }
        }
    }

    Ok(Some(StandardRuntimeImageRepin {
        from: from.to_owned(),
        operations,
    }))
}

pub(super) fn log(
    updated: &DynamicObject,
    name: &str,
    repin: &StandardRuntimeImageRepin,
    target_image: &str,
) {
    match plan(updated, Some(target_image)) {
        Ok(None) => tracing::info!(
            name,
            from = repin.from,
            to = target_image,
            "re-pinned standard Sandbox runtime image"
        ),
        _ => tracing::warn!(
            name,
            from = repin.from,
            to = target_image,
            "admitted standard Sandbox runtime image re-pin did not converge"
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OLD_DIGEST: &str =
        "sha256:1111111111111111111111111111111111111111111111111111111111111111";
    const NEW_DIGEST: &str =
        "sha256:2222222222222222222222222222222222222222222222222222222222222222";
    const OLD_IMAGE: &str = "registry.example.invalid/codewire/pod-runtime@sha256:1111111111111111111111111111111111111111111111111111111111111111";
    const NEW_IMAGE: &str = "registry.example.invalid/codewire/pod-runtime@sha256:2222222222222222222222222222222222222222222222222222222222222222";

    fn standard_sandbox(image: &str, env: Value) -> DynamicObject {
        serde_json::from_value(json!({
            "apiVersion": "agents.x-k8s.io/v1beta1",
            "kind": "Sandbox",
            "metadata": {
                "name": "sbx-std-1",
                "namespace": "dev-sandboxes",
                "uid": "uid-1",
                "resourceVersion": "7"
            },
            "spec": {
                "operatingMode": "Suspended",
                "podTemplate": {
                    "spec": {
                        "runtimeClassName": "standard",
                        "containers": [{
                            "name": "workspace",
                            "image": image,
                            "env": env
                        }]
                    }
                }
            }
        }))
        .unwrap()
    }

    #[test]
    fn repins_stale_standard_image_and_digest_and_noops_when_current() {
        let stale = standard_sandbox(
            OLD_IMAGE,
            json!([
                { "name": "CODEWIRE_VM_STATE", "value": "existing" },
                { "name": POD_RUNTIME_IMAGE_DIGEST_ENV, "value": OLD_DIGEST }
            ]),
        );
        let repin = plan(&stale, Some(NEW_IMAGE))
            .unwrap()
            .expect("stale standard sandbox must be re-pinned");
        assert_eq!(repin.from, OLD_IMAGE);
        assert_eq!(
            repin.operations,
            vec![
                json!({"op": "test", "path": "/spec/podTemplate/spec/containers/0/name", "value": "workspace"}),
                json!({"op": "test", "path": "/spec/podTemplate/spec/containers/0/image", "value": OLD_IMAGE}),
                json!({"op": "replace", "path": "/spec/podTemplate/spec/containers/0/image", "value": NEW_IMAGE}),
                json!({"op": "test", "path": "/spec/podTemplate/spec/containers/0/env/1/name", "value": POD_RUNTIME_IMAGE_DIGEST_ENV}),
                json!({"op": "test", "path": "/spec/podTemplate/spec/containers/0/env/1/value", "value": OLD_DIGEST}),
                json!({"op": "replace", "path": "/spec/podTemplate/spec/containers/0/env/1/value", "value": NEW_DIGEST}),
            ]
        );

        let current = standard_sandbox(
            NEW_IMAGE,
            json!([
                { "name": "CODEWIRE_VM_STATE", "value": "existing" },
                { "name": POD_RUNTIME_IMAGE_DIGEST_ENV, "value": NEW_DIGEST }
            ]),
        );
        assert!(plan(&current, Some(NEW_IMAGE)).unwrap().is_none());
    }

    #[test]
    fn adds_runtime_image_digest_env_when_absent_on_older_standard_sandbox() {
        let legacy = standard_sandbox(
            OLD_IMAGE,
            json!([{ "name": "CODEWIRE_VM_STATE", "value": "existing" }]),
        );
        let repin = plan(&legacy, Some(NEW_IMAGE)).unwrap().unwrap();
        assert_eq!(
            repin.operations,
            vec![
                json!({"op": "test", "path": "/spec/podTemplate/spec/containers/0/name", "value": "workspace"}),
                json!({"op": "test", "path": "/spec/podTemplate/spec/containers/0/image", "value": OLD_IMAGE}),
                json!({"op": "replace", "path": "/spec/podTemplate/spec/containers/0/image", "value": NEW_IMAGE}),
                json!({
                    "op": "add",
                    "path": "/spec/podTemplate/spec/containers/0/env/-",
                    "value": { "name": POD_RUNTIME_IMAGE_DIGEST_ENV, "value": NEW_DIGEST }
                }),
            ]
        );
    }

    #[test]
    fn ignores_non_standard_unpinned_and_other_repository_targets() {
        let stale = standard_sandbox(OLD_IMAGE, json!([]));
        assert!(plan(&stale, None).unwrap().is_none());
        assert!(
            plan(
                &stale,
                Some("registry.example.invalid/codewire/pod-runtime:latest")
            )
            .unwrap()
            .is_none()
        );
        assert!(
            plan(
                &stale,
                Some(&format!(
                    "other.example.invalid/codewire/pod-runtime@{NEW_DIGEST}"
                ))
            )
            .unwrap()
            .is_none()
        );

        let mut commodity = stale;
        commodity.data["spec"]["podTemplate"]["spec"]["runtimeClassName"] = json!("kata-clh");
        assert!(plan(&commodity, Some(NEW_IMAGE)).unwrap().is_none());
    }
}
