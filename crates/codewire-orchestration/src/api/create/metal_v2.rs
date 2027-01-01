//! Org/Dev-gated `metal-v2` runtime-profile admission for environment creation
//! (#8109).
//!
//! Keeps `KubernetesDriver` 100% default and untouched for every organization
//! not opted into `metal-v2`, and fails closed whenever `metal-v2` is requested
//! or org-gated without an active `MetalDriver` configuration.

use axum::http::StatusCode;
use codewire_orchestration_core::runtime::RuntimeDriver;
use codewire_orchestration_core::runtime::metal::CW_METAL_V2_ALLOWED_ORGS_ENV;
use codewire_orchestration_core::sandbox::template::{
    METAL_V2_ALLOWED_ORG_IDS_ENV, MetalV2OrgGate, RUNTIME_PROFILE_METAL_V2,
};
use codewire_server_core::AppResult;

use super::super::environments::coded;

/// Inputs that govern whether an environment create selects `metal-v2`.
pub(super) struct MetalV2Selection<'a> {
    pub runtime: Option<&'a dyn RuntimeDriver>,
    pub org_id: &'a str,
    pub isolation_tier: &'a str,
    pub placed_on_host: bool,
    pub has_source_snapshot: bool,
    pub source_snapshot_runtime_profile: Option<&'a str>,
    pub requested_runtime_profile: Option<&'a str>,
}

/// Decide whether this create selects `metal-v2`.
///
/// - Returns `Ok(false)` for all standard Kubernetes workloads when `metal-v2`
///   is neither requested nor org-gated.
/// - Returns `Ok(true)` when the organization is explicitly allowlisted on an
///   active `MetalDriver` (either via explicit `requested_runtime_profile` or
///   via the Dev org allowlist for plain `standard` or `confidential` creates).
/// - Fails closed (`412 Precondition Failed` / `400 Bad Request`) if `metal-v2`
///   is requested or org-gated while `MetalDriver` is unconfigured, or if a
///   non-allowlisted organization requests `metal-v2`.
pub(super) fn resolve_metal_v2_selection(sel: &MetalV2Selection<'_>) -> AppResult<bool> {
    resolve_metal_v2_selection_with_env(sel, |key| std::env::var(key).ok())
}

pub(super) fn resolve_metal_v2_selection_with_env<F>(
    sel: &MetalV2Selection<'_>,
    env_get: F,
) -> AppResult<bool>
where
    F: Fn(&str) -> Option<String>,
{
    let requested = sel
        .requested_runtime_profile
        .map(str::trim)
        .filter(|value| !value.is_empty());

    if let Some(profile) = requested {
        if profile != RUNTIME_PROFILE_METAL_V2 {
            return Err(coded(
                StatusCode::BAD_REQUEST,
                "invalid_runtime_profile",
                "only the opt-in metal-v2 runtime profile may be requested explicitly",
            ));
        }
        if !matches!(sel.isolation_tier, "standard" | "confidential") {
            return Err(coded(
                StatusCode::BAD_REQUEST,
                "invalid_runtime_profile",
                "metal-v2 is only supported with standard or confidential isolation",
            ));
        }
        if sel.placed_on_host {
            return Err(coded(
                StatusCode::BAD_REQUEST,
                "invalid_runtime_profile",
                "metal-v2 is not supported on enrolled hosts",
            ));
        }
        if sel.has_source_snapshot
            && let Some(src_profile) = sel
                .source_snapshot_runtime_profile
                .map(str::trim)
                .filter(|value| !value.is_empty())
            && src_profile != RUNTIME_PROFILE_METAL_V2
        {
            return Err(coded(
                StatusCode::BAD_REQUEST,
                "invalid_runtime_profile",
                "snapshot was captured on a non-metal-v2 runtime and cannot be restored on metal-v2",
            ));
        }
        let Some(runtime) = sel.runtime.filter(|r| r.has_metal_driver()) else {
            return Err(coded(
                StatusCode::PRECONDITION_FAILED,
                "metal_v2_not_configured",
                "metal-v2 runtime is not configured on this deployment",
            ));
        };
        if !runtime.metal_v2_allowed_for_org(sel.org_id) {
            return Err(coded(
                StatusCode::PRECONDITION_FAILED,
                "metal_v2_not_enabled",
                "metal-v2 runtime is not enabled for this organization",
            ));
        }
        return Ok(true);
    }

    if !matches!(sel.isolation_tier, "standard" | "confidential") || sel.placed_on_host {
        return Ok(false);
    }

    if sel.has_source_snapshot {
        let src_is_metal_v2 =
            sel.source_snapshot_runtime_profile.map(str::trim) == Some(RUNTIME_PROFILE_METAL_V2);
        if !src_is_metal_v2 {
            return Ok(false);
        }
        let Some(runtime) = sel.runtime.filter(|r| r.has_metal_driver()) else {
            return Err(coded(
                StatusCode::PRECONDITION_FAILED,
                "metal_v2_not_configured",
                "metal-v2 runtime is not configured on this deployment",
            ));
        };
        if !runtime.metal_v2_allowed_for_org(sel.org_id) {
            return Err(coded(
                StatusCode::PRECONDITION_FAILED,
                "metal_v2_not_enabled",
                "metal-v2 runtime is not enabled for this organization",
            ));
        }
        return Ok(true);
    }

    if let Some(runtime) = sel.runtime.filter(|r| r.has_metal_driver()) {
        return Ok(runtime.metal_v2_allowed_for_org(sel.org_id));
    }

    // Fail closed if an org is listed in the metal-v2 allowlist env vars while
    // MetalDriver endpoints/TLS are not configured, rather than silently
    // falling back to KubernetesDriver.
    let raw_orgs = env_get(CW_METAL_V2_ALLOWED_ORGS_ENV)
        .or_else(|| env_get(METAL_V2_ALLOWED_ORG_IDS_ENV))
        .unwrap_or_default();
    if !raw_orgs.trim().is_empty() {
        let gate = MetalV2OrgGate::parse(&raw_orgs).map_err(|_| {
            coded(
                StatusCode::PRECONDITION_FAILED,
                "metal_v2_not_configured",
                "metal-v2 organization allowlist is invalid",
            )
        })?;
        if gate.is_allowed(sel.org_id) {
            return Err(coded(
                StatusCode::PRECONDITION_FAILED,
                "metal_v2_not_configured",
                "metal-v2 is enabled for this organization, but MetalDriver endpoints are not configured",
            ));
        }
    }

    Ok(false)
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::time::Duration;

    use codewire_orchestration_core::runtime::RuntimeLifecycle;
    use codewire_orchestration_core::runtime::fake::FakeRuntimeDriver;
    use codewire_orchestration_core::runtime::metal::{
        MetalDriver, MetalDriverConfig, MetalWorkerEndpoint,
    };
    use codewire_orchestration_core::runtime::routing::build_runtime_driver;
    use codewire_orchestration_core::sandbox::template::MetalV2OrgGate;

    use super::*;

    fn routing_driver(allowed_orgs: &str) -> std::sync::Arc<dyn RuntimeDriver> {
        let primary = std::sync::Arc::new(FakeRuntimeDriver::default());
        let cfg = MetalDriverConfig {
            endpoints: vec![MetalWorkerEndpoint {
                node_name: "metal-node-a".into(),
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
    fn default_kubernetes_workload_is_untouched_when_metal_is_dormant() {
        let primary = FakeRuntimeDriver::default();
        let selected = resolve_metal_v2_selection_with_env(
            &MetalV2Selection {
                runtime: Some(&primary),
                org_id: "org-regular",
                isolation_tier: "standard",
                placed_on_host: false,
                has_source_snapshot: false,
                source_snapshot_runtime_profile: None,
                requested_runtime_profile: None,
            },
            |_| None,
        )
        .expect("standard workload succeeds");
        assert!(!selected);
    }

    #[test]
    fn explicit_metal_v2_fails_closed_when_metal_driver_is_unconfigured() {
        let primary = FakeRuntimeDriver::default();
        let err = resolve_metal_v2_selection_with_env(
            &MetalV2Selection {
                runtime: Some(&primary),
                org_id: "org-metal",
                isolation_tier: "standard",
                placed_on_host: false,
                has_source_snapshot: false,
                source_snapshot_runtime_profile: None,
                requested_runtime_profile: Some(RUNTIME_PROFILE_METAL_V2),
            },
            |_| None,
        )
        .expect_err("must fail closed when MetalDriver is absent");
        assert!(format!("{err:?}").contains("metal_v2_not_configured"));
    }

    #[test]
    fn org_gate_env_without_metal_driver_fails_closed_for_opted_in_org_only() {
        let primary = FakeRuntimeDriver::default();
        let env: HashMap<&str, String> =
            [(CW_METAL_V2_ALLOWED_ORGS_ENV, "org-metal".to_owned())].into();
        let err = resolve_metal_v2_selection_with_env(
            &MetalV2Selection {
                runtime: Some(&primary),
                org_id: "org-metal",
                isolation_tier: "standard",
                placed_on_host: false,
                has_source_snapshot: false,
                source_snapshot_runtime_profile: None,
                requested_runtime_profile: None,
            },
            |k| env.get(k).cloned(),
        )
        .expect_err("opted-in org must fail closed without endpoints");
        assert!(format!("{err:?}").contains("metal_v2_not_configured"));

        // Non-opted-in org remains 100% untouched on KubernetesDriver.
        let regular = resolve_metal_v2_selection_with_env(
            &MetalV2Selection {
                runtime: Some(&primary),
                org_id: "org-regular",
                isolation_tier: "standard",
                placed_on_host: false,
                has_source_snapshot: false,
                source_snapshot_runtime_profile: None,
                requested_runtime_profile: None,
            },
            |k| env.get(k).cloned(),
        )
        .expect("regular org stays on k8s");
        assert!(!regular);
    }

    #[test]
    fn routing_driver_enforces_org_gate_for_explicit_and_implicit_selection() {
        let driver = routing_driver("org-metal");

        assert!(
            resolve_metal_v2_selection_with_env(
                &MetalV2Selection {
                    runtime: Some(driver.as_ref()),
                    org_id: "org-metal",
                    isolation_tier: "standard",
                    placed_on_host: false,
                    has_source_snapshot: false,
                    source_snapshot_runtime_profile: None,
                    requested_runtime_profile: Some(RUNTIME_PROFILE_METAL_V2),
                },
                |_| None,
            )
            .expect("opted-in org explicit metal-v2")
        );

        assert!(
            resolve_metal_v2_selection_with_env(
                &MetalV2Selection {
                    runtime: Some(driver.as_ref()),
                    org_id: "org-metal",
                    isolation_tier: "standard",
                    placed_on_host: false,
                    has_source_snapshot: false,
                    source_snapshot_runtime_profile: None,
                    requested_runtime_profile: None,
                },
                |_| None,
            )
            .expect("opted-in org implicit metal-v2")
        );

        // Non-opted-in org stays on Kubernetes by default...
        assert!(
            !resolve_metal_v2_selection_with_env(
                &MetalV2Selection {
                    runtime: Some(driver.as_ref()),
                    org_id: "org-standard",
                    isolation_tier: "standard",
                    placed_on_host: false,
                    has_source_snapshot: false,
                    source_snapshot_runtime_profile: None,
                    requested_runtime_profile: None,
                },
                |_| None,
            )
            .expect("non-opted-in org stays standard")
        );

        // ...and fails closed if it explicitly requests metal-v2.
        let err = resolve_metal_v2_selection_with_env(
            &MetalV2Selection {
                runtime: Some(driver.as_ref()),
                org_id: "org-standard",
                isolation_tier: "standard",
                placed_on_host: false,
                has_source_snapshot: false,
                source_snapshot_runtime_profile: None,
                requested_runtime_profile: Some(RUNTIME_PROFILE_METAL_V2),
            },
            |_| None,
        )
        .expect_err("non-opted-in org refused explicit metal-v2");
        assert!(format!("{err:?}").contains("metal_v2_not_enabled"));

        // Direct MetalDriver also reports has_metal_driver() == true.
        let direct = MetalDriver::new(MetalDriverConfig {
            endpoints: vec![MetalWorkerEndpoint {
                node_name: "n1".into(),
                base_url: "http://127.0.0.1:9443".into(),
            }],
            discovery: None,
            auth_token: "tok".into(),
            default_golden_snapshot_id: None,
            org_gate: MetalV2OrgGate::parse("org-metal").expect("gate"),
            request_timeout: Duration::from_secs(5),
            tls: None,
            epoch_authority: None,
            default_igvm_path: None,
            r2_gateway_url: None,
            confidential_render: None,
        })
        .expect("metal driver");
        assert!(direct.has_metal_driver());
        assert!(direct.metal_v2_allowed_for_org("org-metal"));
        assert!(!direct.metal_v2_allowed_for_org("org-standard"));
    }

    #[test]
    fn confidential_isolation_routes_to_metal_v2_when_allowed_and_fails_closed_otherwise() {
        let driver = routing_driver("org-metal");

        assert!(
            resolve_metal_v2_selection_with_env(
                &MetalV2Selection {
                    runtime: Some(driver.as_ref()),
                    org_id: "org-metal",
                    isolation_tier: "confidential",
                    placed_on_host: false,
                    has_source_snapshot: false,
                    source_snapshot_runtime_profile: None,
                    requested_runtime_profile: None,
                },
                |_| None,
            )
            .expect("opted-in org implicit confidential metal-v2")
        );

        assert!(
            resolve_metal_v2_selection_with_env(
                &MetalV2Selection {
                    runtime: Some(driver.as_ref()),
                    org_id: "org-metal",
                    isolation_tier: "confidential",
                    placed_on_host: false,
                    has_source_snapshot: false,
                    source_snapshot_runtime_profile: None,
                    requested_runtime_profile: Some(RUNTIME_PROFILE_METAL_V2),
                },
                |_| None,
            )
            .expect("opted-in org explicit confidential metal-v2")
        );

        // Non-opted-in org stays on KubernetesDriver by default and fails closed when explicit.
        assert!(
            !resolve_metal_v2_selection_with_env(
                &MetalV2Selection {
                    runtime: Some(driver.as_ref()),
                    org_id: "org-standard",
                    isolation_tier: "confidential",
                    placed_on_host: false,
                    has_source_snapshot: false,
                    source_snapshot_runtime_profile: None,
                    requested_runtime_profile: None,
                },
                |_| None,
            )
            .expect("non-opted-in org confidential stays on k8s")
        );
        let err = resolve_metal_v2_selection_with_env(
            &MetalV2Selection {
                runtime: Some(driver.as_ref()),
                org_id: "org-standard",
                isolation_tier: "confidential",
                placed_on_host: false,
                has_source_snapshot: false,
                source_snapshot_runtime_profile: None,
                requested_runtime_profile: Some(RUNTIME_PROFILE_METAL_V2),
            },
            |_| None,
        )
        .expect_err("non-opted-in org refused explicit confidential metal-v2");
        assert!(format!("{err:?}").contains("metal_v2_not_enabled"));

        // Opted-in org fails closed when MetalDriver is unconfigured.
        let primary = FakeRuntimeDriver::default();
        let env: HashMap<&str, String> =
            [(CW_METAL_V2_ALLOWED_ORGS_ENV, "org-metal".to_owned())].into();
        let err = resolve_metal_v2_selection_with_env(
            &MetalV2Selection {
                runtime: Some(&primary),
                org_id: "org-metal",
                isolation_tier: "confidential",
                placed_on_host: false,
                has_source_snapshot: false,
                source_snapshot_runtime_profile: None,
                requested_runtime_profile: None,
            },
            |k| env.get(k).cloned(),
        )
        .expect_err("opted-in confidential org must fail closed without endpoints");
        assert!(format!("{err:?}").contains("metal_v2_not_configured"));

        // Unsupported isolation tiers remain refused for explicit metal-v2.
        let err = resolve_metal_v2_selection_with_env(
            &MetalV2Selection {
                runtime: Some(driver.as_ref()),
                org_id: "org-metal",
                isolation_tier: "gvisor",
                placed_on_host: false,
                has_source_snapshot: false,
                source_snapshot_runtime_profile: None,
                requested_runtime_profile: Some(RUNTIME_PROFILE_METAL_V2),
            },
            |_| None,
        )
        .expect_err("gvisor refused explicit metal-v2");
        assert!(format!("{err:?}").contains("invalid_runtime_profile"));
    }

    #[test]
    fn source_snapshot_routes_to_owning_runtime_backend_and_fails_closed_on_mismatch() {
        let driver = routing_driver("org-metal");
        let primary = FakeRuntimeDriver::default();

        // Metal V2 snapshot restores onto metal-v2 even without explicit runtime_profile.
        assert!(
            resolve_metal_v2_selection_with_env(
                &MetalV2Selection {
                    runtime: Some(driver.as_ref()),
                    org_id: "org-metal",
                    isolation_tier: "standard",
                    placed_on_host: false,
                    has_source_snapshot: true,
                    source_snapshot_runtime_profile: Some(RUNTIME_PROFILE_METAL_V2),
                    requested_runtime_profile: None,
                },
                |_| None,
            )
            .expect("metal-v2 snapshot must select metal-v2")
        );

        // Kubernetes standard snapshot stays on Kubernetes even for a metal-v2 org.
        assert!(
            !resolve_metal_v2_selection_with_env(
                &MetalV2Selection {
                    runtime: Some(driver.as_ref()),
                    org_id: "org-metal",
                    isolation_tier: "standard",
                    placed_on_host: false,
                    has_source_snapshot: true,
                    source_snapshot_runtime_profile: Some("standard"),
                    requested_runtime_profile: None,
                },
                |_| None,
            )
            .expect("k8s snapshot stays on kubernetes")
        );

        // Missing/unknown snapshot profile stays off metal-v2 so snapshot admission handles 404.
        assert!(
            !resolve_metal_v2_selection_with_env(
                &MetalV2Selection {
                    runtime: Some(driver.as_ref()),
                    org_id: "org-metal",
                    isolation_tier: "standard",
                    placed_on_host: false,
                    has_source_snapshot: true,
                    source_snapshot_runtime_profile: None,
                    requested_runtime_profile: None,
                },
                |_| None,
            )
            .expect("unknown snapshot profile does not force metal-v2")
        );

        // Explicit metal-v2 request against a Kubernetes snapshot is refused.
        let err = resolve_metal_v2_selection_with_env(
            &MetalV2Selection {
                runtime: Some(driver.as_ref()),
                org_id: "org-metal",
                isolation_tier: "standard",
                placed_on_host: false,
                has_source_snapshot: true,
                source_snapshot_runtime_profile: Some("standard"),
                requested_runtime_profile: Some(RUNTIME_PROFILE_METAL_V2),
            },
            |_| None,
        )
        .expect_err("k8s snapshot cannot restore on metal-v2");
        assert!(format!("{err:?}").contains("invalid_runtime_profile"));

        // Metal V2 snapshot fails closed when MetalDriver is absent or org is not allowed.
        let err = resolve_metal_v2_selection_with_env(
            &MetalV2Selection {
                runtime: Some(&primary),
                org_id: "org-metal",
                isolation_tier: "standard",
                placed_on_host: false,
                has_source_snapshot: true,
                source_snapshot_runtime_profile: Some(RUNTIME_PROFILE_METAL_V2),
                requested_runtime_profile: None,
            },
            |_| None,
        )
        .expect_err("metal-v2 snapshot must fail closed without MetalDriver");
        assert!(format!("{err:?}").contains("metal_v2_not_configured"));

        let err = resolve_metal_v2_selection_with_env(
            &MetalV2Selection {
                runtime: Some(driver.as_ref()),
                org_id: "org-standard",
                isolation_tier: "standard",
                placed_on_host: false,
                has_source_snapshot: true,
                source_snapshot_runtime_profile: Some(RUNTIME_PROFILE_METAL_V2),
                requested_runtime_profile: None,
            },
            |_| None,
        )
        .expect_err("metal-v2 snapshot must fail closed for non-opted-in org");
        assert!(format!("{err:?}").contains("metal_v2_not_enabled"));
    }

    #[test]
    fn wildcard_org_gate_selects_metal_v2_for_any_org_and_fails_closed_without_driver() {
        let driver = routing_driver("*");
        assert!(
            resolve_metal_v2_selection_with_env(
                &MetalV2Selection {
                    runtime: Some(driver.as_ref()),
                    org_id: "org-any-customer",
                    isolation_tier: "standard",
                    placed_on_host: false,
                    has_source_snapshot: false,
                    source_snapshot_runtime_profile: None,
                    requested_runtime_profile: None,
                },
                |_| None,
            )
            .expect("wildcard org gate routes any non-empty org to metal-v2")
        );

        let primary = FakeRuntimeDriver::default();
        let wildcard_env: HashMap<&str, String> =
            [(CW_METAL_V2_ALLOWED_ORGS_ENV, "*".to_owned())].into();
        let err = resolve_metal_v2_selection_with_env(
            &MetalV2Selection {
                runtime: Some(&primary),
                org_id: "org-any-customer",
                isolation_tier: "standard",
                placed_on_host: false,
                has_source_snapshot: false,
                source_snapshot_runtime_profile: None,
                requested_runtime_profile: None,
            },
            |k| wildcard_env.get(k).cloned(),
        )
        .expect_err("wildcard allowlist must fail closed when MetalDriver is absent");
        assert!(format!("{err:?}").contains("metal_v2_not_configured"));

        let invalid_env: HashMap<&str, String> =
            [(CW_METAL_V2_ALLOWED_ORGS_ENV, "*=invalid".to_owned())].into();
        let err = resolve_metal_v2_selection_with_env(
            &MetalV2Selection {
                runtime: Some(&primary),
                org_id: "org-any-customer",
                isolation_tier: "standard",
                placed_on_host: false,
                has_source_snapshot: false,
                source_snapshot_runtime_profile: None,
                requested_runtime_profile: None,
            },
            |k| invalid_env.get(k).cloned(),
        )
        .expect_err("malformed allowlist must fail closed");
        assert!(format!("{err:?}").contains("metal_v2_not_configured"));
    }
}
