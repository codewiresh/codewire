//! User-facing trust report for environment runtime evidence.
//!
//! The first shipped surface is intentionally conservative: it reports durable
//! environment state plus best-effort live Kubernetes observations, and marks
//! current confidential evidence as dev proof until production trust roots and
//! persisted attestation records exist.

use std::collections::BTreeMap;

use axum::http::StatusCode;
use codewire_server_core::AppResult;
use codewire_server_core::auth::AuthUser;
use sqlx::Row;

use crate::sandbox::template::{
    RUNTIME_CLASS_CONFIDENTIAL, RUNTIME_CLASS_GVISOR, RUNTIME_CLASS_METAL_V2, RUNTIME_CLASS_RUNC,
    RUNTIME_CLASS_STANDARD, RUNTIME_PROFILE_COMMODITY, RUNTIME_PROFILE_CONFIDENTIAL,
    RUNTIME_PROFILE_GVISOR, RUNTIME_PROFILE_METAL_V2, RUNTIME_PROFILE_NONE, RUNTIME_PROFILE_RUNC,
    RUNTIME_PROFILE_STANDARD, is_commodity_runtime_class, runtime_profile_spec,
};

use super::ApiState;
use super::environments::{coded, require_environment_access, require_org_member};
use crate::runtime::{MemberEvidence, Placement};

const TRUST_LEVEL_VERIFIED: &str = "verified";
const TRUST_LEVEL_DEV_PROOF: &str = "dev_proof";
const TRUST_LEVEL_NOT_CONFIDENTIAL: &str = "not_confidential";
const TRUST_LEVEL_UNVERIFIED: &str = "unverified";

#[derive(Debug, Clone)]
pub struct EnvironmentTrustReport {
    pub environment: TrustReportEnvironment,
    pub runtime: TrustReportRuntime,
    pub placement: TrustReportPlacement,
    pub images: TrustReportImages,
    pub provenance: TrustReportProvenance,
    pub attestation: TrustReportAttestation,
    pub trustee: TrustReportTrustee,
    pub summary: TrustReportSummary,
}

#[derive(Debug, Clone)]
pub struct TrustReportEnvironment {
    pub id: String,
    pub org_id: String,
    pub env_type: String,
    pub state: String,
    pub isolation_tier: String,
}

#[derive(Debug, Clone)]
pub struct TrustReportRuntime {
    pub profile: String,
    pub runtime_class: String,
    pub handler: String,
    pub confidential: bool,
}

#[derive(Debug, Clone)]
pub struct TrustReportPlacement {
    pub namespace: Option<String>,
    pub workspace_pod: Option<String>,
    pub pod_ip: Option<String>,
    pub node: Option<String>,
    pub zone: Option<String>,
    pub region: Option<String>,
}

#[derive(Debug, Clone)]
pub struct TrustReportImages {
    pub workspace_image: Option<String>,
    pub workspace_image_id: Option<String>,
    pub dind_image: Option<String>,
    pub dind_image_id: Option<String>,
    pub daemon_init_image: Option<String>,
    pub daemon_init_image_id: Option<String>,
}

#[derive(Debug, Clone)]
pub struct TrustReportProvenance {
    pub status: String,
    pub guest_kernel: Option<String>,
    pub guest_initrd: Option<String>,
    pub guest_image: Option<String>,
    pub firmware: Option<String>,
    pub source: Option<String>,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct TrustReportAttestation {
    pub status: String,
    pub tee: String,
    pub report_available: bool,
    pub report_source: Option<String>,
    pub metadata: BTreeMap<String, String>,
}

#[derive(Debug, Clone)]
pub struct TrustReportTrustee {
    pub status: String,
    pub resource_uri: Option<String>,
    pub reference_values: Option<String>,
    pub policy: Option<String>,
    pub evidence_issues: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct TrustReportSummary {
    pub trust_level: String,
    pub production_verified: bool,
    pub warnings: Vec<String>,
}

struct TrustReportRow {
    id: String,
    org_id: String,
    env_type: String,
    state: String,
    isolation_tier: String,
    namespace: Option<String>,
    pod_name: Option<String>,
    pod_ip: Option<String>,
    pod_uid: Option<String>,
    observed_runtime_class: Option<String>,
    kbs_uri: Option<String>,
    manifest_uri: Option<String>,
}

#[derive(Debug, Clone)]
struct PersistedAttestationRow {
    attested_at: time::OffsetDateTime,
    verified_at: time::OffsetDateTime,
    tee: String,
    report_version: i32,
    vmpl: i32,
    sig_algo: i32,
    cpuid_family: Option<i32>,
    cpuid_model: Option<i32>,
    cpuid_stepping: Option<i32>,
    firmware_current: String,
    firmware_committed: String,
    reported_tcb: serde_json::Value,
    policy_debug_allowed: bool,
    policy_migrate_ma: bool,
    policy_smt_allowed: bool,
    policy_single_socket: bool,
    policy_abi_major: i32,
    policy_abi_minor: i32,
    platform_smt_enabled: bool,
    platform_tsme_enabled: bool,
    ear_status: String,
    ear_policy_id: String,
    ear_trustworthiness: serde_json::Value,
    trust_root_tier: String,
    provenance: serde_json::Value,
}

struct LiveObservation {
    runtime_class: Option<String>,
    node: Option<String>,
    pod_ip: Option<String>,
    zone: Option<String>,
    region: Option<String>,
    images: TrustReportImages,
}

pub(crate) async fn get_environment_trust_report_core(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    env_id: &str,
) -> AppResult<EnvironmentTrustReport> {
    require_org_member(&state.pool, user, org_id).await?;
    require_environment_access(&state.pool, user, env_id, org_id, "viewer", "access denied")
        .await?;

    let row = load_trust_report_row(state, org_id, env_id).await?;
    let live = observe_live_runtime(state, &row).await;

    let runtime_class = live
        .runtime_class
        .as_deref()
        .and_then(non_empty)
        .or_else(|| row.observed_runtime_class.as_deref().and_then(non_empty))
        .unwrap_or_default()
        .to_string();
    let mut runtime = runtime_from_class(&runtime_class);
    let confidential = is_confidential_runtime(&runtime, &row.isolation_tier);
    runtime.confidential = confidential;
    let persisted = if confidential {
        match row.pod_uid.as_deref().and_then(non_empty) {
            Some(pod_uid) => load_pod_attestation(state, &row.id, pod_uid).await?,
            None => None,
        }
    } else {
        None
    };
    let resource_uri = row
        .manifest_uri
        .as_deref()
        .and_then(non_empty)
        .or_else(|| row.kbs_uri.as_deref().and_then(non_empty));
    let (attestation, trustee, summary) = trust_sections(
        confidential,
        runtime.profile.as_str(),
        persisted.as_ref(),
        resource_uri,
    );
    let provenance = provenance_section(persisted.as_ref());

    let placement = TrustReportPlacement {
        namespace: row.namespace.clone().and_then(trimmed_optional),
        workspace_pod: row.pod_name.clone().and_then(trimmed_optional),
        pod_ip: live
            .pod_ip
            .clone()
            .or_else(|| row.pod_ip.clone())
            .and_then(trimmed_optional),
        node: live.node.clone().and_then(trimmed_optional),
        zone: live.zone.clone().and_then(trimmed_optional),
        region: live.region.clone().and_then(trimmed_optional),
    };

    Ok(EnvironmentTrustReport {
        environment: TrustReportEnvironment {
            id: row.id,
            org_id: row.org_id,
            env_type: row.env_type,
            state: row.state,
            isolation_tier: row.isolation_tier,
        },
        runtime,
        placement,
        images: live.images,
        provenance,
        attestation,
        trustee,
        summary,
    })
}

async fn load_trust_report_row(
    state: &ApiState,
    org_id: &str,
    env_id: &str,
) -> AppResult<TrustReportRow> {
    let row = sqlx::query(
        r#"
        SELECT e.id, e.org_id, e.type, e.state, e.isolation_tier,
               b.namespace, b.pod_name, b.pod_ip, b.pod_uid,
               k.kbs_uri, k.manifest_uri,
               (
                 SELECT runtime_class
                   FROM sandbox_running_sessions s
                  WHERE s.environment_id = e.id
                    AND s.ended_at IS NULL
                  ORDER BY s.started_at DESC
                  LIMIT 1
               ) AS observed_runtime_class
          FROM environments e
          LEFT JOIN sandbox_environment_backend b ON b.environment_id = e.id
          LEFT JOIN confidential_storage_keys k ON k.environment_id = e.id
         WHERE e.id = $1 AND e.org_id = $2
        "#,
    )
    .bind(env_id)
    .bind(org_id)
    .fetch_optional(&state.pool)
    .await
    .map_err(|e| {
        tracing::error!(error = %e, env_id, org_id, "trust report query failed");
        coded(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            "failed to load trust report",
        )
    })?
    .ok_or_else(|| {
        coded(
            StatusCode::NOT_FOUND,
            "env_not_found",
            "environment not found",
        )
    })?;

    Ok(TrustReportRow {
        id: row.try_get("id")?,
        org_id: row.try_get("org_id")?,
        env_type: row.try_get("type")?,
        state: row.try_get("state")?,
        isolation_tier: row.try_get("isolation_tier")?,
        namespace: row.try_get("namespace")?,
        pod_name: row.try_get("pod_name")?,
        pod_ip: row.try_get("pod_ip")?,
        pod_uid: row.try_get("pod_uid")?,
        observed_runtime_class: row.try_get("observed_runtime_class")?,
        kbs_uri: row.try_get("kbs_uri")?,
        manifest_uri: row.try_get("manifest_uri")?,
    })
}

async fn load_pod_attestation(
    state: &ApiState,
    env_id: &str,
    pod_uid: &str,
) -> AppResult<Option<PersistedAttestationRow>> {
    let row = sqlx::query(
        r#"
        SELECT attested_at, verified_at, tee, report_version, vmpl, sig_algo,
               cpuid_family, cpuid_model, cpuid_stepping,
               firmware_current, firmware_committed, reported_tcb,
               policy_debug_allowed, policy_migrate_ma, policy_smt_allowed,
               policy_single_socket, policy_abi_major, policy_abi_minor,
               platform_smt_enabled, platform_tsme_enabled,
               ear_status, ear_policy_id, ear_trustworthiness,
               trust_root_tier, provenance
          FROM confidential_pod_attestations
         WHERE pod_uid = $1 AND environment_id = $2
        "#,
    )
    .bind(pod_uid)
    .bind(env_id)
    .fetch_optional(&state.pool)
    .await
    .map_err(|e| {
        tracing::error!(error = %e, env_id, pod_uid, "pod attestation query failed");
        coded(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            "failed to load confidential attestation evidence",
        )
    })?;
    let Some(row) = row else {
        return Ok(None);
    };
    Ok(Some(PersistedAttestationRow {
        attested_at: row.try_get("attested_at")?,
        verified_at: row.try_get("verified_at")?,
        tee: row.try_get("tee")?,
        report_version: row.try_get("report_version")?,
        vmpl: row.try_get("vmpl")?,
        sig_algo: row.try_get("sig_algo")?,
        cpuid_family: row.try_get("cpuid_family")?,
        cpuid_model: row.try_get("cpuid_model")?,
        cpuid_stepping: row.try_get("cpuid_stepping")?,
        firmware_current: row.try_get("firmware_current")?,
        firmware_committed: row.try_get("firmware_committed")?,
        reported_tcb: row.try_get("reported_tcb")?,
        policy_debug_allowed: row.try_get("policy_debug_allowed")?,
        policy_migrate_ma: row.try_get("policy_migrate_ma")?,
        policy_smt_allowed: row.try_get("policy_smt_allowed")?,
        policy_single_socket: row.try_get("policy_single_socket")?,
        policy_abi_major: row.try_get("policy_abi_major")?,
        policy_abi_minor: row.try_get("policy_abi_minor")?,
        platform_smt_enabled: row.try_get("platform_smt_enabled")?,
        platform_tsme_enabled: row.try_get("platform_tsme_enabled")?,
        ear_status: row.try_get("ear_status")?,
        ear_policy_id: row.try_get("ear_policy_id")?,
        ear_trustworthiness: row.try_get("ear_trustworthiness")?,
        trust_root_tier: row.try_get("trust_root_tier")?,
        provenance: row.try_get("provenance")?,
    }))
}

async fn observe_live_runtime(state: &ApiState, row: &TrustReportRow) -> LiveObservation {
    let mut observation = LiveObservation {
        runtime_class: None,
        node: None,
        pod_ip: None,
        zone: None,
        region: None,
        images: TrustReportImages {
            workspace_image: None,
            workspace_image_id: None,
            dind_image: None,
            dind_image_id: None,
            daemon_init_image: None,
            daemon_init_image_id: None,
        },
    };

    let Some(runtime) = state.runtime.as_deref() else {
        return observation;
    };
    let Some(namespace) = row.namespace.as_deref().and_then(non_empty) else {
        return observation;
    };

    if let Some(pod_name) = row.pod_name.as_deref().and_then(non_empty)
        && let Some(evidence) = runtime
            .member_evidence(&Placement::new(namespace), pod_name)
            .await
    {
        apply_evidence(&mut observation, evidence);
    }

    observation
}

/// What the live member showed, each fact where the report kept it.
fn apply_evidence(observation: &mut LiveObservation, evidence: MemberEvidence) {
    observation.runtime_class = evidence.runtime;
    observation.node = evidence.host;
    observation.pod_ip = evidence.address;
    observation.zone = evidence.zone;
    observation.region = evidence.region;
    observation.images = TrustReportImages {
        workspace_image: evidence.workspace_image,
        workspace_image_id: evidence.workspace_image_id,
        dind_image: evidence.dind_image,
        dind_image_id: evidence.dind_image_id,
        daemon_init_image: evidence.daemon_init_image,
        daemon_init_image_id: evidence.daemon_init_image_id,
    };
}

fn is_confidential_runtime(runtime: &TrustReportRuntime, isolation_tier: &str) -> bool {
    runtime.profile == RUNTIME_PROFILE_CONFIDENTIAL
        || (runtime.profile == RUNTIME_PROFILE_METAL_V2
            && isolation_tier == RUNTIME_PROFILE_CONFIDENTIAL)
}

fn runtime_from_class(runtime_class: &str) -> TrustReportRuntime {
    let observed = runtime_class.trim();
    let profile = match observed {
        "" => RUNTIME_PROFILE_NONE,
        RUNTIME_CLASS_RUNC => RUNTIME_PROFILE_RUNC,
        class if is_commodity_runtime_class(class) => RUNTIME_PROFILE_COMMODITY,
        RUNTIME_CLASS_CONFIDENTIAL => RUNTIME_PROFILE_CONFIDENTIAL,
        RUNTIME_CLASS_STANDARD => RUNTIME_PROFILE_STANDARD,
        RUNTIME_CLASS_METAL_V2 => RUNTIME_PROFILE_METAL_V2,
        RUNTIME_CLASS_GVISOR => RUNTIME_PROFILE_GVISOR,
        other => other,
    };
    let spec = runtime_profile_spec(profile, "profile-default", false);
    let profile = spec.profile;
    // Each commodity memory tier is its own class; the report names the tier.
    let runtime_class = if is_commodity_runtime_class(observed) {
        observed.to_string()
    } else {
        spec.runtime_class_name
    };
    let handler = match runtime_class.as_str() {
        class if is_commodity_runtime_class(class) => "kata-clh",
        RUNTIME_CLASS_GVISOR => "runsc",
        RUNTIME_CLASS_METAL_V2 => "cloud-hypervisor",
        // The node's ordinary handler; Codewire's runtime starts the VM.
        RUNTIME_CLASS_RUNC | RUNTIME_CLASS_STANDARD | RUNTIME_CLASS_CONFIDENTIAL => "runc",
        "" => "unknown",
        other => other,
    }
    .to_string();
    TrustReportRuntime {
        confidential: profile == RUNTIME_PROFILE_CONFIDENTIAL,
        profile,
        runtime_class,
        handler,
    }
}

fn trust_sections(
    confidential: bool,
    profile: &str,
    persisted: Option<&PersistedAttestationRow>,
    resource_uri: Option<&str>,
) -> (
    TrustReportAttestation,
    TrustReportTrustee,
    TrustReportSummary,
) {
    if confidential {
        let Some(row) = persisted else {
            return (
                TrustReportAttestation {
                    status: "unverified".to_string(),
                    tee: "sev-snp".to_string(),
                    report_available: false,
                    report_source: None,
                    metadata: BTreeMap::new(),
                },
                TrustReportTrustee {
                    status: "unverified".to_string(),
                    resource_uri: resource_uri.map(str::to_owned),
                    reference_values: None,
                    policy: None,
                    evidence_issues: Vec::new(),
                },
                TrustReportSummary {
                    trust_level: TRUST_LEVEL_UNVERIFIED.to_string(),
                    production_verified: false,
                    warnings: vec![
                        "No cryptographically verified Trustee EAR attestation receipt is recorded for the active confidential Pod yet.".to_string(),
                        "Raw SEV-SNP reports, launch measurements, KBS tokens, and tenant material are intentionally not exposed.".to_string(),
                    ],
                },
            );
        };

        let mut metadata = BTreeMap::from([
            (
                "attested_at".to_string(),
                codewire_orchestration_core::time_util::format_rfc3339_secs(row.attested_at),
            ),
            (
                "verified_at".to_string(),
                codewire_orchestration_core::time_util::format_rfc3339_secs(row.verified_at),
            ),
            ("report_version".to_string(), row.report_version.to_string()),
            ("vmpl".to_string(), row.vmpl.to_string()),
            ("signature_algorithm".to_string(), row.sig_algo.to_string()),
            ("firmware_current".to_string(), row.firmware_current.clone()),
            (
                "firmware_committed".to_string(),
                row.firmware_committed.clone(),
            ),
            (
                "policy_debug_allowed".to_string(),
                row.policy_debug_allowed.to_string(),
            ),
            (
                "policy_migrate_ma".to_string(),
                row.policy_migrate_ma.to_string(),
            ),
            (
                "policy_smt_allowed".to_string(),
                row.policy_smt_allowed.to_string(),
            ),
            (
                "policy_single_socket".to_string(),
                row.policy_single_socket.to_string(),
            ),
            (
                "policy_abi_major".to_string(),
                row.policy_abi_major.to_string(),
            ),
            (
                "policy_abi_minor".to_string(),
                row.policy_abi_minor.to_string(),
            ),
            (
                "platform_smt_enabled".to_string(),
                row.platform_smt_enabled.to_string(),
            ),
            (
                "platform_tsme_enabled".to_string(),
                row.platform_tsme_enabled.to_string(),
            ),
            ("ear_status".to_string(), row.ear_status.clone()),
        ]);
        if let Some(family) = row.cpuid_family {
            metadata.insert("cpuid_family".to_string(), family.to_string());
        }
        if let Some(model) = row.cpuid_model {
            metadata.insert("cpuid_model".to_string(), model.to_string());
        }
        if let Some(stepping) = row.cpuid_stepping {
            metadata.insert("cpuid_stepping".to_string(), stepping.to_string());
        }
        if let Ok(tcb) = serde_json::from_value::<
            codewire_orchestration_core::confidential_attestation::SanitizedTcbVersion,
        >(row.reported_tcb.clone())
        {
            if let Some(fmc) = tcb.fmc {
                metadata.insert("reported_tcb_fmc".to_string(), fmc.to_string());
            }
            metadata.insert(
                "reported_tcb_bootloader".to_string(),
                tcb.bootloader.to_string(),
            );
            metadata.insert("reported_tcb_tee".to_string(), tcb.tee.to_string());
            metadata.insert("reported_tcb_snp".to_string(), tcb.snp.to_string());
            metadata.insert(
                "reported_tcb_microcode".to_string(),
                tcb.microcode.to_string(),
            );
        }
        if let Some(map) = row.ear_trustworthiness.as_object() {
            for key in ["executables", "hardware", "configuration"] {
                if let Some(val) = map.get(key).and_then(serde_json::Value::as_i64) {
                    metadata.insert(format!("ear_{key}"), val.to_string());
                }
            }
        }

        let production_verified = row.trust_root_tier == "production";
        let trust_level = if production_verified {
            TRUST_LEVEL_VERIFIED
        } else {
            TRUST_LEVEL_DEV_PROOF
        };
        let mut warnings = Vec::new();
        if !production_verified {
            warnings.push(
                "Attestation is cryptographically verified per-sandbox against Dev Trustee trust roots; production trust roots are not active here.".to_string(),
            );
        }
        warnings.push(
            "Raw SEV-SNP reports, launch measurements, KBS tokens, and tenant material are intentionally not exposed.".to_string(),
        );

        return (
            TrustReportAttestation {
                status: "verified".to_string(),
                tee: row.tee.clone(),
                report_available: true,
                report_source: Some("trustee-ear-verified".to_string()),
                metadata,
            },
            TrustReportTrustee {
                status: row.ear_status.clone(),
                resource_uri: resource_uri.map(str::to_owned),
                reference_values: Some("rvps_verified".to_string()),
                policy: Some(row.ear_policy_id.clone()),
                evidence_issues: Vec::new(),
            },
            TrustReportSummary {
                trust_level: trust_level.to_string(),
                production_verified,
                warnings,
            },
        );
    }

    let trust_level = if matches!(
        profile,
        RUNTIME_PROFILE_COMMODITY
            | RUNTIME_PROFILE_STANDARD
            | RUNTIME_PROFILE_METAL_V2
            | RUNTIME_PROFILE_GVISOR
            | RUNTIME_PROFILE_RUNC
    ) {
        TRUST_LEVEL_NOT_CONFIDENTIAL
    } else {
        TRUST_LEVEL_UNVERIFIED
    };
    let warning = if profile == RUNTIME_PROFILE_COMMODITY {
        "Commodity runtime has a Kata VM boundary but does not make a TEE attestation claim."
    } else if profile == RUNTIME_PROFILE_STANDARD {
        "Standard runtime has a VM boundary, started by Codewire's runtime inside the Pod, but does not make a TEE attestation claim."
    } else if profile == RUNTIME_PROFILE_METAL_V2 {
        "Metal V2 runtime has a Cloud Hypervisor VM boundary on bare metal, but does not make a TEE attestation claim."
    } else if profile == RUNTIME_PROFILE_GVISOR {
        "gVisor runtime uses a user-space Sentry kernel (runsc) without a hardware VM or TEE attestation claim."
    } else if profile == RUNTIME_PROFILE_RUNC {
        "runc is a diagnostic/runtime fallback and does not make a VM or TEE attestation claim."
    } else {
        "No supported runtime profile was observed for this environment."
    };
    (
        TrustReportAttestation {
            status: "not_applicable".to_string(),
            tee: "none".to_string(),
            report_available: false,
            report_source: None,
            metadata: BTreeMap::new(),
        },
        TrustReportTrustee {
            status: "not_applicable".to_string(),
            resource_uri: None,
            reference_values: None,
            policy: None,
            evidence_issues: Vec::new(),
        },
        TrustReportSummary {
            trust_level: trust_level.to_string(),
            production_verified: false,
            warnings: vec![warning.to_string()],
        },
    )
}

fn provenance_section(persisted: Option<&PersistedAttestationRow>) -> TrustReportProvenance {
    let Some(row) = persisted else {
        return TrustReportProvenance {
            status: "not_available".to_string(),
            guest_kernel: None,
            guest_initrd: None,
            guest_image: None,
            firmware: None,
            source: None,
            notes: vec![
                "Runtime provenance is recorded when a confidential Pod completes Trustee EAR attestation.".to_string(),
            ],
        };
    };
    let prov = serde_json::from_value::<
        codewire_orchestration_core::confidential_attestation::ConfidentialProvenanceSnapshot,
    >(row.provenance.clone())
    .unwrap_or_default();
    let mut notes = Vec::new();
    if let Some(catalog_sha) = prov.cw_runtime_catalog_sha256.as_deref() {
        notes.push(format!("cw_runtime_catalog_sha256: {catalog_sha}"));
    }
    if let Some(verity) = prov.dm_verity_root_hash.as_deref() {
        notes.push(format!("workspace_dm_verity_root_hash: {verity}"));
    }
    let has_any = prov.runtime_image.is_some()
        || prov.workspace_disk_image.is_some()
        || prov.guest_kernel_sha256.is_some()
        || prov.firmware_igvm_sha256.is_some();
    TrustReportProvenance {
        status: if has_any {
            "verified".to_string()
        } else {
            "not_available".to_string()
        },
        guest_kernel: prov.guest_kernel_sha256,
        guest_initrd: prov.guest_initrd_sha256,
        guest_image: prov.workspace_disk_image.or(prov.workspace_image),
        firmware: prov.firmware_igvm_sha256,
        source: prov.runtime_image,
        notes,
    }
}

fn non_empty(value: &str) -> Option<&str> {
    let trimmed = value.trim();
    (!trimmed.is_empty()).then_some(trimmed)
}

fn trimmed_optional(value: String) -> Option<String> {
    let trimmed = value.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// #3628 PR 8a (cw-confidential): the one mapping both the live runtime
    /// and the recorded fallback go through never calls an unknown, empty or
    /// failed observation confidential. A failed read leaves no live runtime,
    /// so the fallback's empty value is the "failed" case.
    #[test]
    fn only_the_confidential_class_is_ever_confidential() {
        for observed in [
            "",
            "  ",
            "kata-qemu",
            "clh-kvm",
            "vz",
            "Confidential",
            "confidential-ish",
            "runc",
            "gvisor",
        ] {
            assert!(!runtime_from_class(observed).confidential, "{observed:?}");
        }
        let gvisor = runtime_from_class(RUNTIME_CLASS_GVISOR);
        assert_eq!(gvisor.profile, RUNTIME_PROFILE_GVISOR);
        assert_eq!(gvisor.runtime_class, RUNTIME_CLASS_GVISOR);
        assert_eq!(gvisor.handler, "runsc");
        assert!(!gvisor.confidential);
        let (_, _, summary) = trust_sections(false, RUNTIME_PROFILE_GVISOR, None, None);
        assert_eq!(summary.trust_level, TRUST_LEVEL_NOT_CONFIDENTIAL);
        assert!(summary.warnings[0].contains("gVisor"));
        assert!(runtime_from_class(RUNTIME_CLASS_CONFIDENTIAL).confidential);
    }

    /// #3628 PR 8a: every fact of the member's evidence lands where the
    /// report read it before.
    #[test]
    fn each_evidence_fact_lands_where_the_report_kept_it() {
        let evidence = MemberEvidence {
            runtime: Some("commodity".into()),
            host: Some("node-a".into()),
            address: Some("10.0.0.9".into()),
            zone: Some("zone-1".into()),
            region: Some("region-1".into()),
            workspace_image: Some("w".into()),
            workspace_image_id: Some("wi".into()),
            dind_image: Some("d".into()),
            dind_image_id: Some("di".into()),
            daemon_init_image: Some("s".into()),
            daemon_init_image_id: Some("si".into()),
        };
        let mut observation = LiveObservation {
            runtime_class: None,
            node: None,
            pod_ip: None,
            zone: None,
            region: None,
            images: TrustReportImages {
                workspace_image: None,
                workspace_image_id: None,
                dind_image: None,
                dind_image_id: None,
                daemon_init_image: None,
                daemon_init_image_id: None,
            },
        };
        apply_evidence(&mut observation, evidence);
        let images = &observation.images;
        assert_eq!(
            (
                observation.runtime_class.as_deref(),
                observation.node.as_deref(),
                observation.pod_ip.as_deref(),
                observation.zone.as_deref(),
                observation.region.as_deref(),
            ),
            (
                Some("commodity"),
                Some("node-a"),
                Some("10.0.0.9"),
                Some("zone-1"),
                Some("region-1")
            )
        );
        assert_eq!(
            [
                &images.workspace_image,
                &images.workspace_image_id,
                &images.dind_image,
                &images.dind_image_id,
                &images.daemon_init_image,
                &images.daemon_init_image_id,
            ]
            .map(|value| value.as_deref()),
            [
                Some("w"),
                Some("wi"),
                Some("d"),
                Some("di"),
                Some("s"),
                Some("si")
            ]
        );
    }

    #[test]
    fn runtime_from_class_maps_shipped_profiles() {
        let confidential = runtime_from_class("confidential");
        assert_eq!(confidential.profile, "confidential");
        assert_eq!(confidential.runtime_class, "confidential");
        assert_eq!(confidential.handler, "runc");
        assert!(confidential.confidential);

        let commodity = runtime_from_class("commodity");
        assert_eq!(commodity.profile, "commodity");
        assert_eq!(commodity.handler, "kata-clh");
        assert!(!commodity.confidential);
        // A memory tier keeps its own class name in the report.
        let tier = runtime_from_class("commodity-32g");
        assert_eq!(tier.profile, "commodity");
        assert_eq!(tier.runtime_class, "commodity-32g");
        assert_eq!(tier.handler, "kata-clh");
        assert!(!tier.confidential);

        let runc = runtime_from_class("runc");
        assert_eq!(runc.profile, "runc");
        assert_eq!(runc.handler, "runc");

        let standard = runtime_from_class("standard");
        assert_eq!(standard.profile, "standard");
        assert_eq!(standard.runtime_class, "standard");
        assert_eq!(standard.handler, "runc");
        assert!(!standard.confidential);
        let (_, _, summary) = trust_sections(false, "standard", None, None);
        assert_eq!(summary.trust_level, "not_confidential");

        let metal = runtime_from_class("metal-v2");
        assert_eq!(metal.profile, "metal-v2");
        assert_eq!(metal.runtime_class, "metal-v2");
        assert_eq!(metal.handler, "cloud-hypervisor");
        assert!(!metal.confidential);
        assert!(!is_confidential_runtime(&metal, "standard"));
        assert!(is_confidential_runtime(&metal, "confidential"));
        let (_, _, metal_summary) = trust_sections(false, "metal-v2", None, None);
        assert_eq!(metal_summary.trust_level, "not_confidential");
        let (conf_att, conf_trustee, conf_summary) = trust_sections(true, "metal-v2", None, None);
        assert_eq!(conf_att.tee, "sev-snp");
        assert_eq!(conf_att.status, "unverified");
        assert_eq!(conf_trustee.status, "unverified");
        assert_eq!(conf_summary.trust_level, "unverified");
    }

    #[test]
    fn confidential_trust_sections_fail_closed_when_unverified_and_serve_persisted_ear_evidence() {
        // Without a verified per-Pod attestation row, confidential fails closed.
        let (unverified_att, unverified_trustee, unverified_summary) =
            trust_sections(true, "confidential", None, None);
        assert_eq!(unverified_att.status, "unverified");
        assert!(!unverified_att.report_available);
        assert_eq!(unverified_trustee.status, "unverified");
        assert_eq!(unverified_summary.trust_level, TRUST_LEVEL_UNVERIFIED);
        assert!(!unverified_summary.production_verified);

        // With a cryptographically verified per-Pod EAR row, real sanitized
        // hardware/TCB/Trustee evidence and provenance are returned.
        let persisted = PersistedAttestationRow {
            attested_at: codewire_orchestration_core::time_util::from_unix_timestamp_parts(
                1_797_000_000,
                0,
            )
            .unwrap(),
            verified_at: codewire_orchestration_core::time_util::from_unix_timestamp_parts(
                1_797_000_002,
                0,
            )
            .unwrap(),
            tee: "sev-snp".to_string(),
            report_version: 5,
            vmpl: 0,
            sig_algo: 1,
            cpuid_family: Some(25),
            cpuid_model: Some(17),
            cpuid_stepping: Some(1),
            firmware_current: "1.58.1".to_string(),
            firmware_committed: "1.58.1".to_string(),
            reported_tcb: serde_json::json!({"bootloader": 7, "tee": 0, "snp": 24, "microcode": 115}),
            policy_debug_allowed: false,
            policy_migrate_ma: false,
            policy_smt_allowed: true,
            policy_single_socket: false,
            policy_abi_major: 1,
            policy_abi_minor: 52,
            platform_smt_enabled: true,
            platform_tsme_enabled: false,
            ear_status: "affirming".to_string(),
            ear_policy_id: "codewire-cpv-v2".to_string(),
            ear_trustworthiness: serde_json::json!({"executables": 3, "hardware": 2, "configuration": 2}),
            trust_root_tier: "dev".to_string(),
            provenance: serde_json::json!({
                "runtime_image": "registry.example.com/codewire/pod-runtime@sha256:0123456789abcdef",
                "cw_runtime_catalog_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            }),
        };
        let uri = "kbs:///default/codewire-storage-manifests/sha256-deadbeef";
        let (attestation, trustee, summary) =
            trust_sections(true, "confidential", Some(&persisted), Some(uri));
        assert_eq!(attestation.status, "verified");
        assert_eq!(attestation.tee, "sev-snp");
        assert!(attestation.report_available);
        assert_eq!(
            attestation.report_source.as_deref(),
            Some("trustee-ear-verified")
        );
        assert_eq!(
            attestation.metadata.get("vmpl").map(String::as_str),
            Some("0")
        );
        assert_eq!(
            attestation
                .metadata
                .get("firmware_current")
                .map(String::as_str),
            Some("1.58.1")
        );
        assert_eq!(
            attestation
                .metadata
                .get("reported_tcb_bootloader")
                .map(String::as_str),
            Some("7")
        );
        assert_eq!(trustee.status, "affirming");
        assert_eq!(trustee.policy.as_deref(), Some("codewire-cpv-v2"));
        assert_eq!(trustee.resource_uri.as_deref(), Some(uri));
        assert_eq!(summary.trust_level, TRUST_LEVEL_DEV_PROOF);
        assert!(!summary.production_verified);
        assert!(
            summary
                .warnings
                .iter()
                .any(|warning| warning.contains("Raw SEV-SNP reports"))
        );

        let prov = provenance_section(Some(&persisted));
        assert_eq!(prov.status, "verified");
        assert!(
            prov.source
                .as_deref()
                .unwrap()
                .contains("pod-runtime@sha256:")
        );
        assert!(
            prov.notes
                .iter()
                .any(|n| n.contains("cw_runtime_catalog_sha256"))
        );
    }
}
