//! A Sandbox's trust report as `GetEnvironmentTrustReport` answers it.

use super::*;

pub(super) fn proto_trust_report(report: EnvironmentTrustReport) -> proto::EnvironmentTrustReport {
    proto::EnvironmentTrustReport {
        environment: Some(proto::TrustReportEnvironment {
            id: report.environment.id,
            org_id: report.environment.org_id,
            r#type: report.environment.env_type,
            state: report.environment.state,
            isolation_tier: match report.environment.isolation_tier.as_str() {
                "standard" => proto::IsolationTier::Standard.into(),
                "confidential" => proto::IsolationTier::Confidential.into(),
                "gvisor" => proto::IsolationTier::Gvisor.into(),
                _ => proto::IsolationTier::Unspecified.into(),
            },
            ..Default::default()
        })
        .into(),
        runtime: Some(proto::TrustReportRuntime {
            profile: report.runtime.profile,
            runtime_class: report.runtime.runtime_class,
            handler: report.runtime.handler,
            confidential: report.runtime.confidential,
            ..Default::default()
        })
        .into(),
        placement: Some(proto::TrustReportPlacement {
            namespace: report.placement.namespace.unwrap_or_default(),
            workspace_pod: report.placement.workspace_pod.unwrap_or_default(),
            pod_ip: report.placement.pod_ip.unwrap_or_default(),
            node: report.placement.node.unwrap_or_default(),
            zone: report.placement.zone.unwrap_or_default(),
            region: report.placement.region.unwrap_or_default(),
            ..Default::default()
        })
        .into(),
        images: Some(proto::TrustReportImages {
            workspace_image: report.images.workspace_image.unwrap_or_default(),
            workspace_image_id: report.images.workspace_image_id.unwrap_or_default(),
            dind_image: report.images.dind_image.unwrap_or_default(),
            dind_image_id: report.images.dind_image_id.unwrap_or_default(),
            daemon_init_image: report.images.daemon_init_image.unwrap_or_default(),
            daemon_init_image_id: report.images.daemon_init_image_id.unwrap_or_default(),
            ..Default::default()
        })
        .into(),
        provenance: Some(proto::TrustReportProvenance {
            status: report.provenance.status,
            guest_kernel: report.provenance.guest_kernel.unwrap_or_default(),
            guest_initrd: report.provenance.guest_initrd.unwrap_or_default(),
            guest_image: report.provenance.guest_image.unwrap_or_default(),
            firmware: report.provenance.firmware.unwrap_or_default(),
            source: report.provenance.source.unwrap_or_default(),
            notes: report.provenance.notes,
            ..Default::default()
        })
        .into(),
        attestation: Some(proto::TrustReportAttestation {
            status: report.attestation.status,
            tee: report.attestation.tee,
            report_available: report.attestation.report_available,
            report_source: report.attestation.report_source.unwrap_or_default(),
            metadata: report.attestation.metadata.into_iter().collect(),
            ..Default::default()
        })
        .into(),
        trustee: Some(proto::TrustReportTrustee {
            status: report.trustee.status,
            resource_uri: report.trustee.resource_uri.unwrap_or_default(),
            reference_values: report.trustee.reference_values.unwrap_or_default(),
            policy: report.trustee.policy.unwrap_or_default(),
            evidence_issues: report.trustee.evidence_issues,
            ..Default::default()
        })
        .into(),
        summary: Some(proto::TrustReportSummary {
            trust_level: report.summary.trust_level,
            production_verified: report.summary.production_verified,
            warnings: report.summary.warnings,
            ..Default::default()
        })
        .into(),
        ..Default::default()
    }
}
