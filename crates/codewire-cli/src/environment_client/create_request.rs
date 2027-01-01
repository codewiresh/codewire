//! A create request, to and from its wire form.

use super::*;

pub(super) fn proto_create_environment_request(
    org_id: &str,
    request: &CreateEnvironmentRequest,
) -> rpc::CreateEnvironmentRequest {
    rpc::CreateEnvironmentRequest {
        org_id: org_id.to_string(),
        preset_id: request.preset_id.clone(),
        name: request.name.clone(),
        ttl_seconds: request.ttl_seconds,
        idle_stop_seconds: request.idle_stop_seconds,
        idle_suspend_seconds: request.idle_suspend_seconds,
        idle_hibernate_seconds: request.idle_hibernate_seconds,
        isolation_tier: match request.isolation_tier.as_str() {
            "" | "standard" => rpc::IsolationTier::Standard.into(),
            "confidential" => rpc::IsolationTier::Confidential.into(),
            "gvisor" => rpc::IsolationTier::Gvisor.into(),
            _ => rpc::IsolationTier::Unspecified.into(),
        },
        project_spec: Some(codewire_project_proto::to_proto(
            request.project_spec.clone(),
        ))
        .into(),
        expected_profile_revision: request.expected_profile_revision,
        confirm_personal_credentials: request.confirm_personal_credentials,
        confirm_personal_secrets: request.confirm_personal_secrets,
        omit_application_previews: request.omit_application_previews,
        network: request.network.clone().unwrap_or_default(),
        network_access: match request.network_access.as_deref() {
            Some("ports") => rpc::MeshNetworkAccess::Ports.into(),
            Some("managed") => rpc::MeshNetworkAccess::Managed.into(),
            Some("commands") => rpc::MeshNetworkAccess::Commands.into(),
            _ => rpc::MeshNetworkAccess::Unspecified.into(),
        },
        network_policy: request.network_policy.clone().unwrap_or_default(),
        source_snapshot_id: request.source_snapshot_id.clone().unwrap_or_default(),
        placement: request
            .placement_host
            .clone()
            .map(|host| rpc::EnvironmentPlacement {
                host,
                ..Default::default()
            })
            .into(),
        request_id: request.request_id.clone().unwrap_or_default(),
        labels: request.labels.clone().into_iter().collect(),
        allow_spawn: request.allow_spawn,
        spawn_max_depth: request.spawn_max_depth,
        spawn_max_children: request.spawn_max_children,
        region: request.region.clone(),
        dedicated_cpu: request.dedicated_cpu,
        nested_kvm: request.nested_kvm,
        max_cost_nano_usd: request.max_cost_nano_usd,
        budget_action: request.budget_action.clone(),
        cache_scope: request.cache_scope.clone(),
        vmm: request.vmm.clone(),
        tailscale: request
            .tailscale
            .as_ref()
            .map(proto_create_tailscale)
            .into(),
        import_spec: request
            .import_spec
            .as_ref()
            .map(|spec| rpc::EnvironmentImportSpec {
                archive_sha256: spec.archive_sha256.clone(),
                compressed_bytes: spec.compressed_bytes,
                uncompressed_bytes: spec.uncompressed_bytes,
                entry_count: spec.entry_count,
                include_home: spec.include_home,
                source_arch: spec.source_arch.clone(),
                ..Default::default()
            })
            .into(),
        ..Default::default()
    }
}

pub(super) fn create_environment_request_from_proto(
    value: rpc::CreateEnvironmentRequest,
) -> anyhow::Result<CreateEnvironmentRequest> {
    let project_spec = value
        .project_spec
        .into_option()
        .ok_or_else(|| anyhow::anyhow!("CreateEnvironmentRequest omitted project_spec"))
        .and_then(|value| codewire_project_proto::from_proto(value).map_err(Into::into))?;
    Ok(CreateEnvironmentRequest {
        preset_id: value.preset_id,
        name: value.name,
        ttl_seconds: value.ttl_seconds,
        idle_stop_seconds: value.idle_stop_seconds,
        idle_suspend_seconds: value.idle_suspend_seconds,
        idle_hibernate_seconds: value.idle_hibernate_seconds,
        isolation_tier: match value.isolation_tier.as_known() {
            Some(rpc::IsolationTier::Confidential) => "confidential".into(),
            Some(rpc::IsolationTier::Gvisor) => "gvisor".into(),
            Some(rpc::IsolationTier::Standard) | Some(rpc::IsolationTier::Unspecified) | None => {
                String::new()
            }
        },
        dedicated_cpu: value.dedicated_cpu,
        nested_kvm: value.nested_kvm,
        max_cost_nano_usd: value.max_cost_nano_usd,
        budget_action: value
            .budget_action
            .filter(|action| !action.trim().is_empty()),
        cache_scope: value.cache_scope.filter(|scope| !scope.is_empty()),
        vmm: value.vmm.filter(|vmm| !vmm.is_empty()),
        project_spec,
        expected_profile_revision: value.expected_profile_revision,
        confirm_personal_credentials: value.confirm_personal_credentials,
        confirm_personal_secrets: value.confirm_personal_secrets,
        omit_application_previews: value.omit_application_previews,
        network: empty_to_none(value.network),
        network_access: match value.network_access.as_known() {
            Some(rpc::MeshNetworkAccess::Ports) => Some("ports".into()),
            Some(rpc::MeshNetworkAccess::Managed) => Some("managed".into()),
            Some(rpc::MeshNetworkAccess::Commands) => Some("commands".into()),
            Some(rpc::MeshNetworkAccess::Unspecified) | None => None,
        },
        network_policy: empty_to_none(value.network_policy),
        source_snapshot_id: empty_to_none(value.source_snapshot_id),
        placement_host: value
            .placement
            .as_option()
            .and_then(|placement| empty_to_none(placement.host.clone())),
        region: value.region.or_else(|| {
            value
                .placement
                .into_option()
                .and_then(|placement| empty_to_none(placement.region))
        }),
        request_id: empty_to_none(value.request_id),
        labels: value.labels.into_iter().collect(),
        allow_spawn: value.allow_spawn,
        spawn_max_depth: value.spawn_max_depth,
        spawn_max_children: value.spawn_max_children,
        tailscale: value
            .tailscale
            .into_option()
            .and_then(create_tailscale_from_proto),
        import_spec: value
            .import_spec
            .into_option()
            .map(|spec| CreateEnvironmentImportSpec {
                archive_sha256: spec.archive_sha256,
                compressed_bytes: spec.compressed_bytes,
                uncompressed_bytes: spec.uncompressed_bytes,
                entry_count: spec.entry_count,
                include_home: spec.include_home,
                source_arch: spec.source_arch,
            }),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spawn_flags_round_trip_through_create_environment_proto() {
        let req = CreateEnvironmentRequest {
            name: Some("orchestrator".into()),
            region: Some("us".into()),
            allow_spawn: true,
            spawn_max_depth: Some(2),
            spawn_max_children: Some(8),
            ..Default::default()
        };
        let wire = proto_create_environment_request("org-1", &req);
        assert_eq!(wire.region.as_deref(), Some("us"));
        assert!(wire.allow_spawn);
        assert_eq!(wire.spawn_max_depth, Some(2));
        assert_eq!(wire.spawn_max_children, Some(8));

        let decoded = create_environment_request_from_proto(wire).expect("decode create request");
        assert_eq!(decoded.region.as_deref(), Some("us"));
        assert!(decoded.allow_spawn);
        assert_eq!(decoded.spawn_max_depth, Some(2));
        assert_eq!(decoded.spawn_max_children, Some(8));
    }

    #[test]
    fn tailscale_selection_round_trips_through_create_environment_proto() {
        let conn_req = CreateEnvironmentRequest {
            tailscale: Some(CreateEnvironmentTailscale::Connection {
                connection_id: "ts-conn-123".into(),
            }),
            ..Default::default()
        };
        let wire = proto_create_environment_request("org-1", &conn_req);
        let decoded = create_environment_request_from_proto(wire).expect("decode connection");
        assert_eq!(decoded.tailscale, conn_req.tailscale);

        let interactive_req = CreateEnvironmentRequest {
            tailscale: Some(CreateEnvironmentTailscale::Interactive {
                control_url: Some("https://hs.example.com".into()),
                accept_routes: true,
            }),
            ..Default::default()
        };
        let wire = proto_create_environment_request("org-1", &interactive_req);
        let decoded = create_environment_request_from_proto(wire).expect("decode interactive");
        assert_eq!(decoded.tailscale, interactive_req.tailscale);
    }
}
