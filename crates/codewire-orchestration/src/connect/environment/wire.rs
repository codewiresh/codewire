//! An environment as the wire carries it. Moved out of `environment.rs`
//! unchanged (#3384).

use super::*;

pub(super) fn proto_environment(
    environment: Environment,
    network_policies: NetworkPolicyFlags,
    idle_stop: crate::worker::idle_stop::IdleStop,
) -> AppResult<proto::Environment> {
    let (error_code, error_reason) =
        visible_environment_error(&environment, time::OffsetDateTime::now_utc());
    // Unset while the deployment's platform network policies are off (#4000),
    // and on a host, whose own network applies (#6397).
    let on_host = environment.host.is_some();
    let network_policy = environment
        .network_policy
        .filter(|_| network_policies.enabled && !on_host)
        .map(|policy| {
            super::super::network_policies::proto_environment_policy(
                policy,
                network_policies.hosted_egress,
            )
        });
    Ok(proto::Environment {
        id: environment.id,
        org_id: environment.org_id,
        created_by: environment.created_by,
        preset_id: environment.preset_id.unwrap_or_default(),
        r#type: environment.env_type,
        name: environment.name.unwrap_or_default(),
        state: proto_environment_state(&environment.state)?.into(),
        desired_state: proto_desired_state(&environment.desired_state)?.into(),
        error_reason,
        error_code,
        stop_reason: environment.stop_reason.unwrap_or_default(),
        idle_stop_seconds: environment.idle_stop_seconds,
        idle_stop_enforced: Some(idle_stop.is_on()),
        idle_stop_at: optional_timestamp(environment.idle_stop_at)?,
        idle_suspend_seconds: environment.idle_suspend_seconds,
        suspended_at: optional_timestamp(environment.suspended_at)?,
        idle_hibernate_seconds: environment.idle_hibernate_seconds,
        hibernated_at: optional_timestamp(environment.hibernated_at)?,
        hibernate_reason: environment.hibernate_reason.unwrap_or_default(),
        hibernate_fallback_reason: environment.hibernate_fallback_reason.unwrap_or_default(),
        restarted_at: optional_timestamp(environment.restarted_at)?,
        restart_cause: environment.restart_cause.unwrap_or_default(),
        host: environment
            .host
            .map(|host| proto::EnvironmentHost {
                id: host.id,
                name: host.name,
                ..Default::default()
            })
            .into(),
        recoverable: environment.recoverable,
        state_changed_at: Some(proto_timestamp(&environment.state_changed_at)?).into(),
        retry_count: environment.retry_count,
        setup_phase: environment.setup_phase,
        setup_complete: environment.setup_complete,
        operation_generation: environment.operation_generation,
        source_selection: environment
            .source_selection
            .map(proto_source_selection)
            .into(),
        setup_error: environment.setup_error.unwrap_or_default(),
        ttl_seconds: environment.ttl_seconds,
        shutdown_at: optional_timestamp(environment.shutdown_at)?,
        cpu_millicores: environment.cpu_millicores,
        memory_mb: environment.memory_mb,
        disk_gb: environment.disk_gb,
        total_running_seconds: environment.total_running_seconds,
        created_at: Some(proto_timestamp(&environment.created_at)?).into(),
        started_at: optional_timestamp(environment.started_at)?,
        stopped_at: optional_timestamp(environment.stopped_at)?,
        destroyed_at: optional_timestamp(environment.destroyed_at)?,
        protected: environment.protected,
        deletion_requested_at: optional_timestamp(environment.deletion_requested_at)?,
        deletion_grace_until: optional_timestamp(environment.deletion_grace_until)?,
        preset_name: environment.preset_name.unwrap_or_default(),
        network_state: proto_network_state(environment.network_state.as_deref())?.into(),
        network_failure: proto_network_failure(environment.network_failure.as_deref())?.into(),
        network: environment.network.unwrap_or_default(),
        network_access: proto_mesh_network_access_opt(environment.network_access.as_deref())?
            .into(),
        network_policy: network_policy.into(),
        tailscale: environment
            .tailscale
            .filter(|_| !on_host)
            .map(super::super::tailscale_connections::proto_environment_tailscale)
            .into(),
        labels: environment.labels.into_iter().collect(),
        ports: environment
            .ports
            .into_iter()
            .map(proto_port)
            .collect::<AppResult<Vec<_>>>()?,
        isolation_tier: match environment.isolation_tier.as_str() {
            "standard" => proto::IsolationTier::Standard.into(),
            "confidential" => proto::IsolationTier::Confidential.into(),
            "gvisor" => proto::IsolationTier::Gvisor.into(),
            unexpected => return invalid_stored_value("environment isolation tier", unexpected),
        },
        visibility: environment.visibility.to_proto().into(),
        parent_environment_id: environment.parent_environment_id.unwrap_or_default(),
        root_environment_id: environment.root_environment_id.unwrap_or_default(),
        spawn_depth: environment.spawn_depth,
        spawn_max_depth: environment.spawn_max_depth,
        spawn_max_children: environment.spawn_max_children,
        region: environment.region,
        dedicated_cpu: environment.dedicated_cpu,
        nested_kvm: environment.nested_kvm,
        max_cost_nano_usd: environment.max_cost_nano_usd,
        budget_action: environment.budget_action.unwrap_or_default(),
        cumulative_cost_nano_usd: environment.cumulative_cost_nano_usd,
        budget_exceeded_at: optional_timestamp(environment.budget_exceeded_at)?,
        vmm: environment.vmm.unwrap_or_default(),
        desktop_wallpaper: environment.desktop_wallpaper.to_proto().into(),
        cache_scope: environment.cache_scope.unwrap_or_default(),
        wait_stage: environment.wait_stage.unwrap_or_default(),
        wait_reason: environment.wait_reason.unwrap_or_default(),
        volumes: environment
            .volumes
            .into_iter()
            .map(|mount| proto::EnvironmentVolumeMount {
                volume_id: mount.volume_id,
                mount_path: mount.mount_path,
                read_only: mount.read_only,
                ..Default::default()
            })
            .collect(),
        ..Default::default()
    })
}

/// Suppresses aged-out transient scheduling notices (`no_capacity`,
/// `node_maintenance`) on stopped sandboxes on the read path, matching the
/// reconciler sweep (#6994).
pub(super) fn visible_environment_error(
    environment: &Environment,
    now: time::OffsetDateTime,
) -> (String, String) {
    let state_changed_at =
        codewire_orchestration_core::time_util::parse_rfc3339_utc(&environment.state_changed_at)
            .ok();
    let stopped_at = environment
        .stopped_at
        .as_deref()
        .and_then(|value| codewire_orchestration_core::time_util::parse_rfc3339_utc(value).ok());
    if let Some(changed) = state_changed_at
        && crate::lifecycle::transient_scheduling_error_expired(
            &environment.state,
            &environment.desired_state,
            environment.error_code.as_deref(),
            stopped_at,
            changed,
            now,
        )
    {
        return (String::new(), String::new());
    }
    (
        environment.error_code.clone().unwrap_or_default(),
        environment.error_reason.clone().unwrap_or_default(),
    )
}

/// A wire map of labels, the last of any repeated key winning.
pub(super) fn labels_from_view(
    labels: &buffa::view::MapView<'_, &str, &str>,
) -> crate::api::environment_labels::Labels {
    labels
        .iter()
        .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
        .collect()
}

#[cfg(test)]
mod tests {
    use time::Duration as ChronoDuration;

    use super::*;

    fn stopped_env(
        code: Option<&str>,
        reason: Option<&str>,
        changed_at: time::OffsetDateTime,
    ) -> Environment {
        Environment {
            id: "env-1".into(),
            org_id: "org-1".into(),
            created_by: "user-1".into(),
            preset_id: None,
            env_type: "sandbox".into(),
            name: Some("demo".into()),
            state: "stopped".into(),
            desired_state: "stopped".into(),
            wait_stage: None,
            wait_reason: None,
            error_reason: reason.map(str::to_owned),
            error_code: code.map(str::to_owned),
            stop_reason: None,
            idle_stop_seconds: 0,
            idle_stop_at: None,
            idle_suspend_seconds: 0,
            suspended_at: None,
            idle_hibernate_seconds: 0,
            hibernated_at: None,
            hibernate_reason: None,
            hibernate_fallback_reason: None,
            restarted_at: None,
            restart_cause: None,
            host: None,
            recoverable: true,
            state_changed_at: codewire_orchestration_core::time_util::format_rfc3339(changed_at),
            retry_count: 0,
            setup_phase: 0,
            setup_complete: true,
            operation_generation: 1,
            source_selection: None,
            setup_error: None,
            ttl_seconds: None,
            shutdown_at: None,
            cpu_millicores: 2000,
            memory_mb: 4096,
            disk_gb: 20,
            dedicated_cpu: false,
            nested_kvm: false,
            max_cost_nano_usd: None,
            budget_action: None,
            cumulative_cost_nano_usd: 0,
            budget_exceeded_at: None,
            desktop_wallpaper: Default::default(),
            cache_scope: None,
            vmm: None,
            volumes: Vec::new(),
            total_running_seconds: 0,
            created_at: codewire_orchestration_core::time_util::format_rfc3339(changed_at),
            started_at: None,
            stopped_at: Some(codewire_orchestration_core::time_util::format_rfc3339(
                changed_at,
            )),
            destroyed_at: None,
            protected: false,
            deletion_requested_at: None,
            deletion_grace_until: None,
            preset_name: None,
            network_state: None,
            network_failure: None,
            network: None,
            network_access: None,
            network_policy: None,
            tailscale: None,
            labels: Default::default(),
            visibility: Default::default(),
            ports: Vec::new(),
            isolation_tier: "standard".into(),
            parent_environment_id: None,
            root_environment_id: None,
            spawn_depth: 0,
            spawn_max_depth: 0,
            spawn_max_children: 0,
            region: "eu".to_owned(),
            cell_id: "eu-1".to_owned(),
        }
    }

    #[test]
    fn wire_suppresses_aged_out_transient_scheduling_errors_on_stopped_sandboxes() {
        let now = time::OffsetDateTime::now_utc();
        let ttl = ChronoDuration::try_from(crate::lifecycle::TRANSIENT_SCHEDULING_ERROR_TTL)
            .expect("valid ttl");
        let fresh = now - ChronoDuration::minutes(2);
        let stale = now - ttl - ChronoDuration::minutes(1);

        for code in [
            crate::lifecycle::NO_CAPACITY_ERROR_CODE,
            crate::lifecycle::NODE_MAINTENANCE_ERROR_CODE,
        ] {
            let recent = stopped_env(Some(code), Some("Try again shortly."), fresh);
            assert_eq!(
                visible_environment_error(&recent, now),
                (code.to_owned(), "Try again shortly.".to_owned())
            );

            let expired = stopped_env(Some(code), Some("Try again shortly."), stale);
            assert_eq!(
                visible_environment_error(&expired, now),
                (String::new(), String::new())
            );
        }

        let permanent = stopped_env(Some("container_start_failed"), Some("boom"), stale);
        assert_eq!(
            visible_environment_error(&permanent, now),
            ("container_start_failed".to_owned(), "boom".to_owned())
        );
    }
}
