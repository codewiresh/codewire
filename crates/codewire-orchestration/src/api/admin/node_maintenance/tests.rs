use super::*;

fn sandbox_view(
    id: &str,
    action: MaintenanceAction,
    phase: MaintenanceSandboxPhase,
) -> NodeMaintenanceSandboxView {
    NodeMaintenanceSandboxView {
        environment_id: id.to_owned(),
        organization_id: "org-1".to_owned(),
        environment_name: id.to_owned(),
        runtime_profile: if matches!(
            action,
            MaintenanceAction::Hibernate | MaintenanceAction::Migrate
        ) {
            RUNTIME_PROFILE_STANDARD.to_owned()
        } else {
            "commodity".to_owned()
        },
        action,
        phase,
        error_message: if phase == MaintenanceSandboxPhase::Failed {
            "sandbox stopped without a restorable hibernate record".to_owned()
        } else {
            String::new()
        },
        target_node: (action == MaintenanceAction::Migrate).then(|| "runtime-worker-2".to_owned()),
    }
}

#[test]
fn validates_node_names_and_minutes() {
    assert_eq!(
        validate_node_name("runtime-worker-1").unwrap(),
        "runtime-worker-1"
    );
    assert!(validate_node_name("").is_err());
    assert!(validate_node_name("INVALID_NODE").is_err());
    assert_eq!(normalize_estimated_minutes(0).unwrap(), 5);
    assert_eq!(normalize_estimated_minutes(10).unwrap(), 10);
    assert!(normalize_estimated_minutes(-1).is_err());
    assert!(normalize_estimated_minutes(1441).is_err());
}

#[test]
fn maintenance_run_state_round_trips_failed() {
    assert_eq!(MaintenanceRunState::Failed.as_str(), "failed");
    assert_eq!(
        MaintenanceRunState::parse("failed"),
        MaintenanceRunState::Failed
    );
}

#[test]
fn effective_run_state_blocks_ready_until_serial_hibernations_and_pods_finish() {
    // Still pending or hibernating -> never ready even if remaining_node_pods == 0.
    let pending_batch = vec![
        sandbox_view(
            "sbx-1",
            MaintenanceAction::Hibernate,
            MaintenanceSandboxPhase::Hibernating,
        ),
        sandbox_view(
            "sbx-2",
            MaintenanceAction::Hibernate,
            MaintenanceSandboxPhase::Pending,
        ),
    ];
    assert_eq!(
        effective_run_state(MaintenanceRunState::Preparing, &pending_batch, 0, 0),
        MaintenanceRunState::Preparing
    );

    // All hibernated, but a pod still remains on the node -> stays preparing.
    let hibernated_batch = vec![
        sandbox_view(
            "sbx-1",
            MaintenanceAction::Hibernate,
            MaintenanceSandboxPhase::Hibernated,
        ),
        sandbox_view(
            "sbx-2",
            MaintenanceAction::Hibernate,
            MaintenanceSandboxPhase::Hibernated,
        ),
    ];
    assert_eq!(
        effective_run_state(MaintenanceRunState::Preparing, &hibernated_batch, 1, 0),
        MaintenanceRunState::Preparing
    );

    // All hibernated and 0 pods remain -> ready.
    assert_eq!(
        effective_run_state(MaintenanceRunState::Preparing, &hibernated_batch, 0, 0),
        MaintenanceRunState::Ready
    );
}

#[test]
fn effective_run_state_fails_closed_when_any_sandbox_failed() {
    // All 4 failed (plain stop without restorable hibernate record) and 0 pods remain:
    // MUST report Failed, never Ready.
    let all_failed = vec![
        sandbox_view(
            "sbx-1",
            MaintenanceAction::Hibernate,
            MaintenanceSandboxPhase::Failed,
        ),
        sandbox_view(
            "sbx-2",
            MaintenanceAction::Hibernate,
            MaintenanceSandboxPhase::Failed,
        ),
        sandbox_view(
            "sbx-3",
            MaintenanceAction::Hibernate,
            MaintenanceSandboxPhase::Failed,
        ),
        sandbox_view(
            "sbx-4",
            MaintenanceAction::Hibernate,
            MaintenanceSandboxPhase::Failed,
        ),
    ];
    assert_eq!(
        effective_run_state(MaintenanceRunState::Preparing, &all_failed, 0, 0),
        MaintenanceRunState::Failed
    );

    // Partial failure (1 failed, 1 hibernated) and 0 pods remain -> still Failed.
    let partial_failure = vec![
        sandbox_view(
            "sbx-1",
            MaintenanceAction::Hibernate,
            MaintenanceSandboxPhase::Failed,
        ),
        sandbox_view(
            "sbx-2",
            MaintenanceAction::Hibernate,
            MaintenanceSandboxPhase::Hibernated,
        ),
    ];
    assert_eq!(
        effective_run_state(MaintenanceRunState::Preparing, &partial_failure, 0, 0),
        MaintenanceRunState::Failed
    );

    // Failure while another sandbox is still pending/hibernating -> stays Preparing
    // so remaining sandboxes finish hibernating cleanly.
    let failure_mid_batch = vec![
        sandbox_view(
            "sbx-1",
            MaintenanceAction::Hibernate,
            MaintenanceSandboxPhase::Failed,
        ),
        sandbox_view(
            "sbx-2",
            MaintenanceAction::Hibernate,
            MaintenanceSandboxPhase::Hibernating,
        ),
    ];
    assert_eq!(
        effective_run_state(MaintenanceRunState::Preparing, &failure_mid_batch, 1, 0),
        MaintenanceRunState::Preparing
    );

    // Failure while warm-pool pods are still clearing -> waits in Preparing first.
    assert_eq!(
        effective_run_state(MaintenanceRunState::Preparing, &partial_failure, 1, 1),
        MaintenanceRunState::Preparing
    );

    // Failure when a workspace pod is left behind (e.g. trigger failed, no warm-pool pods)
    // -> reports Failed immediately rather than stalling until timeout.
    assert_eq!(
        effective_run_state(MaintenanceRunState::Preparing, &partial_failure, 1, 0),
        MaintenanceRunState::Failed
    );
}

#[test]
fn effective_run_state_never_marks_unsupported_run_ready() {
    let unsupported = vec![sandbox_view(
        "legacy-1",
        MaintenanceAction::Unsupported,
        MaintenanceSandboxPhase::Pending,
    )];
    assert_eq!(
        effective_run_state(MaintenanceRunState::Preparing, &unsupported, 0, 0),
        MaintenanceRunState::Preparing
    );
}

#[test]
fn maintenance_action_and_phase_round_trip_migration_variants() {
    assert_eq!(MaintenanceAction::Migrate.as_str(), "migrate");
    assert_eq!(
        MaintenanceAction::parse("migrate"),
        MaintenanceAction::Migrate
    );
    assert_eq!(MaintenanceSandboxPhase::Migrating.as_str(), "migrating");
    assert_eq!(
        MaintenanceSandboxPhase::parse("migrating"),
        MaintenanceSandboxPhase::Migrating
    );
    assert_eq!(MaintenanceSandboxPhase::Migrated.as_str(), "migrated");
    assert_eq!(
        MaintenanceSandboxPhase::parse("migrated"),
        MaintenanceSandboxPhase::Migrated
    );
}

#[test]
fn effective_run_state_tracks_migrating_and_mixed_batches() {
    let in_progress = vec![
        sandbox_view(
            "sbx-1",
            MaintenanceAction::Migrate,
            MaintenanceSandboxPhase::Migrating,
        ),
        sandbox_view(
            "sbx-2",
            MaintenanceAction::Migrate,
            MaintenanceSandboxPhase::Pending,
        ),
    ];
    assert_eq!(
        effective_run_state(MaintenanceRunState::Preparing, &in_progress, 0, 0),
        MaintenanceRunState::Preparing
    );

    let mixed_done = vec![
        sandbox_view(
            "sbx-1",
            MaintenanceAction::Migrate,
            MaintenanceSandboxPhase::Migrated,
        ),
        sandbox_view(
            "sbx-2",
            MaintenanceAction::Hibernate,
            MaintenanceSandboxPhase::Hibernated,
        ),
    ];
    assert_eq!(
        effective_run_state(MaintenanceRunState::Preparing, &mixed_done, 0, 0),
        MaintenanceRunState::Ready
    );
    assert_eq!(
        effective_run_state(MaintenanceRunState::Preparing, &mixed_done, 1, 0),
        MaintenanceRunState::Preparing
    );

    let failed_migration = vec![sandbox_view(
        "sbx-1",
        MaintenanceAction::Migrate,
        MaintenanceSandboxPhase::Failed,
    )];
    assert_eq!(
        effective_run_state(MaintenanceRunState::Preparing, &failed_migration, 0, 0),
        MaintenanceRunState::Failed
    );
}

#[test]
fn evacuation_planner_filters_ineligible_peers_balances_and_falls_back() {
    use super::evacuation::{EvacuationPlanner, PeerNodeCapacity};

    let candidates = vec![
        PeerNodeCapacity {
            node_name: "worker-1".to_owned(),
            region: Some("region-a".to_owned()),
            ready: true,
            schedulable: true,
            free_cpu_millicores: 32_000,
            free_memory_mib: 65_536,
            active_sandboxes: 0,
        },
        PeerNodeCapacity {
            node_name: "worker-unready".to_owned(),
            region: Some("region-a".to_owned()),
            ready: false,
            schedulable: true,
            free_cpu_millicores: 32_000,
            free_memory_mib: 65_536,
            active_sandboxes: 0,
        },
        PeerNodeCapacity {
            node_name: "worker-cordoned".to_owned(),
            region: Some("region-a".to_owned()),
            ready: true,
            schedulable: false,
            free_cpu_millicores: 32_000,
            free_memory_mib: 65_536,
            active_sandboxes: 0,
        },
        PeerNodeCapacity {
            node_name: "other-region-1".to_owned(),
            region: Some("region-b".to_owned()),
            ready: true,
            schedulable: true,
            free_cpu_millicores: 32_000,
            free_memory_mib: 65_536,
            active_sandboxes: 0,
        },
        PeerNodeCapacity {
            node_name: "worker-2".to_owned(),
            region: Some("region-a".to_owned()),
            ready: true,
            schedulable: true,
            free_cpu_millicores: 4_000,
            free_memory_mib: 16_384,
            active_sandboxes: 1,
        },
        PeerNodeCapacity {
            node_name: "worker-3".to_owned(),
            region: Some("region-a".to_owned()),
            ready: true,
            schedulable: true,
            free_cpu_millicores: 2_000,
            free_memory_mib: 8_192,
            active_sandboxes: 0,
        },
    ];

    let mut planner = EvacuationPlanner::new("worker-1", Some("region-a"), &candidates);
    // worker-3 has fewest active sandboxes (0) and fits 2000m / 8192Mi.
    assert_eq!(planner.assign(2_000, 8_192).as_deref(), Some("worker-3"));
    // worker-3 is now full; worker-2 has room for two 2000m / 8192Mi sandboxes.
    assert_eq!(planner.assign(2_000, 8_192).as_deref(), Some("worker-2"));
    assert_eq!(planner.assign(2_000, 8_192).as_deref(), Some("worker-2"));
    // All eligible same-region peers are exhausted -> None signals hibernate fallback.
    assert_eq!(planner.assign(2_000, 8_192), None);
}
