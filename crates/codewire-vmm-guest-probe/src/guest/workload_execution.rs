//! How the guest daemon runs a process in the workspace container: through
//! runc, as the plan's identity, in the workload's network namespace.

use std::path::PathBuf;

use codewire_daemon::execution::{ProcessExecution, RuncExecution};

use super::{
    CONTAINER_INIT_PATH, INIT_PATH, NETWORK_NAMESPACE_PATH, ROOT_MERGED_PATH, RUNC_PROCESS_PATH,
    WORKSPACE_CONTAINER_ID, runtime_path_environment,
};
use crate::Seed;
use crate::workspace_plan::WorkspacePlan;

/// `live_runtime` says a published cw runtime is on this boot's path.
/// `systemd_workspace` says this local VM booted systemd as container PID 1,
/// so sessions inherit `XDG_RUNTIME_DIR=/run/user/<uid>` and the container's
/// root-elevation posture (`docs/dev/SYSTEMD-WORKSPACE.md`, "On local VMs").
pub(super) fn workload_execution(
    seed: &Seed,
    plan: &WorkspacePlan,
    live_runtime: bool,
    systemd_workspace: bool,
) -> ProcessExecution {
    let mut base_environment = runtime_path_environment(&plan.environment, live_runtime);
    if systemd_workspace {
        super::systemd_init::ensure_xdg_runtime_dir(&mut base_environment, plan.identity.uid);
    }
    ProcessExecution::Runc(Box::new(RuncExecution {
        helper_path: PathBuf::from(INIT_PATH),
        process_directory: PathBuf::from(RUNC_PROCESS_PATH),
        container_id: WORKSPACE_CONTAINER_ID.to_owned(),
        process_wrapper: vec![CONTAINER_INIT_PATH.to_owned(), "workspace-exec".to_owned()],
        default_shell: plan.identity.shell.clone(),
        base_environment,
        uid: plan.identity.uid,
        gid: plan.identity.gid,
        additional_gids: plan.identity.additional_gids.clone(),
        network_namespace: PathBuf::from(NETWORK_NAMESPACE_PATH),
        workload_may_become_root: seed.docker_data_disk() || systemd_workspace,
        workload_root: PathBuf::from(ROOT_MERGED_PATH),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn systemd_workspace_adds_xdg_runtime_dir_and_allows_root() {
        let seed = Seed::new(uuid::Uuid::from_u128(1), 1, 50051, "t".repeat(64)).unwrap();
        let plan = super::super::tests::test_workspace_plan();

        let ProcessExecution::Runc(plain) = workload_execution(&seed, &plan, false, false) else {
            panic!("expected Runc execution");
        };
        assert!(!plain.workload_may_become_root);
        assert!(
            !plain
                .base_environment
                .iter()
                .any(|entry| entry.starts_with("XDG_RUNTIME_DIR="))
        );

        let ProcessExecution::Runc(systemd) = workload_execution(&seed, &plan, false, true) else {
            panic!("expected Runc execution");
        };
        assert!(systemd.workload_may_become_root);
        assert!(
            systemd
                .base_environment
                .contains(&format!("XDG_RUNTIME_DIR=/run/user/{}", plan.identity.uid))
        );
    }
}
