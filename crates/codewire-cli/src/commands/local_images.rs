//! `cw prune --local`: remove local environments stuck in error, creating, or
//! pending states (matching `cw prune --cloud`, docs/dev/CLI-PARITY.md, L5)
//! and delete unused cached workspace images kept after their last VM is
//! removed (#4262).
//!
//! The supervisor keeps the newest pulled image of each of at most two
//! repositories so the next create pulls nothing; this gives the disk back.
//! An image a VM, a pending create or a disk snapshot still uses stays.

use std::collections::BTreeSet;

use anyhow::Context as _;
use codewire_local_vmm::control::v1;

use super::EnvPruneArgs;
use super::collaboration::{BulkDeletion, confirm_bulk_deletion};
use super::environment::{parse_prune_states, reconcile_native_current_after_delete};
use super::native::{
    ensure_native_credential_authority, native_state_label, native_status,
    revoke_removed_environment_node,
};
use super::native_client;
use super::platform_commands::short_env_id;
use super::snapshot::gib;

pub(super) async fn prune(args: EnvPruneArgs) -> anyhow::Result<()> {
    let states = parse_prune_states(&args.state);
    let mut client = native_client().await?;
    let environments = client
        .list()
        .await
        .map_err(native_status)
        .context("list local environments")?;
    let targets = select_local_prune_environments(&environments, &states);
    let images = match client.prune_images(true).await {
        Ok(report) => Some(report),
        Err(status) if status.code() == tonic::Code::Unimplemented => None,
        Err(status) => return Err(native_status(status)).context("list retained images"),
    };
    let images = images.filter(|report| !report.images.is_empty());

    if targets.is_empty() && images.is_none() {
        println!("No environments to prune.");
        return Ok(());
    }

    if !targets.is_empty() {
        print!("{}", format_local_prune_targets_text(&targets));
        println!();
    }
    if let Some(report) = &images {
        print!("{}", report_text(report));
    }

    if args.dry_run {
        if !targets.is_empty() {
            println!("Would prune {} environments (dry run).", targets.len());
        }
        if let Some(report) = &images {
            println!("Would free {} (dry run).", gib(report.reclaimable_bytes));
        }
        return Ok(());
    }

    let question = confirmation_question(targets.len(), images.is_some());
    if !confirm_bulk_deletion(BulkDeletion::Prune, &question, args.yes)? {
        println!("Aborted.");
        return Ok(());
    }

    if !targets.is_empty() {
        let deleted = delete_local_prune_targets(&mut client, &targets).await;
        println!("Pruned {deleted} environments.");
    }

    if images.is_some() {
        let pruned = client
            .prune_images(false)
            .await
            .map_err(native_status)
            .context("delete retained images")?;
        if pruned.collection_pending {
            println!(
                "Forgot the retained images; their {} is freed once the local VM work in progress ends.",
                gib(pruned.reclaimable_bytes)
            );
        } else {
            println!("Freed {}.", gib(pruned.reclaimable_bytes));
        }
    }
    Ok(())
}

/// Local environments whose state matches the requested `--state` set.
/// Local VMs represent creating/pending states as `starting`, and orphaned VMs
/// count under `error` or `orphaned`.
pub(super) fn select_local_prune_environments(
    environments: &[v1::Environment],
    states: &BTreeSet<String>,
) -> Vec<v1::Environment> {
    let mut targets: Vec<_> = environments
        .iter()
        .filter(|environment| matches_local_prune_state(environment.state, states))
        .cloned()
        .collect();
    targets.sort_by(|left, right| (&left.name, &left.id).cmp(&(&right.name, &right.id)));
    targets
}

fn matches_local_prune_state(state: i32, states: &BTreeSet<String>) -> bool {
    match v1::EnvironmentState::try_from(state) {
        Ok(v1::EnvironmentState::Error) => states.contains("error"),
        Ok(v1::EnvironmentState::Starting) => {
            states.contains("starting") || states.contains("creating") || states.contains("pending")
        }
        Ok(v1::EnvironmentState::Orphaned) => {
            states.contains("orphaned") || states.contains("error")
        }
        Ok(v1::EnvironmentState::Stopped) => states.contains("stopped"),
        Ok(v1::EnvironmentState::Running) => states.contains("running"),
        _ => false,
    }
}

fn format_local_prune_targets_text(environments: &[v1::Environment]) -> String {
    let mut output = String::from("ID\tNAME\tSTATE\n");
    for environment in environments {
        output.push_str(&format!(
            "{}\t{}\t{}\n",
            short_env_id(&environment.id),
            environment.name,
            native_state_label(environment.state),
        ));
    }
    output
}

fn confirmation_question(environment_count: usize, has_images: bool) -> String {
    match (environment_count, has_images) {
        (0, true) => "Delete the retained images?".to_owned(),
        (count, false) => format!("Delete {count} environments?"),
        (count, true) => format!("Delete {count} environments and the retained images?"),
    }
}

async fn delete_local_prune_targets(
    client: &mut codewire_local_vmm::supervisor_client::NativeSupervisorClient,
    targets: &[v1::Environment],
) -> usize {
    let mut deleted = 0;
    for environment in targets {
        if let Err(err) = ensure_native_credential_authority(environment).await {
            eprintln!("Failed to delete {}: {err}", environment.id);
            continue;
        }
        let removed = match client.delete(&environment.name).await {
            Ok(removed) => removed,
            Err(status) => {
                eprintln!(
                    "Failed to delete {}: {}",
                    environment.id,
                    native_status(status)
                );
                continue;
            }
        };
        if removed.removed {
            reconcile_native_current_after_delete(&removed.name).await;
            if let Some(mesh) = environment
                .mesh
                .as_ref()
                .filter(|mesh| !mesh.network_id.trim().is_empty())
            {
                // Best-effort Mesh node cleanup: the local environment is already gone.
                let _ = revoke_removed_environment_node(mesh).await;
            }
        }
        println!("Deleted {} ({}).", environment.id, environment.name);
        deleted += 1;
    }
    deleted
}

/// One line per image: its repository, its size and how much of it only the
/// record keeps.
fn report_text(report: &v1::PruneImagesResponse) -> String {
    let mut text = String::from("Images kept for the next local VM:\n");
    for image in &report.images {
        let shared = image.bytes.saturating_sub(image.reclaimable_bytes);
        let note = if shared == 0 {
            String::new()
        } else {
            format!(" ({} still used by a VM or snapshot, kept)", gib(shared))
        };
        text.push_str(&format!(
            "  {}  {}{note}\n",
            image.repository,
            gib(image.bytes)
        ));
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    fn local_env(id: &str, name: &str, state: v1::EnvironmentState) -> v1::Environment {
        v1::Environment {
            id: id.to_owned(),
            name: name.to_owned(),
            state: state as i32,
            ..Default::default()
        }
    }

    #[test]
    fn the_report_names_each_image_and_what_stays() {
        let gib = 1024 * 1024 * 1024;
        let report = v1::PruneImagesResponse {
            images: vec![
                v1::RetainedImage {
                    repository: "ghcr.io/acme/workspace".to_owned(),
                    bytes: 2 * gib,
                    reclaimable_bytes: 2 * gib,
                },
                v1::RetainedImage {
                    repository: "ghcr.io/acme/tools".to_owned(),
                    bytes: gib,
                    reclaimable_bytes: gib / 2,
                },
            ],
            reclaimable_bytes: 2 * gib + gib / 2,
            collection_pending: false,
        };
        assert_eq!(
            report_text(&report),
            "Images kept for the next local VM:\n  \
             ghcr.io/acme/workspace  2.0 GiB\n  \
             ghcr.io/acme/tools  1.0 GiB (0.5 GiB still used by a VM or snapshot, kept)\n"
        );
    }

    #[test]
    fn default_prune_states_select_stuck_local_environments_and_skip_live_ones() {
        let environments = vec![
            local_env(
                "11111111-abcd-4000-9000-000000000001",
                "broken",
                v1::EnvironmentState::Error,
            ),
            local_env(
                "22222222-abcd-4000-9000-000000000002",
                "booting",
                v1::EnvironmentState::Starting,
            ),
            local_env(
                "33333333-abcd-4000-9000-000000000003",
                "stray",
                v1::EnvironmentState::Orphaned,
            ),
            local_env(
                "44444444-abcd-4000-9000-000000000004",
                "stopped",
                v1::EnvironmentState::Stopped,
            ),
            local_env(
                "55555555-abcd-4000-9000-000000000005",
                "running",
                v1::EnvironmentState::Running,
            ),
        ];

        let default_states = parse_prune_states("error,creating,pending");
        let selected = select_local_prune_environments(&environments, &default_states);
        let names: Vec<_> = selected.iter().map(|env| env.name.as_str()).collect();
        assert_eq!(names, ["booting", "broken", "stray"]);

        let error_only = parse_prune_states("error");
        let selected_error = select_local_prune_environments(&environments, &error_only);
        let error_names: Vec<_> = selected_error.iter().map(|env| env.name.as_str()).collect();
        assert_eq!(error_names, ["broken", "stray"]);

        let stopped_only = parse_prune_states("stopped");
        let selected_stopped = select_local_prune_environments(&environments, &stopped_only);
        let stopped_names: Vec<_> = selected_stopped
            .iter()
            .map(|env| env.name.as_str())
            .collect();
        assert_eq!(stopped_names, ["stopped"]);
    }

    #[test]
    fn local_prune_table_and_confirmations_match_cloud_shape() {
        let env = local_env(
            "12345678-abcd-4000-9000-000000000001",
            "builder",
            v1::EnvironmentState::Error,
        );
        assert_eq!(
            format_local_prune_targets_text(std::slice::from_ref(&env)),
            "ID\tNAME\tSTATE\n12345678\tbuilder\terror\n"
        );
        assert_eq!(confirmation_question(2, false), "Delete 2 environments?");
        assert_eq!(
            confirmation_question(0, true),
            "Delete the retained images?"
        );
        assert_eq!(
            confirmation_question(2, true),
            "Delete 2 environments and the retained images?"
        );
    }
}
