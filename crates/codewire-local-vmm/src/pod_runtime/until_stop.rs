//! The running VM's wait, from a booted or restored guest until the Pod is
//! told to stop or the VM ends: a stop hibernates when armed, and every poll
//! checks the VM's exit, the suspender's due work and the refusal lines.

use super::*;

#[allow(clippy::too_many_arguments)]
pub(super) async fn run_until_stop(
    runner: &CloudHypervisorRunner,
    engine_root: &Path,
    mut running: crate::runner::RunningVm,
    suspender: Arc<suspend::Suspender<crate::runner::SuspendControl>>,
    hibernate_control: Arc<hibernate::HibernateControl>,
    control_tasks: Vec<tokio::task::JoinHandle<()>>,
    published_tasks: Vec<tokio::task::JoinHandle<()>>,
    host_tailnet: Option<tailnet::HostTailnetGuard>,
    settings: &PodSettings,
    image: &AdmittedImage,
    paths: &PodPaths,
    mut stop: std::pin::Pin<&mut (impl std::future::Future<Output = ()> + ?Sized)>,
) -> Result<(), PodRuntimeError> {
    let mut refusals =
        egress_signal::RefusalSignal::new(running.generation(), std::time::Instant::now());
    let mut control_tasks = Some(control_tasks);
    let mut published_tasks = Some(published_tasks);
    let mut host_tailnet = host_tailnet;
    let send_trigger_path = std::env::var_os(live_migration::LIVE_MIGRATION_SEND_FILE_ENV)
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| {
            paths
                .run_directory
                .join(live_migration::LIVE_MIGRATION_SEND_FILE_NAME)
        });
    let exit = loop {
        tokio::select! {
            () = &mut stop => {
                if hibernate_control.is_armed() {
                    if let Some(guard) = host_tailnet.take() {
                        guard.stop();
                    }
                    return perform_hibernate(
                        runner,
                        engine_root,
                        &mut running,
                        &suspender,
                        control_tasks.take().unwrap_or_default(),
                        published_tasks.take().unwrap_or_default(),
                        settings,
                        image,
                        paths,
                    )
                    .await;
                }
                eprintln!("standard runtime: stopping the VM");
                // A paused VM is woken first, so the guest shuts down cleanly.
                break suspend::stop_awake(
                    &suspender,
                    tokio::time::timeout(STOP_TIMEOUT, running.stop()),
                )
                .await
                .unwrap_or(Ok(ExitClass::StillRunning))?;
            }
            () = tokio::time::sleep(EXIT_POLL) => {
                match live_migration::StagedLiveMigrationSend::try_consume_from_file(
                    &send_trigger_path,
                ) {
                    Ok(Some(staged)) => {
                        let request = live_migration::SourceMigrationRequest {
                            operation_generation: staged.operation_generation,
                            target_addr: staged.target_addr,
                            tls_bundle: staged.tls_bundle,
                            expected_target_cert_sha256: staged.expected_target_cert_sha256,
                            has_block_workspace_device: settings.workspace_block_device.is_some(),
                            confidential_mode: false,
                            connect_timeout: std::time::Duration::from_secs(15),
                            transfer_timeout: live_migration::migration_transfer_timeout(
                                settings.memory_mib,
                            ),
                        };
                        let outcome = live_migration::run_source_migration(
                            &mut running,
                            &request,
                            || {
                                if let Some(guard) = host_tailnet.take() {
                                    guard.stop();
                                }
                                for task in control_tasks
                                    .take()
                                    .into_iter()
                                    .flatten()
                                    .chain(published_tasks.take().into_iter().flatten())
                                {
                                    task.abort();
                                }
                                clear_ready(&paths.run_directory);
                            },
                            |line| eprintln!("{line}"),
                        )
                        .await;
                        if outcome.source_must_exit_cleanly() {
                            return Ok(());
                        }
                    }
                    Ok(None) => {}
                    Err(error) => {
                        eprintln!(
                            "{}",
                            live_migration::format_send_failed_line(
                                0,
                                "preflight",
                                error.reason_code(),
                            )
                        );
                    }
                }
                let exit = running.observe_exit().await?;
                if exit != ExitClass::StillRunning {
                    break exit;
                }
                suspender.write_state_when_due().await;
                suspender.refresh().await?;
                refusals.write_when_due(&running);
            }
        }
    };
    if let Some(guard) = host_tailnet.take() {
        guard.stop();
    }
    for task in control_tasks
        .take()
        .into_iter()
        .flatten()
        .chain(published_tasks.take().into_iter().flatten())
    {
        task.abort();
    }
    clear_ready(&paths.run_directory);
    eprintln!("standard runtime: the VM ended: {exit:?}");
    match exit {
        ExitClass::GuestShutdown => Ok(()),
        other => Err(PodRuntimeError::GuestFailed(format!("{other:?}"))),
    }
}
