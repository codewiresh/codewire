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
    let exit = loop {
        tokio::select! {
            () = &mut stop => {
                if hibernate_control.is_armed() {
                    if let Some(guard) = host_tailnet {
                        guard.stop();
                    }
                    return perform_hibernate(
                        runner,
                        engine_root,
                        &mut running,
                        &suspender,
                        control_tasks,
                        published_tasks,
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
                let exit = running.try_exit()?;
                if exit != ExitClass::StillRunning {
                    break exit;
                }
                suspender.write_state_when_due().await;
                suspender.refresh().await?;
                refusals.write_when_due(&running);
            }
        }
    };
    if let Some(guard) = host_tailnet {
        guard.stop();
    }
    for task in control_tasks.into_iter().chain(published_tasks) {
        task.abort();
    }
    clear_ready(&paths.run_directory);
    eprintln!("standard runtime: the VM ended: {exit:?}");
    match exit {
        ExitClass::GuestShutdown => Ok(()),
        other => Err(PodRuntimeError::GuestFailed(format!("{other:?}"))),
    }
}
