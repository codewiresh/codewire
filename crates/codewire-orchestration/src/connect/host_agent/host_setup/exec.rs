//! Daemon tunnel connection and in-guest command execution for session-affine
//! host workspace setup (#3609, slice 3b).

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use codewire_daemon_bridge::client::{
    DaemonClient, DaemonClientError, DaemonRunInput, DaemonRunOutput, DaemonRunStart,
};
use codewire_daemon_proto::DAEMON_CAPABILITY_EXEC;
use codewire_orchestration_worker::worker::scripts::{
    GIT_IDENTITY_FAILED_EXIT, build_configure_environment_command, build_user_setup_command,
};
use codewire_orchestration_worker::worker::setup::host_checkout::{
    CloneFailure, CloneFailureClassifier, CloneTransport, NESTED_CHECKOUT_TRACKED_EXIT, Repo,
    SSH_FALLBACK_WARNING, SSH_REFUSED_EXIT, WORKSPACE_ROOT_NOT_EMPTY_EXIT, checkout_preparation,
    clone_failure_context, clone_failure_message, clone_plan, github_commands,
    isolated_https_clone_command, local_vm_ssh_commands, nested_checkout_guard,
};
use hyper_util::rt::TokioIo;
use sqlx::PgPool;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use tonic::transport::Endpoint;
use zeroize::Zeroizing;

use super::{PendingSetup, emit_phase_log, phase_completed};
use crate::api::host_tunnels::{HostTunnels, TUNNEL_OPEN_SECS, TunnelTarget};
use crate::env_data::EnvironmentRow;
use crate::repository_mount::{canonical_repository_mount, validate_repository_mounts};
use crate::workspace_binding::store::resolve_git_field;

const DAEMON_READY_TIMEOUT: Duration = Duration::from_secs(30);
const DAEMON_RETRY_INTERVAL: Duration = Duration::from_millis(250);

enum CapabilitySlot {
    Waiting,
    Opened(Zeroizing<String>),
    Taken,
}

pub(super) enum ExecOutcome {
    Done,
    Cancelled,
    DefinitiveFailure(String),
}

async fn open_host_daemon(
    tunnels: Arc<HostTunnels>,
    target: TunnelTarget,
) -> anyhow::Result<DaemonClient> {
    let capability = Arc::new(Mutex::new(CapabilitySlot::Waiting));
    let opened_capability = Arc::clone(&capability);
    let channel = Endpoint::from_static("http://codewire-host-tunnel")
        .connect_timeout(Duration::from_secs(TUNNEL_OPEN_SECS + 1))
        .executor(codewire_server_core::span_free::DetachedExecutor)
        .connect_with_connector(tower::service_fn(move |_| {
            let tunnels = Arc::clone(&tunnels);
            let target = target.clone();
            let opened_capability = Arc::clone(&opened_capability);
            async move {
                let opened = tunnels.open(&target).await.map_err(std::io::Error::other)?;
                let mut slot = opened_capability
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                if matches!(*slot, CapabilitySlot::Waiting) {
                    *slot = CapabilitySlot::Opened(opened.daemon_capability);
                }
                Ok::<_, std::io::Error>(TokioIo::new(opened.stream))
            }
        }))
        .await?;
    let slot = std::mem::replace(
        &mut *capability.lock().unwrap_or_else(PoisonError::into_inner),
        CapabilitySlot::Taken,
    );
    let CapabilitySlot::Opened(token) = slot else {
        anyhow::bail!("host daemon tunnel opened without a capability");
    };
    Ok(DaemonClient::from_channel(channel, token.as_str())?)
}

pub(super) async fn connect_ready_daemon(
    tunnels: &Arc<HostTunnels>,
    target: &TunnelTarget,
    cancellation: &CancellationToken,
) -> Result<DaemonClient, ExecOutcome> {
    let deadline = Instant::now() + DAEMON_READY_TIMEOUT;
    loop {
        if cancellation.is_cancelled() {
            return Err(ExecOutcome::Cancelled);
        }
        if let Ok(daemon) = open_host_daemon(Arc::clone(tunnels), target.clone()).await
            && daemon
                .require_ready(&[DAEMON_CAPABILITY_EXEC])
                .await
                .is_ok()
        {
            return Ok(daemon);
        }
        if Instant::now() >= deadline {
            return Err(ExecOutcome::DefinitiveFailure(
                "the host VM's workspace daemon did not become ready within 30 seconds".into(),
            ));
        }
        tokio::select! {
            biased;
            () = cancellation.cancelled() => return Err(ExecOutcome::Cancelled),
            () = tokio::time::sleep(DAEMON_RETRY_INTERVAL) => {}
        }
    }
}

async fn run_guest_exec(
    daemon: &DaemonClient,
    command: Vec<String>,
    working_dir: &str,
    env: &BTreeMap<String, String>,
    mut classifier: Option<&mut CloneFailureClassifier>,
    cancellation: &CancellationToken,
) -> Result<i32, DaemonClientError> {
    let env_entries: Vec<String> = env.iter().map(|(k, v)| format!("{k}={v}")).collect();
    let session = daemon
        .start_run(DaemonRunStart {
            command,
            working_dir: working_dir.to_owned(),
            env: env_entries,
            user: String::new(),
            allocate_tty: false,
            term: String::new(),
            columns: 0,
            rows: 0,
        })
        .await?;
    session.send_input(DaemonRunInput::CloseStdin).await?;
    let (input, mut output) = session.into_split();
    let mut exit_code = None;
    loop {
        let next = tokio::select! {
            biased;
            () = cancellation.cancelled() => return Err(DaemonClientError::RequestClosed),
            frame = output.next_output() => frame?,
        };
        let Some(frame) = next else {
            break;
        };
        match frame {
            DaemonRunOutput::Stdout(_) => {}
            DaemonRunOutput::Stderr(bytes) => {
                if let Some(tap) = classifier.as_deref_mut() {
                    tap.feed(&bytes);
                }
            }
            DaemonRunOutput::Exit(code) => {
                exit_code = Some(code);
                break;
            }
        }
    }
    drop(input);
    // Drain clean EOF after dropping the request stream; ignore trailing transport close.
    while let Ok(Some(_)) = output.next_output().await {}
    exit_code.ok_or(DaemonClientError::MissingResponse("exit frame"))
}

async fn load_git_identity(pool: &PgPool, environment_id: &str) -> Option<(String, String)> {
    type UserRow = (Option<String>, Option<String>, Option<String>, String);
    let row: Option<UserRow> = sqlx::query_as(
        "SELECT u.git_name, u.git_email, u.name, u.email \
         FROM environments e JOIN users u ON u.id = e.created_by \
         WHERE e.id = $1",
    )
    .bind(environment_id)
    .fetch_optional(pool)
    .await
    .ok()
    .flatten();
    let (git_name, git_email, name, email) = row?;
    let resolved_name = resolve_git_field(git_name.as_deref(), name.as_deref(), &email);
    let resolved_email = match git_email.as_deref() {
        Some(git_email) if !git_email.is_empty() => git_email.to_owned(),
        _ => email,
    };
    Some((resolved_email, resolved_name))
}

pub(super) async fn execute_setup_steps(
    pool: &PgPool,
    daemon: &DaemonClient,
    pending: &PendingSetup,
    env: &EnvironmentRow,
    cancellation: &CancellationToken,
) -> ExecOutcome {
    if pending.mode == "create" {
        if let Err(outcome) =
            configure_guest_defaults(pool, daemon, pending, env, cancellation).await
        {
            return outcome;
        }
        if !env.project_spec.repositories.is_empty()
            && !phase_completed(
                pool,
                &pending.environment_id,
                "git_clone",
                &pending.host_operation_id,
            )
            .await
            && let Err(outcome) =
                clone_guest_repositories(pool, daemon, pending, env, cancellation).await
        {
            return outcome;
        }
        if !env.project_spec.install_command.is_empty()
            && !phase_completed(
                pool,
                &pending.environment_id,
                "install",
                &pending.host_operation_id,
            )
            .await
            && let Err(outcome) = run_guest_install(pool, daemon, pending, env, cancellation).await
        {
            return outcome;
        }
    }

    if !env.project_spec.startup_script.is_empty()
        && let Err(outcome) =
            run_guest_startup_script(pool, daemon, pending, env, cancellation).await
    {
        return outcome;
    }

    ExecOutcome::Done
}

async fn configure_guest_defaults(
    pool: &PgPool,
    daemon: &DaemonClient,
    pending: &PendingSetup,
    env: &EnvironmentRow,
    cancellation: &CancellationToken,
) -> Result<(), ExecOutcome> {
    let git_identity = load_git_identity(pool, &pending.environment_id).await;
    if env.project_spec.environment.is_empty() && git_identity.is_none() {
        return Ok(());
    }
    let identity_pair = git_identity
        .as_ref()
        .map(|(email, name)| (email.as_str(), name.as_str()));
    let cmd = build_configure_environment_command(&env.project_spec.environment, identity_pair);
    let code = run_guest_exec(daemon, cmd, "", &BTreeMap::new(), None, cancellation)
        .await
        .map_err(|_| classify_transport_loss(cancellation, "configure workspace defaults"))?;
    if code == 0 || code == GIT_IDENTITY_FAILED_EXIT {
        Ok(())
    } else {
        Err(ExecOutcome::DefinitiveFailure(format!(
            "configure workspace defaults exited {code}"
        )))
    }
}

fn to_checkout_repos(spec: &codewire_project::ProjectSpec) -> Vec<Repo> {
    spec.repositories
        .iter()
        .map(|repository| Repo {
            url: repository.source.clone(),
            revision: repository.revision.clone(),
            branch: repository.branch.clone(),
            mount_path: repository.destination.clone(),
            known_hosts: repository.known_hosts.clone(),
        })
        .collect()
}

async fn clone_guest_repositories(
    pool: &PgPool,
    daemon: &DaemonClient,
    pending: &PendingSetup,
    env: &EnvironmentRow,
    cancellation: &CancellationToken,
) -> Result<(), ExecOutcome> {
    let repos = to_checkout_repos(&env.project_spec);
    let destinations = validate_repository_mounts(
        repos
            .iter()
            .map(|repo| (repo.url.as_str(), repo.mount_path.as_str())),
    )
    .map_err(|error| ExecOutcome::DefinitiveFailure(format!("{error:#}")))?;
    let parents = codewire_project::destination_parents(&destinations);
    let depths = codewire_project::destination_depths(&destinations);
    let clients = env.managed_credential_clients.as_ref().ok().copied();
    let ssh_cmds = local_vm_ssh_commands(&repos, clients)
        .map_err(|error| ExecOutcome::DefinitiveFailure(format!("{error:#}")))?;
    let github_cmds = github_commands(&repos, clients)
        .map_err(|error| ExecOutcome::DefinitiveFailure(format!("{error:#}")))?;

    emit_phase_log(
        pool,
        pending,
        "git_clone",
        "started",
        "Cloning repositories",
    )
    .await;

    let deepest = depths.iter().copied().max().unwrap_or(0);
    for depth in 0..=deepest {
        for index in 0..repos.len() {
            if depths[index] != depth {
                continue;
            }
            let nested_in = parents[index].map(|parent| {
                let parent_dir = destinations[parent].clone();
                let relative = destinations[index][parent_dir.len() + 1..].to_owned();
                (parent_dir, relative)
            });
            if let Err(reason) = clone_one_repository(
                pool,
                daemon,
                pending,
                &repos[index],
                nested_in.as_ref(),
                ssh_cmds[index].as_ref(),
                github_cmds[index].as_ref(),
                cancellation,
            )
            .await
            {
                if let ExecOutcome::DefinitiveFailure(message) = &reason {
                    emit_phase_log(pool, pending, "git_clone", "failed", message).await;
                }
                return Err(reason);
            }
        }
    }

    if !env.project_spec.skills.is_empty() {
        let planned =
            codewire_orchestration_worker::worker::setup::skills::plan_hosted_repository_skills(
                &env.project_spec.skills,
                &destinations,
                &env.project_spec.working_directory,
            )
            .map_err(|error| {
                ExecOutcome::DefinitiveFailure(format!("seed repository skills: {error}"))
            })?;
        if let Some(cmd) = codewire_orchestration_worker::worker::setup::skills::build_seed_repository_skills_command(&planned) {
            let code = run_guest_exec(daemon, cmd, "", &BTreeMap::new(), None, cancellation)
                .await
                .map_err(|_| classify_transport_loss(cancellation, "seed repository skills"))?;
            if code != 0 {
                let message = format!("seed repository skills exited {code}");
                emit_phase_log(pool, pending, "git_clone", "failed", &message).await;
                return Err(ExecOutcome::DefinitiveFailure(message));
            }
        }
    }

    emit_phase_log(
        pool,
        pending,
        "git_clone",
        "completed",
        "Cloned repositories",
    )
    .await;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn clone_one_repository(
    pool: &PgPool,
    daemon: &DaemonClient,
    pending: &PendingSetup,
    repo: &Repo,
    nested_in: Option<&(String, String)>,
    ssh_command: Option<&codewire_orchestration_worker::worker::setup::host_checkout::SshCommand>,
    github_command: Option<
        &codewire_orchestration_worker::worker::setup::host_checkout::GitHubCommands,
    >,
    cancellation: &CancellationToken,
) -> Result<(), ExecOutcome> {
    let dir = canonical_repository_mount(&repo.url, &repo.mount_path)
        .map_err(|error| ExecOutcome::DefinitiveFailure(format!("{error:#}")))?;
    let empty_env = BTreeMap::new();
    if let Some((parent, relative)) = nested_in {
        let code = run_guest_exec(
            daemon,
            nested_checkout_guard(parent, relative),
            "",
            &empty_env,
            None,
            cancellation,
        )
        .await
        .map_err(|_| classify_transport_loss(cancellation, "prepare nested repository"))?;
        if code != 0 {
            let reason = if code == NESTED_CHECKOUT_TRACKED_EXIT {
                format!("repository destination {dir} is a path the repository at {parent} tracks")
            } else {
                format!("prepare repository destination {dir} inside {parent} exited {code}")
            };
            return Err(ExecOutcome::DefinitiveFailure(reason));
        }
    }

    let prepare = checkout_preparation(&dir);
    let prep_code = run_guest_exec(daemon, prepare.clone(), "", &empty_env, None, cancellation)
        .await
        .map_err(|_| classify_transport_loss(cancellation, "prepare repository destination"))?;
    if prep_code == WORKSPACE_ROOT_NOT_EMPTY_EXIT {
        return Err(ExecOutcome::DefinitiveFailure(format!(
            "a repository at {dir} needs an empty workspace, and it is not empty"
        )));
    }

    let plain = isolated_https_clone_command(&repo.url, &dir);
    let plan = clone_plan(
        ssh_command,
        github_command,
        plain,
        codewire_project::github_ssh_source(&repo.url).is_some(),
    );
    let clone_env = BTreeMap::from([("LC_ALL".to_owned(), "C".to_owned())]);
    let mut transport = plan.transport;
    let mut classifier = CloneFailureClassifier::default();
    let mut code = run_guest_exec(
        daemon,
        plan.clone,
        "",
        &clone_env,
        Some(&mut classifier),
        cancellation,
    )
    .await
    .map_err(|_| classify_transport_loss(cancellation, "clone repository"))?;

    let refused = matches!(transport, CloneTransport::Ssh { .. }) && code == SSH_REFUSED_EXIT;
    if refused {
        transport = CloneTransport::Ssh { refused: true };
    }
    if let Some((https, https_transport)) = plan.https_fallback.filter(|_| refused) {
        // Re-cleans any partial target directory left by the refused SSH clone;
        // if preparation fails, the HTTPS clone command itself surfaces the error.
        let _ = run_guest_exec(daemon, prepare, "", &empty_env, None, cancellation)
            .await
            .map_err(|_| classify_transport_loss(cancellation, "prepare HTTPS fallback"))?;
        transport = https_transport;
        classifier = CloneFailureClassifier::default();
        code = run_guest_exec(
            daemon,
            https,
            "",
            &clone_env,
            Some(&mut classifier),
            cancellation,
        )
        .await
        .map_err(|_| classify_transport_loss(cancellation, "clone repository over HTTPS"))?;
        if code == 0 {
            emit_phase_log(pool, pending, "git_clone", "warning", SSH_FALLBACK_WARNING).await;
        }
    }

    if code != 0 {
        let failure = classifier.classify();
        let message =
            clone_failure_message(&repo.url, transport, failure).unwrap_or_else(|| match failure {
                CloneFailure::Other => format!(
                    "{}: git exited {code}",
                    clone_failure_context(&repo.url, transport)
                ),
                other => format!("{}: {other}", clone_failure_context(&repo.url, transport)),
            });
        return Err(ExecOutcome::DefinitiveFailure(message));
    }

    let selector = if repo.revision.is_empty() {
        &repo.branch
    } else {
        &repo.revision
    };
    if !selector.is_empty() {
        let mut checkout = vec!["git".to_owned(), "checkout".to_owned()];
        if !repo.revision.is_empty() {
            checkout.push("--detach".to_owned());
        }
        checkout.push(selector.clone());
        let (checkout_cmd, work_dir) = match github_command.and_then(|cmds| cmds.checkout.clone()) {
            Some(cmd) => (cmd, ""),
            None => (checkout, dir.as_str()),
        };
        let checkout_code = run_guest_exec(
            daemon,
            checkout_cmd,
            work_dir,
            &empty_env,
            None,
            cancellation,
        )
        .await
        .map_err(|_| classify_transport_loss(cancellation, "checkout repository revision"))?;
        if checkout_code != 0 {
            return Err(ExecOutcome::DefinitiveFailure(format!(
                "git checkout {selector} for {} exited {checkout_code}",
                repo.url
            )));
        }
    }
    Ok(())
}

async fn run_guest_install(
    pool: &PgPool,
    daemon: &DaemonClient,
    pending: &PendingSetup,
    env: &EnvironmentRow,
    cancellation: &CancellationToken,
) -> Result<(), ExecOutcome> {
    emit_phase_log(
        pool,
        pending,
        "install",
        "started",
        "Running install command",
    )
    .await;
    let cmd = build_user_setup_command(&env.project_spec.install_command);
    let code = run_guest_exec(
        daemon,
        cmd,
        &env.project_spec.working_directory,
        &env.project_spec.environment,
        None,
        cancellation,
    )
    .await
    .map_err(|_| classify_transport_loss(cancellation, "run install command"))?;
    if code == 0 {
        emit_phase_log(
            pool,
            pending,
            "install",
            "completed",
            "Install command completed",
        )
        .await;
        Ok(())
    } else {
        let message = format!("install command exited {code}");
        emit_phase_log(pool, pending, "install", "failed", &message).await;
        Err(ExecOutcome::DefinitiveFailure(message))
    }
}

async fn run_guest_startup_script(
    pool: &PgPool,
    daemon: &DaemonClient,
    pending: &PendingSetup,
    env: &EnvironmentRow,
    cancellation: &CancellationToken,
) -> Result<(), ExecOutcome> {
    emit_phase_log(
        pool,
        pending,
        "startup_script",
        "started",
        "Running startup script",
    )
    .await;
    let cmd = build_user_setup_command(&env.project_spec.startup_script);
    let code = run_guest_exec(
        daemon,
        cmd,
        &env.project_spec.working_directory,
        &env.project_spec.environment,
        None,
        cancellation,
    )
    .await
    .map_err(|_| classify_transport_loss(cancellation, "run startup script"))?;
    if code == 0 {
        emit_phase_log(
            pool,
            pending,
            "startup_script",
            "completed",
            "Startup script completed",
        )
        .await;
    } else {
        let message = format!("startup script exited {code}");
        emit_phase_log(pool, pending, "startup_script", "warning", &message).await;
    }
    Ok(())
}

fn classify_transport_loss(cancellation: &CancellationToken, step: &str) -> ExecOutcome {
    if cancellation.is_cancelled() {
        ExecOutcome::Cancelled
    } else {
        // Leave cancelled so a reconnected host session retries cleanly rather
        // than failing the create on a brief daemon tunnel drop.
        tracing::warn!(
            step,
            "host setup daemon tunnel closed before command finished"
        );
        ExecOutcome::Cancelled
    }
}
