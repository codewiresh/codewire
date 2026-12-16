//! Authenticated managed operations on one captured platform channel. Public
//! transport cancellation never cancels an already admitted durable owner.
pub mod journal;
pub mod model;
#[cfg(test)]
#[path = "platform_agents/resume_tests.rs"]
mod resume_tests;
mod wire;

use buffa::Message as _;
use codewire_daemon_bridge::client::DaemonClientError;
use codewire_daemon_proto::{daemon::v1 as private, platform_managed as native};
use codewire_proto::codewire::v1 as proto;
use codewire_server_core::{AppError, AppResult, auth::AuthUser};
use sha2::{Digest as _, Sha256};
use uuid::Uuid;

use self::journal::{Admission, ManagedJournal, ManagedRequest};
use self::model::{
    ManagedAction, ManagedAgent, ManagedMutation, ManagedPhase, ManagedReceipt, ResumePredecessor,
};
use self::wire::{invalid, unavailable};
use super::{
    ApiState,
    cw_runtime::{CapturedPlatformCwRuntime, capture_platform_cw_runtime},
};
use crate::worker::workspace_binding::live_cw_runtime_binding;

fn journal(state: &ApiState) -> ManagedJournal {
    ManagedJournal::new(state.pool.clone(), state.confidential_storage_flags)
}

async fn target_info(
    captured: &CapturedPlatformCwRuntime,
) -> AppResult<private::PlatformManagedInfoResponse> {
    let incarnation = captured.incarnation();
    let request = private::PlatformManagedInfoRequest {
        environment_id: incarnation.environment_id.clone(),
        binding_generation: u64::try_from(incarnation.binding_generation).map_err(|_| invalid())?,
        projection_selection_sha256: wire::digest(
            incarnation
                .projection_selection_sha256
                .as_deref()
                .ok_or_else(|| {
                    // The answer stays opaque; the log names the unmet precondition.
                    tracing::warn!(
                        environment_id = %incarnation.environment_id,
                        "platform agent unavailable: the live binding records no projection selection"
                    );
                    unavailable()
                })?,
        )?,
    };
    captured
        .daemon()
        .platform_managed_info(request)
        .await
        .map_err(|error| {
            // A daemon of an earlier release found its Sandbox's image
            // without the clients it pinned, which its owner is told.
            if let Some(stale) = stale_image_clients(&error) {
                return AppError::Precondition(wire::stale_image_text(&stale).into());
            }
            if let DaemonClientError::Status(status) = &error {
                match status.code() {
                    tonic::Code::Unimplemented => {
                        tracing::debug!(
                            environment_id = %incarnation.environment_id,
                            "platform agent unavailable: daemon predates managed info RPC"
                        );
                        return AppError::Precondition(
                            "This Sandbox's daemon predates managed agents. Recreate the Sandbox to use managed agents."
                                .into(),
                        );
                    }
                    tonic::Code::FailedPrecondition => {
                        tracing::debug!(
                            environment_id = %incarnation.environment_id,
                            message = %status.message(),
                            "platform agent unavailable: daemon refused managed info precondition"
                        );
                        return AppError::Precondition(
                            "managed agents are not available for this Sandbox incarnation".into(),
                        );
                    }
                    _ => {}
                }
            }
            tracing::warn!(
                environment_id = %incarnation.environment_id,
                error = %error,
                "platform agent unavailable: the daemon's managed info call failed"
            );
            unavailable()
        })
}

fn stale_image_clients(error: &DaemonClientError) -> Option<Vec<native::StaleImageClient>> {
    match error {
        DaemonClientError::Status(status) if status.code() == tonic::Code::FailedPrecondition => {
            native::stale_image_clients(status.message())
        }
        _ => None,
    }
}

pub async fn info(
    state: &ApiState,
    user: &AuthUser,
    request: &proto::GetEnvironmentAgentInfoRequest,
) -> AppResult<proto::GetEnvironmentAgentInfoResponse> {
    if !request.__buffa_unknown_fields.is_empty() {
        return Err(invalid());
    }
    wire::coordinates(&request.org_id, &request.environment_id)?;
    // This first read grants no execution authority. Capture then repeats
    // current operator, lifecycle, full binding and actual original Pod gates.
    let row = live_cw_runtime_binding(&state.pool, &request.org_id, &request.environment_id)
        .await
        .map_err(|error| {
            tracing::warn!(
                environment_id = %request.environment_id,
                error = %error,
                "platform agent unavailable: the live binding could not be read"
            );
            unavailable()
        })?
        .ok_or_else(|| {
            tracing::warn!(
                environment_id = %request.environment_id,
                "platform agent unavailable: the environment has no live CW runtime binding"
            );
            unavailable()
        })?;
    let facts = super::cw_runtime::model::CapturedBindingFacts::from(&row);
    let captured = capture_platform_cw_runtime(state, user, &facts.incarnation()).await?;
    let info = target_info(&captured).await?;
    captured.recheck(state, user).await?;
    let scope = wire::public_scope(
        captured.incarnation(),
        info.support_image_sha256,
        info.support_image_size,
    )?;
    let agents = info
        .agents
        .into_iter()
        .map(|a| {
            Ok(proto::EnvironmentAgentSupport {
                agent: wire::public_agent(a.agent)?.into(),
                provider_sha256: a.provider_sha256,
                provider_size: a.provider_size,
                provider_version: a.provider_version,
                proxy_only_qualified: a.proxy_only_qualified,
                steer: a.steer,
                interrupt: a.interrupt,
                attachments: a.attachments,
                ..Default::default()
            })
        })
        .collect::<AppResult<Vec<_>>>()?;
    Ok(proto::GetEnvironmentAgentInfoResponse {
        scope: Some(scope).into(),
        support_image_version: info.support_image_version,
        agents,
        ..Default::default()
    })
}

fn require_support(
    request: &private::PlatformManagedMutationRequest,
    info: &private::PlatformManagedInfoResponse,
) -> AppResult<()> {
    let scope = request.scope.as_ref().ok_or_else(invalid)?;
    if scope.support_image_sha256 != info.support_image_sha256
        || scope.support_image_size != info.support_image_size
    {
        return Err(invalid());
    }
    // A Resume runs the image's provider for its agent exactly as a Launch.
    let pinned = match &request.operation {
        Some(private::platform_managed_mutation_request::Operation::Launch(l)) => Some((
            l.agent,
            &l.expected_provider_sha256,
            l.expected_provider_size,
            &l.expected_provider_version,
        )),
        Some(private::platform_managed_mutation_request::Operation::Control(c))
            if c.action == private::PlatformManagedAction::Resume as i32 =>
        {
            Some((
                c.agent,
                &c.expected_provider_sha256,
                c.expected_provider_size,
                &c.expected_provider_version,
            ))
        }
        _ => None,
    };
    if let Some((agent, sha256, size, version)) = pinned
        && !info.agents.iter().any(|a| {
            a.agent == agent
                && a.proxy_only_qualified
                && a.provider_sha256 == *sha256
                && a.provider_size == size
                && a.provider_version == *version
        })
    {
        return Err(invalid());
    }
    Ok(())
}

/// Fail closed before dispatching attachments to a Sandbox whose running daemon
/// or agent runner does not advertise `attachments = true` (older daemons drop
/// unknown protobuf fields silently).
fn require_attachment_support(
    request: &private::PlatformManagedMutationRequest,
    info: &private::PlatformManagedInfoResponse,
    control_agent: Option<ManagedAgent>,
) -> AppResult<()> {
    const DETAIL: &str = "this Sandbox's runtime predates image attachments for this agent; \
                          recreate the Sandbox to attach images";
    match request.operation.as_ref() {
        Some(private::platform_managed_mutation_request::Operation::Launch(launch))
            if !launch.attachments.is_empty() =>
        {
            let supported = info
                .agents
                .iter()
                .any(|a| a.agent == launch.agent && a.proxy_only_qualified && a.attachments);
            if !supported {
                return Err(self::model::attachments_unsupported(DETAIL));
            }
        }
        Some(private::platform_managed_mutation_request::Operation::Control(control))
            if !control.attachments.is_empty() =>
        {
            let supported = match control_agent {
                Some(agent) => {
                    let wire_agent = match agent {
                        ManagedAgent::Codex => private::PlatformManagedAgent::Codex,
                        ManagedAgent::Claude => private::PlatformManagedAgent::Claude,
                        ManagedAgent::Agy => private::PlatformManagedAgent::Agy,
                        ManagedAgent::Pi => private::PlatformManagedAgent::Pi,
                    } as i32;
                    info.agents
                        .iter()
                        .any(|a| a.agent == wire_agent && a.proxy_only_qualified && a.attachments)
                }
                None => info
                    .agents
                    .iter()
                    .any(|a| a.proxy_only_qualified && a.attachments),
            };
            if !supported {
                return Err(self::model::attachments_unsupported(DETAIL));
            }
        }
        _ => {}
    }
    Ok(())
}

/// Fill a Resume from the control plane's own journal and Kubernetes: the
/// predecessor Pod, proven absent; its agent; and the agent program this
/// Sandbox runs, as its daemon reports it. Nothing here comes from the
/// client (#2705).
async fn prepare_resume(
    state: &ApiState,
    captured: &CapturedPlatformCwRuntime,
    info: &private::PlatformManagedInfoResponse,
    request: &mut private::PlatformManagedMutationRequest,
) -> AppResult<ResumePredecessor> {
    let Some(private::platform_managed_mutation_request::Operation::Control(control)) =
        request.operation.as_mut()
    else {
        return Err(invalid());
    };
    // The request's own shape first: nothing is read for a malformed one.
    if !native::valid_uuid(&control.driver_id)
        || control.session_id != format!("session-{}", control.driver_id)
    {
        return Err(invalid());
    }
    let driver_id = Uuid::parse_str(&control.driver_id).map_err(|_| invalid())?;
    let predecessor = journal(state)
        .resume_predecessor(&captured.binding_facts(), &control.session_id, driver_id)
        .await?;
    // The client names the generation it saw; it must still be the record's.
    if control.expected_launch_generation != predecessor.generation {
        return Err(self::model::resume_refused(
            "this conversation changed since it was listed; list it again",
        ));
    }
    require_predecessor_absent(state.runtime.as_deref(), &predecessor).await?;
    fill_resume(info, request, &predecessor.pod_uid, predecessor.agent)?;
    Ok(predecessor)
}

/// The predecessor Pod must be gone: absent, or another Pod under its name.
/// A present Pod, terminating included, is still stopping; a failed read, or
/// no Kubernetes client, refuses as unavailable (#2705).
async fn require_predecessor_absent(
    runtime: Option<&dyn crate::runtime::RuntimeDriver>,
    predecessor: &ResumePredecessor,
) -> AppResult<()> {
    let runtime = runtime.ok_or_else(unavailable)?;
    match crate::worker::workspace_binding::bound_pod_absent(
        runtime,
        &predecessor.namespace,
        &predecessor.pod_name,
        &predecessor.pod_uid,
    )
    .await
    {
        Ok(true) => Ok(()),
        Ok(false) => Err(self::model::resume_refused(
            "the environment's previous Pod is still stopping; try again shortly",
        )),
        Err(_) => Err(unavailable()),
    }
}

/// The control-plane fields of a Resume: its predecessor, its agent, and the
/// agent program this Sandbox runs, as its daemon reports it.
fn fill_resume(
    info: &private::PlatformManagedInfoResponse,
    request: &mut private::PlatformManagedMutationRequest,
    predecessor_pod_uid: &str,
    agent: ManagedAgent,
) -> AppResult<()> {
    let Some(private::platform_managed_mutation_request::Operation::Control(control)) =
        request.operation.as_mut()
    else {
        return Err(invalid());
    };
    let agent = match agent {
        ManagedAgent::Codex => private::PlatformManagedAgent::Codex,
        ManagedAgent::Claude => private::PlatformManagedAgent::Claude,
        ManagedAgent::Agy => private::PlatformManagedAgent::Agy,
        ManagedAgent::Pi => private::PlatformManagedAgent::Pi,
    } as i32;
    let support = info
        .agents
        .iter()
        .find(|a| a.agent == agent && a.proxy_only_qualified)
        .ok_or_else(|| {
            self::model::resume_refused(
                "this environment no longer selects a credential for this agent; \
                 start a new conversation",
            )
        })?;
    control.predecessor_pod_uid = predecessor_pod_uid.to_owned();
    control.agent = agent;
    control.expected_provider_sha256 = support.provider_sha256.clone();
    control.expected_provider_size = support.provider_size;
    control.expected_provider_version = support.provider_version.clone();
    native::validate_mutation(request).map_err(|_| invalid())
}

/// A Resume the target refused before issue for a plain reason is answered
/// with that reason, the first time and on every repeat (#2705).
fn resume_rejection(saved: &ManagedRequest) -> Option<&'static str> {
    if saved.phase != ManagedPhase::Rejected || saved.mutation.action != ManagedAction::Resume {
        return None;
    }
    self::model::resume_refusal_text(&saved.receipt.as_ref()?.reason_code)
}

pub async fn mutate(
    state: ApiState,
    user: AuthUser,
    request: proto::MutateEnvironmentAgentRequest,
) -> AppResult<proto::MutateEnvironmentAgentResponse> {
    let (incarnation, mut private_request) = wire::mutation(&request)?;
    let captured = capture_platform_cw_runtime(&state, &user, &incarnation).await?;
    let info = target_info(&captured).await?;
    let is_resume = wire::is_resume(&private_request);
    // A repeated Resume carries its first admission's control-plane fields
    // and is answered from it, as every other repeated request is.
    let resume = if !is_resume {
        None
    } else {
        let request_id = Uuid::parse_str(&private_request.request_id).map_err(|_| invalid())?;
        match journal(&state)
            .saved_resume(&captured.binding_facts(), &user, request_id)
            .await?
        {
            Some(saved) => {
                let agent = saved.agent.ok_or_else(invalid)?;
                let predecessor = saved.predecessor_pod_uid.ok_or_else(invalid)?;
                fill_resume(&info, &mut private_request, &predecessor, agent)?;
                None
            }
            None => Some(prepare_resume(&state, &captured, &info, &mut private_request).await?),
        }
    };
    // A plain Stop of a conversation whose last request has an unknown
    // outcome is that request's cleanup, so `cw stop` needs no request ID; a
    // repeat keeps its first admission's link (#2782).
    if wire::is_plain_stop(&private_request) {
        let request_id = Uuid::parse_str(&private_request.request_id).map_err(|_| invalid())?;
        let journal = journal(&state);
        let link = match journal
            .saved_mutation(&captured.binding_facts(), &user, request_id)
            .await?
        {
            Some(saved) => saved.cleanup_of_request_id,
            None => {
                let Some(private::platform_managed_mutation_request::Operation::Control(c)) =
                    private_request.operation.as_ref()
                else {
                    return Err(invalid());
                };
                journal
                    .unknown_active_request(&captured.binding_facts(), &user, &c.session_id)
                    .await?
            }
        };
        if let (Some(id), Some(private::platform_managed_mutation_request::Operation::Control(c))) =
            (link, private_request.operation.as_mut())
        {
            c.cleanup_of_request_id = Some(id.to_string());
        }
    }
    require_support(&private_request, &info)?;
    let control_agent = match private_request.operation.as_ref() {
        Some(private::platform_managed_mutation_request::Operation::Control(c))
            if !c.attachments.is_empty() =>
        {
            journal(&state)
                .conversation_agent(&captured.binding_facts(), &user, &c.session_id)
                .await?
        }
        _ => None,
    };
    require_attachment_support(&private_request, &info, control_agent)?;
    captured.recheck(&state, &user).await?;
    let metadata = ManagedMutation::from_private(&private_request)?;
    let journal = journal(&state);
    // A fenced process admits no request: the abandoned-leases sweep may
    // already count it gone (#4523). The owner below watches the fence it
    // was admitted under, so it sees any fence raised from here on.
    let fenced = state.lease_owner.admit()?;
    let (sender, receiver) = tokio::sync::oneshot::channel();
    // Detach before the first journal COMMIT. A lost HTTP waiter cannot discard
    // the only fresh owner or acquire a replacement issue permit.
    tokio::spawn(async move {
        let result = async {
            let admission = match resume {
                Some(checked) => {
                    journal
                        .admit_resume(captured.binding_facts(), &user, metadata, checked)
                        .await?
                }
                None if is_resume => Admission::Existing(Box::new(
                    journal
                        .repeat_resume(captured.binding_facts(), &user, metadata)
                        .await?,
                )),
                None => {
                    journal
                        .admit(captured.binding_facts(), &user, metadata)
                        .await?
                }
            };
            let (saved, notify_live) = match admission {
                Admission::Existing(request) => (*request, false),
                Admission::Owned { request: _, owner } => {
                    if captured.recheck(&state, &user).await.is_err() {
                        (
                            journal
                                .reject_before_issue(owner, "platform-agent-preissue-refused")
                                .await?,
                            false,
                        )
                    } else {
                        let daemon = captured.daemon();
                        let settled = issue_and_dispatch(
                            &journal,
                            owner,
                            &user,
                            Box::pin(fenced),
                            || async move {
                                daemon
                                    .mutate_platform_managed_session(private_request)
                                    .await
                                    .ok()
                                    .and_then(|receipt| ManagedReceipt::from_private(&receipt).ok())
                            },
                        )
                        .await?;
                        (settled, true)
                    }
                }
            };
            if notify_live && saved.phase != ManagedPhase::Rejected {
                crate::api::live::notify_session_changed(
                    &state.pool,
                    &captured.incarnation().organization_id,
                    &captured.incarnation().environment_id,
                )
                .await;
            }
            if let Some(reason) = resume_rejection(&saved) {
                return Err(self::model::resume_refused(reason));
            }
            Ok(proto::MutateEnvironmentAgentResponse {
                operation: Some(wire::operation(&saved)?).into(),
                ..Default::default()
            })
        }
        .await;
        let _ = sender.send(result);
    });
    receiver.await.map_err(|_| unavailable())?
}

/// The owner's issue and dispatch of one admitted request (#4523). `fenced`
/// was taken before the request was admitted, so no fence since is missed. A
/// process fenced by now rejects the request before issuing it. One that
/// fences while the dispatch is out stops waiting, and the request ends
/// unknown, as a lost receipt does; a known-clean Stop then resolves it.
pub(crate) async fn issue_and_dispatch<F, D>(
    journal: &ManagedJournal,
    owner: journal::RequestOwner,
    user: &AuthUser,
    mut fenced: std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>,
    dispatch: F,
) -> AppResult<ManagedRequest>
where
    F: FnOnce() -> D,
    D: std::future::Future<Output = Option<ManagedReceipt>>,
{
    if futures::FutureExt::now_or_never(fenced.as_mut()).is_some() {
        return journal
            .reject_before_issue(owner, "platform-agent-cancelled-before-dispatch")
            .await;
    }
    let issued = journal.issue(&owner, user).await?;
    let receipt = tokio::select! {
        biased;
        () = &mut fenced => None,
        receipt = dispatch() => receipt,
    };
    match receipt {
        Some(receipt)
            if matches!(
                receipt.phase,
                ManagedPhase::Completed | ManagedPhase::Rejected | ManagedPhase::Unknown
            ) =>
        {
            journal.settle(issued, receipt).await
        }
        _ => {
            journal
                .mark_unknown(issued, "platform-agent-dispatch-unknown")
                .await
        }
    }
}

pub async fn observe(
    state: &ApiState,
    user: &AuthUser,
    request: &proto::ObserveEnvironmentAgentRequest,
) -> AppResult<proto::ObserveEnvironmentAgentResponse> {
    if !request.__buffa_unknown_fields.is_empty() || !native::valid_uuid(&request.request_id) {
        return Err(invalid());
    }
    wire::coordinates(&request.org_id, &request.environment_id)?;
    let id = Uuid::parse_str(&request.request_id).map_err(|_| invalid())?;
    // Durable metadata only: no target command, latest token, new lease or
    // attempt to recover a crashed Issued capability.
    let saved = journal(state)
        .observe(user, &request.org_id, &request.environment_id, id)
        .await?;
    Ok(proto::ObserveEnvironmentAgentResponse {
        operation: Some(wire::operation(&saved)?).into(),
        ..Default::default()
    })
}

pub async fn list(
    state: &ApiState,
    user: &AuthUser,
    request: &proto::ListEnvironmentAgentsRequest,
) -> AppResult<proto::ListEnvironmentAgentsResponse> {
    if !request.__buffa_unknown_fields.is_empty() || request.encoded_len() as usize > 32 * 1024 {
        return Err(invalid());
    }
    let (incarnation, scope) = wire::scope(
        request.expected_scope.as_option().ok_or_else(invalid)?,
        &request.org_id,
        &request.environment_id,
    )?;
    let captured = capture_platform_cw_runtime(state, user, &incarnation).await?;
    let result = captured
        .daemon()
        .list_platform_managed_sessions(private::PlatformManagedListRequest {
            scope: Some(scope),
            after_session_id: request.after_session_id.clone(),
            page_limit: 8,
        })
        .await
        .map_err(|_| unavailable())?;
    captured.recheck(state, user).await?;
    Ok(proto::ListEnvironmentAgentsResponse {
        scope: request.expected_scope.clone(),
        sessions: result
            .sessions
            .into_iter()
            .map(codewire_daemon_bridge::session::public_session)
            .collect(),
        next_after_session_id: result.next_session_id,
        ..Default::default()
    })
}

pub async fn read(
    state: &ApiState,
    user: &AuthUser,
    request: &proto::ReadEnvironmentAgentRequest,
) -> AppResult<proto::ReadEnvironmentAgentResponse> {
    let (incarnation, private_request) = wire::read(request)?;
    let captured = capture_platform_cw_runtime(state, user, &incarnation).await?;
    let record = captured
        .daemon()
        .read_platform_managed_session(private_request)
        .await
        .map_err(|_| unavailable())?
        .read_complete()
        .await
        .map_err(|_| unavailable())?;
    captured.recheck(state, user).await?;
    Ok(proto::ReadEnvironmentAgentResponse {
        scope: request.expected_scope.clone(),
        session_id: request.session_id.clone(),
        driver_id: request.driver_id.clone(),
        launch_generation: request.expected_launch_generation,
        kind: request.kind,
        message_id: request.message_id.clone(),
        record_sha256: Sha256::digest(&record).to_vec(),
        record_json: record,
        ..Default::default()
    })
}

#[cfg(test)]
mod stale_image_tests {
    use super::*;

    fn refusal(message: &str) -> DaemonClientError {
        DaemonClientError::Status(tonic::Status::failed_precondition(message))
    }

    #[test]
    fn an_older_sandbox_image_is_named_to_its_owner() {
        let stale = stale_image_clients(&refusal(
            "platform managed image clients: codex=0.157.0/0.160.0 claude=2.1.238/2.1.288",
        ))
        .unwrap();
        assert_eq!(
            wire::stale_image_text(&stale),
            "This Sandbox's image has Codex 0.157.0 and Claude Code 2.1.238; managed agents \
             need Codex 0.160.0 and Claude Code 2.1.288. Recreate the Sandbox to use managed agents."
        );
        let missing = stale_image_clients(&refusal(
            "platform managed image clients: codex=none/0.160.0",
        ))
        .unwrap();
        assert_eq!(
            wire::stale_image_text(&missing),
            "This Sandbox's image has no Codex; managed agents need Codex 0.160.0. \
             Recreate the Sandbox to use managed agents."
        );
    }

    #[test]
    fn any_other_daemon_refusal_stays_opaque() {
        for error in [
            refusal("platform managed incarnation or outcome refused"),
            refusal("platform managed image clients: codex=0.157.0/0.160.0; anything else"),
            DaemonClientError::Status(tonic::Status::unavailable(
                "platform managed image clients: codex=0.157.0/0.160.0",
            )),
            DaemonClientError::Connect,
        ] {
            assert!(stale_image_clients(&error).is_none(), "{error}");
        }
    }

    #[test]
    fn attachments_fail_closed_when_daemon_or_agent_lacks_attachment_capability() {
        let attachment = private::PlatformManagedAttachment {
            path: format!(
                "{}/11111111-1111-4111-8111-111111111111.png",
                native::ATTACHMENT_DIR
            ),
            media_type: "image/png".into(),
            name: "screen.png".into(),
        };
        let support = |agent: private::PlatformManagedAgent, attachments: bool| {
            private::PlatformManagedAgentSupport {
                agent: agent as i32,
                provider_sha256: vec![0xaa; 32],
                provider_size: 16,
                provider_version: "1.0.0".into(),
                proxy_only_qualified: true,
                steer: false,
                interrupt: true,
                attachments,
            }
        };
        let legacy_info = private::PlatformManagedInfoResponse {
            agents: vec![
                support(private::PlatformManagedAgent::Claude, false),
                support(private::PlatformManagedAgent::Pi, false),
            ],
            ..Default::default()
        };
        let mixed_info = private::PlatformManagedInfoResponse {
            agents: vec![
                support(private::PlatformManagedAgent::Claude, true),
                support(private::PlatformManagedAgent::Pi, false),
            ],
            ..Default::default()
        };
        let launch_with_image = private::PlatformManagedMutationRequest {
            operation: Some(
                private::platform_managed_mutation_request::Operation::Launch(
                    private::PlatformManagedLaunch {
                        agent: private::PlatformManagedAgent::Claude as i32,
                        attachments: vec![attachment.clone()],
                        ..Default::default()
                    },
                ),
            ),
            ..Default::default()
        };
        let launch_text_only = private::PlatformManagedMutationRequest {
            operation: Some(
                private::platform_managed_mutation_request::Operation::Launch(
                    private::PlatformManagedLaunch {
                        agent: private::PlatformManagedAgent::Claude as i32,
                        ..Default::default()
                    },
                ),
            ),
            ..Default::default()
        };
        let control_with_image = private::PlatformManagedMutationRequest {
            operation: Some(
                private::platform_managed_mutation_request::Operation::Control(
                    private::PlatformManagedControl {
                        action: private::PlatformManagedAction::Message as i32,
                        attachments: vec![attachment],
                        ..Default::default()
                    },
                ),
            ),
            ..Default::default()
        };

        assert!(require_attachment_support(&launch_text_only, &legacy_info, None).is_ok());
        assert!(matches!(
            require_attachment_support(&launch_with_image, &legacy_info, None),
            Err(AppError::Coded {
                code: "platform_agent_attachments_unsupported",
                ..
            })
        ));
        assert!(require_attachment_support(&launch_with_image, &mixed_info, None).is_ok());

        assert!(matches!(
            require_attachment_support(&control_with_image, &legacy_info, None),
            Err(AppError::Coded {
                code: "platform_agent_attachments_unsupported",
                ..
            })
        ));
        assert!(matches!(
            require_attachment_support(&control_with_image, &mixed_info, Some(ManagedAgent::Pi)),
            Err(AppError::Coded {
                code: "platform_agent_attachments_unsupported",
                ..
            })
        ));
        assert!(
            require_attachment_support(
                &control_with_image,
                &mixed_info,
                Some(ManagedAgent::Claude)
            )
            .is_ok()
        );
    }
}
