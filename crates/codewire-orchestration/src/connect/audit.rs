//! Connect-RPC adapter for the Sandbox audit log's read (#6189;
//! `proto/codewire/v1/audit.proto`).

use std::sync::Arc;

use buffa_types::Timestamp;
use codewire_proto::codewire::v1::__buffa::oneof::{audit_actor, list_audit_events_request};
use codewire_proto::codewire::v1::{
    AuditAccess, AuditActor, AuditApiKey, AuditCredentials, AuditEnvironment, AuditEvent,
    AuditEventKind, AuditLifecycle, AuditPlatform, AuditPlatformReason, AuditPolicyChange,
    AuditPolicyRevision, AuditProtocol, AuditRefusal, AuditRefusalDropped, AuditRefusalOverflow,
    AuditRole, AuditSandbox, AuditService, AuditSize, AuditSurface, AuditUser,
    ListAuditEventsRequest, ListAuditEventsResponse, audit_credentials, audit_lifecycle,
    audit_policy_change,
};
use codewire_server_core::connect::{auth_context, auth_user, rpc_app_error};
use codewire_server_core::{AppError, AppResult};
use connectrpc::{RequestContext, ServiceRequest, ServiceResult};
use sqlx::PgPool;
use time::OffsetDateTime;

use std::collections::HashMap;

use codewire_proto::codewire::v1::__buffa::oneof::audit_event::Detail;

use crate::api::audit_read as read;
use crate::api::audit_read::{EnvironmentRef, Query, StoredEvent};
use crate::audit::allowed_since::{Selected, allowed_since};
use crate::audit::{
    Credentials, Kind, Lifecycle, PlatformReason, Policy, Protocol, Refusal, Size, Surface, What,
};

pub fn router(pool: PgPool) -> connectrpc::Router {
    connectrpc::Router::new().add_service(Arc::new(AuditConnectService { pool }))
}

struct AuditConnectService {
    pool: PgPool,
}

#[allow(refining_impl_trait)]
impl AuditService for AuditConnectService {
    async fn list_audit_events(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, ListAuditEventsRequest>,
    ) -> ServiceResult<ListAuditEventsResponse> {
        let user = auth_user(&ctx)?.clone();
        let credential = auth_context(&ctx)?.clone();
        let request = request.to_owned_message();
        let result = async {
            read::require_reader_credential(&credential)?;
            let query = query(request)?;
            let environment = read::authorize(&self.pool, &user, &query).await?;
            let selected = selected_policy(&self.pool, &environment.id).await?;
            let page = read::read(&self.pool, &user, &query, environment).await?;
            let refusals: Vec<(String, Refusal)> = page
                .events
                .iter()
                .filter_map(|event| {
                    match What::from_stored(&event.kind, &event.action, &event.detail) {
                        Ok(What::Refused(refusal)) => Some((event.id.clone(), refusal)),
                        _ => None,
                    }
                })
                .collect();
            let allowed = match selected.as_ref().and_then(SelectedPolicy::as_stored) {
                Some(selected) => {
                    let refusals: Vec<(&str, &Refusal)> = refusals
                        .iter()
                        .map(|(id, refusal)| (id.as_str(), refusal))
                        .collect();
                    allowed_since(&self.pool, selected, &refusals).await?
                }
                None => HashMap::new(),
            };
            Ok::<_, AppError>((page, selected, allowed))
        }
        .await
        .map_err(|error| rpc_app_error(&error, &ctx))?;
        let (page, selected, allowed) = result;
        let policy = selected.map(SelectedPolicy::into_proto);
        connectrpc::Response::ok(ListAuditEventsResponse {
            environment: Some(AuditEnvironment {
                id: page.environment.id,
                name: page.environment.name,
                deleted: page.environment.deleted,
                ..Default::default()
            })
            .into(),
            policy: policy.into(),
            events: page
                .events
                .iter()
                .filter_map(|event| {
                    let mut proto = proto_event(event)?;
                    if let Some(Detail::Refused(refusal)) = &mut proto.detail {
                        refusal.allowed_since_revision = allowed.get(&event.id).copied();
                    }
                    Some(proto)
                })
                .collect(),
            next_cursor: page.next_cursor.unwrap_or_default(),
            left_out: page.left_out,
            ..Default::default()
        })
    }
}

fn query(request: ListAuditEventsRequest) -> AppResult<Query> {
    let environment = match request.environment {
        Some(list_audit_events_request::Environment::EnvironmentId(id)) => EnvironmentRef::Id(id),
        Some(list_audit_events_request::Environment::EnvironmentName(name)) => {
            EnvironmentRef::Name(name)
        }
        None => {
            return Err(AppError::BadRequest(
                "name the environment by id or name".into(),
            ));
        }
    };
    let kinds = request
        .kinds
        .iter()
        .map(|kind| match kind.as_known() {
            Some(AuditEventKind::AUDIT_EVENT_KIND_ACCESS) => Ok(Kind::Access),
            Some(AuditEventKind::AUDIT_EVENT_KIND_LIFECYCLE) => Ok(Kind::Lifecycle),
            Some(AuditEventKind::AUDIT_EVENT_KIND_POLICY) => Ok(Kind::Policy),
            Some(AuditEventKind::AUDIT_EVENT_KIND_REFUSED) => Ok(Kind::Refused),
            Some(AuditEventKind::AUDIT_EVENT_KIND_CREDENTIALS) => Ok(Kind::Credentials),
            _ => Err(AppError::BadRequest("unknown event kind".into())),
        })
        .collect::<AppResult<_>>()?;
    Ok(Query {
        org_id: request.org_id,
        environment,
        kinds,
        since: request
            .since
            .into_option()
            .as_ref()
            .and_then(from_timestamp),
        until: request
            .until
            .into_option()
            .as_ref()
            .and_then(from_timestamp),
        limit: request.limit,
        cursor: (!request.cursor.is_empty()).then_some(request.cursor),
        grouped: request.group_by_subject,
    })
}

/// The environment's selected policy, if any.
enum SelectedPolicy {
    /// A stored organization policy at its current revision; can answer
    /// `allowed_since`.
    Stored(Selected),
    /// A built-in policy (`open`, `web`, `locked`), immutable at revision 0.
    Builtin(String),
}

impl SelectedPolicy {
    fn as_stored(&self) -> Option<&Selected> {
        match self {
            Self::Stored(selected) => Some(selected),
            Self::Builtin(_) => None,
        }
    }

    fn into_proto(self) -> AuditPolicyRevision {
        match self {
            Self::Stored(selected) => AuditPolicyRevision {
                name: selected.name,
                revision: selected.current,
                ..Default::default()
            },
            Self::Builtin(name) => AuditPolicyRevision {
                name,
                revision: 0,
                ..Default::default()
            },
        }
    }
}

fn selected_policy_from_view(
    view: crate::api::network_policies::EnvironmentPolicyView,
) -> Option<SelectedPolicy> {
    if view.reference.is_empty() {
        return None;
    }
    if let Some(id) = view.reference.strip_prefix("platform:id:") {
        return (view.revision > 0).then(|| {
            SelectedPolicy::Stored(Selected {
                id: id.to_owned(),
                name: view.name,
                current: view.revision,
            })
        });
    }
    (!view.name.is_empty()).then_some(SelectedPolicy::Builtin(view.name))
}

/// The environment's selected policy (stored or built-in), or `None` when it
/// selects none.
async fn selected_policy(pool: &PgPool, environment_id: &str) -> AppResult<Option<SelectedPolicy>> {
    let mut connection = pool.acquire().await?;
    let view = crate::api::network_policies::environment_policy_in(&mut connection, environment_id)
        .await?;
    Ok(selected_policy_from_view(view))
}

fn from_timestamp(value: &Timestamp) -> Option<OffsetDateTime> {
    codewire_orchestration_core::time_util::from_unix_timestamp_parts(
        value.seconds,
        u32::try_from(value.nanos).ok()?,
    )
}

fn timestamp(value: OffsetDateTime) -> Timestamp {
    Timestamp::from_unix(
        value.unix_timestamp(),
        i32::try_from(value.nanosecond()).unwrap_or(0),
    )
}

/// The event as the read returns it, or `None` for a row this build can't
/// read, which is left out and logged.
fn proto_event(event: &StoredEvent) -> Option<AuditEvent> {
    let what = match What::from_stored(&event.kind, &event.action, &event.detail) {
        Ok(what) => what,
        Err(error) => {
            tracing::warn!(id = %event.id, %error, "audit log: an event this build can't read");
            return None;
        }
    };
    let mut proto = AuditEvent {
        id: event.id.clone(),
        kind: kind(what.kind()).into(),
        first: Some(timestamp(event.first_at)).into(),
        last: event.last_at.map(timestamp).into(),
        count: u64::try_from(event.count).unwrap_or(0),
        actor: Some(actor(event)).into(),
        ..Default::default()
    };
    proto.detail = Some(match what {
        What::Access(surface) => AuditAccess {
            surface: proto_surface(surface).into(),
            client_ip: event.client_ip.clone().unwrap_or_default(),
            ..Default::default()
        }
        .into(),
        What::Lifecycle(lifecycle) => proto_lifecycle(lifecycle).into(),
        What::Policy(policy) => proto_policy(policy).into(),
        What::Refused(refusal) => proto_refusal(refusal).into(),
        What::RefusedOverflow(overflow) => AuditRefusalOverflow {
            subjects: overflow.subjects,
            at_least: overflow.at_least,
            ..Default::default()
        }
        .into(),
        What::RefusedDropped => AuditRefusalDropped::default().into(),
        What::Credentials(credentials) => proto_credentials(credentials).into(),
    });
    Some(proto)
}

fn kind(kind: Kind) -> AuditEventKind {
    match kind {
        Kind::Access => AuditEventKind::AUDIT_EVENT_KIND_ACCESS,
        Kind::Lifecycle => AuditEventKind::AUDIT_EVENT_KIND_LIFECYCLE,
        Kind::Policy => AuditEventKind::AUDIT_EVENT_KIND_POLICY,
        Kind::Refused => AuditEventKind::AUDIT_EVENT_KIND_REFUSED,
        Kind::Credentials => AuditEventKind::AUDIT_EVENT_KIND_CREDENTIALS,
    }
}

fn actor(event: &StoredEvent) -> AuditActor {
    let id = event.actor_id.clone().unwrap_or_default();
    let label = event.actor_label.clone().unwrap_or_default();
    let actor = match event.actor_type.as_str() {
        "user" => audit_actor::Actor::from(AuditUser {
            id,
            email: label,
            role: match event.actor_role.as_deref() {
                Some("owner") => AuditRole::AUDIT_ROLE_OWNER,
                Some("admin") => AuditRole::AUDIT_ROLE_ADMIN,
                Some("member") => AuditRole::AUDIT_ROLE_MEMBER,
                Some("staff") => AuditRole::AUDIT_ROLE_STAFF,
                _ => AuditRole::AUDIT_ROLE_UNSPECIFIED,
            }
            .into(),
            ..Default::default()
        }),
        "api_key" => audit_actor::Actor::from(AuditApiKey {
            id,
            name: label,
            ..Default::default()
        }),
        "sandbox" => audit_actor::Actor::from(AuditSandbox::default()),
        _ => audit_actor::Actor::from(AuditPlatform::default()),
    };
    AuditActor {
        actor: Some(actor),
        ..Default::default()
    }
}

fn proto_surface(surface: Surface) -> AuditSurface {
    match surface {
        Surface::Terminal => AuditSurface::AUDIT_SURFACE_TERMINAL,
        Surface::Ssh => AuditSurface::AUDIT_SURFACE_SSH,
        Surface::Exec => AuditSurface::AUDIT_SURFACE_EXEC,
        Surface::Desktop => AuditSurface::AUDIT_SURFACE_DESKTOP,
        Surface::Preview => AuditSurface::AUDIT_SURFACE_PREVIEW,
        Surface::Browser => AuditSurface::AUDIT_SURFACE_BROWSER,
    }
}

fn proto_reason(reason: Option<PlatformReason>) -> AuditPlatformReason {
    match reason {
        None => AuditPlatformReason::AUDIT_PLATFORM_REASON_UNSPECIFIED,
        Some(PlatformReason::Idle) => AuditPlatformReason::AUDIT_PLATFORM_REASON_IDLE,
        Some(PlatformReason::OutOfCredit) => {
            AuditPlatformReason::AUDIT_PLATFORM_REASON_OUT_OF_CREDIT
        }
        Some(PlatformReason::Suspended) => AuditPlatformReason::AUDIT_PLATFORM_REASON_SUSPENDED,
        Some(PlatformReason::SystemdRefused) => {
            AuditPlatformReason::AUDIT_PLATFORM_REASON_SYSTEMD_REFUSED
        }
        Some(PlatformReason::PodFailed) => AuditPlatformReason::AUDIT_PLATFORM_REASON_POD_FAILED,
        Some(PlatformReason::RuntimeReplaced) => {
            AuditPlatformReason::AUDIT_PLATFORM_REASON_RUNTIME_REPLACED
        }
        Some(PlatformReason::NodeLost) => AuditPlatformReason::AUDIT_PLATFORM_REASON_NODE_LOST,
        Some(PlatformReason::ConfigurationChanged) => {
            AuditPlatformReason::AUDIT_PLATFORM_REASON_CONFIGURATION_CHANGED
        }
        Some(PlatformReason::SourcesChanged) => {
            AuditPlatformReason::AUDIT_PLATFORM_REASON_SOURCES_CHANGED
        }
        Some(PlatformReason::Expired) => AuditPlatformReason::AUDIT_PLATFORM_REASON_EXPIRED,
        Some(PlatformReason::BudgetExceeded) => {
            AuditPlatformReason::AUDIT_PLATFORM_REASON_BUDGET_EXCEEDED
        }
    }
}

fn proto_size(size: Size) -> AuditSize {
    AuditSize {
        vcpu: size.vcpu,
        memory_mib: size.memory_mib,
        ..Default::default()
    }
}

fn proto_lifecycle(lifecycle: Lifecycle) -> AuditLifecycle {
    use audit_lifecycle::Action;
    let mut proto = AuditLifecycle::default();
    let action = match lifecycle {
        Lifecycle::Created {
            preset,
            from_snapshot,
            forked_from_environment,
        } => {
            proto.preset = preset.unwrap_or_default();
            proto.from_snapshot = from_snapshot.unwrap_or_default();
            proto.forked_from_environment = forked_from_environment.unwrap_or_default();
            Action::ACTION_CREATED
        }
        Lifecycle::Started => Action::ACTION_STARTED,
        Lifecycle::Stopped {
            reason,
            idle_stop_seconds,
        } => {
            proto.reason = proto_reason(reason).into();
            proto.idle_stop_seconds = idle_stop_seconds.unwrap_or(0);
            Action::ACTION_STOPPED
        }
        Lifecycle::Restarted { reason } => {
            proto.reason = proto_reason(reason).into();
            Action::ACTION_RESTARTED
        }
        Lifecycle::Resized { from, to } => {
            proto.from = Some(proto_size(from)).into();
            proto.to = Some(proto_size(to)).into();
            Action::ACTION_RESIZED
        }
        Lifecycle::SnapshotTaken { snapshot } => {
            proto.snapshot = snapshot;
            Action::ACTION_SNAPSHOT_TAKEN
        }
        Lifecycle::CheckpointTaken { checkpoint } => {
            proto.checkpoint = checkpoint;
            Action::ACTION_CHECKPOINT_TAKEN
        }
        Lifecycle::Restored {
            checkpoint,
            restored_live,
        } => {
            proto.checkpoint = checkpoint;
            proto.restored_live = restored_live;
            Action::ACTION_RESTORED
        }
        Lifecycle::Deleted { reason } => {
            proto.reason = proto_reason(reason).into();
            Action::ACTION_DELETED
        }
    };
    proto.action = action.into();
    proto
}

fn proto_policy(policy: Policy) -> AuditPolicyChange {
    use audit_policy_change::Action;
    let mut proto = AuditPolicyChange::default();
    let action = match policy {
        Policy::Selected { from, to } => {
            proto.from = from;
            proto.to = to;
            Action::ACTION_SELECTED
        }
        Policy::Edited {
            policy,
            from_revision,
            to_revision,
            added,
            removed,
        } => {
            proto.policy = policy;
            proto.from_revision = from_revision;
            proto.to_revision = to_revision;
            proto.added = added;
            proto.removed = removed;
            Action::ACTION_EDITED
        }
        Policy::Enforcing { policy, revision } => {
            proto.policy = policy;
            proto.revision = revision;
            Action::ACTION_ENFORCING
        }
        Policy::FailedClosed { failure_code } => {
            proto.failure_code = failure_code;
            Action::ACTION_FAILED_CLOSED
        }
    };
    proto.action = action.into();
    proto
}

fn proto_refusal(refusal: Refusal) -> AuditRefusal {
    AuditRefusal {
        destination: refusal.destination.unwrap_or_default(),
        withheld: refusal.withheld,
        address: refusal.address.unwrap_or_default(),
        port: refusal.port.map(u32::from),
        protocol: match refusal.protocol {
            Protocol::Dns => AuditProtocol::AUDIT_PROTOCOL_DNS,
            Protocol::Tcp => AuditProtocol::AUDIT_PROTOCOL_TCP,
            Protocol::Udp => AuditProtocol::AUDIT_PROTOCOL_UDP,
        }
        .into(),
        reason: refusal.reason.code().to_owned(),
        source: match refusal.source {
            crate::audit::RefusalSource::Network => "network",
            crate::audit::RefusalSource::FrontDoor => "front_door",
        }
        .to_owned(),
        policy: refusal.policy.unwrap_or_default(),
        revision: refusal.revision.unwrap_or(0),
        allowed_since_revision: None,
        ..Default::default()
    }
}

fn proto_credentials(credentials: Credentials) -> AuditCredentials {
    use audit_credentials::Action;
    let (action, provider, name, host, withheld) = match credentials {
        Credentials::Attached { provider, name } => (
            Action::ACTION_ATTACHED,
            provider,
            name,
            String::new(),
            false,
        ),
        Credentials::Detached { provider, name } => (
            Action::ACTION_DETACHED,
            provider,
            name,
            String::new(),
            false,
        ),
        Credentials::Used {
            provider,
            name,
            host,
            withheld,
        } => (Action::ACTION_USED, provider, name, host, withheld),
    };
    AuditCredentials {
        action: action.into(),
        provider,
        name,
        host,
        withheld,
        ..Default::default()
    }
}

/// Records what a request did to an environment, as its caller: after the
/// action succeeded, never failing it. A write that fails is logged; the
/// action stands.
pub(crate) async fn record_action(
    pool: &PgPool,
    credential: Option<&codewire_server_core::auth::CredentialContext>,
    user: &codewire_server_core::auth::AuthUser,
    org_id: &str,
    environment_id: &str,
    what: What,
) {
    let actor = crate::audit::actor(pool, user, credential, org_id).await;
    let event = crate::audit::Event::once(
        org_id,
        environment_id,
        actor,
        OffsetDateTime::now_utc(),
        what,
    );
    let written = crate::audit::enqueue_or_record(pool, event).await;
    if let Err(error) = written {
        tracing::warn!(%error, environment_id, "audit log: recording an action failed");
    }
}

/// Prepares an inline `Created` audit handle when the caller's actor is
/// already known without a database query (an authenticated API key).
pub(crate) fn pending_created_audit(
    credential: Option<&codewire_server_core::auth::CredentialContext>,
) -> Option<(
    crate::api::create::inline_warm::PendingCreatedAudit,
    Arc<std::sync::atomic::AtomicBool>,
)> {
    let actor = crate::audit::api_key_actor(credential)?;
    Some(crate::api::create::inline_warm::PendingCreatedAudit::new(
        actor,
    ))
}

/// Caps concurrent detached background audit writes (`Exec` access folds and
/// fallback `Created` lifecycle rows) so a 100-way burst never piles up
/// background tasks on the Postgres pool.
const BACKGROUND_AUDIT_MAX_IN_FLIGHT: usize = 32;

fn background_audit_semaphore() -> &'static std::sync::Arc<tokio::sync::Semaphore> {
    static SEMAPHORE: std::sync::OnceLock<std::sync::Arc<tokio::sync::Semaphore>> =
        std::sync::OnceLock::new();
    SEMAPHORE.get_or_init(|| {
        std::sync::Arc::new(tokio::sync::Semaphore::new(BACKGROUND_AUDIT_MAX_IN_FLIGHT))
    })
}

/// Detached best-effort `Created` audit recorder for the Connect create
/// response path: returns immediately when direct-create `TX3` already
/// recorded `Created`, and otherwise schedules the audit write on a bounded
/// background lane so non-inline creates never stall behind extra Postgres
/// round-trips.
pub(crate) fn spawn_created_if_needed(
    pool: PgPool,
    credential: Option<codewire_server_core::auth::CredentialContext>,
    user: codewire_server_core::auth::AuthUser,
    org_id: String,
    environment_id: String,
    preset_id: Option<String>,
    already_recorded: Option<&std::sync::atomic::AtomicBool>,
) {
    if already_recorded.is_some_and(|flag| flag.load(std::sync::atomic::Ordering::Acquire)) {
        return;
    }
    let semaphore = std::sync::Arc::clone(background_audit_semaphore());
    tokio::spawn(async move {
        let _permit = semaphore.acquire().await.ok();
        let what = created(&pool, preset_id.as_deref()).await;
        record_action(
            &pool,
            credential.as_ref(),
            &user,
            &org_id,
            &environment_id,
            what,
        )
        .await;
    });
}

/// `Created`, with the preset's name when it had one.
pub(crate) async fn created(pool: &PgPool, preset_id: Option<&str>) -> What {
    let preset = match preset_id {
        Some(id) => sqlx::query_scalar(
            "SELECT name FROM environment_presets WHERE id = $1 AND auto_image_ref IS NULL",
        )
        .bind(id)
        .fetch_optional(pool)
        .await
        .ok()
        .flatten(),
        None => None,
    };
    What::Lifecycle(Lifecycle::Created {
        preset,
        from_snapshot: None,
        forked_from_environment: None,
    })
}

/// Created via direct ephemeral live fork from `source_environment` (#6819).
pub(crate) fn forked(source_environment: String) -> What {
    What::Lifecycle(Lifecycle::Created {
        preset: None,
        from_snapshot: None,
        forked_from_environment: Some(source_environment),
    })
}

/// A size as the audit log words it.
pub(crate) fn size(cpu_millicores: i32, memory_mb: i32) -> Size {
    Size {
        vcpu: u32::try_from(cpu_millicores / 1000).unwrap_or(0),
        memory_mib: u64::try_from(memory_mb).unwrap_or(0),
    }
}

/// `Edited` for every environment that selects the policy `policy_id`,
/// from the revision before `revision` to it, with the rules it added and
/// removed.
pub(crate) async fn record_policy_edited(
    pool: &PgPool,
    credential: Option<&codewire_server_core::auth::CredentialContext>,
    user: &codewire_server_core::auth::AuthUser,
    org_id: &str,
    edited: (&str, &str, u32),
    added: Vec<String>,
    removed: Vec<String>,
) {
    let (policy_id, name, revision) = edited;
    let selecting: Vec<String> = match sqlx::query_scalar(
        "SELECT environment_id FROM platform_environment_network_policies WHERE policy_id = $1",
    )
    .bind(policy_id)
    .fetch_all(pool)
    .await
    {
        Ok(selecting) => selecting,
        Err(error) => {
            tracing::warn!(%error, policy_id, "audit log: finding a policy's environments failed");
            return;
        }
    };
    for environment_id in selecting {
        let edited = What::Policy(Policy::Edited {
            policy: name.to_owned(),
            from_revision: revision.saturating_sub(1),
            to_revision: revision,
            added: added.clone(),
            removed: removed.clone(),
        });
        record_action(pool, credential, user, org_id, &environment_id, edited).await;
    }
}

/// A session the audit log holds open: dropping it closes the session at
/// that moment. An exec or preview folds instead and holds nothing.
pub(crate) struct AccessGuard {
    pool: PgPool,
    session: Option<crate::audit::OpenSession>,
}

impl Drop for AccessGuard {
    fn drop(&mut self) {
        let Some(session) = self.session.take() else {
            return;
        };
        let pool = self.pool.clone();
        let closed = OffsetDateTime::now_utc();
        tokio::spawn(async move {
            if let Err(error) = crate::audit::close_session(&pool, &session, closed).await {
                tracing::warn!(%error, "audit log: closing a session failed");
            }
        });
    }
}

/// Records that `user` opened `surface` on environment `environment_id`
/// from the address the trusted proxies report in `headers`, after the
/// access was granted. The guard closes the session when it drops. A write
/// that fails is logged, and the access stands.
pub(crate) async fn open_access(
    state: &crate::api::ApiState,
    credential: Option<&codewire_server_core::auth::CredentialContext>,
    user: &codewire_server_core::auth::AuthUser,
    headers: &axum::http::HeaderMap,
    environment_id: &str,
    surface: crate::audit::Surface,
) -> AccessGuard {
    let org_id: Option<String> =
        match sqlx::query_scalar("SELECT org_id FROM environments WHERE id = $1")
            .bind(environment_id)
            .fetch_optional(&state.pool)
            .await
        {
            Ok(org_id) => org_id,
            Err(error) => {
                tracing::warn!(%error, environment_id, "audit log: recording an access failed");
                return AccessGuard {
                    pool: state.pool.clone(),
                    session: None,
                };
            }
        };
    let Some(org_id) = org_id else {
        return AccessGuard {
            pool: state.pool.clone(),
            session: None,
        };
    };
    open_access_for_org(
        state,
        credential,
        user,
        headers,
        &org_id,
        environment_id,
        surface,
    )
    .await
}

/// Like [`open_access`] when the caller has already authorized `org_id`,
/// avoiding an extra `SELECT org_id FROM environments` round-trip.
pub(crate) async fn open_access_for_org(
    state: &crate::api::ApiState,
    credential: Option<&codewire_server_core::auth::CredentialContext>,
    user: &codewire_server_core::auth::AuthUser,
    headers: &axum::http::HeaderMap,
    org_id: &str,
    environment_id: &str,
    surface: crate::audit::Surface,
) -> AccessGuard {
    let session = async {
        let actor = crate::audit::actor(&state.pool, user, credential, org_id).await;
        let mut event = crate::audit::Event::once(
            org_id,
            environment_id,
            actor,
            OffsetDateTime::now_utc(),
            What::Access(surface),
        );
        if let Some(address) = codewire_server_core::client_address::forwarded_client_ip(headers) {
            event = event.from_address(address);
        }
        match state.lease_owner.key() {
            Some(incarnation) => crate::audit::open_session(&state.pool, incarnation, &event).await,
            // A process with no incarnation can't hold a session open: the
            // opening is recorded on its own.
            None => {
                let mut connection = state.pool.acquire().await?;
                crate::audit::record(&mut connection, &event)
                    .await
                    .map(|()| None)
            }
        }
    }
    .await;
    let session = session.unwrap_or_else(|error: crate::audit::AuditError| {
        tracing::warn!(%error, environment_id, "audit log: recording an access failed");
        None
    });
    AccessGuard {
        pool: state.pool.clone(),
        session,
    }
}

/// Detached best-effort `Surface::Exec` audit fold for `ExecService` after
/// caller authorization and target resolution have succeeded. Because `Exec`
/// folds into `sandbox_audit_pending` without holding an open session guard,
/// running it on the bounded background audit lane removes two synchronous
/// Postgres round-trips from every `Exec` and `StreamExec` RPC.
pub(crate) fn spawn_exec_access_for_org(
    state: crate::api::ApiState,
    credential: Option<codewire_server_core::auth::CredentialContext>,
    user: codewire_server_core::auth::AuthUser,
    headers: axum::http::HeaderMap,
    org_id: String,
    environment_id: String,
) {
    let semaphore = std::sync::Arc::clone(background_audit_semaphore());
    tokio::spawn(async move {
        let _permit = semaphore.acquire().await.ok();
        let guard = open_access_for_org(
            &state,
            credential.as_ref(),
            &user,
            &headers,
            &org_id,
            &environment_id,
            crate::audit::Surface::Exec,
        )
        .await;
        drop(guard);
    });
}

#[cfg(test)]
mod access_database_tests;
#[cfg(test)]
mod tests;
