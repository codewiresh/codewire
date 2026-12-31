//! `SandboxAuditService` on the internal-connect listener (#6189; SPEC.md
//! "Sandbox audit log", "The other sources"): what other platform services
//! report for the audit log.
//!
//! `ReportCredentialUses` accepts only the credential service, by TokenReview
//! of its own token for its own audience in this server's namespace. It files
//! each use under the environment of orchestration's own binding of the
//! reported workspace Pod, never under a name the report gives, and names
//! each credential from its own records of what that binding's owner holds.
//! It drops and counts the uses of a Pod it has no binding for, and of a
//! credential the owner does not hold under the reported provider.
//!
//! `ReportCoordinatorAccessOpened` and `ReportCoordinatorAccessClosed` accept
//! only the coordinator, by TokenReview of its own token for its own audience
//! in this server's namespace. Orchestration checks that the reported
//! environment exists and that the reported user or API key belongs to its
//! organization, and drops and counts any other report.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use codewire_access::{CredentialId, ProviderId};
use codewire_egress_policy::record::Destination;
use codewire_proto::codewire::internal::v1::__buffa::oneof::report_coordinator_access_opened_request;
use codewire_proto::codewire::internal::v1::{
    CoordinatorAccessRole, CoordinatorAccessSurface, CredentialUse,
    MintCredentialIdentityTokenRequest, MintCredentialIdentityTokenResponse,
    ReportCoordinatorAccessClosedRequest, ReportCoordinatorAccessClosedResponse,
    ReportCoordinatorAccessOpenedRequest, ReportCoordinatorAccessOpenedResponse,
    ReportCredentialUsesRequest, ReportCredentialUsesResponse, SandboxAuditService,
};
use codewire_server_core::pod_identity::PodIdentityError;
use connectrpc::{ConnectError, RequestContext, ServiceRequest, ServiceResult};
use sqlx::{PgConnection, PgPool};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use crate::audit::{self, Actor, Credentials, Event, Role, Surface, What};
use crate::lease_owner::LeaseOwner;
use crate::runtime::RuntimeAttestation;

/// The most folds one report may carry: the credential service's bound for
/// one binding between two reports, from the one shared value.
pub const MAX_USES_PER_REPORT: usize = codewire_daemon_proto::CREDENTIAL_USES_PER_REPORT;
/// How far a use or access timestamp may be from now. Services report
/// immediately or every few seconds and drop what they can't send, so an
/// older or later timestamp is a wrong clock, not a late report.
const MAX_AGE: Duration = Duration::hours(2);
const MAX_AHEAD: Duration = Duration::minutes(10);

pub struct AuditReportState {
    pub attestation: Arc<dyn RuntimeAttestation>,
    /// This server's namespace, which the credential service and coordinator
    /// share.
    pub server_namespace: String,
    pub pool: PgPool,
    /// This orchestration process's incarnation, which holds coordinator-opened
    /// sessions in `sandbox_audit_pending` until they close.
    pub lease_owner: LeaseOwner,
    /// Uses dropped because their Pod had no binding.
    pub unbound: AtomicU64,
    /// Uses dropped because their credential is not one the binding's owner
    /// holds, or not under the reported provider.
    pub foreign: AtomicU64,
    /// Coordinator access reports dropped because the environment does not
    /// exist or the reported actor does not belong to its organization.
    pub unmatched_access: AtomicU64,
    /// Optional proxy-only OIDC credential token minter (when sandbox identity
    /// is enabled on orchestration).
    pub identity: Option<Arc<crate::identity::mint::IdentityMinting>>,
}

/// The internal app with `SandboxAuditService` mounted when the runtime can
/// review callers' projected tokens; without one nothing is served.
pub fn mount(
    app: codewire_server_core::http::AppBuilder,
    api: &crate::api::ApiState,
    identity: Option<Arc<crate::identity::mint::IdentityMinting>>,
) -> codewire_server_core::http::AppBuilder {
    match api.runtime.clone() {
        Some(runtime) => app.with_connect_routes(router(Arc::new(AuditReportState {
            attestation: runtime,
            server_namespace: api.sandbox_cfg.pod_namespace.clone(),
            pool: api.pool.clone(),
            lease_owner: api.lease_owner.clone(),
            unbound: AtomicU64::new(0),
            foreign: AtomicU64::new(0),
            unmatched_access: AtomicU64::new(0),
            identity,
        }))),
        None => app,
    }
}

pub fn router(state: Arc<AuditReportState>) -> connectrpc::Router {
    connectrpc::Router::new().add_service(Arc::new(AuditReportService { state }))
}

struct AuditReportService {
    state: Arc<AuditReportState>,
}

/// One reported use, parsed. Its credential's name is never the report's:
/// filing reads it from the credentials the binding's owner holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ReportedUse {
    pub(crate) credential: CredentialId,
    pub(crate) provider: ProviderId,
    /// A checked host; `None` when withheld.
    pub(crate) host: Option<String>,
    pub(crate) first: OffsetDateTime,
    pub(crate) last: OffsetDateTime,
    pub(crate) count: u64,
}

/// What filing a report did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Filed {
    /// `written` folds were recorded; `foreign` uses were dropped because
    /// their credential is not one the binding's owner holds under the
    /// reported provider.
    Uses { written: usize, foreign: u64 },
    /// The Pod has no binding: nothing was written.
    Unbound,
}

fn invalid_report() -> ConnectError {
    ConnectError::invalid_argument("the credential use report is not well formed")
}

fn invalid_access_report() -> ConnectError {
    ConnectError::invalid_argument("the coordinator access report is not well formed")
}

impl AuditReportState {
    /// Only the credential service, in this server's namespace.
    async fn credential_service(&self, ctx: &RequestContext) -> Result<(), ConnectError> {
        self.attestation
            .review_credential_service(ctx.headers(), &self.server_namespace)
            .await
            .map(drop)
            .map_err(|error| match error {
                PodIdentityError::PermissionDenied => {
                    ConnectError::permission_denied("credential use reports are not admitted")
                }
                PodIdentityError::Unavailable => {
                    ConnectError::unavailable("the caller could not be reviewed")
                }
                PodIdentityError::Unauthenticated => {
                    ConnectError::unauthenticated("credential service credential required")
                }
            })
    }

    /// Only the coordinator, in this server's namespace.
    async fn coordinator(&self, ctx: &RequestContext) -> Result<(), ConnectError> {
        self.attestation
            .review_coordinator(ctx.headers(), &self.server_namespace)
            .await
            .map(drop)
            .map_err(|error| match error {
                PodIdentityError::PermissionDenied => {
                    ConnectError::permission_denied("coordinator access reports are not admitted")
                }
                PodIdentityError::Unavailable => {
                    ConnectError::unavailable("the caller could not be reviewed")
                }
                PodIdentityError::Unauthenticated => {
                    ConnectError::unauthenticated("coordinator credential required")
                }
            })
    }
}

#[allow(refining_impl_trait)]
impl SandboxAuditService for AuditReportService {
    async fn report_credential_uses(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, ReportCredentialUsesRequest>,
    ) -> ServiceResult<ReportCredentialUsesResponse> {
        self.state.credential_service(&ctx).await?;
        let request = request.to_owned_message();
        let pod_uid = canonical_pod_uid(&request.pod_uid).ok_or_else(invalid_report)?;
        let uses =
            parse_uses(&request.uses, OffsetDateTime::now_utc()).ok_or_else(invalid_report)?;
        let mut tx = self.state.pool.begin().await.map_err(store_unavailable)?;
        let filed = file_uses(&mut tx, &pod_uid, &uses)
            .await
            .map_err(store_unavailable)?;
        tx.commit().await.map_err(store_unavailable)?;
        match filed {
            Filed::Unbound => {
                let dropped = uses.iter().map(|used| used.count).sum::<u64>();
                let total = self.state.unbound.fetch_add(dropped, Ordering::Relaxed) + dropped;
                tracing::info!(
                    dropped,
                    total,
                    "credential uses of a Pod with no binding dropped"
                );
            }
            Filed::Uses { foreign, .. } if foreign > 0 => {
                let total = self.state.foreign.fetch_add(foreign, Ordering::Relaxed) + foreign;
                tracing::warn!(
                    dropped = foreign,
                    total,
                    "credential uses of a credential the Sandbox's owner does not hold dropped"
                );
            }
            Filed::Uses { .. } => {}
        }
        connectrpc::Response::ok(ReportCredentialUsesResponse::default())
    }

    async fn report_coordinator_access_opened(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, ReportCoordinatorAccessOpenedRequest>,
    ) -> ServiceResult<ReportCoordinatorAccessOpenedResponse> {
        self.state.coordinator(&ctx).await?;
        let request = request.to_owned_message();
        let opened = parse_coordinator_access_opened(&request, OffsetDateTime::now_utc())
            .ok_or_else(invalid_access_report)?;
        let filed =
            file_coordinator_access_opened(&self.state.pool, self.state.lease_owner.key(), &opened)
                .await
                .map_err(access_store_unavailable)?;
        if filed == FiledAccess::Unmatched {
            let total = self.state.unmatched_access.fetch_add(1, Ordering::Relaxed) + 1;
            tracing::warn!(
                total,
                "coordinator access report for unknown environment or non-member actor dropped"
            );
        }
        connectrpc::Response::ok(ReportCoordinatorAccessOpenedResponse::default())
    }

    async fn report_coordinator_access_closed(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, ReportCoordinatorAccessClosedRequest>,
    ) -> ServiceResult<ReportCoordinatorAccessClosedResponse> {
        self.state.coordinator(&ctx).await?;
        let request = request.to_owned_message();
        let closed = parse_coordinator_access_closed(&request, OffsetDateTime::now_utc())
            .ok_or_else(invalid_access_report)?;
        file_coordinator_access_closed(&self.state.pool, &closed)
            .await
            .map_err(access_store_unavailable)?;
        connectrpc::Response::ok(ReportCoordinatorAccessClosedResponse::default())
    }

    async fn mint_credential_identity_token(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, MintCredentialIdentityTokenRequest>,
    ) -> ServiceResult<MintCredentialIdentityTokenResponse> {
        self.state.credential_service(&ctx).await?;
        let minting = self
            .state
            .identity
            .as_deref()
            .ok_or_else(|| ConnectError::unavailable("identity_unavailable"))?;
        let request = request.to_owned_message();
        let issued = minting
            .mint_credential_token(
                &request.org_id,
                &request.credential_id,
                OffsetDateTime::now_utc(),
            )
            .await
            .map_err(|refusal| refusal.connect())?;
        connectrpc::Response::ok(MintCredentialIdentityTokenResponse {
            token: (*issued.token).clone(),
            expires_at_unix: issued.expires_at,
            ..Default::default()
        })
    }
}

fn store_unavailable(error: impl std::fmt::Display) -> ConnectError {
    tracing::warn!(%error, "audit reports: storing credential uses failed");
    ConnectError::unavailable("credential uses could not be stored")
}

fn access_store_unavailable(error: impl std::fmt::Display) -> ConnectError {
    tracing::warn!(%error, "audit reports: storing coordinator access failed");
    ConnectError::unavailable("coordinator access could not be stored")
}

/// A Pod UID as Kubernetes writes it and the binding stores it.
fn canonical_pod_uid(value: &str) -> Option<String> {
    let uid = Uuid::parse_str(value).ok().filter(|uid| !uid.is_nil())?;
    (uid.to_string() == value).then(|| value.to_owned())
}

/// Every use, or `None` when one is not well formed: an unknown shape, a
/// count of zero, times out of order, in two hours, or far from `now`.
pub(crate) fn parse_uses(uses: &[CredentialUse], now: OffsetDateTime) -> Option<Vec<ReportedUse>> {
    if uses.is_empty() || uses.len() > MAX_USES_PER_REPORT {
        return None;
    }
    uses.iter().map(|used| parse_use(used, now)).collect()
}

fn parse_use(used: &CredentialUse, now: OffsetDateTime) -> Option<ReportedUse> {
    let credential = CredentialId::parse(used.credential_id.clone()).ok()?;
    let provider = ProviderId::parse(used.provider.clone()).ok()?;
    let time = |unix_ms: u64| {
        codewire_orchestration_core::time_util::from_unix_timestamp_millis(
            i64::try_from(unix_ms).ok()?,
        )
    };
    let (first, last) = (time(used.first_unix_ms)?, time(used.last_unix_ms)?);
    let hour = |at: OffsetDateTime| at.unix_timestamp().div_euclid(3600);
    if used.count == 0
        || first > last
        || hour(first) != hour(last)
        || first < now - MAX_AGE
        || last > now + MAX_AHEAD
    {
        return None;
    }
    // A host the check refuses is kept as withheld, never as text, whatever
    // the report said.
    let host = match (used.host_withheld, Destination::checked_name(&used.host)) {
        (false, Destination::Name(name)) if name == used.host => Some(name),
        (true, _) if used.host.is_empty() => None,
        (false, _) => None,
        (true, _) => return None,
    };
    Some(ReportedUse {
        credential,
        provider,
        host,
        first,
        last,
        count: used.count,
    })
}

#[derive(sqlx::FromRow)]
struct Binding {
    environment_id: String,
    org_id: String,
}

/// The environment and organization of `pod_uid`'s binding, released or
/// not: a Pod UID never moves to another environment, and a use reported
/// just after a release happened while it was bound.
const BINDING_QUERY: &str = "SELECT w.environment_id, e.org_id \
     FROM sandbox_workspace_bindings w JOIN environments e ON e.id = w.environment_id \
     WHERE w.pod_uid = $1";

#[derive(sqlx::FromRow)]
pub(crate) struct HeldCredential {
    pub(crate) name: String,
    pub(crate) provider: String,
}

/// The event's fields: the stored provider and name, and the checked host.
pub(crate) fn credential_used(credential: &HeldCredential, used: &ReportedUse) -> Credentials {
    Credentials::Used {
        provider: credential.provider.clone(),
        name: credential.name.clone(),
        host: used.host.clone().unwrap_or_default(),
        withheld: used.host.is_none(),
    }
}

/// The name and provider of credential `$2` when the owner whose credentials
/// environment `$1`'s Sandbox leases holds it: the organization for an
/// organization profile, otherwise the environment's creator, as the
/// credential service's authority decides (`Scope::owner`).
const HELD_CREDENTIAL_QUERY: &str = "SELECT c.display_name AS name, c.provider \
     FROM environments e \
     LEFT JOIN platform_environment_access_bindings b ON b.environment_id = e.id \
     LEFT JOIN platform_access_profiles p ON p.id = b.profile_id \
     JOIN platform_credentials c ON c.id = $2 AND CASE \
       WHEN p.organization_id IS NOT NULL \
         THEN p.organization_id = e.org_id AND c.organization_id = e.org_id \
       ELSE c.user_id = e.created_by END \
     WHERE e.id = $1";

/// Records each use as a `credentials` event of the Sandbox, folded per
/// hour, under the environment of `pod_uid`'s binding, named as the
/// binding's owner holds the credential; nothing when the Pod has none, and
/// nothing for a credential that owner does not hold under the reported
/// provider.
pub(crate) async fn file_uses(
    connection: &mut PgConnection,
    pod_uid: &str,
    uses: &[ReportedUse],
) -> Result<Filed, FileError> {
    let Some(binding) = sqlx::query_as::<_, Binding>(BINDING_QUERY)
        .bind(pod_uid)
        .fetch_optional(&mut *connection)
        .await?
    else {
        return Ok(Filed::Unbound);
    };
    let mut held: HashMap<&CredentialId, Option<HeldCredential>> = HashMap::new();
    let (mut written, mut foreign) = (0, 0_u64);
    for used in uses {
        if !held.contains_key(&used.credential) {
            let found = sqlx::query_as::<_, HeldCredential>(HELD_CREDENTIAL_QUERY)
                .bind(&binding.environment_id)
                .bind(used.credential.as_str())
                .fetch_optional(&mut *connection)
                .await?;
            held.insert(&used.credential, found);
        }
        let Some(credential) = held
            .get(&used.credential)
            .and_then(Option::as_ref)
            .filter(|credential| credential.provider == used.provider.as_str())
        else {
            foreign = foreign.saturating_add(used.count);
            continue;
        };
        audit::record(
            &mut *connection,
            &Event {
                org_id: binding.org_id.clone(),
                environment_id: binding.environment_id.clone(),
                actor: Actor::Sandbox,
                client_ip: None,
                first: used.first,
                last: used.last,
                count: used.count,
                what: What::Credentials(credential_used(credential, used)),
            },
        )
        .await?;
        written += 1;
    }
    Ok(Filed::Uses { written, foreign })
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum FileError {
    #[error("read the workspace binding or credential: {0}")]
    Binding(#[from] sqlx::Error),
    #[error(transparent)]
    Audit(#[from] audit::AuditError),
}

/// Who the coordinator admitted to a Sandbox's tailnet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ReportedAccessActor {
    User { user_id: String, role: Role },
    ApiKey { key_id: String },
}

/// A parsed `ReportCoordinatorAccessOpened` request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ReportedAccessOpened {
    pub(crate) environment_id: String,
    pub(crate) surface: Surface,
    pub(crate) actor: ReportedAccessActor,
    pub(crate) client_ip: Option<IpAddr>,
    pub(crate) opened_at: OffsetDateTime,
    pub(crate) session_key: Option<String>,
}

/// A parsed `ReportCoordinatorAccessClosed` request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ReportedAccessClosed {
    pub(crate) environment_id: String,
    pub(crate) session_key: String,
    pub(crate) closed_at: OffsetDateTime,
}

/// What filing a coordinator access report did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FiledAccess {
    Recorded,
    Unmatched,
}

fn valid_actor_id(value: &str) -> Option<String> {
    if value.is_empty()
        || value.len() > 256
        || value.trim() != value
        || value.chars().any(char::is_control)
    {
        return None;
    }
    Some(value.to_owned())
}

fn parse_recent_unix_ms(unix_ms: u64, now: OffsetDateTime) -> Option<OffsetDateTime> {
    let time = codewire_orchestration_core::time_util::from_unix_timestamp_millis(
        i64::try_from(unix_ms).ok()?,
    )?;
    (time >= now - MAX_AGE && time <= now + MAX_AHEAD).then_some(time)
}

pub(crate) fn parse_coordinator_access_opened(
    request: &ReportCoordinatorAccessOpenedRequest,
    now: OffsetDateTime,
) -> Option<ReportedAccessOpened> {
    let environment_id = canonical_pod_uid(&request.environment_id)?;
    let surface = match request.surface.as_known()? {
        CoordinatorAccessSurface::COORDINATOR_ACCESS_SURFACE_TERMINAL => Surface::Terminal,
        CoordinatorAccessSurface::COORDINATOR_ACCESS_SURFACE_SSH => Surface::Ssh,
        CoordinatorAccessSurface::COORDINATOR_ACCESS_SURFACE_EXEC => Surface::Exec,
        CoordinatorAccessSurface::COORDINATOR_ACCESS_SURFACE_UNSPECIFIED => return None,
    };
    let actor = match request.actor.as_ref()? {
        report_coordinator_access_opened_request::Actor::User(user) => {
            let user_id = valid_actor_id(&user.user_id)?;
            let role = match user.role.as_known()? {
                CoordinatorAccessRole::COORDINATOR_ACCESS_ROLE_OWNER => Role::Owner,
                CoordinatorAccessRole::COORDINATOR_ACCESS_ROLE_ADMIN => Role::Admin,
                CoordinatorAccessRole::COORDINATOR_ACCESS_ROLE_MEMBER => Role::Member,
                CoordinatorAccessRole::COORDINATOR_ACCESS_ROLE_STAFF => Role::Staff,
                CoordinatorAccessRole::COORDINATOR_ACCESS_ROLE_UNSPECIFIED => return None,
            };
            ReportedAccessActor::User { user_id, role }
        }
        report_coordinator_access_opened_request::Actor::ApiKeyId(key_id) => {
            ReportedAccessActor::ApiKey {
                key_id: valid_actor_id(key_id)?,
            }
        }
    };
    let client_ip = if request.client_ip.is_empty() {
        None
    } else {
        Some(request.client_ip.parse::<IpAddr>().ok()?)
    };
    let opened_at = parse_recent_unix_ms(request.opened_unix_ms, now)?;
    let session_key = if surface.folds() {
        None
    } else {
        Some(canonical_pod_uid(&request.session_key)?)
    };
    Some(ReportedAccessOpened {
        environment_id,
        surface,
        actor,
        client_ip,
        opened_at,
        session_key,
    })
}

pub(crate) fn parse_coordinator_access_closed(
    request: &ReportCoordinatorAccessClosedRequest,
    now: OffsetDateTime,
) -> Option<ReportedAccessClosed> {
    Some(ReportedAccessClosed {
        environment_id: canonical_pod_uid(&request.environment_id)?,
        session_key: canonical_pod_uid(&request.session_key)?,
        closed_at: parse_recent_unix_ms(request.closed_unix_ms, now)?,
    })
}

fn coordinator_session_key(session_key: &str) -> String {
    format!("coordinator:{session_key}")
}

/// Records a coordinator-admitted client access after checking that the
/// environment exists and the reported user or API key belongs to its
/// organization (SPEC.md "Sandbox audit log", "The other sources").
pub(crate) async fn file_coordinator_access_opened(
    pool: &PgPool,
    incarnation: Option<i64>,
    opened: &ReportedAccessOpened,
) -> Result<FiledAccess, FileError> {
    let Some(org_id): Option<String> =
        sqlx::query_scalar("SELECT org_id FROM environments WHERE id = $1")
            .bind(&opened.environment_id)
            .fetch_optional(pool)
            .await?
    else {
        return Ok(FiledAccess::Unmatched);
    };
    let actor = match &opened.actor {
        ReportedAccessActor::ApiKey { key_id } => {
            let Some(name): Option<String> =
                sqlx::query_scalar("SELECT name FROM api_keys WHERE id = $1 AND org_id = $2")
                    .bind(key_id)
                    .bind(&org_id)
                    .fetch_optional(pool)
                    .await?
            else {
                return Ok(FiledAccess::Unmatched);
            };
            Actor::ApiKey {
                id: key_id.clone(),
                name,
            }
        }
        ReportedAccessActor::User {
            user_id,
            role: Role::Staff,
        } => {
            let Some(email): Option<String> =
                sqlx::query_scalar("SELECT email FROM users WHERE id = $1 AND is_admin = true")
                    .bind(user_id)
                    .fetch_optional(pool)
                    .await?
            else {
                return Ok(FiledAccess::Unmatched);
            };
            Actor::User {
                id: user_id.clone(),
                email,
                role: Role::Staff,
            }
        }
        ReportedAccessActor::User { user_id, .. } => {
            let Some((email, db_role)): Option<(String, String)> = sqlx::query_as(
                "SELECT u.email, m.role \
                 FROM org_members m \
                 JOIN users u ON u.id = m.user_id \
                 WHERE m.org_id = $1 AND m.user_id = $2",
            )
            .bind(&org_id)
            .bind(user_id)
            .fetch_optional(pool)
            .await?
            else {
                return Ok(FiledAccess::Unmatched);
            };
            Actor::User {
                id: user_id.clone(),
                email,
                role: Role::from_org_role(&db_role).unwrap_or(Role::Member),
            }
        }
    };
    let mut event = Event::once(
        &org_id,
        &opened.environment_id,
        actor,
        opened.opened_at,
        What::Access(opened.surface),
    );
    if let Some(ip) = opened.client_ip {
        event = event.from_address(ip);
    }
    if opened.surface.folds() {
        let mut connection = pool.acquire().await?;
        audit::record(&mut connection, &event).await?;
    } else if let (Some(incarnation), Some(session_key)) =
        (incarnation, opened.session_key.as_deref())
    {
        audit::open_session_with_key(
            pool,
            incarnation,
            coordinator_session_key(session_key),
            &event,
        )
        .await?;
    } else {
        let mut connection = pool.acquire().await?;
        audit::record(&mut connection, &event).await?;
    }
    Ok(FiledAccess::Recorded)
}

/// Closes a coordinator-opened session in `sandbox_audit_pending`.
pub(crate) async fn file_coordinator_access_closed(
    pool: &PgPool,
    closed: &ReportedAccessClosed,
) -> Result<bool, FileError> {
    Ok(audit::close_session_by_key(
        pool,
        &closed.environment_id,
        &coordinator_session_key(&closed.session_key),
        closed.closed_at,
    )
    .await?)
}

#[cfg(test)]
mod database_tests;
#[cfg(test)]
mod tests;
