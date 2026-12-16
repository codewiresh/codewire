//! The host session's access calls (#3609, slice 3; private-docs
//! designs/2026-11-13-host-direct-access.md, §3): what the tailnet peer of
//! one running VM on the host asks for, as a hosted daemon does over its Pod
//! binding, authorized by the session instead.
//!
//! A call is admitted only on the host's current session, for an environment
//! placed on the host, whose VM the host last reported RUNNING with the local
//! ID and boot generation the call names. The authority it gets is bound to
//! the environment's operation generation, which orchestration assigns and
//! the host never names: the grant's peer token carries it, and the host key
//! is written once per environment and that generation.

use codewire_proto::codewire::v1::{
    HostAccessGrant, HostAccessRefresh, HostAccessRefusal, HostKeyRecord, HostKeyRecorded,
    HostMeshAttachment, HostMeshAttachmentRecorded, HostMeshAttachmentReport,
    HostMeshEnrollmentGrant, HostMeshEnrollmentRequest, HostMeshReport, HostPeerRelayAllocate,
    HostSandboxApiTokenGrant, HostSandboxApiTokenRequest, attach_host_response,
};
use codewire_server_core::peer_token::{self, PEER_TOKEN_LIFETIME_SECS};
use codewire_server_core::sandbox_api_token::{
    SANDBOX_API_TOKEN_LIFETIME_SECS, SandboxApiIssueInput, SandboxCapabilities,
    issue as issue_sandbox_api_token,
};
use sqlx::PgPool;

use super::End;
use crate::workspace_binding::valid_host_key;

/// The host capability version from which a session carries access calls.
pub(super) const ACCESS_CAPABILITY: i32 = 3;

/// The longest request ID a host may send, which every answer echoes.
const MAX_REQUEST_ID_BYTES: usize = 64;

/// What the grants of this replica name and are signed with.
pub struct HostAccessSettings {
    /// Signs peer and sandbox API tokens through the keys derived for them only.
    pub session_secret: String,
    /// The public coordinator origin a peer joins.
    pub coordinator_url: String,
    /// Public Mesh service origin a Mesh-attached VM peer joins (#7478).
    pub mesh_url: String,
    /// Public API origin returned to host-side sandbox API proxies.
    pub public_api_url: String,
    /// Whether `cwsb_` sandbox API token issuance is enabled on this cluster.
    pub sandbox_api_auth_enabled: bool,
    /// Whether Agent-to-Agent Mesh peer capabilities (`mesh-message`,
    /// `mesh-command`) are minted when a VM is attached to a Mesh network.
    pub agent_mesh_enabled: bool,
}

/// The VM an access call names, as the host reported it.
struct Named<'a> {
    request_id: &'a str,
    environment_id: &'a str,
    local_environment_id: &'a str,
    generation: u64,
}

/// Why a call is not answered, as `HostAccessRefusal` carries it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Refused {
    /// Not placed on this host, not this local environment, or asked on a
    /// session that is no longer the host's current one.
    NotHeld,
    /// Not running, or not yet reported running.
    NotRunning,
    /// The host's report is of another boot generation.
    StaleGeneration,
    KeyConflict,
    InvalidKey,
    InvalidReport,
    Unsupported,
    Unavailable,
}

impl Refused {
    fn code(self) -> &'static str {
        match self {
            Refused::NotHeld => "not_held",
            Refused::NotRunning => "not_running",
            Refused::StaleGeneration => "stale_generation",
            Refused::KeyConflict => "key_conflict",
            Refused::InvalidKey => "invalid_key",
            Refused::InvalidReport => "invalid_report",
            Refused::Unsupported => "unsupported",
            Refused::Unavailable => "unavailable",
        }
    }

    /// Whether the same call may succeed later.
    fn retryable(self) -> bool {
        matches!(self, Refused::NotRunning | Refused::Unavailable)
    }
}

/// What the host, the environment and the host's report say, read together.
#[derive(sqlx::FromRow)]
struct Facts {
    current: bool,
    state: String,
    desired_state: String,
    operation_generation: i64,
    local_environment_id: Option<String>,
    reported_generation: Option<i64>,
    reported_state: Option<String>,
}

/// The facts behind one call: the host's session, the environment placed on
/// it and the host's last report of it. `FOR SHARE` in a transaction holds
/// the host and environment rows until the caller commits.
const FACTS: &str = "SELECT (h.session_generation = $2 AND h.revoked_at IS NULL) AS current, \
     e.state, e.desired_state, e.environment_operation_generation AS operation_generation, \
     he.local_environment_id::text AS local_environment_id, \
     he.generation AS reported_generation, he.state AS reported_state \
     FROM hosts h \
     JOIN environments e ON e.host_id = h.id AND e.id = $3 \
      AND e.runtime_backend = 'host' AND e.deletion_requested_at IS NULL \
     LEFT JOIN host_environments he ON he.host_id = h.id AND he.environment_id = e.id \
     WHERE h.id = $1";

/// The environment's operation generation when the call is admitted.
fn admitted(facts: Option<Facts>, named: &Named<'_>) -> Result<i64, Refused> {
    let Some(facts) = facts else {
        return Err(Refused::NotHeld);
    };
    if !facts.current {
        return Err(Refused::NotHeld);
    }
    match facts.local_environment_id.as_deref() {
        None => return Err(Refused::NotRunning),
        Some(local) if local != named.local_environment_id => return Err(Refused::NotHeld),
        Some(_) => {}
    }
    if facts.reported_generation != i64::try_from(named.generation).ok() {
        return Err(Refused::StaleGeneration);
    }
    if facts.reported_state.as_deref() != Some("running")
        || facts.state != "running"
        || facts.desired_state != "started"
    {
        return Err(Refused::NotRunning);
    }
    if facts.operation_generation <= 0 {
        return Err(Refused::Unavailable);
    }
    Ok(facts.operation_generation)
}

/// A request ID the answer can echo, or the end of a session that sent a
/// malformed one.
fn request_id(value: &str) -> Result<&str, End> {
    if value.is_empty()
        || value.len() > MAX_REQUEST_ID_BYTES
        || uuid::Uuid::parse_str(value).is_err()
    {
        return Err(connectrpc::ConnectError::invalid_argument(
            "an access call's request_id is a UUID",
        )
        .into());
    }
    Ok(value)
}

fn refusal(request_id: &str, refused: Refused) -> attach_host_response::Output {
    attach_host_response::Output::AccessRefused(Box::new(HostAccessRefusal {
        request_id: request_id.to_owned(),
        code: refused.code().to_owned(),
        retryable: refused.retryable(),
        ..Default::default()
    }))
}

fn unix_now() -> Option<i64> {
    i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()?
            .as_secs(),
    )
    .ok()
}

impl HostAccessSettings {
    /// Answers `access_refresh`: a fresh grant for the VM's tailnet peer.
    pub(super) async fn refresh(
        &self,
        pool: &PgPool,
        host_id: &str,
        session_generation: i64,
        call: &HostAccessRefresh,
    ) -> Result<attach_host_response::Output, End> {
        let named = Named {
            request_id: request_id(&call.request_id)?,
            environment_id: &call.environment_id,
            local_environment_id: &call.local_environment_id,
            generation: call.generation,
        };
        let facts = match sqlx::query_as::<_, Facts>(FACTS)
            .bind(host_id)
            .bind(session_generation)
            .bind(named.environment_id)
            .fetch_optional(pool)
            .await
        {
            Ok(facts) => facts,
            Err(error) => {
                tracing::warn!(%error, "host access facts unavailable");
                return Ok(refusal(named.request_id, Refused::Unavailable));
            }
        };
        let operation_generation = match admitted(facts, &named) {
            Ok(generation) => generation,
            Err(refused) => return Ok(refusal(named.request_id, refused)),
        };
        let Some(expires_at) = unix_now().map(|now| now.saturating_add(PEER_TOKEN_LIFETIME_SECS))
        else {
            return Ok(refusal(named.request_id, Refused::Unavailable));
        };
        let Ok(peer_token) = peer_token::issue(
            &self.session_secret,
            named.environment_id,
            operation_generation,
            expires_at,
        ) else {
            return Ok(refusal(named.request_id, Refused::Unavailable));
        };
        let mesh = if self.mesh_url.is_empty() {
            None
        } else {
            match crate::environment_mesh::attachment_for(pool, named.environment_id).await {
                Ok(attachment) => attachment.map(|att| HostMeshAttachment {
                    mesh_url: self.mesh_url.clone(),
                    org_id: att.org_id,
                    network_id: att.network_id,
                    node_name: att.node_name,
                    ..Default::default()
                }),
                Err(error) => {
                    tracing::warn!(%error, "host mesh attachment read failed");
                    return Ok(refusal(named.request_id, Refused::Unavailable));
                }
            }
        };
        tracing::info!(
            host_id,
            environment_id = named.environment_id,
            operation_generation,
            "host access grant issued"
        );
        Ok(attach_host_response::Output::AccessGrant(Box::new(
            HostAccessGrant {
                request_id: named.request_id.to_owned(),
                peer_token,
                peer_token_expires_at: expires_at,
                operation_generation,
                coordinator_url: self.coordinator_url.clone(),
                // The host's peers serve no application ports yet.
                app_ports: Vec::new(),
                mesh: mesh.into(),
                ..Default::default()
            },
        )))
    }

    /// Answers `sandbox_api_token_request`: a short-lived `cwsb_` token held
    /// strictly in `cw host run` RAM for the VM's host-side `vsock:7785` proxy
    /// (`/codewire/run/cw-api.sock`, #7478).
    pub(super) async fn issue_sandbox_api_token(
        &self,
        pool: &PgPool,
        host_id: &str,
        session_generation: i64,
        call: &HostSandboxApiTokenRequest,
    ) -> Result<attach_host_response::Output, End> {
        let named = Named {
            request_id: request_id(&call.request_id)?,
            environment_id: &call.environment_id,
            local_environment_id: &call.local_environment_id,
            generation: call.generation,
        };
        if !self.sandbox_api_auth_enabled {
            return Ok(refusal(named.request_id, Refused::Unsupported));
        }
        let facts = match sqlx::query_as::<_, Facts>(FACTS)
            .bind(host_id)
            .bind(session_generation)
            .bind(named.environment_id)
            .fetch_optional(pool)
            .await
        {
            Ok(facts) => facts,
            Err(error) => {
                tracing::warn!(%error, "host sandbox api facts unavailable");
                return Ok(refusal(named.request_id, Refused::Unavailable));
            }
        };
        let operation_generation = match admitted(facts, &named) {
            Ok(generation) => generation,
            Err(refused) => return Ok(refusal(named.request_id, refused)),
        };

        #[derive(sqlx::FromRow)]
        struct HostSandboxSubject {
            org_id: String,
            creator_user_id: String,
            mesh_peer_access: Option<String>,
        }

        let subject = match sqlx::query_as::<_, HostSandboxSubject>(
            r#"SELECT e.org_id,
                      u.id AS creator_user_id,
                      CASE
                        WHEN ma.network_id IS NULL THEN NULL
                        ELSE COALESCE(mnp.peer_access, 'managed')
                      END AS mesh_peer_access
                 FROM environments e
                 JOIN organizations o
                   ON o.id = e.org_id
                 JOIN users u
                   ON u.id = e.created_by
                 JOIN org_members m
                   ON m.org_id = e.org_id
                  AND m.user_id = u.id
                 LEFT JOIN environment_mesh_attachments ma
                   ON ma.environment_id = e.id
                  AND ma.status <> 'failed'
                  AND ma.status <> 'revoked'
                 LEFT JOIN mesh_network_policies mnp
                   ON mnp.org_id = ma.org_id
                  AND mnp.network_id = ma.network_id
                WHERE e.id = $1
                  AND e.host_id = $2
                  AND e.destroyed_at IS NULL
                  AND e.deletion_requested_at IS NULL
                  AND o.deletion_state = 'active'
                  AND o.suspended_at IS NULL
                  AND u.enabled = true
                  AND u.suspended_at IS NULL"#,
        )
        .bind(named.environment_id)
        .bind(host_id)
        .fetch_optional(pool)
        .await
        {
            Ok(Some(subject)) => subject,
            Ok(None) => return Ok(refusal(named.request_id, Refused::NotHeld)),
            Err(error) => {
                tracing::warn!(%error, "host sandbox api subject query failed");
                return Ok(refusal(named.request_id, Refused::Unavailable));
            }
        };

        let Some(issued_at) = unix_now() else {
            return Ok(refusal(named.request_id, Refused::Unavailable));
        };
        let expires_at = issued_at.saturating_add(SANDBOX_API_TOKEN_LIFETIME_SECS);
        let capabilities = SandboxCapabilities::for_mesh_network_policy(
            self.agent_mesh_enabled,
            subject.mesh_peer_access.as_deref(),
        );
        let pod_uid = format!("host:{host_id}");
        let Ok(token) = issue_sandbox_api_token(
            &self.session_secret,
            &SandboxApiIssueInput {
                environment_id: named.environment_id,
                pod_uid: &pod_uid,
                org_id: &subject.org_id,
                creator_user_id: &subject.creator_user_id,
                generation: operation_generation,
                capabilities,
                issued_at,
                expires_at,
            },
        ) else {
            return Ok(refusal(named.request_id, Refused::Unavailable));
        };
        let server_url = if !self.public_api_url.is_empty() {
            self.public_api_url.clone()
        } else {
            self.coordinator_url.clone()
        };
        Ok(attach_host_response::Output::SandboxApiTokenGrant(
            Box::new(HostSandboxApiTokenGrant {
                request_id: named.request_id.to_owned(),
                token,
                expires_at,
                environment_id: named.environment_id.to_owned(),
                org_id: subject.org_id,
                server_url,
                capabilities: capabilities
                    .names()
                    .into_iter()
                    .map(str::to_owned)
                    .collect(),
                ..Default::default()
            }),
        ))
    }

    /// Answers `host_key_record`: the VM's SSH host key, written once per
    /// environment and operation generation.
    pub(super) async fn record_host_key(
        &self,
        pool: &PgPool,
        host_id: &str,
        session_generation: i64,
        call: &HostKeyRecord,
    ) -> Result<attach_host_response::Output, End> {
        let named = Named {
            request_id: request_id(&call.request_id)?,
            environment_id: &call.environment_id,
            local_environment_id: &call.local_environment_id,
            generation: call.generation,
        };
        if !valid_host_key(&call.public_key_openssh) {
            return Ok(refusal(named.request_id, Refused::InvalidKey));
        }
        let recorded = record_once(
            pool,
            host_id,
            session_generation,
            &named,
            &call.public_key_openssh,
        )
        .await;
        Ok(match recorded {
            Ok(operation_generation) => {
                tracing::info!(
                    host_id,
                    environment_id = named.environment_id,
                    operation_generation,
                    "host environment SSH host key recorded"
                );
                attach_host_response::Output::HostKeyRecorded(Box::new(HostKeyRecorded {
                    request_id: named.request_id.to_owned(),
                    ..Default::default()
                }))
            }
            Err(refused) => refusal(named.request_id, refused),
        })
    }

    /// Answers `mesh_enrollment_request`: a one-use 60-second Mesh enrollment
    /// code bound to `(environment_id, local_environment_id, operation_generation)`
    /// so the host's per-VM Mesh peer joins `codewire-mesh` (#7478).
    pub(super) async fn issue_mesh_enrollment(
        &self,
        pool: &PgPool,
        host_id: &str,
        session_generation: i64,
        call: &HostMeshEnrollmentRequest,
    ) -> Result<attach_host_response::Output, End> {
        let named = Named {
            request_id: request_id(&call.request_id)?,
            environment_id: &call.environment_id,
            local_environment_id: &call.local_environment_id,
            generation: call.generation,
        };
        if self.mesh_url.is_empty() {
            return Ok(refusal(named.request_id, Refused::Unsupported));
        }
        let facts = match sqlx::query_as::<_, Facts>(FACTS)
            .bind(host_id)
            .bind(session_generation)
            .bind(named.environment_id)
            .fetch_optional(pool)
            .await
        {
            Ok(facts) => facts,
            Err(error) => {
                tracing::warn!(%error, "host mesh enrollment facts unavailable");
                return Ok(refusal(named.request_id, Refused::Unavailable));
            }
        };
        let operation_generation = match admitted(facts, &named) {
            Ok(generation) => generation,
            Err(refused) => return Ok(refusal(named.request_id, refused)),
        };
        let attachment =
            match crate::environment_mesh::attachment_for(pool, named.environment_id).await {
                Ok(Some(attachment)) => attachment,
                Ok(None) => return Ok(refusal(named.request_id, Refused::Unsupported)),
                Err(error) => {
                    tracing::warn!(%error, "host mesh attachment lookup failed");
                    return Ok(refusal(named.request_id, Refused::Unavailable));
                }
            };
        let Ok(code) = crate::environment_mesh::generate_enrollment_code() else {
            return Ok(refusal(named.request_id, Refused::Unavailable));
        };
        let Some(expires_at) = unix_now()
            .map(|now| now.saturating_add(crate::environment_mesh::ENROLLMENT_LIFETIME_SECS))
        else {
            return Ok(refusal(named.request_id, Refused::Unavailable));
        };
        let outcome = match crate::environment_mesh::issue_enrollment(
            pool,
            named.environment_id,
            named.local_environment_id,
            operation_generation,
            &crate::environment_mesh::enrollment_code_sha256(&code),
        )
        .await
        {
            Ok(outcome) => outcome,
            Err(error) => {
                tracing::warn!(%error, "host mesh enrollment insert failed");
                return Ok(refusal(named.request_id, Refused::Unavailable));
            }
        };
        match outcome {
            crate::environment_mesh::IssueOutcome::Issued => {
                Ok(attach_host_response::Output::MeshEnrollmentGrant(Box::new(
                    HostMeshEnrollmentGrant {
                        request_id: named.request_id.to_owned(),
                        enrollment_code: code,
                        expires_at,
                        attachment: Some(HostMeshAttachment {
                            mesh_url: self.mesh_url.clone(),
                            org_id: attachment.org_id,
                            network_id: attachment.network_id,
                            node_name: attachment.node_name,
                            ..Default::default()
                        })
                        .into(),
                        ..Default::default()
                    },
                )))
            }
            crate::environment_mesh::IssueOutcome::NotAttached => {
                Ok(refusal(named.request_id, Refused::Unsupported))
            }
            crate::environment_mesh::IssueOutcome::Exhausted => {
                Ok(refusal(named.request_id, Refused::Unavailable))
            }
        }
    }

    /// Answers `mesh_attachment_report`: updates `environment_mesh_attachments`
    /// with the host per-VM Mesh peer's observed membership state (#7478).
    pub(super) async fn report_mesh_attachment(
        &self,
        pool: &PgPool,
        host_id: &str,
        session_generation: i64,
        call: &HostMeshAttachmentReport,
    ) -> Result<attach_host_response::Output, End> {
        let named = Named {
            request_id: request_id(&call.request_id)?,
            environment_id: &call.environment_id,
            local_environment_id: &call.local_environment_id,
            generation: call.generation,
        };
        let Some(report) = host_mesh_report(call.report) else {
            return Ok(refusal(named.request_id, Refused::InvalidReport));
        };
        let facts = match sqlx::query_as::<_, Facts>(FACTS)
            .bind(host_id)
            .bind(session_generation)
            .bind(named.environment_id)
            .fetch_optional(pool)
            .await
        {
            Ok(facts) => facts,
            Err(error) => {
                tracing::warn!(%error, "host mesh report facts unavailable");
                return Ok(refusal(named.request_id, Refused::Unavailable));
            }
        };
        if let Err(refused) = admitted(facts, &named) {
            return Ok(refusal(named.request_id, refused));
        }
        match crate::environment_mesh::report_attachment(
            pool,
            named.environment_id,
            named.local_environment_id,
            report,
        )
        .await
        {
            Ok(true) => Ok(attach_host_response::Output::MeshAttachmentRecorded(
                Box::new(HostMeshAttachmentRecorded {
                    request_id: named.request_id.to_owned(),
                    ..Default::default()
                }),
            )),
            Ok(false) => Ok(refusal(named.request_id, Refused::Unsupported)),
            Err(error) => {
                tracing::warn!(%error, "host mesh attachment report update failed");
                Ok(refusal(named.request_id, Refused::Unavailable))
            }
        }
    }
}

pub(super) fn host_mesh_report(
    report: buffa::EnumValue<HostMeshReport>,
) -> Option<crate::environment_mesh::AttachmentReport> {
    use crate::environment_mesh::AttachmentReport as R;
    match report.as_known()? {
        HostMeshReport::HOST_MESH_REPORT_UNSPECIFIED => None,
        HostMeshReport::HOST_MESH_REPORT_ATTACHED => Some(R::Attached),
        HostMeshReport::HOST_MESH_REPORT_MESH_UNREACHABLE => Some(R::Failed("mesh_unreachable")),
        HostMeshReport::HOST_MESH_REPORT_NETWORK_NOT_FOUND => Some(R::Failed("network_not_found")),
        HostMeshReport::HOST_MESH_REPORT_NOT_A_MEMBER => Some(R::Failed("not_a_member")),
        HostMeshReport::HOST_MESH_REPORT_NODE_NAME_TAKEN => Some(R::Failed("node_name_taken")),
        HostMeshReport::HOST_MESH_REPORT_REVOKED => Some(R::Revoked),
        HostMeshReport::HOST_MESH_REPORT_REFUSED => Some(R::Failed("refused")),
    }
}

/// Answers `peer_relay_allocate`: this control plane has no peer relay for
/// hosts, so the peer uses DERP.
pub(super) fn allocate_peer_relay(
    call: &HostPeerRelayAllocate,
) -> Result<attach_host_response::Output, End> {
    Ok(refusal(request_id(&call.request_id)?, Refused::Unsupported))
}

/// The answer of a replica that issues no grants.
pub(super) fn unavailable(request_id_value: &str) -> Result<attach_host_response::Output, End> {
    Ok(refusal(request_id(request_id_value)?, Refused::Unavailable))
}

/// Records `public_key` for the named VM once per environment and operation
/// generation, in one transaction with the facts that admit it. The same key
/// again is accepted; another one is a conflict.
async fn record_once(
    pool: &PgPool,
    host_id: &str,
    session_generation: i64,
    named: &Named<'_>,
    public_key: &str,
) -> Result<i64, Refused> {
    let unavailable = |error: sqlx::Error| {
        tracing::warn!(%error, "host environment SSH host key storage failed");
        Refused::Unavailable
    };
    let mut transaction = pool.begin().await.map_err(unavailable)?;
    let facts =
        sqlx::query_as::<_, Facts>(sqlx::AssertSqlSafe(format!("{FACTS} FOR SHARE OF h, e")))
            .bind(host_id)
            .bind(session_generation)
            .bind(named.environment_id)
            .fetch_optional(&mut *transaction)
            .await
            .map_err(unavailable)?;
    let operation_generation = admitted(facts, named)?;
    sqlx::query(
        "INSERT INTO host_environment_ssh_host_keys \
         (environment_id, operation_generation, host_id, public_key) \
         VALUES ($1, $2, $3, $4) ON CONFLICT (environment_id, operation_generation) DO NOTHING",
    )
    .bind(named.environment_id)
    .bind(operation_generation)
    .bind(host_id)
    .bind(public_key)
    .execute(&mut *transaction)
    .await
    .map_err(unavailable)?;
    let stored: String = sqlx::query_scalar(
        "SELECT public_key FROM host_environment_ssh_host_keys \
         WHERE environment_id = $1 AND operation_generation = $2",
    )
    .bind(named.environment_id)
    .bind(operation_generation)
    .fetch_one(&mut *transaction)
    .await
    .map_err(unavailable)?;
    transaction.commit().await.map_err(unavailable)?;
    if stored == public_key {
        Ok(operation_generation)
    } else {
        Err(Refused::KeyConflict)
    }
}

#[cfg(test)]
mod tests;
