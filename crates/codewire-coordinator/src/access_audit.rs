//! Reports admitted client tailnet sessions to orchestration's
//! `SandboxAuditService` for the Sandbox audit log (#6189; SPEC.md
//! "Sandbox audit log", "The other sources").
//!
//! Reporting is off the connection path and best effort: a slow or failed
//! call logs and never blocks or ends the client's tailnet session. An
//! orchestration older than this coordinator answers `UNIMPLEMENTED`, which
//! is logged once and dropped quietly.

use std::ffi::OsString;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use codewire_proto::codewire::internal::v1::__buffa::oneof::report_coordinator_access_opened_request;
use codewire_proto::codewire::internal::v1::{
    CoordinateClientSurface, CoordinatorAccessRole, CoordinatorAccessSurface,
    CoordinatorAccessUser, ReportCoordinatorAccessClosedRequest,
    ReportCoordinatorAccessOpenedRequest, SandboxAuditServiceClient,
};
use codewire_tls::ConnectOriginTransport;
use connectrpc::ErrorCode;
use connectrpc::client::{CallOptions, ClientConfig};
use http::HeaderValue;
use http::header::AUTHORIZATION;
use time::OffsetDateTime;
use tokio::sync::oneshot;
use uuid::Uuid;
use zeroize::Zeroizing;

/// The longest one audit report call may take.
pub(crate) const CALL_TIMEOUT: Duration = Duration::from_secs(5);

const URL: &str = "COORDINATOR_AUDIT_ORCHESTRATION_URL";
const ROOTS: &str = "COORDINATOR_AUDIT_ORCHESTRATION_ROOTS";
const TOKEN: &str = "COORDINATOR_AUDIT_TOKEN_FILE";

#[derive(Debug, thiserror::Error)]
pub enum AccessAuditConfigError {
    #[error("invalid coordinator audit reporting configuration: {0}")]
    Invalid(&'static str),
}

/// Where orchestration's internal listener is and how the coordinator proves
/// who it is there: its own projected token for the coordinator audience,
/// read fresh on every call because the kubelet rotates it.
#[derive(Debug)]
pub struct OrchestrationAccessAudit {
    url: String,
    roots: PathBuf,
    token_path: PathBuf,
    unimplemented_logged: AtomicBool,
}

impl OrchestrationAccessAudit {
    pub fn from_env() -> Result<Option<Self>, AccessAuditConfigError> {
        config(&|name| std::env::var_os(name))
    }

    fn client_and_options(
        &self,
    ) -> Result<
        (
            SandboxAuditServiceClient<ConnectOriginTransport>,
            CallOptions,
        ),
        ReportFailure,
    > {
        let config = ClientConfig::new(self.url.parse().map_err(|_| ReportFailure::Failed)?)
            .with_default_timeout(CALL_TIMEOUT);
        let transport = ConnectOriginTransport::for_origin(&self.url, &self.roots)
            .map_err(|_| ReportFailure::Failed)?;
        let token = Zeroizing::new(
            std::fs::read_to_string(&self.token_path).map_err(|_| ReportFailure::Failed)?,
        );
        let mut bearer = HeaderValue::from_str(&format!("Bearer {}", token.trim()))
            .map_err(|_| ReportFailure::Failed)?;
        bearer.set_sensitive(true);
        let options = CallOptions::default()
            .try_with_header(AUTHORIZATION, bearer)
            .map_err(|_| ReportFailure::Failed)?;
        Ok((SandboxAuditServiceClient::new(transport, config), options))
    }

    fn map_result(
        &self,
        result: Result<(), connectrpc::ConnectError>,
    ) -> Result<(), ReportFailure> {
        match result {
            Ok(()) => Ok(()),
            Err(error) if error.code == ErrorCode::Unimplemented => {
                if !self.unimplemented_logged.swap(true, Ordering::Relaxed) {
                    tracing::info!(
                        "orchestration takes no coordinator access audit reports yet; dropping them until it does"
                    );
                }
                Err(ReportFailure::Unimplemented)
            }
            Err(error) => {
                tracing::warn!(
                    code = ?error.code,
                    "coordinator access audit report failed"
                );
                Err(ReportFailure::Failed)
            }
        }
    }
}

/// The reporting inputs: all three, or none, which leaves reporting off.
pub(crate) fn config(
    lookup: &impl Fn(&str) -> Option<OsString>,
) -> Result<Option<OrchestrationAccessAudit>, AccessAuditConfigError> {
    let read = |name: &'static str| {
        lookup(name)
            .map(|value| {
                value
                    .into_string()
                    .ok()
                    .filter(|value| !value.is_empty())
                    .ok_or(AccessAuditConfigError::Invalid(name))
            })
            .transpose()
    };
    let path = |name: &'static str| {
        read(name)?
            .map(PathBuf::from)
            .map(|path| {
                path.is_absolute()
                    .then_some(path)
                    .ok_or(AccessAuditConfigError::Invalid(name))
            })
            .transpose()
    };
    match (read(URL)?, path(ROOTS)?, path(TOKEN)?) {
        (None, None, None) => Ok(None),
        (Some(url), Some(roots), Some(token_path)) => {
            ConnectOriginTransport::for_origin(&url, &roots)
                .map_err(|_| AccessAuditConfigError::Invalid(URL))?;
            Ok(Some(OrchestrationAccessAudit {
                url,
                roots,
                token_path,
                unimplemented_logged: AtomicBool::new(false),
            }))
        }
        _ => Err(AccessAuditConfigError::Invalid(
            "coordinator access reporting needs its URL, roots and token file",
        )),
    }
}

/// Why a report was not taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReportFailure {
    /// Orchestration is older and has no such method.
    Unimplemented,
    Failed,
}

/// Who was admitted to a Sandbox's tailnet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClientAccessActor {
    User {
        user_id: String,
        role: CoordinatorAccessRole,
    },
    ApiKey {
        key_id: String,
    },
}

/// One admitted client session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientAccessOpened {
    pub environment_id: Uuid,
    pub surface: CoordinatorAccessSurface,
    pub actor: ClientAccessActor,
    pub client_ip: Option<IpAddr>,
    pub opened_at: OffsetDateTime,
    pub session_key: Uuid,
}

/// The end of a previously opened non-folding client session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientAccessClosed {
    pub environment_id: Uuid,
    pub session_key: Uuid,
    pub closed_at: OffsetDateTime,
}

/// Maps `CoordinateHello.surface` onto the audit surface. An older client
/// leaves it unspecified, which records as a terminal session.
pub(crate) fn surface_from_hello(surface: CoordinateClientSurface) -> CoordinatorAccessSurface {
    match surface {
        CoordinateClientSurface::COORDINATE_CLIENT_SURFACE_SSH => {
            CoordinatorAccessSurface::COORDINATOR_ACCESS_SURFACE_SSH
        }
        CoordinateClientSurface::COORDINATE_CLIENT_SURFACE_EXEC => {
            CoordinatorAccessSurface::COORDINATOR_ACCESS_SURFACE_EXEC
        }
        CoordinateClientSurface::COORDINATE_CLIENT_SURFACE_TERMINAL
        | CoordinateClientSurface::COORDINATE_CLIENT_SURFACE_UNSPECIFIED => {
            CoordinatorAccessSurface::COORDINATOR_ACCESS_SURFACE_TERMINAL
        }
    }
}

/// Maps the organization role resolved from `org_members` onto the wire enum.
/// A member's `operator` grant on `environment_access` is never passed here;
/// it remains `Member` (SPEC.md "Sandbox audit log", "The other sources").
pub(crate) fn role_from_org_role(role: &str) -> CoordinatorAccessRole {
    match role {
        "owner" => CoordinatorAccessRole::COORDINATOR_ACCESS_ROLE_OWNER,
        "admin" => CoordinatorAccessRole::COORDINATOR_ACCESS_ROLE_ADMIN,
        _ => CoordinatorAccessRole::COORDINATOR_ACCESS_ROLE_MEMBER,
    }
}

fn unix_ms(at: OffsetDateTime) -> u64 {
    u64::try_from(at.unix_timestamp_nanos() / 1_000_000).unwrap_or(0)
}

pub(crate) fn opened_request(opened: &ClientAccessOpened) -> ReportCoordinatorAccessOpenedRequest {
    let actor = match &opened.actor {
        ClientAccessActor::User { user_id, role } => {
            report_coordinator_access_opened_request::Actor::User(Box::new(CoordinatorAccessUser {
                user_id: user_id.clone(),
                role: (*role).into(),
                ..Default::default()
            }))
        }
        ClientAccessActor::ApiKey { key_id } => {
            report_coordinator_access_opened_request::Actor::ApiKeyId(key_id.clone())
        }
    };
    let session_key = if opened.surface == CoordinatorAccessSurface::COORDINATOR_ACCESS_SURFACE_EXEC
    {
        String::new()
    } else {
        opened.session_key.to_string()
    };
    ReportCoordinatorAccessOpenedRequest {
        environment_id: opened.environment_id.to_string(),
        surface: opened.surface.into(),
        actor: Some(actor),
        client_ip: opened
            .client_ip
            .map_or_else(String::new, |ip| ip.to_string()),
        opened_unix_ms: unix_ms(opened.opened_at),
        session_key,
        ..Default::default()
    }
}

pub(crate) fn closed_request(closed: &ClientAccessClosed) -> ReportCoordinatorAccessClosedRequest {
    ReportCoordinatorAccessClosedRequest {
        environment_id: closed.environment_id.to_string(),
        session_key: closed.session_key.to_string(),
        closed_unix_ms: unix_ms(closed.closed_at),
        ..Default::default()
    }
}

#[async_trait]
pub trait AccessReports: Send + Sync {
    async fn report_opened(&self, opened: &ClientAccessOpened) -> Result<(), ReportFailure>;
    async fn report_closed(&self, closed: &ClientAccessClosed) -> Result<(), ReportFailure>;
}

#[async_trait]
impl AccessReports for OrchestrationAccessAudit {
    async fn report_opened(&self, opened: &ClientAccessOpened) -> Result<(), ReportFailure> {
        let (client, options) = self.client_and_options()?;
        let result = client
            .report_coordinator_access_opened_with_options(opened_request(opened), options)
            .await
            .map(drop);
        self.map_result(result)
    }

    async fn report_closed(&self, closed: &ClientAccessClosed) -> Result<(), ReportFailure> {
        let (client, options) = self.client_and_options()?;
        let result = client
            .report_coordinator_access_closed_with_options(closed_request(closed), options)
            .await
            .map(drop);
        self.map_result(result)
    }
}

/// Drops when an admitted client session ends, signalling the background
/// audit task to report its close strictly after its open completes.
pub(crate) struct AccessCloseGuard {
    close_tx: Option<oneshot::Sender<OffsetDateTime>>,
}

impl Drop for AccessCloseGuard {
    fn drop(&mut self) {
        if let Some(tx) = self.close_tx.take() {
            let _ = tx.send(OffsetDateTime::now_utc());
        }
    }
}

/// Starts reporting an admitted client session off the connection path.
///
/// For `EXEC` (which folds per actor, IP and hour), only the opening is
/// reported. For `TERMINAL` and `SSH`, one background task reports the open
/// and then waits for the returned guard to drop before reporting the close,
/// guaranteeing causal ordering even for very short sessions.
pub(crate) fn track_session(
    reporter: Arc<dyn AccessReports>,
    opened: ClientAccessOpened,
) -> AccessCloseGuard {
    if opened.surface == CoordinatorAccessSurface::COORDINATOR_ACCESS_SURFACE_EXEC {
        tokio::spawn(async move {
            let _ = tokio::time::timeout(CALL_TIMEOUT, reporter.report_opened(&opened)).await;
        });
        return AccessCloseGuard { close_tx: None };
    }
    let (close_tx, close_rx) = oneshot::channel();
    tokio::spawn(async move {
        let opened_ok = tokio::time::timeout(CALL_TIMEOUT, reporter.report_opened(&opened))
            .await
            .is_ok_and(|result| result.is_ok());
        let closed_at = close_rx.await.unwrap_or_else(|_| OffsetDateTime::now_utc());
        if opened_ok {
            let closed = ClientAccessClosed {
                environment_id: opened.environment_id,
                session_key: opened.session_key,
                closed_at,
            };
            let _ = tokio::time::timeout(CALL_TIMEOUT, reporter.report_closed(&closed)).await;
        }
    });
    AccessCloseGuard {
        close_tx: Some(close_tx),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::Mutex;

    use super::*;

    fn lookup<'a>(entries: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<OsString> + 'a {
        let map: HashMap<&str, &str> = entries.iter().copied().collect();
        move |name| map.get(name).map(OsString::from)
    }

    #[test]
    fn config_is_optional_when_all_three_are_unset_and_refuses_partial() {
        assert!(config(&lookup(&[])).unwrap().is_none());
        assert!(config(&lookup(&[(URL, "https://orchestration:8088")])).is_err());
        assert!(
            config(&lookup(&[
                (URL, "https://orchestration:8088"),
                (ROOTS, "/tmp/ca.crt"),
            ]))
            .is_err()
        );
        assert!(
            config(&lookup(&[
                (URL, "https://orchestration:8088"),
                (ROOTS, "relative/ca.crt"),
                (TOKEN, "/tmp/token"),
            ]))
            .is_err()
        );
        assert!(
            config(&lookup(&[
                (URL, "http://orchestration:8088"),
                (ROOTS, "/tmp/ca.crt"),
                (TOKEN, "/tmp/token"),
            ]))
            .is_err()
        );
    }

    #[derive(Default)]
    struct RecordingReports {
        events: Mutex<Vec<&'static str>>,
        opened: Mutex<Vec<ClientAccessOpened>>,
        closed: Mutex<Vec<ClientAccessClosed>>,
        open_delay: Duration,
    }

    #[async_trait]
    impl AccessReports for RecordingReports {
        async fn report_opened(&self, opened: &ClientAccessOpened) -> Result<(), ReportFailure> {
            if !self.open_delay.is_zero() {
                tokio::time::sleep(self.open_delay).await;
            }
            self.events.lock().unwrap().push("opened");
            self.opened.lock().unwrap().push(opened.clone());
            Ok(())
        }

        async fn report_closed(&self, closed: &ClientAccessClosed) -> Result<(), ReportFailure> {
            self.events.lock().unwrap().push("closed");
            self.closed.lock().unwrap().push(closed.clone());
            Ok(())
        }
    }

    #[tokio::test]
    async fn terminal_session_reports_open_strictly_before_close_even_if_dropped_immediately() {
        let recorder = Arc::new(RecordingReports {
            open_delay: Duration::from_millis(25),
            ..Default::default()
        });
        let opened = ClientAccessOpened {
            environment_id: Uuid::new_v4(),
            surface: CoordinatorAccessSurface::COORDINATOR_ACCESS_SURFACE_TERMINAL,
            actor: ClientAccessActor::User {
                user_id: "u-1".into(),
                role: CoordinatorAccessRole::COORDINATOR_ACCESS_ROLE_ADMIN,
            },
            client_ip: Some("203.0.113.7".parse().unwrap()),
            opened_at: OffsetDateTime::now_utc(),
            session_key: Uuid::new_v4(),
        };
        let guard = track_session(recorder.clone(), opened.clone());
        drop(guard);
        for _ in 0..50 {
            if recorder.events.lock().unwrap().len() == 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(*recorder.events.lock().unwrap(), vec!["opened", "closed"]);
        assert_eq!(recorder.opened.lock().unwrap()[0], opened);
        assert_eq!(
            recorder.closed.lock().unwrap()[0].session_key,
            opened.session_key
        );
    }

    #[tokio::test]
    async fn exec_reports_opened_only_and_never_sends_close() {
        let recorder = Arc::new(RecordingReports::default());
        let opened = ClientAccessOpened {
            environment_id: Uuid::new_v4(),
            surface: CoordinatorAccessSurface::COORDINATOR_ACCESS_SURFACE_EXEC,
            actor: ClientAccessActor::ApiKey {
                key_id: "key-1".into(),
            },
            client_ip: Some("198.51.100.4".parse().unwrap()),
            opened_at: OffsetDateTime::now_utc(),
            session_key: Uuid::new_v4(),
        };
        let guard = track_session(recorder.clone(), opened.clone());
        drop(guard);
        for _ in 0..50 {
            if !recorder.events.lock().unwrap().is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(*recorder.events.lock().unwrap(), vec!["opened"]);
        assert!(recorder.closed.lock().unwrap().is_empty());
        assert!(opened_request(&opened).session_key.is_empty());
    }
}
