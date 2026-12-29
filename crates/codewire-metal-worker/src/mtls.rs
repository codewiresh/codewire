//! mTLS client-certificate SAN authorization for `cw-metal-worker` (#8573).
//!
//! Separates control-plane orchestration callers (full control API) from peer
//! `cw-metal-worker` callers (peer snapshot manifest/chunk routes only).
//! Wildcard DNS SANs, Common Names, and ambiguous multi-role certificates are
//! rejected fail-closed.

use std::collections::BTreeSet;

use codewire_tls::{TlsPeer, VerifiedClient};
use x509_parser::extensions::GeneralName;
use x509_parser::prelude::{FromDer as _, X509Certificate};

use crate::error::WorkerError;

/// Default exact DNS SAN authorized as the control-plane orchestration caller
/// when `CW_METAL_TLS_ALLOWED_CONTROL_SANS` is unset.
pub const DEFAULT_CONTROL_PLANE_SAN: &str = "codewire-orchestration";

/// Comma-separated list of exact DNS or URI (e.g. SPIFFE) SANs authorized to
/// call the full `cw-metal-worker` control API.
pub const CW_METAL_TLS_ALLOWED_CONTROL_SANS_ENV: &str = "CW_METAL_TLS_ALLOWED_CONTROL_SANS";

/// Comma-separated list of exact DNS or URI (e.g. SPIFFE) SANs authorized as
/// peer `cw-metal-worker` nodes (snapshot manifest/chunk fetch routes only).
pub const CW_METAL_TLS_ALLOWED_PEER_SANS_ENV: &str = "CW_METAL_TLS_ALLOWED_PEER_SANS";

/// Distinct authorization roles for verified mTLS callers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum MtlsCallerRole {
    /// Control-plane orchestration (`codewire-orchestration`): full control API.
    ControlPlane,
    /// Peer `cw-metal-worker` node: snapshot manifest and chunk fetch routes only.
    PeerWorker,
}

/// Fail-closed authorizer mapping verified mTLS leaf certificate SANs to
/// [`MtlsCallerRole`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MtlsAuthorizer {
    control_plane_sans: BTreeSet<String>,
    peer_worker_sans: BTreeSet<String>,
}

/// Cloneable connection-scoped mTLS authorization failure cached in
/// [`AuthorizedMtlsPeer`] on TLS accept so per-request middleware never
/// re-parses X.509 DER or SAN extensions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AuthorizedMtlsError {
    Unauthorized,
    Forbidden(String),
}

impl AuthorizedMtlsError {
    pub fn into_worker_error(self) -> WorkerError {
        match self {
            Self::Unauthorized => WorkerError::Unauthorized,
            Self::Forbidden(msg) => WorkerError::Forbidden(msg),
        }
    }
}

/// Connection-scoped mTLS peer identity whose caller role was verified once on
/// TLS accept and attached as `ConnectInfo<AuthorizedMtlsPeer>`.
#[derive(Clone, Debug)]
pub struct AuthorizedMtlsPeer {
    pub peer: TlsPeer,
    pub role: Result<MtlsCallerRole, AuthorizedMtlsError>,
}

impl MtlsAuthorizer {
    /// Resolve and cache the caller role once on TLS accept.
    pub fn authorize_peer_once(&self, peer: TlsPeer) -> AuthorizedMtlsPeer {
        let role = match self.authorize_peer(&peer) {
            Ok(role) => Ok(role),
            Err(WorkerError::Unauthorized) => Err(AuthorizedMtlsError::Unauthorized),
            Err(WorkerError::Forbidden(msg)) => Err(AuthorizedMtlsError::Forbidden(msg)),
            Err(other) => Err(AuthorizedMtlsError::Forbidden(other.to_string())),
        };
        AuthorizedMtlsPeer { peer, role }
    }
}

impl MtlsAuthorizer {
    /// Construct an authorizer from explicit control-plane and peer-worker SAN
    /// allowlists.
    ///
    /// Rejects empty control-plane lists, wildcard entries (`*`), malformed
    /// entries, and any identity present in both sets.
    pub fn new(
        control_plane_sans: impl IntoIterator<Item = String>,
        peer_worker_sans: impl IntoIterator<Item = String>,
    ) -> Result<Self, WorkerError> {
        let mut control = BTreeSet::new();
        for raw in control_plane_sans {
            control.insert(normalize_allowed_san(&raw)?);
        }
        if control.is_empty() {
            return Err(WorkerError::InvalidRequest(
                "mTLS authorizer requires at least one control-plane SAN".to_owned(),
            ));
        }

        let mut peer = BTreeSet::new();
        for raw in peer_worker_sans {
            let normalized = normalize_allowed_san(&raw)?;
            if control.contains(&normalized) {
                return Err(WorkerError::InvalidRequest(format!(
                    "mTLS SAN {normalized:?} cannot be authorized as both control-plane and peer-worker"
                )));
            }
            peer.insert(normalized);
        }

        Ok(Self {
            control_plane_sans: control,
            peer_worker_sans: peer,
        })
    }

    /// Default authorizer permitting only [`DEFAULT_CONTROL_PLANE_SAN`] as
    /// control-plane and no peer workers.
    pub fn default_control_plane() -> Self {
        let mut control_plane_sans = BTreeSet::new();
        control_plane_sans.insert(DEFAULT_CONTROL_PLANE_SAN.to_owned());
        Self {
            control_plane_sans,
            peer_worker_sans: BTreeSet::new(),
        }
    }

    /// Parse comma-separated SAN allowlists from CLI flags or environment
    /// variables. When `control_csv` is `None` or blank, defaults to
    /// [`DEFAULT_CONTROL_PLANE_SAN`].
    pub fn from_csv(
        control_csv: Option<&str>,
        peer_csv: Option<&str>,
    ) -> Result<Self, WorkerError> {
        let control_entries: Vec<String> =
            match control_csv.map(str::trim).filter(|s| !s.is_empty()) {
                Some(raw) => split_csv(raw),
                None => vec![DEFAULT_CONTROL_PLANE_SAN.to_owned()],
            };
        let peer_entries: Vec<String> = match peer_csv.map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) => split_csv(raw),
            None => Vec::new(),
        };
        Self::new(control_entries, peer_entries)
    }

    /// Resolve the authenticated caller role from a [`TlsPeer`].
    ///
    /// Returns [`WorkerError::Unauthorized`] (401) when no verified client
    /// certificate was presented, and [`WorkerError::Forbidden`] (403) when
    /// the certificate carries a wildcard DNS SAN, has no matching SAN, or
    /// ambiguously matches both roles.
    pub fn authorize_peer(&self, peer: &TlsPeer) -> Result<MtlsCallerRole, WorkerError> {
        let client = peer.client.as_ref().ok_or(WorkerError::Unauthorized)?;
        self.authorize_client(client)
    }

    /// Resolve the authenticated caller role from a [`VerifiedClient`].
    pub fn authorize_client(&self, client: &VerifiedClient) -> Result<MtlsCallerRole, WorkerError> {
        let sans = extract_exact_sans(client.certificate_der())?;
        let mut matched_control = false;
        let mut matched_peer = false;
        for san in sans {
            if self.control_plane_sans.contains(&san) {
                matched_control = true;
            }
            if self.peer_worker_sans.contains(&san) {
                matched_peer = true;
            }
        }
        match (matched_control, matched_peer) {
            (true, false) => Ok(MtlsCallerRole::ControlPlane),
            (false, true) => Ok(MtlsCallerRole::PeerWorker),
            (true, true) => Err(WorkerError::Forbidden(
                "mTLS client certificate ambiguously matches multiple roles".to_owned(),
            )),
            (false, false) => Err(WorkerError::Forbidden(
                "mTLS client certificate SAN is not authorized".to_owned(),
            )),
        }
    }
}

fn split_csv(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .collect()
}

/// Extract exact DNS and URI SANs from a verified leaf DER certificate.
/// Refuses any certificate containing a wildcard DNS SAN (`*`) and never
/// consults the Subject Common Name.
fn extract_exact_sans(der: &[u8]) -> Result<Vec<String>, WorkerError> {
    let (_, cert) = X509Certificate::from_der(der)
        .map_err(|_| WorkerError::Forbidden("invalid mTLS client certificate".to_owned()))?;
    let san_ext = cert
        .subject_alternative_name()
        .map_err(|_| WorkerError::Forbidden("invalid mTLS client SAN extension".to_owned()))?;
    let Some(san_ext) = san_ext else {
        return Err(WorkerError::Forbidden(
            "mTLS client certificate missing SAN extension".to_owned(),
        ));
    };

    let mut sans = Vec::new();
    for name in &san_ext.value.general_names {
        match name {
            GeneralName::DNSName(dns) => {
                if dns.contains('*') {
                    return Err(WorkerError::Forbidden(
                        "wildcard DNS SANs are forbidden for mTLS client certificates".to_owned(),
                    ));
                }
                let normalized = dns.trim().trim_end_matches('.').to_ascii_lowercase();
                if !normalized.is_empty() {
                    sans.push(normalized);
                }
            }
            GeneralName::URI(uri) => {
                let normalized = uri.trim();
                if !normalized.is_empty() {
                    sans.push(normalized.to_owned());
                }
            }
            _ => {}
        }
    }
    if sans.is_empty() {
        return Err(WorkerError::Forbidden(
            "mTLS client certificate contains no DNS or URI SANs".to_owned(),
        ));
    }
    Ok(sans)
}

fn normalize_allowed_san(raw: &str) -> Result<String, WorkerError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.contains('*')
        || trimmed.bytes().any(|b| b.is_ascii_whitespace())
    {
        return Err(WorkerError::InvalidRequest(format!(
            "invalid mTLS allowed SAN {raw:?}: must be a non-empty, non-wildcard DNS name or URI"
        )));
    }
    if trimmed.contains("://") {
        // URI SAN (e.g. SPIFFE ID like spiffe://cluster.local/ns/codewire/sa/...)
        Ok(trimmed.to_owned())
    } else {
        let normalized = trimmed.trim_end_matches('.').to_ascii_lowercase();
        if normalized.is_empty()
            || !normalized
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
        {
            return Err(WorkerError::InvalidRequest(format!(
                "invalid mTLS allowed DNS SAN {raw:?}"
            )));
        }
        Ok(normalized)
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    use super::*;

    #[test]
    fn authorizer_rejects_empty_wildcards_and_overlapping_roles() {
        assert!(MtlsAuthorizer::new(Vec::<String>::new(), Vec::<String>::new()).is_err());
        assert!(
            MtlsAuthorizer::new(
                vec!["*.codewire.svc.cluster.local".to_owned()],
                Vec::<String>::new()
            )
            .is_err()
        );
        assert!(
            MtlsAuthorizer::new(
                vec!["codewire-orchestration".to_owned()],
                vec!["*.cw-metal-worker".to_owned()]
            )
            .is_err()
        );
        assert!(
            MtlsAuthorizer::new(
                vec!["codewire-orchestration".to_owned()],
                vec!["CODEWIRE-ORCHESTRATION.".to_owned()]
            )
            .is_err()
        );
    }

    #[test]
    fn authorizer_parses_dns_and_spiffe_uri_csv() {
        let auth = MtlsAuthorizer::from_csv(
            Some("codewire-orchestration.codewire.svc.cluster.local., spiffe://cluster.local/ns/codewire/sa/codewire-orchestration"),
            Some("cw-metal-worker-1, spiffe://cluster.local/ns/codewire/sa/cw-metal-worker"),
        )
        .expect("parse valid csv");
        assert!(
            auth.control_plane_sans
                .contains("codewire-orchestration.codewire.svc.cluster.local")
        );
        assert!(
            auth.control_plane_sans
                .contains("spiffe://cluster.local/ns/codewire/sa/codewire-orchestration")
        );
        assert!(auth.peer_worker_sans.contains("cw-metal-worker-1"));
        assert!(
            auth.peer_worker_sans
                .contains("spiffe://cluster.local/ns/codewire/sa/cw-metal-worker")
        );
    }

    #[test]
    fn authorize_peer_rejects_missing_client_cert_with_unauthorized() {
        let auth = MtlsAuthorizer::default_control_plane();
        let peer = TlsPeer {
            address: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 12345),
            client: None,
        };
        let err = auth.authorize_peer(&peer).unwrap_err();
        assert!(matches!(err, WorkerError::Unauthorized));

        let cached = auth.authorize_peer_once(peer);
        assert_eq!(cached.role, Err(AuthorizedMtlsError::Unauthorized));
    }
}
