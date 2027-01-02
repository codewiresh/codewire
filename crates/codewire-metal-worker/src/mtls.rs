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

/// Comma-separated list of role-scoped DNS or SPIFFE URI SANs (e.g.
/// `cw-metal-worker.prod.svc.cluster.local` or
/// `spiffe://cluster.local/ns/prod/sa/cw-metal-worker`) authorized as peer
/// `cw-metal-worker` callers alongside per-node SANs in
/// [`CW_METAL_TLS_ALLOWED_PEER_SANS_ENV`] (#9048).
pub const CW_METAL_TLS_PEER_ROLE_SANS_ENV: &str = "CW_METAL_TLS_PEER_ROLE_SANS";

/// Optional non-wildcard DNS server name verified when fetching from peer
/// `cw-metal-worker` endpoints addressed by Pod IP (e.g.
/// `cw-metal-worker.prod.svc.cluster.local`, #9048).
pub const CW_METAL_TLS_PEER_SERVER_NAME_ENV: &str = "CW_METAL_TLS_PEER_SERVER_NAME";

/// Comma-separated exact DNS or URI (e.g. SPIFFE) SANs authorized as
/// least-privilege Edge data-plane gateways (guest vsock tunnel routes only,
/// always requiring a locally-verified signed capability token, #9266).
pub const CW_METAL_TLS_ALLOWED_EDGE_SANS_ENV: &str = "CW_METAL_TLS_ALLOWED_EDGE_SANS";

/// Distinct authorization roles for verified mTLS callers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum MtlsCallerRole {
    /// Control-plane orchestration (`codewire-orchestration`): full control API.
    ControlPlane,
    /// Peer `cw-metal-worker` node: snapshot manifest and chunk fetch routes only.
    PeerWorker,
    /// Edge data-plane gateway: guest vsock tunnel routes only, strictly gated
    /// by short-lived Ed25519 capability tokens (never static `auth_token`).
    EdgeGateway,
}

/// Fail-closed authorizer mapping verified mTLS leaf certificate SANs to
/// [`MtlsCallerRole`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MtlsAuthorizer {
    control_plane_sans: BTreeSet<String>,
    peer_worker_sans: BTreeSet<String>,
    peer_role_sans: BTreeSet<String>,
    edge_gateway_sans: BTreeSet<String>,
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
    /// Construct an authorizer from explicit control-plane and per-node
    /// peer-worker SAN allowlists.
    ///
    /// Rejects empty control-plane lists, wildcard entries (`*`), malformed
    /// entries, and any identity present in both sets.
    pub fn new(
        control_plane_sans: impl IntoIterator<Item = String>,
        peer_worker_sans: impl IntoIterator<Item = String>,
    ) -> Result<Self, WorkerError> {
        Self::with_peer_roles(control_plane_sans, peer_worker_sans, std::iter::empty())
    }

    /// Construct an authorizer from explicit control-plane SANs, per-node peer
    /// worker SANs, and role-scoped peer worker SANs (e.g. a shared DaemonSet
    /// DNS SAN or namespace-scoped SPIFFE URI SAN).
    ///
    /// Rejects empty control-plane lists, wildcard entries (`*`), malformed
    /// entries, and any peer/role SAN overlapping with control-plane SANs.
    pub fn with_peer_roles(
        control_plane_sans: impl IntoIterator<Item = String>,
        peer_worker_sans: impl IntoIterator<Item = String>,
        peer_role_sans: impl IntoIterator<Item = String>,
    ) -> Result<Self, WorkerError> {
        Self::with_all_roles(
            control_plane_sans,
            peer_worker_sans,
            peer_role_sans,
            std::iter::empty(),
        )
    }

    /// Construct an authorizer with control-plane SANs, per-node and
    /// role-scoped peer-worker SANs, and least-privilege Edge gateway SANs.
    ///
    /// Rejects empty control-plane lists, wildcard entries (`*`), malformed
    /// entries, and any SAN overlapping across distinct roles.
    pub fn with_all_roles(
        control_plane_sans: impl IntoIterator<Item = String>,
        peer_worker_sans: impl IntoIterator<Item = String>,
        peer_role_sans: impl IntoIterator<Item = String>,
        edge_gateway_sans: impl IntoIterator<Item = String>,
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

        let mut roles = BTreeSet::new();
        for raw in peer_role_sans {
            let normalized = normalize_allowed_san(&raw)?;
            if control.contains(&normalized) {
                return Err(WorkerError::InvalidRequest(format!(
                    "mTLS SAN {normalized:?} cannot be authorized as both control-plane and peer-role"
                )));
            }
            roles.insert(normalized);
        }

        let mut edge = BTreeSet::new();
        for raw in edge_gateway_sans {
            let normalized = normalize_allowed_san(&raw)?;
            if control.contains(&normalized)
                || peer.contains(&normalized)
                || roles.contains(&normalized)
            {
                return Err(WorkerError::InvalidRequest(format!(
                    "mTLS SAN {normalized:?} cannot be authorized as both edge-gateway and another role"
                )));
            }
            edge.insert(normalized);
        }

        Ok(Self {
            control_plane_sans: control,
            peer_worker_sans: peer,
            peer_role_sans: roles,
            edge_gateway_sans: edge,
        })
    }

    /// Default authorizer permitting only [`DEFAULT_CONTROL_PLANE_SAN`] as
    /// control-plane and no peer workers or Edge gateways.
    pub fn default_control_plane() -> Self {
        let mut control_plane_sans = BTreeSet::new();
        control_plane_sans.insert(DEFAULT_CONTROL_PLANE_SAN.to_owned());
        Self {
            control_plane_sans,
            peer_worker_sans: BTreeSet::new(),
            peer_role_sans: BTreeSet::new(),
            edge_gateway_sans: BTreeSet::new(),
        }
    }

    /// Parse comma-separated SAN allowlists from CLI flags or environment
    /// variables. When `control_csv` is `None` or blank, defaults to
    /// [`DEFAULT_CONTROL_PLANE_SAN`].
    pub fn from_csv(
        control_csv: Option<&str>,
        peer_csv: Option<&str>,
    ) -> Result<Self, WorkerError> {
        Self::from_csv_with_roles(control_csv, peer_csv, None)
    }

    /// Parse comma-separated control-plane, per-node peer, and role-scoped peer
    /// SAN allowlists from CLI flags or environment variables.
    pub fn from_csv_with_roles(
        control_csv: Option<&str>,
        peer_csv: Option<&str>,
        peer_role_csv: Option<&str>,
    ) -> Result<Self, WorkerError> {
        Self::from_csv_with_all_roles(control_csv, peer_csv, peer_role_csv, None)
    }

    /// Parse comma-separated control-plane, peer-worker, peer-role, and
    /// Edge-gateway SAN allowlists from CLI flags or environment variables.
    pub fn from_csv_with_all_roles(
        control_csv: Option<&str>,
        peer_csv: Option<&str>,
        peer_role_csv: Option<&str>,
        edge_csv: Option<&str>,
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
        let role_entries: Vec<String> = match peer_role_csv.map(str::trim).filter(|s| !s.is_empty())
        {
            Some(raw) => split_csv(raw),
            None => Vec::new(),
        };
        let edge_entries: Vec<String> = match edge_csv.map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) => split_csv(raw),
            None => Vec::new(),
        };
        Self::with_all_roles(control_entries, peer_entries, role_entries, edge_entries)
    }

    /// Return the configured role-scoped peer SANs.
    pub fn peer_role_sans(&self) -> &BTreeSet<String> {
        &self.peer_role_sans
    }

    /// Return the configured Edge-gateway SANs.
    pub fn edge_gateway_sans(&self) -> &BTreeSet<String> {
        &self.edge_gateway_sans
    }

    /// Resolve the authenticated caller role from a [`TlsPeer`].
    ///
    /// Returns [`WorkerError::Unauthorized`] (401) when no verified client
    /// certificate was presented, and [`WorkerError::Forbidden`] (403) when
    /// the certificate carries a wildcard DNS SAN, has no matching SAN, or
    /// ambiguously matches multiple roles.
    pub fn authorize_peer(&self, peer: &TlsPeer) -> Result<MtlsCallerRole, WorkerError> {
        let client = peer.client.as_ref().ok_or(WorkerError::Unauthorized)?;
        self.authorize_client(client)
    }

    /// Resolve the authenticated caller role from a [`VerifiedClient`].
    pub fn authorize_client(&self, client: &VerifiedClient) -> Result<MtlsCallerRole, WorkerError> {
        let sans = extract_exact_sans(client.certificate_der())?;
        let mut matched_control = false;
        let mut matched_peer = false;
        let mut matched_edge = false;
        for san in sans {
            if self.control_plane_sans.contains(&san) {
                matched_control = true;
            }
            if self.peer_worker_sans.contains(&san) || self.peer_role_sans.contains(&san) {
                matched_peer = true;
            }
            if self.edge_gateway_sans.contains(&san) {
                matched_edge = true;
            }
        }
        match (matched_control, matched_peer, matched_edge) {
            (true, false, false) => Ok(MtlsCallerRole::ControlPlane),
            (false, true, false) => Ok(MtlsCallerRole::PeerWorker),
            (false, false, true) => Ok(MtlsCallerRole::EdgeGateway),
            (false, false, false) => Err(WorkerError::Forbidden(
                "mTLS client certificate SAN is not authorized".to_owned(),
            )),
            _ => Err(WorkerError::Forbidden(
                "mTLS client certificate ambiguously matches multiple roles".to_owned(),
            )),
        }
    }
}

/// Build and validate a namespace-scoped SPIFFE URI SAN for a workload role
/// (e.g. `spiffe://cluster.local/ns/prod/sa/cw-metal-worker`).
pub fn spiffe_peer_role_san(
    trust_domain: &str,
    namespace: &str,
    service_account: &str,
) -> Result<String, WorkerError> {
    let td = trust_domain.trim();
    let ns = namespace.trim();
    let sa = service_account.trim();
    if !is_valid_k8s_dns_label(ns) {
        return Err(WorkerError::InvalidRequest(format!(
            "invalid Kubernetes namespace {namespace:?} for SPIFFE peer role SAN"
        )));
    }
    if !is_valid_k8s_dns_subdomain(sa) {
        return Err(WorkerError::InvalidRequest(format!(
            "invalid Kubernetes service account {service_account:?} for SPIFFE peer role SAN"
        )));
    }
    normalize_allowed_san(&format!("spiffe://{td}/ns/{ns}/sa/{sa}"))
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
                if dns.contains('*') || dns.bytes().any(|b| b.is_ascii_control()) {
                    return Err(WorkerError::Forbidden(
                        "wildcard or malformed DNS SANs are forbidden for mTLS client certificates"
                            .to_owned(),
                    ));
                }
                let normalized = dns.trim().trim_end_matches('.').to_ascii_lowercase();
                if !normalized.is_empty() {
                    sans.push(normalized);
                }
            }
            GeneralName::URI(uri) => {
                if uri.contains('*') || uri.bytes().any(|b| b.is_ascii_control()) {
                    return Err(WorkerError::Forbidden(
                        "wildcard or malformed URI SANs are forbidden for mTLS client certificates"
                            .to_owned(),
                    ));
                }
                let normalized = uri.trim();
                if let Some(valid_spiffe) = validate_spiffe_uri(normalized) {
                    sans.push(valid_spiffe.to_owned());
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

fn is_valid_k8s_dns_label(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 63
        && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        && (bytes[bytes.len() - 1].is_ascii_lowercase() || bytes[bytes.len() - 1].is_ascii_digit())
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

fn is_valid_k8s_dns_subdomain(raw: &str) -> bool {
    !raw.is_empty() && raw.len() <= 253 && raw.split('.').all(is_valid_k8s_dns_label)
}

/// Strictly validate a SPIFFE workload identity URI
/// (`spiffe://<trust-domain>/<path>`), rejecting non-SPIFFE schemes, empty or
/// traversal path segments, query/fragment/userinfo components, and wildcards.
fn validate_spiffe_uri(raw: &str) -> Option<&str> {
    let rest = raw.strip_prefix("spiffe://")?;
    let (trust_domain, path) = rest.split_once('/')?;
    if trust_domain.is_empty()
        || trust_domain.len() > 255
        || trust_domain.starts_with('.')
        || trust_domain.ends_with('.')
        || trust_domain.contains("..")
        || !trust_domain.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'.' | b'_')
        })
    {
        return None;
    }
    if path.is_empty() {
        return None;
    }
    for segment in path.split('/') {
        if segment.is_empty()
            || segment == "."
            || segment == ".."
            || !segment
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'))
        {
            return None;
        }
    }
    Some(raw)
}

fn normalize_allowed_san(raw: &str) -> Result<String, WorkerError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.contains('*')
        || trimmed
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return Err(WorkerError::InvalidRequest(format!(
            "invalid mTLS allowed SAN {raw:?}: must be a non-empty, non-wildcard DNS name or SPIFFE URI"
        )));
    }
    if trimmed.contains("://") {
        let valid = validate_spiffe_uri(trimmed).ok_or_else(|| {
            WorkerError::InvalidRequest(format!("invalid mTLS allowed SPIFFE URI SAN {raw:?}"))
        })?;
        Ok(valid.to_owned())
    } else {
        let normalized = trimmed.trim_end_matches('.').to_ascii_lowercase();
        if !is_valid_k8s_dns_subdomain(&normalized) {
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
    fn authorizer_supports_role_scoped_peer_sans_alongside_per_node_sans() {
        let spiffe = spiffe_peer_role_san("cluster.local", "prod", "cw-metal-worker")
            .expect("valid spiffe role");
        assert_eq!(spiffe, "spiffe://cluster.local/ns/prod/sa/cw-metal-worker");

        let auth = MtlsAuthorizer::from_csv_with_roles(
            Some("codewire-orchestration.prod.svc.cluster.local"),
            Some("cw-metal-worker-fra-1.prod.svc.cluster.local"),
            Some(&format!("cw-metal-worker.prod.svc.cluster.local, {spiffe}")),
        )
        .expect("parse role-scoped peer authorizer");
        assert!(
            auth.peer_worker_sans
                .contains("cw-metal-worker-fra-1.prod.svc.cluster.local")
        );
        assert!(
            auth.peer_role_sans()
                .contains("cw-metal-worker.prod.svc.cluster.local")
        );
        assert!(auth.peer_role_sans().contains(&spiffe));

        // Role SAN cannot overlap with control-plane SAN.
        assert!(
            MtlsAuthorizer::from_csv_with_roles(
                Some("codewire-orchestration.prod.svc.cluster.local"),
                None,
                Some("codewire-orchestration.prod.svc.cluster.local"),
            )
            .is_err()
        );
    }

    #[test]
    fn spiffe_and_san_validation_fails_closed_on_malformed_or_cross_namespace_inputs() {
        assert!(spiffe_peer_role_san("cluster.local", "prod/other", "cw-metal-worker").is_err());
        assert!(spiffe_peer_role_san("cluster.local", "..", "cw-metal-worker").is_err());
        assert!(spiffe_peer_role_san("cluster.local", "PROD", "cw-metal-worker").is_err());
        assert!(spiffe_peer_role_san("cluster.local", "prod", "sa?x=1").is_err());

        for bad in [
            "http://cluster.local/ns/prod/sa/cw-metal-worker",
            "SPIFFE://cluster.local/ns/prod/sa/cw-metal-worker",
            "spiffe://cluster.local/ns/other/../prod/sa/cw-metal-worker",
            "spiffe://cluster.local//ns/prod/sa/cw-metal-worker",
            "spiffe://cluster.local/ns/prod/sa/cw-metal-worker?a=b",
            "spiffe://cluster.local/ns/prod/sa/cw-metal-worker#frag",
            "spiffe://cluster.local/ns/*/sa/cw-metal-worker",
            "spiffe:///ns/prod/sa/cw-metal-worker",
            "-bad.prod.svc.cluster.local",
            "bad..prod.svc.cluster.local",
        ] {
            assert!(
                MtlsAuthorizer::from_csv_with_roles(
                    Some("codewire-orchestration"),
                    None,
                    Some(bad),
                )
                .is_err(),
                "expected {bad:?} to be rejected fail-closed"
            );
        }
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

    #[test]
    fn edge_gateway_role_san_is_isolated_and_disjoint_from_other_roles() {
        let auth = MtlsAuthorizer::from_csv_with_all_roles(
            Some("codewire-orchestration.prod.svc.cluster.local"),
            Some("cw-metal-worker-1.prod.svc.cluster.local"),
            None,
            Some("codewire-edge.prod.svc.cluster.local"),
        )
        .expect("parse edge gateway authorizer");
        assert!(
            auth.edge_gateway_sans()
                .contains("codewire-edge.prod.svc.cluster.local")
        );

        // Edge SAN cannot overlap with control-plane or peer-worker SANs.
        assert!(
            MtlsAuthorizer::from_csv_with_all_roles(
                Some("codewire-orchestration.prod.svc.cluster.local"),
                None,
                None,
                Some("codewire-orchestration.prod.svc.cluster.local"),
            )
            .is_err()
        );
        assert!(
            MtlsAuthorizer::from_csv_with_all_roles(
                Some("codewire-orchestration.prod.svc.cluster.local"),
                Some("cw-metal-worker-1.prod.svc.cluster.local"),
                None,
                Some("cw-metal-worker-1.prod.svc.cluster.local"),
            )
            .is_err()
        );
    }
}
