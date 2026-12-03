//! The bound daemon's tailnet and SSH access grant (#2460).
//!
//! `BindWorkspace` and `RefreshAccess` return a `WorkspaceAccess` for the
//! binding's environment: a short-lived peer token for the public
//! coordinator, its expiry and operation generation, the coordinator origin
//! the environment's public UDP endpoints, its exposed application ports and
//! the organization's identity file audiences. The daemon accepts a grant
//! only after validating every field, and never logs the peer token.

use std::fmt;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use zeroize::Zeroizing;

use crate::app_ports::{AppPorts, app_ports};
use crate::identity_files::IdentityFiles;

/// Longest peer token the daemon accepts; a compact signed token is far
/// shorter.
const MAX_PEER_TOKEN_BYTES: usize = 4 * 1024;
/// A grant that names more endpoints than this is refused.
const MAX_ENDPOINTS: usize = 16;

/// The raw `WorkspaceAccess` fields, before validation.
pub struct AccessFields<'a> {
    pub peer_token: &'a str,
    pub peer_token_expires_at: i64,
    pub operation_generation: i64,
    pub coordinator_url: &'a str,
    pub direct_udp_endpoints: &'a [String],
    pub peer_relay_endpoints: &'a [String],
    pub app_ports: &'a [i32],
    /// The hosted Mesh network the environment joins, if any (#3350).
    pub mesh: Option<MeshFields<'a>>,
    /// The organization's audiences registered with a file (#4664). `None`
    /// from a server that doesn't send the list: the daemon keeps the files
    /// it has.
    pub identity_files: Option<Vec<IdentityFileFields<'a>>>,
    /// Managed userspace Tailscale configuration, if any (#5741).
    pub tailscale: Option<TailscaleFields<'a>>,
}

/// The raw `WorkspaceTailscaleConfig` fields, before validation.
#[derive(Clone, Copy)]
pub struct TailscaleFields<'a> {
    pub desired_state: &'a str,
    pub generation: u64,
    pub provider: &'a str,
    pub control_url: &'a str,
    pub auth_mode: &'a str,
    pub client_id: &'a str,
    pub audience: &'a str,
    pub tag: &'a str,
    pub accept_routes: bool,
    pub hostname: &'a str,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TailscaleDesired {
    Connected,
    Disconnected,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TailscaleAuth {
    OidcWif,
    Interactive,
}

/// Validated non-secret desired userspace Tailscale configuration (#5741).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TailscaleTarget {
    pub desired_state: TailscaleDesired,
    pub generation: u64,
    pub provider: String,
    pub control_url: Option<String>,
    pub auth_mode: TailscaleAuth,
    pub client_id: Option<String>,
    pub audience: Option<String>,
    pub tag: Option<String>,
    pub accept_routes: bool,
    pub hostname: String,
}

impl TailscaleTarget {
    pub fn from_fields(fields: &TailscaleFields<'_>) -> Option<Self> {
        let desired_state = match fields.desired_state {
            "connected" => TailscaleDesired::Connected,
            "disconnected" => TailscaleDesired::Disconnected,
            _ => return None,
        };
        if fields.generation == 0 {
            return None;
        }
        let provider = match fields.provider {
            "tailscale" | "headscale" => fields.provider.to_owned(),
            _ => return None,
        };
        let control_url = match provider.as_str() {
            "tailscale" if fields.control_url.is_empty() => None,
            "headscale"
                if fields.control_url.starts_with("https://")
                    && fields.control_url.len() <= 255
                    && fields.control_url.bytes().all(|b| b.is_ascii_graphic()) =>
            {
                Some(fields.control_url.trim_end_matches('/').to_owned())
            }
            _ => return None,
        };
        let auth_mode = match fields.auth_mode {
            "oidc_wif" => TailscaleAuth::OidcWif,
            "interactive" => TailscaleAuth::Interactive,
            _ => return None,
        };
        let (client_id, audience, tag) = match auth_mode {
            TailscaleAuth::OidcWif => {
                let cid_ok = (1..=128).contains(&fields.client_id.len())
                    && fields
                        .client_id
                        .bytes()
                        .all(|b| b.is_ascii_graphic() && !matches!(b, b'?' | b'#' | b'/'));
                let aud_ok = fields.audience.starts_with("https://")
                    && fields.audience.len() <= codewire_daemon_proto::IDENTITY_RESOURCE_MAX_BYTES
                    && fields.audience.bytes().all(|b| b.is_ascii_graphic());
                let tag_ok = fields.tag.starts_with("tag:")
                    && (5..=68).contains(&fields.tag.len())
                    && fields.tag[4..]
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
                if !(cid_ok && aud_ok && tag_ok) {
                    return None;
                }
                (
                    Some(fields.client_id.to_owned()),
                    Some(fields.audience.to_owned()),
                    Some(fields.tag.to_owned()),
                )
            }
            TailscaleAuth::Interactive => (None, None, None),
        };
        let hostname = fields
            .hostname
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
            .take(63)
            .collect::<String>()
            .trim_matches('-')
            .to_owned();
        Some(Self {
            desired_state,
            generation: fields.generation,
            provider,
            control_url,
            auth_mode,
            client_id,
            audience,
            tag,
            accept_routes: fields.accept_routes,
            hostname,
        })
    }
}

/// The raw `IdentityFile` fields, before validation.
#[derive(Clone, Copy)]
pub struct IdentityFileFields<'a> {
    pub audience: &'a str,
    pub file_name: &'a str,
}

/// The raw `WorkspaceMeshAttachment` fields, before validation.
#[derive(Clone, Copy)]
pub struct MeshFields<'a> {
    pub mesh_url: &'a str,
    pub org_id: &'a str,
    pub network_id: &'a str,
    pub node_name: &'a str,
}

/// The one hosted Mesh network node the environment serves. Non-secret: the
/// daemon asks for a one-use enrollment code to join it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MeshTarget {
    mesh_url: String,
    org_id: String,
    network_id: String,
    node_name: String,
}

impl MeshTarget {
    /// An `https` origin, an organization, a Mesh network name (1 to 128
    /// letters, digits, `-` or `_`) and a node name (1 to 63 letters, digits,
    /// `.`, `_` or `-`, starting with a letter or digit).
    pub fn from_fields(fields: &MeshFields<'_>) -> Option<Self> {
        Self::validate(fields)
    }

    fn validate(fields: &MeshFields<'_>) -> Option<Self> {
        let identifier = |value: &str, max: usize, extra: &[u8]| {
            (1..=max).contains(&value.len())
                && value
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || extra.contains(&byte))
        };
        let node = fields.node_name.as_bytes();
        (valid_https_origin(fields.mesh_url)
            && identifier(fields.org_id, 128, b"-_")
            && identifier(fields.network_id, 128, b"-_")
            && identifier(fields.node_name, 63, b"._-")
            && node.first().is_some_and(u8::is_ascii_alphanumeric))
        .then(|| Self {
            mesh_url: fields.mesh_url.trim_end_matches('/').to_owned(),
            org_id: fields.org_id.to_owned(),
            network_id: fields.network_id.to_owned(),
            node_name: fields.node_name.to_owned(),
        })
    }

    pub fn mesh_url(&self) -> &str {
        &self.mesh_url
    }

    pub fn org_id(&self) -> &str {
        &self.org_id
    }

    pub fn network_id(&self) -> &str {
        &self.network_id
    }

    pub fn node_name(&self) -> &str {
        &self.node_name
    }
}

/// A peer token the daemon holds. Never printed.
#[derive(Clone, PartialEq, Eq)]
pub struct PeerToken(Zeroizing<String>);

impl PeerToken {
    pub fn expose_secret(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for PeerToken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("PeerToken([redacted])")
    }
}

/// A validated access grant.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkspaceAccessGrant {
    peer_token: PeerToken,
    expires_at: SystemTime,
    operation_generation: u64,
    coordinator_url: String,
    direct_udp_endpoints: Vec<String>,
    peer_relay_endpoints: Vec<String>,
    app_ports: AppPorts,
    mesh: Option<MeshTarget>,
    identity_files: Option<IdentityFiles>,
    tailscale: Option<TailscaleTarget>,
}

/// An access grant the daemon refused. Value-blind.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("workspace access grant is invalid")]
pub struct InvalidAccessGrant;

impl WorkspaceAccessGrant {
    /// Validate one grant against the clock `now`. The token must be
    /// unexpired, the generation positive, the coordinator an `https` origin
    /// and every endpoint a plain `host:port`.
    pub fn validate(
        fields: &AccessFields<'_>,
        now: SystemTime,
    ) -> Result<Self, InvalidAccessGrant> {
        let invalid = InvalidAccessGrant;
        let token = fields.peer_token;
        if token.is_empty()
            || token.len() > MAX_PEER_TOKEN_BYTES
            || !token.bytes().all(|byte| byte.is_ascii_graphic())
        {
            return Err(invalid);
        }
        let expires_at = u64::try_from(fields.peer_token_expires_at)
            .ok()
            .map(|seconds| UNIX_EPOCH + Duration::from_secs(seconds))
            .filter(|expires_at| *expires_at > now)
            .ok_or(invalid)?;
        let operation_generation = u64::try_from(fields.operation_generation)
            .ok()
            .filter(|generation| *generation > 0)
            .ok_or(invalid)?;
        if !valid_https_origin(fields.coordinator_url) {
            return Err(invalid);
        }
        let endpoints = |values: &[String]| -> Result<Vec<String>, InvalidAccessGrant> {
            if values.len() > MAX_ENDPOINTS || !values.iter().all(|value| valid_host_port(value)) {
                return Err(invalid);
            }
            Ok(values.to_vec())
        };
        Ok(Self {
            peer_token: PeerToken(Zeroizing::new(token.to_owned())),
            expires_at,
            operation_generation,
            coordinator_url: fields.coordinator_url.trim_end_matches('/').to_owned(),
            direct_udp_endpoints: endpoints(fields.direct_udp_endpoints)?,
            peer_relay_endpoints: endpoints(fields.peer_relay_endpoints)?,
            app_ports: app_ports(fields.app_ports).map_err(|_| invalid)?,
            // A malformed network refuses the grant rather than detaching the
            // environment from its network.
            mesh: match &fields.mesh {
                Some(mesh) => Some(MeshTarget::validate(mesh).ok_or(invalid)?),
                None => None,
            },
            // A malformed entry is dropped and logged; the rest of the list,
            // and of the grant, stands.
            identity_files: fields
                .identity_files
                .as_deref()
                .map(IdentityFiles::from_fields),
            // A malformed Tailscale config is dropped and logged rather than
            // rejecting the whole workspace access grant.
            tailscale: fields.tailscale.as_ref().and_then(|ts| {
                let parsed = TailscaleTarget::from_fields(ts);
                if parsed.is_none() {
                    tracing::warn!(
                        "workspace access grant carried invalid tailscale config; ignoring"
                    );
                }
                parsed
            }),
        })
    }

    /// Managed userspace Tailscale configuration, when configured (#5741).
    pub fn tailscale(&self) -> Option<&TailscaleTarget> {
        self.tailscale.as_ref()
    }

    /// The identity files the daemon keeps, when the grant lists them.
    pub fn identity_files(&self) -> Option<&IdentityFiles> {
        self.identity_files.as_ref()
    }

    /// The hosted Mesh network the environment joins, if any.
    pub fn mesh(&self) -> Option<&MeshTarget> {
        self.mesh.as_ref()
    }

    pub fn peer_token(&self) -> &PeerToken {
        &self.peer_token
    }

    pub fn expires_at(&self) -> SystemTime {
        self.expires_at
    }

    pub fn operation_generation(&self) -> u64 {
        self.operation_generation
    }

    pub fn coordinator_url(&self) -> &str {
        &self.coordinator_url
    }

    pub fn direct_udp_endpoints(&self) -> &[String] {
        &self.direct_udp_endpoints
    }

    pub fn peer_relay_endpoints(&self) -> &[String] {
        &self.peer_relay_endpoints
    }

    /// The environment's exposed application ports at the time of the grant.
    pub fn app_ports(&self) -> &AppPorts {
        &self.app_ports
    }

    /// When to fetch the next grant: half the remaining lifetime from `now`,
    /// so a refresh that fails once still has time to retry before expiry.
    pub fn refresh_at(&self, now: SystemTime) -> SystemTime {
        let remaining = self.expires_at.duration_since(now).unwrap_or_default();
        now + remaining / 2
    }
}

/// `https://host[:port]` with an optional trailing slash: no credentials,
/// path, query or fragment.
fn valid_https_origin(url: &str) -> bool {
    let Some(authority) = url.strip_prefix("https://") else {
        return false;
    };
    let authority = authority.strip_suffix('/').unwrap_or(authority);
    valid_host_port_or_host(authority)
}

fn valid_host_port(value: &str) -> bool {
    let Some((host, port)) = value.rsplit_once(':') else {
        return false;
    };
    valid_host(host) && port.parse::<u16>().is_ok_and(|port| port > 0)
}

fn valid_host_port_or_host(value: &str) -> bool {
    match value.rsplit_once(':') {
        Some(_) => valid_host_port(value),
        None => valid_host(value),
    }
}

fn valid_host(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && host.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'.' | b'-')
        })
        && !host.starts_with(['.', '-'])
}

#[cfg(test)]
mod tests {
    use super::*;

    const TOKEN: &str = "synthetic.peer.token";

    fn fields<'a>(
        coordinator: &'a str,
        direct: &'a [String],
        relay: &'a [String],
        expires_at: i64,
    ) -> AccessFields<'a> {
        AccessFields {
            peer_token: TOKEN,
            peer_token_expires_at: expires_at,
            operation_generation: 4,
            coordinator_url: coordinator,
            direct_udp_endpoints: direct,
            peer_relay_endpoints: relay,
            app_ports: &[5173, 3000],
            mesh: None,
            identity_files: None,
            tailscale: None,
        }
    }

    #[test]
    fn a_grant_names_its_mesh_network_only_when_well_formed() {
        let none: Vec<String> = Vec::new();
        let mesh = |mesh_url: &'static str, network: &'static str, node: &'static str| MeshFields {
            mesh_url,
            org_id: "org-1",
            network_id: network,
            node_name: node,
        };
        let mut with_mesh = fields("https://codewire.sh", &none, &none, 1_000_600);
        with_mesh.mesh = Some(mesh("https://mesh.codewire.sh/", "work", "app-1"));
        let grant = WorkspaceAccessGrant::validate(&with_mesh, now()).unwrap();
        let target = grant.mesh().expect("the network");
        assert_eq!(
            (
                target.mesh_url(),
                target.org_id(),
                target.network_id(),
                target.node_name()
            ),
            ("https://mesh.codewire.sh", "org-1", "work", "app-1")
        );
        let plain = WorkspaceAccessGrant::validate(
            &fields("https://codewire.sh", &none, &none, 1_000_600),
            now(),
        )
        .unwrap();
        assert!(plain.mesh().is_none());
        for (url, network, node) in [
            ("http://mesh.codewire.sh", "work", "app-1"),
            ("https://mesh.codewire.sh/path", "work", "app-1"),
            ("https://mesh.codewire.sh", "", "app-1"),
            ("https://mesh.codewire.sh", "a b", "app-1"),
            ("https://mesh.codewire.sh", "work", ""),
            ("https://mesh.codewire.sh", "work", "-app"),
            ("https://mesh.codewire.sh", "work", "app/1"),
        ] {
            let mut bad = fields("https://codewire.sh", &none, &none, 1_000_600);
            bad.mesh = Some(mesh(url, network, node));
            assert_eq!(
                WorkspaceAccessGrant::validate(&bad, now()),
                Err(InvalidAccessGrant),
                "{url} {network} {node}"
            );
        }
    }

    fn now() -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(1_000_000)
    }

    #[test]
    fn a_valid_grant_is_accepted_and_refreshes_at_half_life() {
        let direct = vec!["203.0.113.7:41641".to_owned()];
        let relay = vec!["relay.codewire.sh:41641".to_owned()];
        let grant = WorkspaceAccessGrant::validate(
            &fields("https://codewire.sh/", &direct, &relay, 1_000_600),
            now(),
        )
        .unwrap();
        assert_eq!(grant.peer_token().expose_secret(), TOKEN);
        assert_eq!(grant.coordinator_url(), "https://codewire.sh");
        assert_eq!(grant.operation_generation(), 4);
        assert_eq!(*grant.app_ports(), AppPorts::from([3000, 5173]));
        assert_eq!(grant.refresh_at(now()), now() + Duration::from_secs(300));
        assert!(!format!("{grant:?}").contains(TOKEN));
    }

    #[test]
    fn invalid_grants_are_refused() {
        let ok: Vec<String> = Vec::new();
        for (coordinator, expires) in [
            ("http://codewire.sh", 1_000_600),
            ("https://user@codewire.sh", 1_000_600),
            ("https://codewire.sh/path", 1_000_600),
            ("", 1_000_600),
            ("https://codewire.sh", 1_000_000),
            ("https://codewire.sh", 999_000),
            ("https://codewire.sh", -1),
        ] {
            assert_eq!(
                WorkspaceAccessGrant::validate(&fields(coordinator, &ok, &ok, expires), now()),
                Err(InvalidAccessGrant),
                "{coordinator} {expires}"
            );
        }
        for endpoint in [
            "",
            "host",
            "host:0",
            "host:99999",
            "Host:1",
            "host:1/path",
            ":1",
        ] {
            let bad = vec![endpoint.to_owned()];
            assert_eq!(
                WorkspaceAccessGrant::validate(
                    &fields("https://codewire.sh", &bad, &ok, 1_000_600),
                    now()
                ),
                Err(InvalidAccessGrant),
                "{endpoint}"
            );
        }
        let mut generation_zero = fields("https://codewire.sh", &ok, &ok, 1_000_600);
        generation_zero.operation_generation = 0;
        assert!(WorkspaceAccessGrant::validate(&generation_zero, now()).is_err());
        let mut blank_token = fields("https://codewire.sh", &ok, &ok, 1_000_600);
        blank_token.peer_token = "";
        assert!(WorkspaceAccessGrant::validate(&blank_token, now()).is_err());
        let mut bad_ports = fields("https://codewire.sh", &ok, &ok, 1_000_600);
        bad_ports.app_ports = &[0];
        assert!(WorkspaceAccessGrant::validate(&bad_ports, now()).is_err());
    }
}
