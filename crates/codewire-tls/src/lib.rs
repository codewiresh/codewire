//! TLS for administrator-owned mounted service identities and public trust.
//!
//! New server handshakes reload the mounted identity, and the client roots of
//! an identity that asks for client certificates. Each client `connect`
//! or Connect transport call loads current, explicit roots into a fresh
//! channel. Existing connections
//! retain their original TLS session; callers own their authority deadlines
//! and must not reuse a channel across newly admitted credential requests.
//! There is no plaintext, native-root, key-log or last-good-file fallback.

mod client;
mod connect;
mod extra_roots;
mod files;
mod incoming;
mod peer;
mod pq;
mod role_client;

pub use client::{ClientTlsEndpoint, connect_peer_mtls_h2};
pub use connect::{ConnectOriginTransport, PeerDial, is_tls_failure};
pub use extra_roots::{
    read_mounted_optional_roots, read_mounted_optional_roots_sync, read_optional_roots,
};
pub use pq::{pq_client_config, pq_crypto_provider};
pub use role_client::{role_scoped_mtls_client_config, validate_role_server_dns_name};

#[cfg(feature = "test-support")]
pub mod test_support;
pub use files::{ServerTlsFiles, roots_from_pem};
pub use incoming::{PeerTlsListener, TlsIncoming, TlsListener};
pub use peer::{TlsPeer, VerifiedClient};

/// A server connection after [`ServerTlsFiles::accept_http1_only`] or [`PeerTlsListener::accept_peer`].
pub type ServerTlsStream = tokio_rustls::server::TlsStream<tokio::net::TcpStream>;

/// A client connection after [`connect_peer_mtls_h2`].
pub type ClientTlsStream = tokio_rustls::client::TlsStream<tokio::net::TcpStream>;

use std::time::Duration;

const TLS_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_HANDSHAKES: usize = 32;

/// Closed errors deliberately retain no paths, PEM, transport diagnostics or
/// nested sources. Operational callers may log the class, never raw TLS input.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum TlsError {
    #[error("invalid TLS configuration")]
    Configuration,
    #[error("TLS files unavailable")]
    Files,
    #[error("invalid TLS identity or public trust")]
    InvalidPem,
    #[error("TLS operation deadline elapsed")]
    Timeout,
    #[error("TLS handshake failed")]
    Handshake,
    #[error("verified TLS connection unavailable")]
    Connect,
}

#[cfg(test)]
mod tests;
