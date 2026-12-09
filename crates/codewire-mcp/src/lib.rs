//! Hosted Streamable HTTP Model Context Protocol (MCP) server for Codewire
//! (`SPEC.md` §11, `docs/journeys/mcp.md`).
//!
//! This crate exposes a stateless `axum::Router` serving:
//! - `POST /mcp` (JSON-RPC 2.0 Streamable HTTP), `GET /mcp` (`405`), `DELETE /mcp` (`204`)
//! - `GET /.well-known/oauth-protected-resource` and
//!   `GET /.well-known/oauth-protected-resource/mcp` (RFC 9728)
//!
//! Every tool call forwards the caller's `Authorization: Bearer` credential to
//! `codewire-orchestration`'s Connect-RPC API via `codewire::CodewireClient`,
//! inheriting all organization membership checks, `ApiKeyPermissions`,
//! revocation, rate limits, and audit logs. Browser session cookies are
//! ignored.

#![forbid(unsafe_code)]

mod http;
pub mod protocol;
mod tools;

#[cfg(test)]
mod tests;

use std::sync::Arc;

use axum::Router;

/// Configuration for the hosted MCP router.
#[derive(Debug, Clone)]
pub struct McpConfig {
    /// Public origin URL advertised in RFC 9728 metadata and `WWW-Authenticate`
    /// challenges (e.g. `https://codewire.sh`).
    pub public_origin: String,
    /// Upstream Codewire orchestration base URL (e.g. `http://127.0.0.1:8084`).
    pub upstream_api_url: String,
}

impl McpConfig {
    /// Canonical MCP resource URL (`{public_origin}/mcp`).
    pub fn resource_url(&self) -> String {
        format!("{}/mcp", self.public_origin.trim_end_matches('/'))
    }

    /// Canonical RFC 9728 Protected Resource Metadata URL.
    pub fn resource_metadata_url(&self) -> String {
        format!(
            "{}/.well-known/oauth-protected-resource/mcp",
            self.public_origin.trim_end_matches('/')
        )
    }
}

/// Build the axum router mounting `/mcp` and RFC 9728 protected-resource
/// metadata endpoints.
pub fn router(config: McpConfig) -> Router {
    http::router(Arc::new(config))
}
