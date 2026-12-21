#![forbid(unsafe_code)]
//! Codewire Cache: organization-isolated, trust-scoped build cache service
//! with unified OIDC authentication (docs/dev/BUILD-CACHE.md, #5935).

pub mod config;
pub mod disk_lru;
pub mod gha;
pub mod index;
pub mod jwks;
pub mod metrics;
pub mod oidc;
pub mod policy;
pub mod routes;
pub mod scope;
pub mod storage;
pub mod sweeper;
pub mod token;
pub mod turbo;
pub mod ulid;

#[cfg(test)]
mod tests;
