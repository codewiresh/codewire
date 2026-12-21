// Predates this workspace lint; #4125 tracks removing the allow.
#![allow(clippy::unwrap_used)]

pub mod config;
mod connect;
mod derp_verify;
mod environment_members;
pub mod mesh_authorization;
mod mesh_coordinate;
mod mesh_peer;
mod product;
mod revocation_relay;
pub mod server;
pub mod store;

pub use config::{
    Config, ConfigError, DATABASE_URL_ENV, DEFAULT_INTERNAL_TLS_ADDR, DEFAULT_LISTEN_ADDR,
    INTERNAL_TLS_ADDR_ENV, INTERNAL_TLS_CERT_FILE_ENV, INTERNAL_TLS_KEY_FILE_ENV,
    InternalTlsConfig, LISTEN_ADDR_ENV, LOCAL_API_KEY_HASH_ENV, LOCAL_ORGANIZATION_ID_ENV,
    LocalMeshAuthorizationConfig, MESH_AUTHORIZATION_HMAC_SECRET_ENV,
    MESH_AUTHORIZATION_TLS_ROOTS_FILE_ENV, MESH_AUTHORIZATION_URL_ENV, MESH_URL_ENV,
    MeshAuthorizationConfig, STUN_SERVERS_ENV, StunServerConfig,
};
pub use server::{router, router_with_store, router_with_store_offline_after, serve};
pub use store::{
    AccessGrant, AccessGrantFilter, GROUP_DEBUG_FULL, GROUP_DEBUG_NONE, GROUP_DEBUG_OBSERVE_ONLY,
    GROUP_MESSAGES_INTERNAL_ONLY, GROUP_MESSAGES_OPEN, Group, GroupBinding, GroupMember,
    GroupPolicy, Invite, KVEntry, LatestTaskValue, MemoryStore, MeshStore, NETWORK_ROLE_MEMBER,
    NETWORK_ROLE_OWNER, Network, NetworkMember, PostgresMeshStore, SharedStore, StoreError,
    TaskEvent, TaskFilter, TaskWatchEvent, store_from_config,
};
