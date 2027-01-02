//! Shared wire, protocol, and config types between `codewire-metal-worker` and
//! `codewire-orchestration-core`.

pub mod capability;
pub mod cgroup;
pub mod ch_api;
pub mod confidential;
pub mod direct_udp;
pub mod epoch_watermark;
pub mod error;
pub mod memory_budget;
pub mod migration;
pub mod migration_tunnel;
pub mod overlay;
pub mod overlay_pubsub;
pub mod session;
pub mod telemetry;
pub mod tunnel_slab;
pub mod types;
pub mod uffd;
pub mod uffd_peer;
pub mod uffd_r2;
pub mod vm_logs;
pub mod volumes;
