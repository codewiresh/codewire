//! Thin, zero-Tokio VMM holder daemon and `holder.sock` protocol for
//! zero-disruption `cw-metal-worker` upgrades (#8109).

pub mod cgroup;
pub mod client;
pub mod error;
pub mod hotswap;
pub mod init_protocol;
pub mod peer_auth;
pub mod procfs;
pub mod protocol;
pub mod rlimit;
pub mod server;
pub mod tc_egress;
pub mod vmm_upgrade;
pub mod wire;
