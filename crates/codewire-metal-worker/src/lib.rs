//! `cw-metal-worker`: bare-metal Talos worker daemon supervising per-VM
//! confined Cloud Hypervisor `v55.0` VMMs behind `RuntimeDriver` (#8109).

pub mod cgroup;
pub mod ch_api;
pub mod credentials;
pub mod error;
pub mod manager;
pub mod migration;
pub mod netns;
pub mod overlay;
pub mod server;
pub mod session;
pub mod types;
pub mod uffd;
pub mod uffd_peer;
pub mod uid_pool;
pub mod vmm;
