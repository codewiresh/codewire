//! `cw-metal-worker`: bare-metal Talos worker daemon supervising per-VM
//! confined Cloud Hypervisor `v55.0` VMMs behind `RuntimeDriver` (#8109).

pub mod admission;
pub mod api_proxy;
pub mod balloon_reclaimer;
pub mod cgroup;
pub mod ch_api;
pub mod confidential;
pub mod control_manifest;
pub mod cpu_budget;
pub mod credentials;
pub mod direct_udp;
pub mod disk_io;
pub mod disk_snapshot_cwds02;
pub mod disk_snapshot_r2;
pub mod disk_snapshot_r2_stream;
pub mod dm_thin;
pub use codewire_metal_types::{
    capability, epoch_watermark, error, migration, overlay, session, tunnel_slab, types,
};
pub mod erofs_nvme_cache;
pub mod erofs_peer;
#[cfg(target_os = "linux")]
pub(crate) mod fs_guard;
pub(crate) mod h2_tunnel;
pub mod holder_client;
#[cfg(feature = "hosted-guest")]
pub mod hosted_guest;
#[cfg(feature = "hosted-guest")]
pub mod hosted_guest_confidential;
#[cfg(feature = "hosted-guest")]
pub mod hosted_guest_golden;
#[cfg(feature = "hosted-guest")]
pub mod hosted_guest_launcher;
#[cfg(feature = "hosted-guest")]
pub mod hosted_guest_oci_layer_singleflight;
#[cfg(feature = "hosted-guest")]
pub mod hosted_guest_oci_preseed;
#[cfg(feature = "hosted-guest")]
pub mod hosted_guest_oci_pull;
#[cfg(feature = "hosted-guest")]
pub mod hosted_guest_sleep;
#[cfg(feature = "hosted-guest")]
pub mod hosted_guest_uffd;
#[cfg(feature = "hosted-guest")]
pub(crate) mod hosted_guest_volumes;
#[cfg(feature = "hosted-guest")]
pub(crate) mod hosted_guest_warm_pool;
#[cfg(all(test, target_os = "linux", feature = "hosted-guest"))]
mod ipc_compat_tests;
pub mod manager;
pub mod manager_adopt;
mod manager_capability;
mod manager_captures;
mod manager_containment;
mod manager_migration;
mod manager_resize;
mod manager_sleep;
mod manager_uffd;
mod manager_vmm_upgrade;
pub mod memory_budget;
pub mod memory_budget_metrics;
pub mod migration_disk;
pub mod migration_disk_diff;
pub mod migration_disk_manifest;
pub mod migration_mux;
pub mod migration_tunnel;
pub mod mtls;
pub mod net_egress;
pub mod netns;
pub mod nvme_cache;
pub mod nvme_evictor;
pub mod overlay_pubsub;
pub mod periodic_fstrim;
pub mod periodic_r2_backup;
pub mod runtime_cache;
pub mod server;
pub mod server_capability;
#[cfg(all(test, target_os = "linux", feature = "hosted-guest"))]
mod split_pod_holder_contract_tests;
pub mod tap_ebpf;
pub mod telemetry;
pub mod uffd;
pub mod uffd_bridge;
pub mod uffd_packed;
pub mod uffd_peer;
pub mod uffd_r2;
pub mod uffd_scheduler;
pub mod uffd_snapshot;
pub mod uffd_subframe;
pub mod uffd_zstd;
pub mod uid_pool;
pub mod vm_logs;
pub mod vmm;
pub mod vmm_teardown;
pub mod volumes;
pub mod warm_pool_metrics;
#[cfg(feature = "hosted-guest")]
pub mod workspace_image_cache;
