//! Generated Connect-RPC contract types for Codewire global-administrator
//! APIs. This crate owns [`codewire::admin::v1`] and is deliberately separate
//! from the customer contract crate so customer clients do not transitively
//! compile or link administrator-only services.

connectrpc::include_generated!();

/// The descriptor set these contracts are generated from, as this build
/// compiled it from `proto/`. For tests that read the contract itself.
#[doc(hidden)]
pub const FILE_DESCRIPTOR_SET: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/codewire_admin_descriptor.bin"));

/// The proto files this crate generates from, comma-separated; the set also
/// holds what they import.
#[doc(hidden)]
pub const PROTO_FILES: &str = env!("CODEWIRE_PROTO_FILES");
