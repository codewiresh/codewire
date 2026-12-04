//! Generated Connect-RPC contract types for the audience-packaged Codewire
//! control-plane API.
//!
//! Message types (buffa), Connect service traits, and — behind the default
//! `client` feature — Connect client stubs are generated at build time by
//! `connectrpc-build` from the schema-of-record protos. Packages map to modules:
//! `codewire.v1` is [`codewire::v1`]; material-free shared frames in
//! `codewire.bridge.v1` are [`codewire::bridge::v1`]; `codewire.console.v1` is
//! [`codewire::console::v1`]; `codewire.internal.v1` is
//! [`codewire::internal::v1`]; `codewire.testing.v1` (the
//! never-routed Connect-infrastructure probe, doc 03 D8) is
//! [`codewire::testing::v1`].
//! The vendored `google.rpc` error-detail types
//! (doc 01 D1: `BadRequest`, `ErrorInfo`, `RetryInfo`) compile to
//! [`google::rpc`] for the Connect error renderer's wire encoding
//! (doc 03 WI-2).

connectrpc::include_generated!();

/// The descriptor set these contracts are generated from, as this build
/// compiled it from `proto/`. For tests that read the contract itself.
#[doc(hidden)]
pub const FILE_DESCRIPTOR_SET: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/codewire_descriptor.bin"));

/// The proto files this crate generates from, comma-separated; the set also
/// holds what they import.
#[doc(hidden)]
pub const PROTO_FILES: &str = env!("CODEWIRE_PROTO_FILES");
