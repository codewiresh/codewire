//! Re-export stub for platform network policies; implementation lives in
//! [`crate::network_policies`] while API database tests stay here.

pub use crate::network_policies::*;
#[cfg(test)]
use codewire_egress_policy::{BuiltinPolicy, PolicyDigest};
#[cfg(test)]
use codewire_server_core::AppError;
#[cfg(test)]
use codewire_server_core::auth::AuthUser;

#[cfg(test)]
mod database_tests;
