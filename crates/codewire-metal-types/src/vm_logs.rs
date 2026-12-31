//! Shared VM log tail bounds.

/// Maximum number of lines returned by a single VM log tail request.
pub const MAX_VM_LOG_TAIL_LINES: usize = 2_000;
