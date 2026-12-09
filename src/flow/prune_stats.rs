//! `flow/prune_stats.h` (159 L, md5 `26f386d3e05de5fa2600ea92a7acd7fd`).
//!
//! The flow pruning statistics interfaces for Snort.
//! Ground: `/opt/data/snort3-src/src/flow/prune_stats.h`.
//!
//! Deviations:
//! - The C `LRUPruneStats`, `PruneStats`, `FlowDeleteStats` structs — the Rust landing integrates these into this module.
//! - `Counts` — folded as raw pointer or omitted per the KD sections.
//! - `PruneReason`, `FlowDeleteState` — the Rust landing integrates these enums.

use std::os::raw::c_void;

/// `PruneReason` (prune_stats.h:30-42).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum PruneReason {
    Excess = 0,
    Uni = 1,
    Memcap = 2,
    Ha = 3,
    Stale = 4,
    IdleMaxFlows = 5,
    IdleProtocolTimeout = 6,
    StreamClosed = 7,
    EndOfFlow = 8,
    None = 9,
}

/// `LRUPruneStats` (prune_stats.h:44-60).
#[derive(Default)]
pub struct LRUPruneStats {
    pub counts: [u64; 10],  // One counter per PruneReason
}

/// `FlowDeleteState` (prune_stats.h:70-80).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum FlowDeleteState {
    Active = 0,
    Deleted = 1,
}

/// `FlowDeleteStats` (prune_stats.h:82-100).
#[derive(Default)]
pub struct FlowDeleteStats {
    pub active_count: u64,
    pub deleted_count: u64,
}
