//! `flow/flow_config.h` (49 L, md5 `2801413f229db5e296f61408d527e490`).
//!
//! The flow configuration interfaces for Snort.
//! Ground: `/opt/data/snort3-src/src/flow/flow_config.h`.
//!
//! Deviations:
//! - The C `FlowTypeConfig` and `FlowCacheConfig` structs — the Rust landing integrates these into this module.
//! - `FlowTypeConfig proto[to_utype(PktType::MAX)]` array — the Rust landing integrates this into this module.
//! - Conditional fields (`ALLOWLIST_MOVE_ON_EXCESS`, `REG_TEST`) — the Rust landing integrates these into this module.

/// `FlowTypeConfig` (flow_config.h:29-32).
/// Configured by the stream module.
#[derive(Debug, Clone, Copy, Default)]
pub struct FlowTypeConfig {
    pub nominal_timeout: u32,
}

/// `FlowCacheConfig` (flow_config.h:34-48).
#[derive(Debug, Clone, Default)]
pub struct FlowCacheConfig {
    pub max_flows: u32,
    pub pruning_timeout: u32,
    pub proto: Vec<FlowTypeConfig>,  // Array indexed by packet type
    pub prune_flows: u32,
    pub allowlist_cache: bool,
}
