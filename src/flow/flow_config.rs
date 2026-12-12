//! `flow/flow_config.h` (49 L, md5 `2801413f229db5e296f61408d527e490`).
//!
//! The flow configuration interfaces for Snort.
//! Ground: `/opt/data/snort3-src/src/flow/flow_config.h`.
//!
//! Deviations:
//! - The C `FlowTypeConfig` and `FlowCacheConfig` structs — the Rust landing integrates these into this module.
//! - `FlowTypeConfig proto[to_utype(PktType::MAX)]` array — the Rust landing integrates this into this module.
//! - Conditional fields (`ALLOWLIST_MOVE_ON_EXCESS`, `REG_TEST`) — the Rust landing integrates these into this module:
//!   the ground macro is a CMake option (create_options.cmake:23, OFF by default for perf, forced ON when
//!   ENABLE_UNIT_TESTS is ON per configure_options.cmake:27-28). The two `ALLOWLIST_MOVE_ON_EXCESS` fields
//!   below are therefore always present in Rust and read through runtime gates (`FlowCache::is_allowlist_on_excess`).
//!   `allowlist_test_force_enable` (ground flow_config.h:44, under `REG_TEST`) stays unported: it is consumed only
//!   by the stream module config parser (stream_module.cc:60,569,819), never by the FlowCache gate.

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
    /// ground: `bool move_to_allowlist_on_excess = false` (flow_config.h:40,
    /// under `#ifdef ALLOWLIST_MOVE_ON_EXCESS`).
    pub move_to_allowlist_on_excess: bool,
    /// ground: `unsigned allowlist_max_excess_flows = 0` (flow_config.h:41,
    /// under `#ifdef ALLOWLIST_MOVE_ON_EXCESS`).
    pub allowlist_max_excess_flows: u32,
}
