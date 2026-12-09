//! `flow/flow_cache.h` (237 L, md5 `65116add620bb976cc83e5e7f5cd478a`).
//!
//! The flow cache interfaces for Snort.
//! Ground: `/opt/data/snort3-src/src/flow/flow_cache.h`.
//!
//! Deviations:
//! - The C `FlowCache` class — the Rust landing integrates this into this module.
//! - `Flow`, `FlowKey`, `ZHash`, `FlowUniList`, `snort::AnalyzerCommand` — folded as raw pointers or omitted per the KD sections.
//! - The C constants (`max_protocols`, `allowlist_lru_index`, etc.) — the Rust landing integrates these into this module.

use std::os::raw::c_void;

/// `max_protocols` (flow_cache.h:45).
pub const MAX_PROTOCOLS: u8 = 32;

/// `allowlist_lru_index` (flow_cache.h:46).
pub const ALLOWLIST_LRU_INDEX: u8 = MAX_PROTOCOLS;

/// `total_lru_count` (flow_cache.h:47).
pub const TOTAL_LRU_COUNT: u8 = MAX_PROTOCOLS + 1;

/// `all_lru_mask` (flow_cache.h:48).
pub const ALL_LRU_MASK: u64 = (1u64 << MAX_PROTOCOLS) - 1;

/// `first_proto` (flow_cache.h:49).
pub const FIRST_PROTO: u8 = 1;

/// `proto_lru_mask` (flow_cache.h:50).
pub const PROTO_LRU_MASK: u64 = ALL_LRU_MASK & !((1u64 << FIRST_PROTO) - 1);

/// `rotated_lru_count` (flow_cache.h:51).
pub const ROTATED_LRU_COUNT: u8 = TOTAL_LRU_COUNT - FIRST_PROTO;

/// `FlowCache` (flow_cache.h:60-237).
#[derive(Default)]
pub struct FlowCache {
    pub lru: Vec<*mut c_void>,  // LRU list per protocol
    pub flow_table: *mut c_void,  // ZHash instance
}

impl FlowCache {
    /// `output_flow` (flow_cache.h:65-70).
    pub fn output_flow(&self, _stream: &mut c_void, _flow: &c_void, _timeval: &c_void) {
        // Stub: C integration point.
    }

    /// `find_flow` (flow_cache.h:80-90).
    ///
    /// # Safety
    /// Caller must ensure `flow_key` is a valid pointer or null.
    pub unsafe fn find_flow(&self, _flow_key: &c_void) -> *mut c_void {
        // Stub: C integration point.
        std::ptr::null_mut()
    }

    /// `insert_flow` (flow_cache.h:100-110).
    ///
    /// # Safety
    /// Caller must ensure `flow` and `flow_key` are valid pointers or null.
    pub unsafe fn insert_flow(&mut self, _flow: &c_void, _flow_key: &c_void) -> bool {
        // Stub: C integration point.
        true
    }
}
