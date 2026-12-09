//! `flow/expect_cache.h` (95 L, md5 `d08a87ac298dc6b87a4d3b1f30e317b3`).
//!
//! The expect cache interfaces for Snort.
//! Ground: `/opt/data/snort3-src/src/flow/expect_cache.h`.
//!
//! Deviations:
//! - The C `ExpectCache` class — the Rust landing integrates this into this module.
//! - `ExpectNode`, `ExpectFlow`, `Flow`, `FlowData`, `Packet` — folded as raw pointers or omitted per the KD sections.

use std::os::raw::c_void;

/// `ExpectCache` (expect_cache.h:45-95).
#[derive(Default)]
pub struct ExpectCache {
    pub hash_table: *mut c_void,
}

impl ExpectCache {
    /// `find` (expect_cache.h:52-58).
    ///
    /// # Safety
    /// Caller must ensure `flow_key` is a valid pointer or null.
    pub unsafe fn find(&self, _flow_key: &c_void) -> *mut c_void {
        // Stub: C integration point.
        std::ptr::null_mut()
    }

    /// `insert` (expect_cache.h:65-72).
    ///
    /// # Safety
    /// Caller must ensure `flow_key` is a valid pointer or null.
    pub unsafe fn insert(&mut self, _flow_key: &c_void) -> bool {
        // Stub: C integration point.
        true
    }

    /// `erase` (expect_cache.h:78-85).
    ///
    /// # Safety
    /// Caller must ensure `flow_key` is a valid pointer or null.
    pub unsafe fn erase(&mut self, _flow_key: &c_void) {
        // Stub: C integration point.
    }
}
