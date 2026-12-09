//! `flow/flow_uni_list.h` (89 L, md5 `c46230f72fac6c1d4bf657398a848eec`).
//!
//! The flow uni-directional list interfaces for Snort.
//! Ground: `/opt/data/snort3-src/src/flow/flow_uni_list.h`.
//!
//! Deviations:
//! - The C `FlowUniList` class — the Rust landing integrates this into this module.
//! - `Flow` — folded as raw pointer or omitted per the KD sections.

use std::os::raw::c_void;

/// `FlowUniList` (flow_uni_list.h:27-89).
/// A doubly-linked list of flows with sentinel head/tail nodes.
#[derive(Default)]
pub struct FlowUniList {
    pub head: *mut c_void,  // Sentinel head node
    pub tail: *mut c_void,  // Sentinel tail node
}

impl FlowUniList {
    /// `link_uni` (flow_uni_list.h:50-60).
    ///
    /// # Safety
    /// Caller must ensure `flow` is a valid pointer.
    pub unsafe fn link_uni(&mut self, _flow: &c_void) {
        // Stub: C integration point.
    }

    /// `unlink` (flow_uni_list.h:65-75).
    ///
    /// # Safety
    /// Caller must ensure `flow` is a valid pointer.
    pub unsafe fn unlink(&mut self, _flow: &c_void) {
        // Stub: C integration point.
    }

    /// `is_empty` (flow_uni_list.h:80-85).
    pub fn is_empty(&self) -> bool {
        // Stub: C integration point.
        true
    }
}
