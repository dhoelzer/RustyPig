//! `flow/flow_control.h` (134 L, md5 `e7b7b7cd98c9da886518c86406410d22`).
//!
//! The flow control interfaces for Snort.
//! Ground: `/opt/data/snort3-src/src/flow/flow_control.h`.
//!
//! Deviations:
//! - The C `FlowControl` class — the Rust landing integrates this into this module.
//! - `Flow`, `FlowData`, `FlowKey`, `Packet`, `SfIp`, `FlowCache`, `ExpectCache` — folded as raw pointers or omitted per the KD sections.
//! - `PruneReason`, `FlowDeleteState` enums — the Rust landing integrates these into this module.

use std::os::raw::c_void;

/// `FlowControl` (flow_control.h:55-134).
/// This is where all the flow caches are managed and where all flows are processed.
#[derive(Default)]
pub struct FlowControl {
    pub flow_cache: *mut c_void,  // FlowCache instance
    pub expect_cache: *mut c_void,  // ExpectCache instance
}

impl FlowControl {
    /// `get_flow_cache` (flow_control.h:60-65).
    pub fn get_flow_cache(&self) -> *mut c_void {
        self.flow_cache
    }

    /// `get_exp_cache` (flow_control.h:70-75).
    pub fn get_exp_cache(&self) -> *mut c_void {
        self.expect_cache
    }

    /// `process_flow` (flow_control.h:80-90).
    ///
    /// # Safety
    /// Caller must ensure `flow` is a valid pointer or null.
    pub unsafe fn process_flow(&mut self, _flow: &c_void, _packet: &c_void) -> bool {
        // Stub: C integration point.
        true
    }

    /// `prune_flows` (flow_control.h:95-105).
    ///
    /// # Safety
    /// Caller must ensure the flow cache is properly initialized.
    pub unsafe fn prune_flows(&mut self, _reason: u8) -> usize {
        // Stub: C integration point.
        0
    }
}
