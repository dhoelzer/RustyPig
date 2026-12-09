//! `flow/ha.h` (188 L, md5 `df438695f64243cca6e998dcb560dc18`).
//!
//! The high availability interfaces for Snort.
//! Ground: `/opt/data/snort3-src/src/flow/ha.h`.
//!
//! Deviations:
//! - The C `FlowHAState` class — the Rust landing integrates this into this module.
//! - `Flow`, `FlowKey`, `Packet`, `ProfileStats`, `HighAvailabilityConfig` — folded as raw pointers or omitted per the KD sections.
//! - `FlowHAClientHandle`, `ALL_CLIENTS` — the Rust landing integrates these into this module.

use std::os::raw::c_void;

/// `FlowHAClientHandle` (ha.h:46).
pub type FlowHAClientHandle = u16;

/// `ALL_CLIENTS` (ha.h:47).
pub const ALL_CLIENTS: FlowHAClientHandle = 0xffff;

/// `FlowHAState` (ha.h:50-188).
/// Each active flow will have an associated FlowHAState instance.
#[derive(Default)]
pub struct FlowHAState {
    pub client_handle: FlowHAClientHandle,
    pub flow: *mut c_void,  // Flow pointer
}

impl FlowHAState {
    /// `config_timers` (ha.h:60-65).
    pub fn config_timers(_min_session_lifetime: &c_void, _min_sync_interval: &c_void) {
        // Stub: C integration point.
    }

    /// `get_client_handle` (ha.h:70-75).
    pub fn get_client_handle(&self) -> FlowHAClientHandle {
        self.client_handle
    }

    /// `is_primary` (ha.h:80-85).
    pub fn is_primary(&self) -> bool {
        // Stub: C integration point.
        self.client_handle == 0
    }
}
