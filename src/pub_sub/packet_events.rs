//! `pub_sub/packet_events.h` (53 L, md5 `16f0a0060f10db8ba946d12a0df93c49`).
//!
//! Packet events.
//! Ground: `/opt/data/snort3-src/src/pub_sub/packet_events.h`.
//!
//! Deviations:
//! - `snort::DataEvent` base class (ground :30) — NOT landed (framework/data_bus.h not ported); folded as raw pointer.
//! - `snort::Packet` (ground :33, :45) — folded as raw pointer.

use std::os::raw::c_void;

/// `RetryPacketEvent` (packet_events.h:30-48).
/// Inherits from `snort::DataEvent` — base NOT landed; pkt folded as raw pointer.
pub struct RetryPacketEvent {
    pkt: *const c_void, // const Packet* (ground :45)
    still_pending: bool, // (ground :46)
}

impl RetryPacketEvent {
    /// Constructor (packet_events.h:33-34).
    pub fn new(p: *const c_void) -> Self {
        Self { pkt: p, still_pending: false }
    }

    /// `get_packet` (packet_events.h:36-37, override).
    pub fn get_packet(&self) -> *const c_void {
        self.pkt
    }

    /// `set_still_pending` (packet_events.h:39).
    pub fn set_still_pending(&mut self) {
        self.still_pending = true;
    }

    /// `is_still_pending` (packet_events.h:42).
    pub fn is_still_pending(&self) -> bool {
        self.still_pending
    }
}