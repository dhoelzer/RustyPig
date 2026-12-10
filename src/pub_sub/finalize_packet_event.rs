//! `pub_sub/finalize_packet_event.h` (54 L, md5 `d579bf9055a1aa20761c1b121cf1ba38`).
//!
//! Finalize packet event.
//! Ground: `/opt/data/snort3-src/src/pub_sub/finalize_packet_event.h`.
//!
//! Deviations:
//! - `snort::DataEvent` base class (ground :34) — NOT landed (framework/data_bus.h not ported); folded as raw pointer.
//! - `snort::Packet` (ground :44) — folded as raw pointer.
//! - `DAQ_Verdict` (ground :35, :45) — folded as raw pointer (daq_common.h not landed).

use std::os::raw::c_void;

/// `FinalizePacketEvent` (finalize_packet_event.h:34-50).
/// Inherits from `snort::DataEvent` — base NOT landed; packet/verdict folded as raw pointers.
pub struct FinalizePacketEvent {
    pkt: *const c_void, // const snort::Packet* (ground :44)
    verdict: *mut c_void, // DAQ_Verdict& (ground :45)
}

impl FinalizePacketEvent {
    /// Constructor (finalize_packet_event.h:36-37).
    pub fn new(p: *const c_void, v: *mut c_void) -> Self {
        Self { pkt: p, verdict: v }
    }

    /// `get_packet` (finalize_packet_event.h:42-43, override).
    pub fn get_packet(&self) -> *const c_void {
        self.pkt
    }

    /// `get_verdict` (finalize_packet_event.h:45).
    pub fn get_verdict(&self) -> *mut c_void {
        self.verdict
    }
}