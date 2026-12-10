//! `pub_sub/opportunistic_tls_event.h` (52 L, md5 `4de51768d1523107791cebfb250c71c2`).
//!
//! Opportunistic TLS event.
//! Ground: `/opt/data/snort3-src/src/pub_sub/opportunistic_tls_event.h`.
//!
//! Deviations:
//! - `snort::DataEvent` base class (ground :32) — NOT landed (framework/data_bus.h not ported); folded as raw pointer.
//! - `snort::Packet` (ground :35, :44) — folded as raw pointer.

use std::os::raw::c_void;

/// `OpportunisticTlsEvent` (opportunistic_tls_event.h:32-48).
/// Inherits from `snort::DataEvent` — base NOT landed; pkt folded as raw pointer.
pub struct OpportunisticTlsEvent {
    pkt: *const c_void, // const snort::Packet* (ground :44)
    next_service: *const i8, // const char* (ground :45)
}

impl OpportunisticTlsEvent {
    /// Constructor (opportunistic_tls_event.h:35-36).
    pub fn new(p: *const c_void, service: *const i8) -> Self {
        Self { pkt: p, next_service: service }
    }

    /// `get_packet` (opportunistic_tls_event.h:38-39, override).
    pub fn get_packet(&self) -> *const c_void {
        self.pkt
    }

    /// `get_next_service` (opportunistic_tls_event.h:41).
    pub fn get_next_service(&self) -> *const i8 {
        self.next_service
    }
}