//! `pub_sub/rna_events.h` (56 L, md5 `27cf1787992bf94f3e01257d6182e2b7`).
//!
//! RNA events.
//! Ground: `/opt/data/snort3-src/src/pub_sub/rna_events.h`.
//!
//! Deviations:
//! - `snort::DataEvent` base class (ground :29) — NOT landed (framework/data_bus.h not ported); folded as raw pointer.
//! - `snort::Packet` (ground :43) — folded as raw pointer.
//! - `NetFlowSessionRecord` (ground :30, service_inspectors/netflow/netflow_record.h) — folded as raw pointer.
//! - `snort::PubKey rna_pub_key` (ground :27) — NOT landed (needs data_bus).

use std::os::raw::c_void;

/// `RnaEventIds` (rna_events.h:25).
/// RNA event IDs (anonymous enum `: unsigned`).
pub struct RnaEventIds;

impl RnaEventIds {
    pub const NEW_NETFLOW_CONN: u32 = 0;
    pub const NUM_IDS: u32 = 1;
}

/// `RNAEvent` (rna_events.h:29-48).
/// Inherits from `snort::DataEvent` — base NOT landed; packet + record folded as raw pointers.
pub struct RnaEvent {
    pkt: *const c_void, // const Packet* (ground :43)
    record: *const c_void, // const NetFlowSessionRecord* (ground :44)
    service_id: u32, // const uint32_t (ground :45)
}

impl RnaEvent {
    /// Constructor (ground :31-32).
    pub fn new(pkt: *const c_void, record: *const c_void, service_id: u32) -> Self {
        Self { pkt, record, service_id }
    }

    /// `get_packet` (rna_events.h:35-36, override).
    pub fn get_packet(&self) -> *const c_void {
        self.pkt
    }

    /// `get_record` (rna_events.h:38).
    pub fn get_record(&self) -> *const c_void {
        self.record
    }

    /// `get_service_id` (rna_events.h:41).
    pub fn get_service_id(&self) -> u32 {
        self.service_id
    }
}