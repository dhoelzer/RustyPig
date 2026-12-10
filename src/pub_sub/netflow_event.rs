//! `pub_sub/netflow_event.h` (70 L, md5 `962bbd64eb752005c6b1db95f61359b9`).
//!
//! Netflow event.
//! Ground: `/opt/data/snort3-src/src/pub_sub/netflow_event.h`.
//!
//! Deviations:
//! - `snort::DataEvent` base class (ground :30) — NOT landed (framework/data_bus.h not ported); folded as raw pointer.
//! - `snort::Packet` (ground :33, :58) — folded as raw pointer.
//! - `NetFlowSessionRecord` (ground :25, :33, :59) — folded as raw pointer (service_inspectors/netflow not landed).
//! - `snort::PubKey netflow_pub_key` (ground :28) — NOT landed (needs data_bus).

use std::os::raw::c_void;

/// `NetFlowEventIds` (netflow_event.h:25).
/// NetFlow event IDs (C++ anonymous enum `: unsigned`).
pub struct NetFlowEventIds;

impl NetFlowEventIds {
    pub const DATA: u32 = 0;
    pub const NUM_IDS: u32 = 1;
}

/// `NetFlowEvent` (netflow_event.h:30-66).
/// Inherits from `snort::DataEvent` — base NOT landed; pkt/record folded as raw pointers.
pub struct NetFlowEvent {
    pkt: *const c_void, // const Packet* (ground :58)
    record: *const c_void, // const NetFlowSessionRecord* (ground :59)
    create_host: bool, // (ground :60)
    create_service: bool, // (ground :61)
    swapped: bool, // (ground :62)
    service_id: u32, // (ground :63)
}

impl NetFlowEvent {
    /// Constructor (netflow_event.h:33-38).
    pub fn new(p: *const c_void, rec: *const c_void, cre_host: bool, cre_serv: bool, swp_initiator: bool, s_id: u32) -> Self {
        Self {
            pkt: p,
            record: rec,
            create_host: cre_host,
            create_service: cre_serv,
            swapped: swp_initiator,
            service_id: s_id,
        }
    }

    /// `get_packet` (netflow_event.h:40-41, override).
    pub fn get_packet(&self) -> *const c_void {
        self.pkt
    }

    /// `get_record` (netflow_event.h:43).
    pub fn get_record(&self) -> *const c_void {
        self.record
    }

    /// `get_create_host` (netflow_event.h:46).
    pub fn get_create_host(&self) -> bool {
        self.create_host
    }

    /// `get_create_service` (netflow_event.h:49).
    pub fn get_create_service(&self) -> bool {
        self.create_service
    }

    /// `is_initiator_swapped` (netflow_event.h:52).
    pub fn is_initiator_swapped(&self) -> bool {
        self.swapped
    }

    /// `get_service_id` (netflow_event.h:55).
    pub fn get_service_id(&self) -> u32 {
        self.service_id
    }
}