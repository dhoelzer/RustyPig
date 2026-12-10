//! `pub_sub/dns_payload_event.h` (75 L, md5 `d20bbe130b2091fe8bd7e7a5ef2c309c`).
//!
//! DNS payload event.
//! Ground: `/opt/data/snort3-src/src/pub_sub/dns_payload_event.h`.
//!
//! Deviations:
//! - `snort::DataEvent` base class (ground :46) — NOT landed (framework/data_bus.h not ported); folded as raw pointer.
//! - `snort::StashGenericObject` base (ground :28) — NOT landed (flow/flow_stash.h not ported); folded as raw pointer.
//! - `#define STASH_DNS_DATA` (ground :26) — folded as raw const.

use std::os::raw::c_void;

/// `#define STASH_DNS_DATA` (dns_payload_event.h:26).
pub const STASH_DNS_DATA: &str = "dns_data";

/// `DnsDataStash` (dns_payload_event.h:28-42).
/// Inherits from `snort::StashGenericObject` — base NOT landed.
/// All faces are implemented (no C dependencies).
pub struct DnsDataStash {
    dns_data: *const u8, // const uint8_t* (ground :38)
    dns_data_length: i32, // (ground :39)
}

impl DnsDataStash {
    /// Constructor (dns_payload_event.h:30-32).
    pub fn new(data: *const u8, length: i32) -> Self {
        Self { dns_data: data, dns_data_length: length }
    }

    /// `get_data` (dns_payload_event.h:34-37).
    pub fn get_data(&self, length: &mut u32) -> *const u8 {
        *length = self.dns_data_length as u32;
        self.dns_data
    }
}

/// `DnsPayloadEvent` (dns_payload_event.h:46-73).
/// Inherits from `snort::DataEvent` — base NOT landed.
/// All faces are implemented (no C dependencies).
pub struct DnsPayloadEvent {
    dns_data: *const u8, // const uint8_t* (ground :63)
    dns_data_length: i32, // (ground :64)
    from_client: bool, // (ground :65)
    is_udp: bool, // (ground :66)
    last_piece: bool, // (ground :67)
}

impl DnsPayloadEvent {
    /// Constructor (dns_payload_event.h:48-53).
    pub fn new(dns_data: *const u8, dns_data_length: i32, from_client: bool, is_udp: bool, last_piece: bool) -> Self {
        Self { dns_data, dns_data_length, from_client, is_udp, last_piece }
    }

    /// `get_payload` (dns_payload_event.h:55-58).
    pub fn get_payload(&self, length: &mut i32) -> *const u8 {
        *length = self.dns_data_length;
        self.dns_data
    }

    /// `is_from_client` (dns_payload_event.h:60).
    pub fn is_from_client(&self) -> bool {
        self.from_client
    }

    /// `is_last_piece` (dns_payload_event.h:63).
    pub fn is_last_piece(&self) -> bool {
        self.last_piece
    }

    /// `is_dns_udp` (dns_payload_event.h:66).
    pub fn is_dns_udp(&self) -> bool {
        self.is_udp
    }
}