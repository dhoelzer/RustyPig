#![allow(dead_code)]  // Phase 8: structural port — ground-faithful fields/methods not all wired yet
//! `pub_sub/dns_events.h` (125 L, md5 `3dcab83fdf8041280086da53213de4be`).
//!
//! DNS events.
//! Ground: `/opt/data/snort3-src/src/pub_sub/dns_events.h`.
//!
//! Deviations:
//! - `snort::DataEvent` base class (ground :66, :87) — LANDED as the A1 trait
//!   (`crate::framework::data_bus::DataEvent`); A2 lands `impl DataEvent` for
//!   both structs below (DnsResponseDataEvents overrides get_packet, ground
//!   :75-76; DnsResponseEvent overrides none, ground :87-121).
//! - `Packet` (ground :75, :78) — folded as raw pointer.
//! - `snort::PubKey dns_pub_key` (ground :58) — NOT landed (needs data_bus).
//! - `DnsResponseIp`, `DnsResponseFqdn`, `DNSData` forward decls (ground :60-:62) — folded as raw pointers.
//! - `std::vector<snort::SfIp>` (ground :44) — uses the landed `sfip::SfIp`.

use crate::framework::data_bus::DataEvent;
use crate::sfip::sf_ip::SfIp;
use std::os::raw::c_void;

/// `FqdnTtl` (dns_events.h:29-37).
pub struct FqdnTtl {
    pub fqdn: String,
    pub ttl: u32,
}

impl FqdnTtl {
    pub fn new(fqdn: String, ttl: u32) -> Self {
        Self { fqdn, ttl }
    }
}

/// `IPFqdnCacheItem` (dns_events.h:39-46).
pub struct IpfqdnCacheItem {
    pub ips: Vec<SfIp>,
    pub fqdns: Vec<FqdnTtl>,
}

impl IpfqdnCacheItem {
    pub fn new() -> Self {
        Self { ips: vec![], fqdns: vec![] }
    }

    /// `add_ip` (dns_events.h:41).
    pub fn add_ip(&mut self, _ip: &SfIp) {
        // Stub: C integration point.
    }

    /// `add_fqdn` (dns_events.h:42).
    pub fn add_fqdn(&mut self, _fqdn_ttl: &FqdnTtl) {
        // Stub: C integration point.
    }
}

/// `DnsEventIds` (dns_events.h:48-56).
/// DNS event IDs (anonymous enum `: unsigned`).
pub struct DnsEventIds;

impl DnsEventIds {
    pub const DNS_RESPONSE_DATA: u32 = 0;
    pub const DNS_RESPONSE: u32 = 1;
    pub const NUM_IDS: u32 = 2;
}

/// `DnsResponseDataEvents` (dns_events.h:66-85).
/// Inherits from `snort::DataEvent` — the A1 trait; `impl DataEvent` lands below
/// with the get_packet override (ground :75-76); packet folded as raw pointer.
pub struct DnsResponseDataEvents {
    dns_ips: Vec<*mut c_void>,   // DnsResponseIp forward decl (ground :60)
    dns_fqdns: Vec<*mut c_void>, // DnsResponseFqdn forward decl (ground :61)
    packet: *mut c_void,         // Packet* (ground :84)
}

impl DnsResponseDataEvents {
    pub fn new() -> Self {
        Self { dns_ips: vec![], dns_fqdns: vec![], packet: std::ptr::null_mut() }
    }

    /// `add_ip` (dns_events.h:69).
    pub fn add_ip(&mut self, _event: *mut c_void) {
        // Stub: C integration point.
    }

    /// `add_fqdn` (dns_events.h:70).
    pub fn add_fqdn(&mut self, _event: *mut c_void, _ttl: u32) {
        // Stub: C integration point.
    }

    /// `get_dns_data` (dns_events.h:71).
    pub fn get_dns_data(&self, _ip_fqdn_cache_item: &mut IpfqdnCacheItem) {
        // Stub: C integration point.
    }

    /// `empty` (dns_events.h:72).
    pub fn empty(&self) -> bool {
        self.dns_ips.is_empty() && self.dns_fqdns.is_empty()
    }

    /// `clear_data` (dns_events.h:73).
    pub fn clear_data(&mut self) {
        self.dns_ips.clear();
        self.dns_fqdns.clear();
    }

    /// `get_packet` (dns_events.h:75-76, override).
    pub fn get_packet(&self) -> *const c_void {
        self.packet
    }

    /// `set_packet` (dns_events.h:78-79).
    pub fn set_packet(&mut self, p: *mut c_void) {
        self.packet = p;
    }
}

/// A2: the typed dns event rides the A1 trait-object bus.
/// Ground dns_events.h:75-76 overrides get_packet ONLY; the other three
/// DataEvent faces (data_bus.h:59-67) stay at their trait defaults.
/// Packet stays folded as a raw pointer (deviation above) — the override
/// casts it to the trait's return type.
impl DataEvent for DnsResponseDataEvents {
    /// dns_events.h:75-76 `const Packet* get_packet() const override { return packet; }`
    fn get_packet(&self) -> *const crate::protocols::packet::Packet {
        self.packet as *const crate::protocols::packet::Packet
    }
}

/// `DnsResponseEvent` (dns_events.h:87-121).
/// Inherits from `snort::DataEvent` — the A1 trait; the empty `impl DataEvent`
/// lands below (ground :87-121 overrides NO DataEvent base face); session +
/// packet folded as raw pointers.
pub struct DnsResponseEvent {
    session: *const c_void, // const DNSData& (ground :112, forward decl :62)
    packet: *const c_void,  // const Packet* (ground :113)
    answers: String,        // mutable std::string (ground :114)
    ttls: String,           // mutable std::string (ground :115)
    auth: String,           // mutable std::string (ground :116)
    addl: String,           // mutable std::string (ground :117)
    answers_set: bool,      // mutable bool (ground :118)
    auth_set: bool,         // mutable bool (ground :119)
    addl_set: bool,         // mutable bool (ground :120)
}

impl DnsResponseEvent {
    pub fn new() -> Self {
        Self {
            session: std::ptr::null(),
            packet: std::ptr::null(),
            answers: String::new(),
            ttls: String::new(),
            auth: String::new(),
            addl: String::new(),
            answers_set: false,
            auth_set: false,
            addl_set: false,
        }
    }

    /// `get_trans_id` (dns_events.h:92).
    pub fn get_trans_id(&self) -> u16 {
        // Stub: C integration point.
        0
    }

    /// `get_query` (dns_events.h:93).
    pub fn get_query(&self) -> &str {
        // Stub: C integration point.
        ""
    }

    /// `get_query_class` (dns_events.h:94).
    pub fn get_query_class(&self) -> u16 {
        // Stub: C integration point.
        0
    }

    /// `get_query_class_name` (dns_events.h:95).
    pub fn get_query_class_name(&self) -> &str {
        // Stub: C integration point.
        ""
    }

    /// `get_query_type` (dns_events.h:96).
    pub fn get_query_type(&self) -> u16 {
        // Stub: C integration point.
        0
    }

    /// `get_query_type_name` (dns_events.h:97).
    pub fn get_query_type_name(&self) -> &str {
        // Stub: C integration point.
        ""
    }

    /// `get_rcode` (dns_events.h:98).
    pub fn get_rcode(&self) -> u8 {
        // Stub: C integration point.
        0
    }

    /// `get_rcode_name` (dns_events.h:99).
    pub fn get_rcode_name(&self) -> &str {
        // Stub: C integration point.
        ""
    }

    /// `get_AA` (dns_events.h:100).
    pub fn get_aa(&self) -> bool {
        // Stub: C integration point.
        false
    }

    /// `get_TC` (dns_events.h:101).
    pub fn get_tc(&self) -> bool {
        // Stub: C integration point.
        false
    }

    /// `get_RD` (dns_events.h:102).
    pub fn get_rd(&self) -> bool {
        // Stub: C integration point.
        false
    }

    /// `get_RA` (dns_events.h:103).
    pub fn get_ra(&self) -> bool {
        // Stub: C integration point.
        false
    }

    /// `get_Z` (dns_events.h:104).
    pub fn get_z(&self) -> u8 {
        // Stub: C integration point.
        0
    }

    /// `get_answers` (dns_events.h:105).
    pub fn get_answers(&self) -> &str {
        &self.answers
    }

    /// `get_TTLs` (dns_events.h:106).
    pub fn get_ttls(&self) -> &str {
        &self.ttls
    }

    /// `get_rejected` (dns_events.h:107).
    pub fn get_rejected(&self) -> bool {
        // Stub: C integration point.
        false
    }

    /// `get_auth` (dns_events.h:108).
    pub fn get_auth(&self) -> &str {
        &self.auth
    }

    /// `get_addl` (dns_events.h:109).
    pub fn get_addl(&self) -> &str {
        &self.addl
    }
}

/// A2: ground dns_events.h:87-121 overrides NO DataEvent base face — the
/// empty impl keeps the trait defaults (data_bus.h:55-67: get_packet/get_data/
/// get_data_with_len/get_normalized_data all return null/0). This is what lets
/// a DnsResponseEvent be published as `&mut dyn DataEvent` on the A1 bus.
impl DataEvent for DnsResponseEvent {}
