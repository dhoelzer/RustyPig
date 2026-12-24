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
//!   A2.5 update: `DnsResponseEvent::session` is folded as `*const
//!   crate::service_inspectors::dns::dns::DNSData` (ground :112
//!   `const DNSData& session`, forward decl :62); the getters below read it
//!   through a null-guarded `as_ref()` (documented deviation: ground's
//!   reference is never null; the port guards because `new()` yields null).
//! - `std::vector<snort::SfIp>` (ground :44) — uses the landed `sfip::SfIp`.

use crate::framework::data_bus::DataEvent;
use crate::sfip::sf_ip::SfIp;
use crate::service_inspectors::dns::dns::{
    DNS_HDR_FLAG_AUTHORITATIVE, DNS_HDR_FLAG_RECURSION_AVAIL, DNS_HDR_FLAG_RECURSION_DESIRED,
    DNS_HDR_FLAG_REPLY_CODE_MASK, DNS_HDR_FLAG_RESPONSE, DNS_HDR_FLAG_TRUNCATED, DNS_HDR_FLAG_Z,
    DNS_HDR_FLAG_Z_SHIFT, DNSData,
};
use crate::service_inspectors::dns::dns_rr_decoder_impl::qtype_name;
use crate::protocols::packet::Packet;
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

/// A3.1: the typed-event discriminant for DnsResponseEvent — unique kind 1
/// (0 is the DataEvent untyped default, data_bus.rs:118). The typed-handler
/// bridge (extractor_dns.rs dns_typed_event / dns_num_bridge) checks this
/// BEFORE the guarded cast — the Rust encoding of ground's compile-time
/// static_cast justification (extractor_dns.cc:36-59, the (pub_key, evt_id)
/// subscription pairing).
pub const DNS_RESPONSE_EVENT_KIND: u32 = 1;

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

/// `class_name` (dns_events.cc:34-51) — ground file-static helper.
/// Static class-name map keyed by query class; fallback "UNKNOWN".
pub fn class_name(query_class: u16) -> &'static str {
    match query_class {
        1 => "C_INTERNET",  // RFC 1035
        2 => "C_CSNET",     // RFC 1035
        3 => "C_CHAOS",     // RFC 1035
        4 => "C_HESIOD",    // RFC 1035
        254 => "C_NONE",    // RFC 2136
        255 => "ANY",       // RFC 1035
        // Add more classes as needed
        _ => "UNKNOWN",
    }
}

/// `rcode_name` (dns_events.cc:53-90) — ground file-static helper.
/// Static RCODE-name map (dns_events.cc:55-84); fallback "UNKNOWN" (cc:86-89).
pub fn rcode_name(rcode: u16) -> &'static str {
    match rcode {
        0 => "NOERROR",    // RFC 1035
        1 => "FORMERR",    // RFC 1035
        2 => "SERVFAIL",   // RFC 1035
        3 => "NXDOMAIN",   // RFC 1035, also referred as "Name Error"
        4 => "NOTIMP",     // RFC 1035
        5 => "REFUSED",    // RFC 1035
        6 => "YXDOMAIN",   // RFC 2136, RFC 6672
        7 => "YXRRSET",    // RFC 2136
        8 => "NXRRSET",    // RFC 2136
        9 => "NOTAUTH",    // RFC 2136, RFC 8945
        10 => "NOTZONE",   // RFC 2136
        11 => "DSOTYPENI", // RFC 8490
        12 => "unassigned-12",
        13 => "unassigned-13",
        14 => "unassigned-14",
        15 => "unassigned-15",
        // extended RCODEs below, see
        // https://www.iana.org/assignments/dns-parameters/dns-parameters.xhtml#dns-parameters-6
        16 => "BADVERS",   // RFC 6891, also BADSIG RFC 8945
        17 => "BADKEY",    // RFC 8945
        18 => "BADTIME",   // RFC 8945
        19 => "BADMODE",   // RFC 2930
        20 => "BADNAME",   // RFC 2930
        21 => "BADALG",    // RFC 2930
        22 => "BADTRUNC",  // RFC 8945
        23 => "BADCOOKIE", // RFC 7873
        // Add more RCODEs as needed
        _ => "UNKNOWN",
    }
}

/// `DnsResponseEvent` (dns_events.h:87-121).
/// Inherits from `snort::DataEvent` — the A1 trait; the empty `impl DataEvent`
/// lands below (ground :87-121 overrides NO DataEvent base face); session +
/// packet folded as raw pointers.
pub struct DnsResponseEvent {
    session: *const DNSData, // const DNSData& (ground :112, forward decl :62; A2.5: folded as typed raw pointer)
    packet: *const c_void,   // const Packet* (ground :113)
    // ground :114-117 are `mutable std::string` filled lazily by the getters
    // behind `const std::string&` returns (dns_events.cc:216-266). The port
    // keeps the getters' &str return types (brief Task 3: do not change public
    // signatures; extractor_dns.rs:153-179 wraps them), so the cache folds as
    // UnsafeCell<String> — one-shot fill guarded by the *_set flags below, so
    // no &mut is ever formed while a shared ref can be alive.
    answers: std::cell::UnsafeCell<String>, // mutable std::string (ground :114)
    ttls: std::cell::UnsafeCell<String>,    // mutable std::string (ground :115)
    auth: std::cell::UnsafeCell<String>,    // mutable std::string (ground :116)
    addl: std::cell::UnsafeCell<String>,    // mutable std::string (ground :117)
    answers_set: std::cell::Cell<bool>,     // mutable bool (ground :118)
    auth_set: std::cell::Cell<bool>,        // mutable bool (ground :119)
    addl_set: std::cell::Cell<bool>,        // mutable bool (ground :120)
}

impl DnsResponseEvent {
    /// Port's zero-data convenience ctor (documented deviation: ground has no
    /// default ctor — ground dns_events.h:90 only has `DnsResponseEvent(const
    /// DNSData& ssn, Packet* p)`). Yields a null session; the getters guard
    /// against the null session and return zero/empty values.
    pub fn new() -> Self {
        Self {
            session: std::ptr::null(),
            packet: std::ptr::null(),
            answers: std::cell::UnsafeCell::new(String::new()),
            ttls: std::cell::UnsafeCell::new(String::new()),
            auth: std::cell::UnsafeCell::new(String::new()),
            addl: std::cell::UnsafeCell::new(String::new()),
            answers_set: std::cell::Cell::new(false),
            auth_set: std::cell::Cell::new(false),
            addl_set: std::cell::Cell::new(false),
        }
    }

    /// Ground-faithful ctor: dns_events.h:90
    /// `DnsResponseEvent(const DNSData& ssn, Packet* p) : session(ssn), packet(p)`.
    /// The reference folds as a raw pointer (house precedent: `DNSData.
    /// dns_config: *const DnsConfig`, dns.rs:183).
    pub fn with_session(session: &DNSData, packet: *const Packet) -> Self {
        Self {
            session: session as *const DNSData,
            packet: packet as *const c_void,
            answers: std::cell::UnsafeCell::new(String::new()),
            ttls: std::cell::UnsafeCell::new(String::new()),
            auth: std::cell::UnsafeCell::new(String::new()),
            addl: std::cell::UnsafeCell::new(String::new()),
            answers_set: std::cell::Cell::new(false),
            auth_set: std::cell::Cell::new(false),
            addl_set: std::cell::Cell::new(false),
        }
    }

    /// A2.5: session accessor shared by the wired getters. Ground's
    /// `const DNSData& session` (dns_events.h:112) is never null; the port
    /// guards because `new()` yields a null session (documented deviation).
    /// House precedent for the guarded deref: `DNSData::publish_response`
    /// (dns.rs:193-199).
    #[inline]
    fn session_ref(&self) -> Option<&DNSData> {
        unsafe { self.session.as_ref() }
    }

    /// `get_trans_id` (dns_events.h:92; dns_events.cc:145-148 `session.hdr.id`).
    pub fn get_trans_id(&self) -> u16 {
        match self.session_ref() {
            Some(session) => session.hdr.id,
            None => 0, // documented deviation: null-session guard
        }
    }

    /// `get_query` (dns_events.h:93; dns_events.cc:150-153 `session.resp_query`).
    pub fn get_query(&self) -> &str {
        match self.session_ref() {
            Some(session) => &session.resp_query,
            None => "", // documented deviation: null-session guard
        }
    }

    /// `get_query_class` (dns_events.h:94; dns_events.cc:155-158 `session.curr_q.dns_class`).
    pub fn get_query_class(&self) -> u16 {
        match self.session_ref() {
            Some(session) => session.curr_q.dns_class,
            None => 0, // documented deviation: null-session guard
        }
    }

    /// `get_query_class_name` (dns_events.h:95; dns_events.cc:160-166).
    pub fn get_query_class_name(&self) -> &str {
        match self.session_ref() {
            Some(session) => {
                if session.hdr.questions == 0 {
                    ""
                } else {
                    class_name(session.curr_q.dns_class)
                }
            }
            None => "", // documented deviation: null-session guard
        }
    }

    /// `get_query_type` (dns_events.h:96; dns_events.cc:168-171 `session.curr_q.type`;
    /// ported field is `type_`, dns.rs:54).
    pub fn get_query_type(&self) -> u16 {
        match self.session_ref() {
            Some(session) => session.curr_q.type_,
            None => 0, // documented deviation: null-session guard
        }
    }

    /// `get_query_type_name` (dns_events.h:97; dns_events.cc:173-179,
    /// delegates to `DNSData::qtype_name` -> ported `qtype_name`,
    /// dns_rr_decoder_impl.rs:38).
    pub fn get_query_type_name(&self) -> &str {
        match self.session_ref() {
            Some(session) => {
                if session.hdr.questions == 0 {
                    ""
                } else {
                    qtype_name(session.curr_q.type_)
                }
            }
            None => "", // documented deviation: null-session guard
        }
    }

    /// `get_rcode` (dns_events.h:98; dns_events.cc:181-184
    /// `session.hdr.flags & DNS_HDR_FLAG_REPLY_CODE_MASK`, port flags are u16,
    /// dns.rs:37).
    pub fn get_rcode(&self) -> u8 {
        match self.session_ref() {
            Some(session) => (session.hdr.flags & DNS_HDR_FLAG_REPLY_CODE_MASK) as u8,
            None => 0, // documented deviation: null-session guard
        }
    }

    /// `get_rcode_name` (dns_events.h:99; dns_events.cc:186-189
    /// `rcode_name(get_rcode())`).
    pub fn get_rcode_name(&self) -> &str {
        match self.session_ref() {
            Some(_) => rcode_name(self.get_rcode() as u16),
            None => "", // documented deviation: null-session guard
        }
    }

    /// `get_AA` (dns_events.h:100; dns_events.cc:191-194
    /// `flags & DNS_HDR_FLAG_AUTHORITATIVE`).
    pub fn get_aa(&self) -> bool {
        match self.session_ref() {
            Some(session) => (session.hdr.flags & DNS_HDR_FLAG_AUTHORITATIVE) != 0,
            None => false, // documented deviation: null-session guard
        }
    }

    /// `get_TC` (dns_events.h:101; dns_events.cc:196-199
    /// `flags & DNS_HDR_FLAG_TRUNCATED`).
    pub fn get_tc(&self) -> bool {
        match self.session_ref() {
            Some(session) => (session.hdr.flags & DNS_HDR_FLAG_TRUNCATED) != 0,
            None => false, // documented deviation: null-session guard
        }
    }

    /// `get_RD` (dns_events.h:102; dns_events.cc:201-204
    /// `flags & DNS_HDR_FLAG_RECURSION_DESIRED`).
    pub fn get_rd(&self) -> bool {
        match self.session_ref() {
            Some(session) => (session.hdr.flags & DNS_HDR_FLAG_RECURSION_DESIRED) != 0,
            None => false, // documented deviation: null-session guard
        }
    }

    /// `get_RA` (dns_events.h:103; dns_events.cc:206-209
    /// `flags & DNS_HDR_FLAG_RECURSION_AVAIL`).
    pub fn get_ra(&self) -> bool {
        match self.session_ref() {
            Some(session) => (session.hdr.flags & DNS_HDR_FLAG_RECURSION_AVAIL) != 0,
            None => false, // documented deviation: null-session guard
        }
    }

    /// `get_Z` (dns_events.h:104; dns_events.cc:211-214
    /// `(flags & DNS_HDR_FLAG_Z) >> DNS_HDR_FLAG_Z_SHIFT`).
    pub fn get_z(&self) -> u8 {
        match self.session_ref() {
            Some(session) => ((session.hdr.flags & DNS_HDR_FLAG_Z) >> DNS_HDR_FLAG_Z_SHIFT) as u8,
            None => 0, // documented deviation: null-session guard
        }
    }

    /// Cast the folded `*const c_void` packet field back to `*const Packet`
    /// (ground :113 `const Packet* packet`). Cast precedent:
    /// DnsResponseDataEvents::get_packet (dns_events.rs:135-137).
    #[inline]
    fn packet_ref(&self) -> *const Packet {
        self.packet as *const Packet
    }

    /// Lazy-fill leg shared by get_answers/get_TTLs. Ground dns_events.cc:
    /// `if (!answers_set) { session.get_answers(packet, answers, ttls);
    /// answers_set = true; }` — answers and ttls share ONE flag (:118).
    /// Port: null session -> leave both empty (documented deviation, matches
    /// the new()/getter-guard house style); the DNSData wrapper itself
    /// null-guards the packet (dns.rs get_answers).
    #[inline]
    fn ensure_answers(&self) {
        if self.answers_set.get() {
            return;
        }
        if let Some(session) = self.session_ref() {
            // SAFETY: one-shot fill — this is the only write path and it runs
            // only while answers_set is false; a shared ref to these cells can
            // only be produced by the getters below, which fill first and
            // never write again. DnsResponseEvent is !Sync (raw pointers), so
            // no cross-thread aliasing is possible.
            let answers = unsafe { &mut *self.answers.get() };
            let ttls = unsafe { &mut *self.ttls.get() };
            session.get_answers(self.packet_ref(), answers, ttls);
        }
        self.answers_set.set(true);
    }

    /// `get_answers` (dns_events.h:105; dns_events.cc:216-224).
    pub fn get_answers(&self) -> &str {
        self.ensure_answers();
        // SAFETY: see ensure_answers — no &mut can be formed after the fill.
        unsafe { &*self.answers.get() }
    }

    /// `get_TTLs` (dns_events.h:106; dns_events.cc:226-234).
    pub fn get_ttls(&self) -> &str {
        self.ensure_answers();
        // SAFETY: see ensure_answers — no &mut can be formed after the fill.
        unsafe { &*self.ttls.get() }
    }

    /// `get_rejected` (dns_events.h:107; dns_events.cc:236-246, ground logic
    /// verbatim).
    pub fn get_rejected(&self) -> bool {
        match self.session_ref() {
            Some(session) => {
                if session.hdr.flags & DNS_HDR_FLAG_RESPONSE != 0 {
                    if session.hdr.flags & DNS_HDR_FLAG_REPLY_CODE_MASK != 0
                        && session.hdr.questions == 0
                    {
                        return true;
                    }
                    if session.hdr.answers == 0
                        && session.hdr.authorities == 0
                        && session.hdr.additionals == 0
                    {
                        return true;
                    }
                }
                false
            }
            // documented deviation: null-session guard
            None => false,
        }
    }

    /// `get_auth` (dns_events.h:108; dns_events.cc:248-256).
    pub fn get_auth(&self) -> &str {
        if !self.auth_set.get() {
            if let Some(session) = self.session_ref() {
                // SAFETY: one-shot fill guarded by auth_set; same reasoning as
                // ensure_answers.
                let auth = unsafe { &mut *self.auth.get() };
                session.get_auth(self.packet_ref(), auth);
            }
            self.auth_set.set(true);
        }
        // SAFETY: see above — no &mut can be formed after the fill.
        unsafe { &*self.auth.get() }
    }

    /// `get_addl` (dns_events.h:109; dns_events.cc:258-266).
    pub fn get_addl(&self) -> &str {
        if !self.addl_set.get() {
            if let Some(session) = self.session_ref() {
                // SAFETY: one-shot fill guarded by addl_set; same reasoning as
                // ensure_answers.
                let addl = unsafe { &mut *self.addl.get() };
                session.get_addl(self.packet_ref(), addl);
            }
            self.addl_set.set(true);
        }
        // SAFETY: see above — no &mut can be formed after the fill.
        unsafe { &*self.addl.get() }
    }
}

/// A2: ground dns_events.h:87-121 overrides NO DataEvent base face — the
/// impl keeps the trait defaults (data_bus.h:55-67: get_packet/get_data/
/// get_data_with_len/get_normalized_data all return null/0). This is what lets
/// a DnsResponseEvent be published as `&mut dyn DataEvent` on the A1 bus.
/// A3.1: the ONE addition — event_kind() discriminates the typed event for
/// the bridge (data_bus.rs:112-118, extractor_dns.cc:36-59 static_cast
/// justification); the base faces stay at trait defaults (ground :87-121
/// overrides none).
impl DataEvent for DnsResponseEvent {
    /// The path adjustment (brief Task 2): DNS_RESPONSE_EVENT_KIND lives in
    /// THIS module (dns_events.rs), so the const rides bare — no `super::`.
    fn event_kind(&self) -> u32 {
        DNS_RESPONSE_EVENT_KIND
    }
}
