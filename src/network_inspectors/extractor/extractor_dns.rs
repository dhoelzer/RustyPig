//! extractor_dns field getters — ported from network_inspectors/extractor/
//! extractor_dns.cc:36-163 (the static field getters + field maps).
//!
//! GROUND PATTERN (extractor_dns.cc:36-163):
//!   19 static getters reading DnsResponseEvent/Flow, registered into
//!   2 field maps (sub_num_getters, sub_buf_getters) consumed by the
//!   DnsResponseExtractor ctor's append() loop (cc:167-186).
//!
//! SLICE SCOPE (unit 15, the unit-12/13/14 pattern): the getters + field
//! maps ONLY, taking &DnsResponseEvent / &Flow directly. The event-dispatch
//! machinery (the ctor's append() loop, internal_tinit, handle(),
//! get_field_names, subscribe_global/DataBus wiring, DataEvent->typed-event
//! downcast) is a separate design wall — NOT ported here (same wall as
//! units 12/13/14).
//!
//! SIGNATURE CONVENTION (unit 12): the ground's `const DataEvent*` and
//! `const Flow*` params are dropped; each getter takes the typed value it
//! actually reads. No downcast is invented.
//!
//! DEVIATIONS:
//! - The port's DnsResponseEvent getters are STUBS returning 0/""/false
//!   (the event's own C integration is unlanded), so the getters here are
//!   delegation faces — the twin asserts delegation identity, not
//!   non-zero values (unit 12 convention).
//! - The ground's bool getters (get_AA/get_TC/get_RD/get_RA/get_rejected,
//!   cc:102-120, :132-135) render as "T"/"F" char* at the ground boundary;
//!   the port keeps bool — the "T"/"F" rendering rides the dispatch layer
//!   (out of scope), so the faces stay typed.
//! - The ground's buf getters end in .c_str(); the port's faces are &str
//!   and the C-string leg rides the dispatch boundary (unit 12
//!   convention).
//! - The ground's maps are heterogeneous-signature fn tables; the port's
//!   value dispatch rides the ctor (out of scope), so the maps are
//!   ORDERED (name, tag) tables — ground key order + membership verbatim,
//!   value dispatch deferred with the ctor's append() loop.
//! - get_proto: ground pkttype_to_protocol (cc:70-74) is a 2-entry map
//!   {TCP, UDP} only. The port's Flow::pkt_type is u8 (flow.rs:242) with
//!   the ground discriminants (IP=1, TCP=2, UDP=3, ICMP=4 —
//!   decode_data.h:45-48, cross-checked against the port's own
//!   decode_data.rs:13-23). Same corrected-discriminant convention as
//!   extractor_conn.rs (unit-15-fix 22efd232): local PKT_TYPE_TCP=2,
//!   PKT_TYPE_UDP=3, 2-entry table. IP/ICMP are NOT in the dns map.

use crate::flow::flow::Flow;
use crate::pub_sub::dns_events::DnsResponseEvent;

// Ground PktType discriminants (framework/decode_data.h:45-48:
// NONE, IP, TCP, UDP, ICMP, USER, FILE, PDU, MAX — implicit uint8_t
// discriminants) — trusted fact, cross-checked against the port's own
// decode_data.rs:13-23 PktType: IP=1, TCP=2, UDP=3, ICMP=4. The dns
// pkttype_to_protocol map (cc:70-74) carries TCP/UDP ONLY.
/// ground: PktType::TCP (discriminant 2)
pub const PKT_TYPE_TCP: u8 = 2;
/// ground: PktType::UDP (discriminant 3)
pub const PKT_TYPE_UDP: u8 = 3;

/// Ground cc:70-74: pkttype_to_protocol — 2 entries, ground order TCP/UDP.
/// IP/ICMP are NOT members of the dns map (unlike extractor_conn's 4-entry
/// table).
pub const PKTTYPE_TO_PROTOCOL: [(u8, &'static str); 2] =
    [(PKT_TYPE_TCP, "TCP"), (PKT_TYPE_UDP, "UDP")];

// --- Group A: the numeric getters (ground cc:36-58) ---
// Ground returns uint64_t; the port faces are u16/u8, cast `as u64` at the
// ground's return boundary.

/// Ground cc:36-39: get_trans_id -> DnsResponseEvent::get_trans_id()
pub fn get_trans_id(ev: &DnsResponseEvent) -> u64 {
    ev.get_trans_id() as u64
}

/// Ground cc:41-44: get_qclass -> DnsResponseEvent::get_query_class()
/// (NAME: ground qclass, port get_query_class)
pub fn get_qclass(ev: &DnsResponseEvent) -> u64 {
    ev.get_query_class() as u64
}

/// Ground cc:46-49: get_qtype -> DnsResponseEvent::get_query_type()
/// (NAME: ground qtype, port get_query_type)
pub fn get_qtype(ev: &DnsResponseEvent) -> u64 {
    ev.get_query_type() as u64
}

/// Ground cc:51-54: get_rcode -> DnsResponseEvent::get_rcode()
pub fn get_rcode(ev: &DnsResponseEvent) -> u64 {
    ev.get_rcode() as u64
}

/// Ground cc:56-59: get_Z -> DnsResponseEvent::get_Z()
/// (NAME: ground Z, port get_z)
#[allow(non_snake_case)]
pub fn get_Z(ev: &DnsResponseEvent) -> u64 {
    ev.get_z() as u64
}

// --- Group B: the buf getters (ground cc:76-145) ---

/// Ground cc:76-80: get_proto — pkttype_to_protocol lookup (cc:70-74,
/// TCP/UDP only); unknown pkt_type yields "". Takes &Flow, NOT the event.
pub fn get_proto(f: &Flow) -> &'static str {
    PKTTYPE_TO_PROTOCOL
        .iter()
        .find(|(t, _)| *t == f.pkt_type)
        .map(|(_, name)| *name)
        .unwrap_or("")
}

/// Ground cc:82-85: get_query -> DnsResponseEvent::get_query().c_str()
pub fn get_query(ev: &DnsResponseEvent) -> &str {
    ev.get_query()
}

/// Ground cc:87-90: get_qclass_name -> DnsResponseEvent::get_query_class_name()
pub fn get_qclass_name(ev: &DnsResponseEvent) -> &str {
    ev.get_query_class_name()
}

/// Ground cc:92-95: get_qtype_name -> DnsResponseEvent::get_query_type_name()
pub fn get_qtype_name(ev: &DnsResponseEvent) -> &str {
    ev.get_query_type_name()
}

/// Ground cc:97-100: get_rcode_name -> DnsResponseEvent::get_rcode_name()
pub fn get_rcode_name(ev: &DnsResponseEvent) -> &str {
    ev.get_rcode_name()
}

/// Ground cc:102-105: get_AA -> DnsResponseEvent::get_AA() (DEVIATION:
/// port keeps bool; the "T"/"F" rendering rides the dispatch layer).
#[allow(non_snake_case)]
pub fn get_AA(ev: &DnsResponseEvent) -> bool {
    ev.get_aa()
}

/// Ground cc:107-110: get_TC -> DnsResponseEvent::get_TC() (bool, as above)
#[allow(non_snake_case)]
pub fn get_TC(ev: &DnsResponseEvent) -> bool {
    ev.get_tc()
}

/// Ground cc:112-115: get_RD -> DnsResponseEvent::get_RD() (bool, as above)
#[allow(non_snake_case)]
pub fn get_RD(ev: &DnsResponseEvent) -> bool {
    ev.get_rd()
}

/// Ground cc:117-120: get_RA -> DnsResponseEvent::get_RA() (bool, as above)
#[allow(non_snake_case)]
pub fn get_RA(ev: &DnsResponseEvent) -> bool {
    ev.get_ra()
}

/// Ground cc:122-125: get_answers -> DnsResponseEvent::get_answers().c_str()
pub fn get_answers(ev: &DnsResponseEvent) -> &str {
    ev.get_answers()
}

/// Ground cc:127-130: get_TTLs -> DnsResponseEvent::get_TTLs().c_str()
/// (NAME: ground TTLs, port get_ttls)
#[allow(non_snake_case)]
pub fn get_TTLs(ev: &DnsResponseEvent) -> &str {
    ev.get_ttls()
}

/// Ground cc:132-135: get_rejected -> DnsResponseEvent::get_rejected()
/// (bool, as above)
pub fn get_rejected(ev: &DnsResponseEvent) -> bool {
    ev.get_rejected()
}

/// Ground cc:137-140: get_auth -> DnsResponseEvent::get_auth().c_str()
pub fn get_auth(ev: &DnsResponseEvent) -> &str {
    ev.get_auth()
}

/// Ground cc:142-145: get_addl -> DnsResponseEvent::get_addl().c_str()
pub fn get_addl(ev: &DnsResponseEvent) -> &str {
    ev.get_addl()
}

// --- the field maps (ground cc:61-68, cc:147-163) ---
//
// DEVIATION: the ground's maps are map<string, NumGetFn/BufGetFn> tables of
// heterogeneous signatures. The port's value dispatch rides the ctor's
// append() loop (out of scope), so these are ordered (name, tag) tables:
// ground key ORDER + MEMBERSHIP verbatim; the tag identifies which getter
// the dispatch layer will call.

/// Value tag for the sub_num_getters/sub_buf_getters dispatch layer.
/// Each variant names the getter the append() loop will dispatch to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExtractorDnsGetter {
    TransId,
    Qclass,
    Qtype,
    Rcode,
    Z,
    Proto,
    Query,
    QclassName,
    QtypeName,
    RcodeName,
    AA,
    TC,
    RD,
    RA,
    Answers,
    TTLs,
    Rejected,
    Auth,
    Addl,
}

/// Ground cc:61-68: sub_num_getters — 5 entries, ground order:
/// trans_id, qclass, qtype, rcode, Z.
pub fn sub_num_getters() -> Vec<(&'static str, ExtractorDnsGetter)> {
    vec![
        ("trans_id", ExtractorDnsGetter::TransId),
        ("qclass", ExtractorDnsGetter::Qclass),
        ("qtype", ExtractorDnsGetter::Qtype),
        ("rcode", ExtractorDnsGetter::Rcode),
        ("Z", ExtractorDnsGetter::Z),
    ]
}

/// Ground cc:147-163: sub_buf_getters — 14 entries, ground order:
/// proto, query, qclass_name, qtype_name, rcode_name, AA, TC, RD, RA,
/// answers, TTLs, rejected, auth, addl.
pub fn sub_buf_getters() -> Vec<(&'static str, ExtractorDnsGetter)> {
    vec![
        ("proto", ExtractorDnsGetter::Proto),
        ("query", ExtractorDnsGetter::Query),
        ("qclass_name", ExtractorDnsGetter::QclassName),
        ("qtype_name", ExtractorDnsGetter::QtypeName),
        ("rcode_name", ExtractorDnsGetter::RcodeName),
        ("AA", ExtractorDnsGetter::AA),
        ("TC", ExtractorDnsGetter::TC),
        ("RD", ExtractorDnsGetter::RD),
        ("RA", ExtractorDnsGetter::RA),
        ("answers", ExtractorDnsGetter::Answers),
        ("TTLs", ExtractorDnsGetter::TTLs),
        ("rejected", ExtractorDnsGetter::Rejected),
        ("auth", ExtractorDnsGetter::Auth),
        ("addl", ExtractorDnsGetter::Addl),
    ]
}