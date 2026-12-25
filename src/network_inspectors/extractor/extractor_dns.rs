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
use crate::framework::data_bus::DataEvent;
use crate::network_inspectors::extractor::extractor_enums::{ServiceType, ServiceValue};
use crate::network_inspectors::extractor::extractors::{BufGetFn, ExtractorEvent, NumGetFn};
use crate::pub_sub::dns_events::{DNS_RESPONSE_EVENT_KIND, DnsResponseEvent};
use std::cell::RefCell;
use std::ffi::{CString, c_char};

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

// ---------------------------------------------------------------------
// A3.1 — the typed-handler bridge (the ground static_cast, guarded).
// ---------------------------------------------------------------------

/// The guarded cast (brief Task 4): the ground static_cast justification,
/// guarded by the event_kind discriminant. Ground's getters each do
/// `static_cast<const DnsResponseEvent*>(event)` inside the NumGetFn (cc:36-59),
/// justified by the (pub_key, evt_id) subscription pairing (cc:183-184:
/// subscribe_global(dns_pub_key, DnsEventIds::DNS_RESPONSE, ...)) — the cast
/// has NO runtime check in C++ (UB if mismatched).
///
/// SAFETY: callers MUST have checked `e.event_kind() == DNS_RESPONSE_EVENT_KIND`
/// BEFORE the cast (the discriminant is the safe Rust equivalent of the ground's
/// compile-time cast justification — data_bus.rs:112-118). A mismatched event
/// returns the type's default (0), where ground's cast would be UB.
///
/// DEVIATION (brief Task 4 template): the brief's `dns_num_bridge` returns a
/// `fn(&dyn DataEvent, &Flow) -> u64` built from a closure capturing `f`; a
/// capturing closure CANNOT coerce to a fn pointer (E0308, empirically
/// confirmed). The factory therefore rides `impl Fn` (dns_num_bridge below),
/// and the DataField population path rides the non-capturing shim fns below
/// (DataField.get IS a fn-pointer seat, extractors.rs:134).
pub fn dns_num_guard(f: fn(&DnsResponseEvent) -> u64, e: &dyn DataEvent, _flow: &Flow) -> u64 {
    if e.event_kind() == DNS_RESPONSE_EVENT_KIND {
        // SAFETY: event_kind() == DNS_RESPONSE_EVENT_KIND checked above; the
        // bus hands the dns extractor ONLY DnsResponseEvent on (dns_pub_key,
        // DNS_RESPONSE) (cc:183-184), so the wide ptr IS a DnsResponseEvent.
        let typed = unsafe { &*(e as *const dyn DataEvent as *const DnsResponseEvent) };
        f(typed)
    } else {
        0 // the guard leg: mismatched kind -> ground's cast would be UB
    }
}

/// The settled bridge factory (brief Task 4 template shape). DEVIATION: the
/// return rides `impl Fn` instead of `fn` — a closure capturing `f` cannot be
/// coerced to a fn pointer (E0308: "closures can only be coerced to `fn` types
/// if they do not capture any variables"). The fn-pointer seat for DataField
/// population is carried by the non-capturing shims below.
pub fn dns_num_bridge(f: fn(&DnsResponseEvent) -> u64) -> impl Fn(&dyn DataEvent, &Flow) -> u64 {
    move |e: &dyn DataEvent, flow: &Flow| dns_num_guard(f, e, flow)
}

// --- the non-capturing fn-pointer shims (the DataField seat) ---
// Each is `dns_num_guard(<typed getter>, e, flow)` — the guarded cast body
// inlined so the fn can ride a fn-pointer seat (extractors.rs:134 NumGetFn).

/// cc:36-39 get_trans_id — guarded-cast shim.
pub fn dns_bridge_trans_id(e: &dyn DataEvent, flow: &Flow) -> u64 {
    dns_num_guard(get_trans_id, e, flow)
}
/// cc:41-44 get_qclass — guarded-cast shim.
pub fn dns_bridge_qclass(e: &dyn DataEvent, flow: &Flow) -> u64 {
    dns_num_guard(get_qclass, e, flow)
}
/// cc:46-49 get_qtype — guarded-cast shim.
pub fn dns_bridge_qtype(e: &dyn DataEvent, flow: &Flow) -> u64 {
    dns_num_guard(get_qtype, e, flow)
}
/// cc:51-54 get_rcode — guarded-cast shim.
pub fn dns_bridge_rcode(e: &dyn DataEvent, flow: &Flow) -> u64 {
    dns_num_guard(get_rcode, e, flow)
}
/// cc:56-59 get_Z — guarded-cast shim.
#[allow(non_snake_case)]
pub fn dns_bridge_Z(e: &dyn DataEvent, flow: &Flow) -> u64 {
    dns_num_guard(get_Z, e, flow)
}

/// The 5-entry dns num getter table (name + guarded-cast fn) — the port ride
/// of ground's sub_num_getters map (cc:61-68): names/order verbatim
/// trans_id, qclass, qtype, rcode, Z. The value fns are the non-capturing
/// shims above (the fn-pointer seat ride). DEVIATION: ground's map values are
/// heterogeneous-signature fn tables consumed by the ctor's append() loop;
/// the port rides the (name, NumGetFn) table + ExtractorEvent::append (the
/// brief's Task 4 minimal template).
pub static DNS_NUM_GETTER_FIELDS: [(&str, NumGetFn); 5] = [
    ("trans_id", dns_bridge_trans_id),
    ("qclass", dns_bridge_qclass),
    ("qtype", dns_bridge_qtype),
    ("rcode", dns_bridge_rcode),
    ("Z", dns_bridge_Z),
];

// ---------------------------------------------------------------------
// A3.2 — the dns buf-getter bridge (ground cc:76-145, cc:147-163).
// ---------------------------------------------------------------------

thread_local! {
    /// A3.2 buf-bridge scratch: owns the NUL-terminated bytes behind the
    /// *const c_char each dns buf getter hands log() during dns_handle_typed.
    /// ONE CString at a time, reset per getter call; log() reads each pointer
    /// immediately after its getter (extractors.rs:592-599), so the contents
    /// outlive every read.
    static DNS_BUF_CSTR: RefCell<Option<CString>> = RefCell::new(None);
}

/// Convert `s` to a *const c_char valid until the NEXT dns_buf_* call on this
/// thread. DNS tab-strings never contain interior NUL, so CString::new only
/// fails on an interior NUL (absent in practice); unwrap_or_default yields ""
/// there (the ground's .c_str() would truncate at the NUL — same empty-ish end).
fn dns_buf_cstr(s: &str) -> *const c_char {
    DNS_BUF_CSTR.with(|seat| {
        let cs = CString::new(s).unwrap_or_default();
        let ptr = cs.as_ptr();
        *seat.borrow_mut() = Some(cs);
        ptr
    })
}

/// cc:76-80 get_proto — Flow-only (no event cast; ground reads f->pkt_type
/// through pkttype_to_protocol, cc:70-74); unknown pkt_type -> "".
fn dns_buf_proto(_event: &dyn DataEvent, flow: &Flow) -> *const c_char {
    dns_buf_cstr(get_proto(flow))
}

/// cc:82-85 get_query — guarded-cast buf shim.
fn dns_buf_query(event: &dyn DataEvent, _flow: &Flow) -> *const c_char {
    if event.event_kind() == DNS_RESPONSE_EVENT_KIND {
        // SAFETY: kind checked above; the bus hands the dns extractor ONLY
        // DnsResponseEvent on (dns_pub_key, DNS_RESPONSE) (cc:183-184).
        let typed = unsafe { &*(event as *const dyn DataEvent as *const DnsResponseEvent) };
        dns_buf_cstr(get_query(typed))
    } else {
        dns_buf_cstr("") // guard leg: mismatched kind -> empty
    }
}

/// cc:87-90 get_qclass_name — guarded-cast buf shim.
fn dns_buf_qclass_name(event: &dyn DataEvent, _flow: &Flow) -> *const c_char {
    if event.event_kind() == DNS_RESPONSE_EVENT_KIND {
        // SAFETY: kind checked above; see dns_buf_query (cc:183-184).
        let typed = unsafe { &*(event as *const dyn DataEvent as *const DnsResponseEvent) };
        dns_buf_cstr(get_qclass_name(typed))
    } else {
        dns_buf_cstr("") // guard leg: mismatched kind -> empty
    }
}

/// cc:92-95 get_qtype_name — guarded-cast buf shim.
fn dns_buf_qtype_name(event: &dyn DataEvent, _flow: &Flow) -> *const c_char {
    if event.event_kind() == DNS_RESPONSE_EVENT_KIND {
        // SAFETY: kind checked above; see dns_buf_query (cc:183-184).
        let typed = unsafe { &*(event as *const dyn DataEvent as *const DnsResponseEvent) };
        dns_buf_cstr(get_qtype_name(typed))
    } else {
        dns_buf_cstr("") // guard leg: mismatched kind -> empty
    }
}

/// cc:97-100 get_rcode_name — guarded-cast buf shim.
fn dns_buf_rcode_name(event: &dyn DataEvent, _flow: &Flow) -> *const c_char {
    if event.event_kind() == DNS_RESPONSE_EVENT_KIND {
        // SAFETY: kind checked above; see dns_buf_query (cc:183-184).
        let typed = unsafe { &*(event as *const dyn DataEvent as *const DnsResponseEvent) };
        dns_buf_cstr(get_rcode_name(typed))
    } else {
        dns_buf_cstr("") // guard leg: mismatched kind -> empty
    }
}

/// cc:102-105 get_AA — guarded-cast buf shim; ground renders bool "T"/"F".
#[allow(non_snake_case)]
fn dns_buf_AA(event: &dyn DataEvent, _flow: &Flow) -> *const c_char {
    if event.event_kind() == DNS_RESPONSE_EVENT_KIND {
        // SAFETY: kind checked above; see dns_buf_query (cc:183-184).
        let typed = unsafe { &*(event as *const dyn DataEvent as *const DnsResponseEvent) };
        dns_buf_cstr(if get_AA(typed) { "T" } else { "F" })
    } else {
        dns_buf_cstr("F") // guard leg: mismatched kind -> ground's cast is UB; "F"
    }
}

/// cc:107-110 get_TC — guarded-cast buf shim; ground renders bool "T"/"F".
#[allow(non_snake_case)]
fn dns_buf_TC(event: &dyn DataEvent, _flow: &Flow) -> *const c_char {
    if event.event_kind() == DNS_RESPONSE_EVENT_KIND {
        // SAFETY: kind checked above; see dns_buf_query (cc:183-184).
        let typed = unsafe { &*(event as *const dyn DataEvent as *const DnsResponseEvent) };
        dns_buf_cstr(if get_TC(typed) { "T" } else { "F" })
    } else {
        dns_buf_cstr("F") // guard leg: mismatched kind -> ground's cast is UB; "F"
    }
}

/// cc:112-115 get_RD — guarded-cast buf shim; ground renders bool "T"/"F".
#[allow(non_snake_case)]
fn dns_buf_RD(event: &dyn DataEvent, _flow: &Flow) -> *const c_char {
    if event.event_kind() == DNS_RESPONSE_EVENT_KIND {
        // SAFETY: kind checked above; see dns_buf_query (cc:183-184).
        let typed = unsafe { &*(event as *const dyn DataEvent as *const DnsResponseEvent) };
        dns_buf_cstr(if get_RD(typed) { "T" } else { "F" })
    } else {
        dns_buf_cstr("F") // guard leg: mismatched kind -> ground's cast is UB; "F"
    }
}

/// cc:117-120 get_RA — guarded-cast buf shim; ground renders bool "T"/"F".
#[allow(non_snake_case)]
fn dns_buf_RA(event: &dyn DataEvent, _flow: &Flow) -> *const c_char {
    if event.event_kind() == DNS_RESPONSE_EVENT_KIND {
        // SAFETY: kind checked above; see dns_buf_query (cc:183-184).
        let typed = unsafe { &*(event as *const dyn DataEvent as *const DnsResponseEvent) };
        dns_buf_cstr(if get_RA(typed) { "T" } else { "F" })
    } else {
        dns_buf_cstr("F") // guard leg: mismatched kind -> ground's cast is UB; "F"
    }
}

/// cc:122-125 get_answers — guarded-cast buf shim.
fn dns_buf_answers(event: &dyn DataEvent, _flow: &Flow) -> *const c_char {
    if event.event_kind() == DNS_RESPONSE_EVENT_KIND {
        // SAFETY: kind checked above; see dns_buf_query (cc:183-184).
        let typed = unsafe { &*(event as *const dyn DataEvent as *const DnsResponseEvent) };
        dns_buf_cstr(get_answers(typed))
    } else {
        dns_buf_cstr("") // guard leg: mismatched kind -> empty
    }
}

/// cc:127-130 get_TTLs — guarded-cast buf shim.
#[allow(non_snake_case)]
fn dns_buf_TTLs(event: &dyn DataEvent, _flow: &Flow) -> *const c_char {
    if event.event_kind() == DNS_RESPONSE_EVENT_KIND {
        // SAFETY: kind checked above; see dns_buf_query (cc:183-184).
        let typed = unsafe { &*(event as *const dyn DataEvent as *const DnsResponseEvent) };
        dns_buf_cstr(get_TTLs(typed))
    } else {
        dns_buf_cstr("") // guard leg: mismatched kind -> empty
    }
}

/// cc:132-135 get_rejected — guarded-cast buf shim; ground renders bool "T"/"F".
fn dns_buf_rejected(event: &dyn DataEvent, _flow: &Flow) -> *const c_char {
    if event.event_kind() == DNS_RESPONSE_EVENT_KIND {
        // SAFETY: kind checked above; see dns_buf_query (cc:183-184).
        let typed = unsafe { &*(event as *const dyn DataEvent as *const DnsResponseEvent) };
        dns_buf_cstr(if get_rejected(typed) { "T" } else { "F" })
    } else {
        dns_buf_cstr("F") // guard leg: mismatched kind -> ground's cast is UB; "F"
    }
}

/// cc:137-140 get_auth — guarded-cast buf shim.
fn dns_buf_auth(event: &dyn DataEvent, _flow: &Flow) -> *const c_char {
    if event.event_kind() == DNS_RESPONSE_EVENT_KIND {
        // SAFETY: kind checked above; see dns_buf_query (cc:183-184).
        let typed = unsafe { &*(event as *const dyn DataEvent as *const DnsResponseEvent) };
        dns_buf_cstr(get_auth(typed))
    } else {
        dns_buf_cstr("") // guard leg: mismatched kind -> empty
    }
}

/// cc:142-145 get_addl — guarded-cast buf shim.
fn dns_buf_addl(event: &dyn DataEvent, _flow: &Flow) -> *const c_char {
    if event.event_kind() == DNS_RESPONSE_EVENT_KIND {
        // SAFETY: kind checked above; see dns_buf_query (cc:183-184).
        let typed = unsafe { &*(event as *const dyn DataEvent as *const DnsResponseEvent) };
        dns_buf_cstr(get_addl(typed))
    } else {
        dns_buf_cstr("") // guard leg: mismatched kind -> empty
    }
}

/// The 14-entry dns buf getter table (name + guarded-cast fn) — the port ride
/// of ground's sub_buf_getters map (cc:147-163): names/order verbatim.
pub static DNS_BUF_GETTER_FIELDS: [(&str, BufGetFn); 14] = [
    ("proto", dns_buf_proto),
    ("query", dns_buf_query),
    ("qclass_name", dns_buf_qclass_name),
    ("qtype_name", dns_buf_qtype_name),
    ("rcode_name", dns_buf_rcode_name),
    ("AA", dns_buf_AA),
    ("TC", dns_buf_TC),
    ("RD", dns_buf_RD),
    ("RA", dns_buf_RA),
    ("answers", dns_buf_answers),
    ("TTLs", dns_buf_TTLs),
    ("rejected", dns_buf_rejected),
    ("auth", dns_buf_auth),
    ("addl", dns_buf_addl),
];

/// Ground extractor_dns.cc:194-209 DnsResponseExtractor::handle — filter,
/// then log the field maps. The port's dns field maps are TAG tables; this
/// unit builds a minimal ExtractorEvent with num_fields from the
/// typed getters (A3.1) and buf_fields from the 14-entry buf bridge
/// (A3.2: the dns_buf_* shims + DNS_BUF_GETTER_FIELDS above; the ground's
/// buf getters end in .c_str() (cc:82-145) — the C-string leg rides the
/// per-call-reset DNS_BUF_CSTR seat, valid because log()'s BufField branch
/// reads each pointer immediately after its getter, extractors.rs:592-599)
/// and logs both (the brief's Task 2). Full tag-table->DataField population
/// for the remaining vectors (nts/sip/dbl/str) stays DEFERRED.
///
/// DEVIATIONS:
/// - the ground ctor's append loop (cc:169-186) covers nts/sip/num/sub_num/
///   sub_buf; the minimal template populates num_fields (A3.1) + buf_fields
///   (A3.2).
/// - `extractor_stats.total_events++` (cc:202) — the Extractor stats seat is
///   NOT ported; DEFERRED.
/// - the ground's Profile guard (cc:196) — the perf-stats seat is NOT
///   ported; DEFERRED.
/// - filter->log borrow dance: the ground's `Flow*` is one pointer; the port's
///   filter mutates flow (the data_log_filtering_state bit-set) and log reads
///   it immutably — the mutable borrow ends before the immutable re-borrow.
pub fn dns_handle_typed(event: &mut dyn DataEvent, flow: Option<&mut Flow>) {
    // cc:198-199  if (!filter(flow)) return; — the top-level kind guard rides
    // the same discriminant (the typed handler checks BEFORE the cast).
    if event.event_kind() != DNS_RESPONSE_EVENT_KIND {
        return;
    }

    // The minimal template: build the ExtractorEvent, populate num_fields
    // from the 5-entry bridge table via the ground ctor's append() pattern
    // (cc:169-186, minimal slice: sub_num only).
    let mut ev = ExtractorEvent::new(ServiceType::from_value(ServiceValue::Dns), true, 0);
    for (name, _) in sub_num_getters() {
        ExtractorEvent::append(&mut ev.num_fields, &DNS_NUM_GETTER_FIELDS, name);
    }
    // A3.2: populate buf_fields from the 14-entry buf bridge table via the
    // SAME append pattern (cc:169-186, slice: sub_num + sub_buf); log()'s
    // BufField branch (extractors.rs:592-599) then logs them — no logging
    // code here.
    for (name, _) in sub_buf_getters() {
        ExtractorEvent::append(&mut ev.buf_fields, &DNS_BUF_GETTER_FIELDS, name);
    }

    // cc:198-199  if (!filter(flow)) return; — filter mutates flow's
    // data_log_filtering_state seat (extractors.rs:504-542).
    let mut flow = flow;
    let passed = match &mut flow {
        Some(f) => ev.filter(Some(f)),
        None => false,
    };
    if !passed {
        return;
    }
    let Some(flow_ref) = flow.as_ref() else {
        return;
    };

    // cc:201-207  extractor_stats.total_events++; logger->open_record();
    // log(nts_fields, &event, flow); log(sip_fields, &event, flow);
    // log(num_fields, &event, flow); — the port's log() iterates the six
    // vectors in one call and bundles open_record (see log()'s deviations);
    // the empty vectors ride no-ops.
    ev.log(event, flow_ref);
    // cc:208  logger->close_record(*log_id); — DOCUMENTED-DEFERRED (the
    // Connector::ID seat, cc:164, is not landed; brief Task 3b).
}

// ============================================================================
// A3.9 — the DnsResponseExtractor handler class (ground extractor_dns.cc:167-186
// + extractor_dns.h:25). Unblocked by the A3.5-A3.8 handler-class +
// service-factory idiom.
//
// SHAPE: composition seat over the base ExtractorEvent. The ctor runs the base
// append-loop + subscribes one `Resp` handler on dns_pub_key (DNS_RESPONSE).
//
// DEVIATIONS (all cited):
//   - The ground's `Extractor& i` owner seat rides nothing (A3.5 wall).
//   - The sub_num/sub_buf append legs (cc:177-180) are a WALL: the port's dns
//     getters are (name, ExtractorDnsGetter) tables (extractor_dns.rs:221-247),
//     NOT `fn(&dyn DataEvent, &Flow) -> Ret`, so they have no DataField target
//     (LAW #37). Only the three BASE append legs (nts/sip/num) are wired.
//   - The Resp handler's owner leg + record emission ride nothing (A3.3c-y
//     typed-handler idiom; handle() leg is a separate unit).
//   - The subscribe_global 4th arg (SnortConfig) threads through GLOBAL_DBUS.
//   - dns_pub_key num_ids = 2 (ground DnsEventIds::num_ids; dns_events.h:58).
// ============================================================================

use crate::framework::data_bus::{DataBus, DataHandler, PubKey};
use crate::network_inspectors::extractor::extractors::{NUM_GETTERS, SIP_GETTERS, NTS_GETTERS};
use crate::pub_sub::dns_events::DnsEventIds;

/// Ground extractor_dns.cc:167-186 + extractor_dns.h:25. Composition seat over
/// the base ExtractorEvent (the ground's inheritance has no Rust equivalent).
pub struct DnsResponseExtractor {
    /// The base ExtractorEvent (service_type/pick_by_default/tenant_id +
    /// nts_fields/sip_fields/num_fields/...).
    pub base: ExtractorEvent,
    /// The Resp DataHandler box, boxed for the subscribe_global call.
    pub resp: Option<Box<DnsRespHandler>>,
}

/// Ground extractor_dns.h `using Resp = Handler<DnsResponseExtractor>;` + the
/// generic Handler<T> template (extractors.h:92-97). The port's typed-handler
/// idiom is a concrete DataHandler struct with a callable handle seat (A3.3c-y);
/// the owner leg is a documented wall.
pub struct DnsRespHandler {
    module_name: *const i8,
}

impl DnsRespHandler {
    pub fn new(module_name: *const i8) -> Self {
        Self { module_name }
    }
}

impl DataHandler for DnsRespHandler {
    fn handle(&mut self, _event: &mut dyn DataEvent, _flow: *mut std::ffi::c_void) {}
}

impl DnsResponseExtractor {
    /// Ground extractor_dns.cc:167-185 the ctor. DEVIATIONS: the `Extractor&`
    /// owner seat rides nothing (block header); the sub-getter append legs are
    /// a documented wall (block header — LAW #37).
    pub fn new(tenant: u32, fields: &[String]) -> Self {
        // cc:168  : ExtractorEvent(ServiceType::DNS, i, t)
        // ServiceType::DNS rides ServiceType::new() (the port's ServiceType has
        // no DNS const face; new() is the default seat — cited deviation).
        let base = ExtractorEvent::new(
            crate::network_inspectors::extractor::extractor_enums::ServiceType::new(),
            false,
            tenant,
        );

        let mut ex = DnsResponseExtractor { base, resp: None };

        // cc:170-181  for (const auto& f : fields) { append(nts/sip/num, ...) }
        // The three base append legs ride the landed getter maps. The sub legs
        // are a documented wall (block header — LAW #37).
        for f in fields {
            if ExtractorEvent::append(&mut ex.base.nts_fields, &NTS_GETTERS, f) {
                continue;
            }
            if ExtractorEvent::append(&mut ex.base.sip_fields, &SIP_GETTERS, f) {
                continue;
            }
            if ExtractorEvent::append(&mut ex.base.num_fields, &NUM_GETTERS, f) {
                continue;
            }
        }

        // cc:183-184  DataBus::subscribe_global(dns_pub_key,
        // DnsEventIds::DNS_RESPONSE, new Resp(*this, S_NAME), ...).
        ex.subscribe_dns_resp_handler();
        ex
    }

    /// cc:183-184 — build the dns PubKey + subscribe the Resp handler box.
    fn subscribe_dns_resp_handler(&mut self) {
        // The dns publisher name is "dns" (dns_events.h:58 — dns_pub_key =
        // { "dns", DnsEventIds::num_ids }); the NUL-terminated seat is a
        // thread_local RefCell<CString>.
        thread_local! {
            static DNS_PUB_NAME: std::cell::RefCell<std::ffi::CString> =
                std::cell::RefCell::new(std::ffi::CString::new("dns").unwrap_or_default());
        }
        let pub_ptr: *const i8 = DNS_PUB_NAME.with(|c| c.borrow().as_ptr());
        let key = PubKey {
            publisher: pub_ptr,
            num_events: DnsEventIds::NUM_IDS, // ground DnsEventIds::num_ids = 2 (dns_events.h:54)
        };

        let mut resp = Box::new(DnsRespHandler::new(
            DNS_HANDLER_MODULE_NAME.as_ptr() as *const i8,
        ));
        DataBus::subscribe_global(
            &key,
            DnsEventIds::DNS_RESPONSE,
            &mut *resp as *mut dyn DataHandler,
        );
        self.resp = Some(resp);
    }
}

/// Ground extractor_dns.h — the S_NAME-equivalent module name for the dns
/// extractor's handler (the ground rides S_NAME = "extractor", extractor.h:36).
pub const DNS_HANDLER_MODULE_NAME: &[u8] = b"extractor\0";

/// The DnsResponseExtractor's ExtractorEventDispatch impl (the ground's
/// get_field_names is inherited from ExtractorEvent — extractor_dns.h declares
/// no override, so the base's get_field_names is what the handlers vector
/// surfaces). The port rides the base's get_field_names (the sub-getter legs
/// are a documented wall).
impl crate::network_inspectors::extractor::extractor_service::ExtractorEventDispatch
    for DnsResponseExtractor
{
    fn get_field_names(&mut self) -> Vec<&'static str> {
        self.base.get_field_names()
    }
}
