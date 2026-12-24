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
use crate::network_inspectors::extractor::extractors::{ExtractorEvent, NumGetFn};
use crate::pub_sub::dns_events::{DNS_RESPONSE_EVENT_KIND, DnsResponseEvent};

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

/// Ground extractor_dns.cc:194-209 DnsResponseExtractor::handle — filter,
/// then log the field maps. The port's dns field maps are TAG tables; this
/// TEMPLATE unit builds a minimal ExtractorEvent with num_fields from the
/// typed getters and logs it (the brief's Task 4: wire ONLY trans_id/
/// qclass/qtype/rcode/Z — the 5 num getters; full tag-table->DataField
/// population is A3.2; the buf/str legs are DOCUMENTED-DEFERRED — ground's
/// buf getters end in .c_str() (cc:82-145), the port's dns buf getters are
/// &str, and the C-string bridge rides A3.2).
///
/// DEVIATIONS:
/// - the ground ctor's append loop (cc:169-186) covers nts/sip/num/sub_num/
///   sub_buf; the minimal template populates num_fields ONLY (brief :164).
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