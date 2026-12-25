//! extractor_conn field getters — ported from network_inspectors/extractor/
//! extractor_conn.cc:43-146 (the static field getters + field maps).
//!
//! GROUND PATTERN (extractor_conn.cc:43-146):
//!   11 static getters reading Flow/TcpSession/EofEvent, registered into
//!   2 field maps (sub_num_getters, sub_buf_getters) consumed by the
//!   ConnExtractor ctor's append() loop (cc:149-168).
//!
//! SLICE SCOPE (unit 13, the unit-12 pattern): the getters + field maps
//! ONLY, taking &Flow / &TcpSession / &EofEvent / &ProtocolReference
//! directly. The event-dispatch machinery (the ctor's append() loop,
//! internal_tinit, handle(), get_field_names, subscribe_global/DataBus
//! wiring, DataEvent->typed-event downcast) is a separate design wall —
//! NOT ported here (same wall as unit 12).
//!
//! SIGNATURE CONVENTION (unit 12): the ground's `const DataEvent*` and
//! `const Flow*` params are dropped; each getter takes the typed values it
//! actually reads. No downcast is invented.
//!
//! DEVIATIONS:
//! - The UDP byte legs (cc:74, :95) are DOCUMENTED-DEFERRED seats returning
//!   0: the port's UdpSession (udp_session.rs:10) is a `_placeholder: u32`
//!   stub — `payload_bytes_seen_client`/`payload_bytes_seen_server` (ground
//!   udp_session.h:43) are NOT landed.
//! - get_service takes &ProtocolReference as a PARAMETER: there is no
//!   SnortConfig::get_main_conf() equivalent reachable in this slice. No
//!   global config accessor is fabricated.
//! - get_orig_bytes/get_resp_bytes take &TcpSession (null-guard param)
//!   instead of reading Flow::session: Flow.session is a *mut TcpSession raw
//!   pointer with no typed-event downcast path. The null guard is preserved
//!   in null_session_is_guarded (ground cc:69-70, cc:89-90); the TCP leg
//!   rides get_orig_bytes_tcp/get_resp_bytes_tcp verbatim.
//! - The ground's maps are heterogeneous-signature fn tables; the port's
//!   value dispatch rides the ctor (out of scope), so the maps are
//!   ORDERED (name, tag) tables — ground key order + membership verbatim,
//!   value dispatch deferred with the ctor's append() loop.
//! - get_duration: ground returns uint64_t of `last_data_seen -
//!   start_time.tv_sec`; the port's fields are i64 (flow.rs:281,
//!   file_lib.rs:182) so the subtraction is done in i64 and cast to u64 at
//!   the ground's return boundary.
//! - Ground pkt_type is a PktType enum; the port's Flow::pkt_type is u8
//!   (flow.rs:242) with the ground discriminants (IP=1, TCP=2, UDP=3,
//!   ICMP=4 — decode_data.h:45-48, cross-checked against the port's own
//!   decode_data.rs:13-23). The maps/getters key on those u8
//!   discriminants.

use crate::flow::flow::Flow;
use crate::stream::tcp::tcp_session::TcpSession;
use crate::target_based::snort_protocols::ProtocolReference;

// Ground PktType discriminants (framework/decode_data.h:45-48:
// NONE, IP, TCP, UDP, ICMP, USER, FILE, PDU, MAX — implicit uint8_t
// discriminants) — trusted fact, cross-checked against the port's own
// decode_data.rs:13-23 PktType: IP=1, TCP=2, UDP=3, ICMP=4.
/// ground: PktType::TCP (discriminant 2)
pub const PKT_TYPE_TCP: u8 = 2;
/// ground: PktType::UDP (discriminant 3)
pub const PKT_TYPE_UDP: u8 = 3;
/// ground: PktType::IP (discriminant 1)
pub const PKT_TYPE_IP: u8 = 1;
/// ground: PktType::ICMP (discriminant 4)
pub const PKT_TYPE_ICMP: u8 = 4;

// --- Group A: the Flow-backed getters (ground cc:43-98) ---

/// Ground cc:43-46: get_orig_pkts -> flowstats.client_pkts
pub fn get_orig_pkts(f: &Flow) -> u64 {
    f.flowstats.client_pkts
}

/// Ground cc:48-51: get_resp_pkts -> flowstats.server_pkts
pub fn get_resp_pkts(f: &Flow) -> u64 {
    f.flowstats.server_pkts
}

/// Ground cc:53-56: get_duration -> last_data_seen - start_time.tv_sec
/// (DEVIATION: port fields are i64; the ground's uint64_t wrap is applied at
/// the return boundary via `as u64`.)
pub fn get_duration(f: &Flow) -> u64 {
    (f.last_data_seen - f.flowstats.start_time.tv_sec) as u64
}

/// Ground cc:58-65: get_orig_bytes_tcp -> client tracker snd_nxt - iss,
/// minus 1 when non-zero (snd_nxt is the next expected sequence number,
/// last seen + 1). Port body verbatim, including the u32 intermediate.
pub fn get_orig_bytes_tcp(tcpssn: &TcpSession) -> u64 {
    let mut client_bytes: u32 = tcpssn.client.get_snd_nxt().wrapping_sub(tcpssn.client.get_iss());
    // get_snd_nxt is the next expected sequence number (last seen + 1)
    if client_bytes != 0 {
        client_bytes -= 1;
    }
    client_bytes as u64
}

/// Ground cc:79-85: get_resp_bytes_tcp -> server tracker snd_nxt - iss,
/// minus 1 when non-zero.
pub fn get_resp_bytes_tcp(tcpssn: &TcpSession) -> u64 {
    let mut server_bytes: u32 = tcpssn.server.get_snd_nxt().wrapping_sub(tcpssn.server.get_iss());
    if server_bytes != 0 {
        server_bytes -= 1;
    }
    server_bytes as u64
}

/// Ground cc:67-77 null guard (cc:69-70): a null session yields 0. The port
/// keeps the guard as a typed check over Flow::session (raw pointer, never
/// dereferenced here — plain null check only).
pub fn null_session_is_guarded(f: &Flow) -> bool {
    f.session.is_null()
}

/// Ground cc:67-77: get_orig_bytes. DEVIATION: the ground downcasts
/// Flow::session to TcpSession*/UdpSession*; the port takes &TcpSession for
/// the TCP leg (downcast deferred with the dispatch unit). The UDP leg
/// (cc:73-74) is a documented-deferred seat returning 0 — UdpSession is a
/// placeholder (payload_bytes_seen_client not landed). The TCP leg rides
/// get_orig_bytes_tcp.
pub fn get_orig_bytes(f: &Flow, tcpssn: &TcpSession) -> u64 {
    if null_session_is_guarded(f) {
        return 0;
    }
    if f.pkt_type == PKT_TYPE_TCP {
        get_orig_bytes_tcp(tcpssn)
    } else if f.pkt_type == PKT_TYPE_UDP {
        // ground cc:73-74: static_cast<UdpSession*>(f->session)->payload_bytes_seen_client
        // DOCUMENTED-DEFERRED seat: UdpSession is a placeholder stub.
        0
    } else {
        0
    }
}

/// Ground cc:87-97: get_resp_bytes. Same shape as get_orig_bytes: null
/// guard, TCP leg rides get_resp_bytes_tcp, UDP leg (cc:94-95,
/// payload_bytes_seen_server) is a documented-deferred seat returning 0.
pub fn get_resp_bytes(f: &Flow, tcpssn: &TcpSession) -> u64 {
    if null_session_is_guarded(f) {
        return 0;
    }
    if f.pkt_type == PKT_TYPE_TCP {
        get_resp_bytes_tcp(tcpssn)
    } else if f.pkt_type == PKT_TYPE_UDP {
        // ground cc:94-95: static_cast<UdpSession*>(f->session)->payload_bytes_seen_server
        // DOCUMENTED-DEFERRED seat: UdpSession is a placeholder stub.
        0
    } else {
        0
    }
}

// --- Group B: the buf getters (ground cc:109-137) ---

/// Ground cc:109-112: get_service -> proto_ref->get_name(ssn_state.snort_protocol_id).
/// DEVIATION: takes &ProtocolReference as a parameter — no
/// SnortConfig::get_main_conf() equivalent is reachable in this slice.
pub fn get_service<'a>(proto_ref: &'a ProtocolReference, f: &Flow) -> &'a str {
    proto_ref.get_name(f.ssn_state.snort_protocol_id)
}

/// Ground cc:123-127: get_proto — pkttype_to_protocol lookup (cc:115-121,
/// TCP/UDP/IP/ICMP in ground order); unknown pkt_type yields "".
pub fn get_proto(f: &Flow) -> &'static str {
    PKTTYPE_TO_PROTOCOL
        .iter()
        .find(|(t, _)| *t == f.pkt_type)
        .map(|(_, name)| *name)
        .unwrap_or("")
}

/// Ground cc:129-132: get_history -> EofEvent::get_history(). The port's
/// EofEvent returns &str; the ground's .c_str() leg is applied at the
/// dispatch boundary (unit 12 convention).
pub fn get_history(event: &crate::pub_sub::eof_event::EofEvent) -> &str {
    event.get_history()
}

/// Ground cc:134-137: get_state -> EofEvent::get_state().
pub fn get_state(event: &crate::pub_sub::eof_event::EofEvent) -> &str {
    event.get_state()
}

// --- the field maps (ground cc:100-108, cc:115-121, cc:139-146) ---
//
// DEVIATION: the ground's maps are map<string, NumGetFn/BufGetFn> tables of
// heterogeneous signatures. The port's value dispatch rides the ctor's
// append() loop (out of scope), so these are ordered (name, tag) tables:
// ground key ORDER + MEMBERSHIP verbatim; the tag identifies which getter
// the dispatch layer will call.

/// Value tag for the sub_num_getters/sub_buf_getters dispatch layer.
/// Each variant names the getter the append() loop will dispatch to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExtractorConnGetter {
    OrigPkts,
    RespPkts,
    Duration,
    OrigBytes,
    RespBytes,
    Proto,
    Service,
    History,
    ConnState,
}

/// Ground cc:115-121: pkttype_to_protocol, ground order TCP/UDP/IP/ICMP.
pub const PKTTYPE_TO_PROTOCOL: [(u8, &'static str); 4] = [
    (PKT_TYPE_TCP, "TCP"),
    (PKT_TYPE_UDP, "UDP"),
    (PKT_TYPE_IP, "IP"),
    (PKT_TYPE_ICMP, "ICMP"),
];

/// Ground cc:100-108: sub_num_getters — 5 entries, ground order:
/// orig_pkts, resp_pkts, duration, orig_bytes, resp_bytes.
pub fn sub_num_getters() -> Vec<(&'static str, ExtractorConnGetter)> {
    vec![
        ("orig_pkts", ExtractorConnGetter::OrigPkts),
        ("resp_pkts", ExtractorConnGetter::RespPkts),
        ("duration", ExtractorConnGetter::Duration),
        ("orig_bytes", ExtractorConnGetter::OrigBytes),
        ("resp_bytes", ExtractorConnGetter::RespBytes),
    ]
}

/// Ground cc:139-146: sub_buf_getters — 4 entries, ground order:
/// proto, service, history, conn_state.
pub fn sub_buf_getters() -> Vec<(&'static str, ExtractorConnGetter)> {
    vec![
        ("proto", ExtractorConnGetter::Proto),
        ("service", ExtractorConnGetter::Service),
        ("history", ExtractorConnGetter::History),
        ("conn_state", ExtractorConnGetter::ConnState),
    ]
}

// ============================================================================
// A3.7 — the ConnExtractor handler class (ground extractor_conn.cc:149-171
// + extractor_conn.h:26-41). Unblocked by the A3.5/A3.6 handler-class +
// service-factory idiom.
//
// SHAPE: the ground's ConnExtractor `: public ExtractorEvent` rides composition
// (the port's ExtractorEvent is a concrete struct, no inheritance) — the A3.5
// house idiom. The ctor runs the base append-loop + subscribes one `Eof`
// handler on the intrinsic bus (FLOW_END).
//
// DEVIATIONS (all cited):
//   - The ground's `Extractor& i` owner seat rides nothing (the A3.5 / A3.3c-y
//     owner-seat wall).
//   - The sub_num_getters/sub_buf_getters append legs (cc:157-162) are a WALL:
//     the port's conn getters are (name, ExtractorConnGetter-tag) tables
//     (extractor_conn.rs:193-204), NOT `fn(&dyn DataEvent, &Flow) -> Ret`, so
//     they have no DataField target (LAW #37 — same wall as ssh's fd legs).
//     Only the three BASE append legs (nts/sip/num) are wired.
//   - The Eof handler's owner leg rides nothing (ground Handler<ConnExtractor>
//     forwards to owner.handle; the port's typed-handler idiom is a concrete
//     DataHandler struct with a callable handle seat — A3.3c-y).
//   - The subscribe_global 4th arg (SnortConfig) threads through the
//     GLOBAL_DBUS thread_local registry inside.
// ============================================================================

use crate::framework::data_bus::{DataBus, DataEvent, DataHandler, PubKey};
use crate::network_inspectors::extractor::extractors::{
    ExtractorEvent, NUM_GETTERS, SIP_GETTERS, NTS_GETTERS,
};
use crate::pub_sub::intrinsic_event_ids::IntrinsicEventIds;

/// Ground extractor_conn.cc:149-171 + extractor_conn.h:26-41. Composition seat
/// over the base ExtractorEvent (the ground's inheritance has no Rust
/// equivalent).
pub struct ConnExtractor {
    /// The base ExtractorEvent (service_type/pick_by_default/tenant_id +
    /// nts_fields/sip_fields/num_fields/...).
    pub base: ExtractorEvent,
    /// The Eof DataHandler box, boxed for the subscribe_global call. `None`
    /// until the ctor subscribes it.
    pub eof: Option<Box<EofHandler>>,
}

/// Ground extractor_conn.h:39 `using Eof = Handler<ConnExtractor>;` + the
/// generic Handler<T> template (extractors.h:92-97). The port's typed-handler
/// idiom is a concrete DataHandler struct with a callable handle seat (the
/// A3.3c-y shape); the owner leg is a documented wall.
pub struct EofHandler {
    module_name: *const i8,
}

impl EofHandler {
    /// extractors.h:94 `Handler(T& owner, const char* name) : DataHandler(name),
    /// owner(owner) {}` — the owner leg is a documented wall; the module name
    /// rides through.
    pub fn new(module_name: *const i8) -> Self {
        Self { module_name }
    }
}

impl DataHandler for EofHandler {
    /// extractors.h:95 `void handle(DataEvent& e, Flow* f) override {
    /// owner.handle(e, f); }` — the owner leg is a wall, so the port's seat is
    /// a no-op (the record emission rides the handle() leg on ExtractorEvent,
    /// a separate unit).
    fn handle(&mut self, _event: &mut dyn DataEvent, _flow: *mut std::ffi::c_void) {}
}

impl ConnExtractor {
    /// Ground extractor_conn.cc:149-168 the ctor. DEVIATIONS: the `Extractor&`
    /// owner seat rides nothing (block header); the sub-getter append legs are
    /// a documented wall (block header).
    pub fn new(tenant: u32, fields: &[String]) -> Self {
        // cc:150  : ExtractorEvent(ServiceType::CONN, i, t)
        // ServiceType::CONN rides ServiceType::new() (the port's ServiceType has
        // no CONN const face; new() is the default seat — cited deviation, same
        // as A3.5's ServiceType::SSH).
        let base = ExtractorEvent::new(
            crate::network_inspectors::extractor::extractor_enums::ServiceType::new(),
            false,
            tenant,
        );

        let mut ex = ConnExtractor { base, eof: None };

        // cc:152-163  for (const auto& f : fields) { if (append(nts_fields,
        // nts_getters, f)) continue; if (append(sip_fields, sip_getters, f))
        // continue; if (append(num_fields, num_getters, f)) continue; ... }
        // The three base append legs ride the landed getter maps. The
        // sub_num_getters/sub_buf_getters legs are a documented wall (block
        // header — LAW #37).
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

        // cc:165-166  DataBus::subscribe_global(intrinsic_pub_key,
        // IntrinsicEventIds::FLOW_END, new Eof(*this, S_NAME), ...).
        ex.subscribe_eof_handler();
        ex
    }

    /// cc:165-166 — build the intrinsic PubKey + subscribe the Eof handler box.
    fn subscribe_eof_handler(&mut self) {
        // The intrinsic publisher name is "snort" (intrinsic_event_ids.h:71 —
        // intrinsic_pub_key = { "snort", IntrinsicEventIds::num_ids }); the
        // NUL-terminated seat is a thread_local RefCell<CString> (String::as_ptr
        // is NOT NUL-terminated).
        thread_local! {
            static INTRINSIC_PUB_NAME: std::cell::RefCell<std::ffi::CString> =
                std::cell::RefCell::new(std::ffi::CString::new("snort").unwrap_or_default());
        }
        let pub_ptr: *const i8 = INTRINSIC_PUB_NAME.with(|c| c.borrow().as_ptr());
        let key = PubKey {
            publisher: pub_ptr,
            num_events: IntrinsicEventIds::NUM_IDS,
        };

        // cc:165-166  new Eof(*this, S_NAME)
        let mut eof = Box::new(EofHandler::new(
            CONN_HANDLER_MODULE_NAME.as_ptr() as *const i8,
        ));
        DataBus::subscribe_global(
            &key,
            IntrinsicEventIds::FLOW_END,
            &mut *eof as *mut dyn DataHandler,
        );
        self.eof = Some(eof);
    }
}

/// Ground extractor_conn.h:26-41 — the S_NAME-equivalent module name for the
/// conn extractor's handler (the ground rides S_NAME = "extractor",
/// extractor.h:36).
pub const CONN_HANDLER_MODULE_NAME: &[u8] = b"extractor\0";
/// The ConnExtractor's ExtractorEventDispatch impl (the ground's get_field_names
/// is inherited from ExtractorEvent — extractor_conn.h declares no override, so
/// the base's get_field_names is what the handlers vector surfaces). The port
/// rides the base's get_field_names (the sub-getter legs are a documented wall).
impl crate::network_inspectors::extractor::extractor_service::ExtractorEventDispatch
    for ConnExtractor
{
    fn get_field_names(&mut self) -> Vec<&'static str> {
        self.base.get_field_names()
    }
}

