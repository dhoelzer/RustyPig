//! a3_typed_handler_parity_test.rs — A3.1 typed-handler bridge twin.
//! Ground: network_inspectors/extractor/extractor_dns.cc:36-59 (the 5
//! static_cast<const DnsResponseEvent*>(event) num getters), cc:194-209
//! (DnsResponseExtractor::handle), extractors.h:149-154 (log template),
//! extractors.h:168-175 (append template).
//!
//! The port's bridge is the DEFAULTED event_kind() discriminant
//! (data_bus.rs:112-118) + the guarded cast (extractor_dns.rs
//! dns_num_guard) — the safe Rust equivalent of ground's compile-time
//! static_cast justification (the (pub_key, evt_id) subscription pairing,
//! extractor_dns.cc:183-184). NO dyn Any / downcast_ref / as_any (the
//! port has no downcast precedent; 7+ documented "no downcast_ref" seats).
//!
//! Brief Task 5 assertions:
//! 1. event_kind() defaults to 0 for DefaultDataEvent/BufferEvent/PacketEvent.
//! 2. DnsResponseEvent::event_kind() == DNS_RESPONSE_EVENT_KIND.
//! 3. dns_num_bridge returns the typed getter's value for a DnsResponseEvent
//!    and 0 for a non-dns event (the guard leg).
//! 4. A minimal dns_handle_typed run populates the logger (recording logger;
//!    DnsResponseEvent::with_session + the lightest Flow ctor — Flow::default,
//!    the existing-twin precedent extractor_dns_getters_parity_test.rs:59).

use snort3::file_api::file_lib::TimeVal;
use snort3::flow::flow::Flow;
use snort3::framework::connector::ConnectorId;
use snort3::framework::data_bus::{BufferEvent, DataEvent, DefaultDataEvent, PacketEvent};
use snort3::network_inspectors::extractor::extractor_dns::{
    DNS_NUM_GETTER_FIELDS, PKT_TYPE_UDP, dns_handle_typed, dns_num_bridge, get_trans_id,
};
use snort3::network_inspectors::extractor::extractor_logger::ExtractorLoggerFace;
use snort3::network_inspectors::extractor::extractors::{ExtractorEvent, set_logger};
use snort3::pub_sub::dns_events::{DNS_RESPONSE_EVENT_KIND, DnsResponseEvent};
use snort3::sfip::sf_ip::SfIp;
use snort3::service_inspectors::dns::dns::DNSData;

/// The recording logger face (the twin seat) — records open/close counts and
/// the u64 field emissions in call order. close_record is DOCUMENTED-DEFERRED
/// (the Connector::ID seat, extractor_dns.cc:164, is not landed; brief 3b),
/// so `closed` stays 0 in the happy path.
#[derive(Default)]
struct RecordingLogger {
    opened: usize,
    closed: usize,
    u64_fields: Vec<(String, u64)>,
    /// A3.2: the add_field_str_len emissions in call order — (name, value,
    /// len). The buf bridge rides this face (extractors.rs:592-599: each
    /// BufField -> cstr_to_str -> add_field_str_len(name, s, s.len())).
    str_len_fields: Vec<(String, String, usize)>,
}

impl ExtractorLoggerFace for RecordingLogger {
    fn is_strict(&self) -> bool {
        false
    }
    fn add_header(&mut self, _fields: &[&str], _id: ConnectorId) {}
    fn add_footer(&mut self, _id: ConnectorId) {}
    fn add_field_str(&mut self, _name: &str, _value: &str) {}
    fn add_field_str_len(&mut self, name: &str, value: &str, len: usize) {
        // A3.2 (test-local): record the buf-bridge emissions — same
        // String-seat deviation note as add_field_u64 above.
        self.str_len_fields.push((name.to_string(), value.to_string(), len));
    }
    fn add_field_u64(&mut self, name: &str, value: u64) {
        // DEVIATION (test-local): the face's &str is not 'static; the
        // record rides String (the names are string literals at the call
        // sites — the ground add_field(char*) copies into the log record).
        self.u64_fields.push((name.to_string(), value));
    }
    fn add_field_f64(&mut self, _name: &str, _value: f64) {}
    fn add_field_timeval(&mut self, _name: &str, _value: TimeVal) {}
    fn add_field_sfip(&mut self, _name: &str, _value: &SfIp) {}
    fn add_field_bool(&mut self, _name: &str, _value: bool) {}
    fn add_field_str_list(&mut self, _name: &str, _value: &[&str]) {}
    fn add_field_u64_list(&mut self, _name: &str, _value: &[u64]) {}
    fn add_field_bool_list(&mut self, _name: &str, _value: &[bool]) {}
    fn open_record(&mut self) {
        self.opened += 1;
    }
    fn close_record(&mut self, _id: ConnectorId) {
        self.closed += 1;
    }
}

/// The ground-faithful session fixture (fill only): trans_id 0x1234, qclass 3,
/// qtype 1, rcode 3, Z 7 (flags 0x0073 = rcode 3 | DNS_HDR_FLAG_Z 0x0070 >> 4
/// = 7; dns.rs:33/44-45 the flag consts).
/// DEVIATION (test-local): with_session folds ground's `const DNSData&` as a
/// RAW POINTER (dns_events.rs:243-245), so the session must OUTLIVE the event
/// AT THE SAME ADDRESS — the caller binds the data first and builds the event
/// in place (returning a moved pair would dangle the pointer; ground's
/// reference is never dangling, the port's pointer is).
fn fill_dns_session(data: &mut DNSData) {
    data.hdr.id = 0x1234;
    data.curr_q.dns_class = 3;
    data.curr_q.type_ = 1;
    data.hdr.flags = 0x0073;
}

/// Task 5.1: the trait default (data_bus.rs:118 `fn event_kind(&self) -> u32
/// { 0 }`) rides every untyped event — the bus's DefaultDataEvent/BufferEvent/
/// PacketEvent inherit it (ground data_bus.h:55-67 overrides none).
#[test]
fn event_kind_defaults_zero() {
    assert_eq!(DefaultDataEvent.event_kind(), 0);
    let buf = BufferEvent::new(std::ptr::null(), 0);
    assert_eq!(buf.event_kind(), 0);
    let pkt = PacketEvent::new(std::ptr::null());
    assert_eq!(pkt.event_kind(), 0);
}

/// Task 5.2: the dns override (dns_events.rs DNS_RESPONSE_EVENT_KIND) is the
/// unique kind 1 — distinct from the untyped default 0.
#[test]
fn dns_event_kind_override() {
    let ev = DnsResponseEvent::new();
    assert_eq!(ev.event_kind(), DNS_RESPONSE_EVENT_KIND);
    assert_eq!(DNS_RESPONSE_EVENT_KIND, 1);
    assert_ne!(DNS_RESPONSE_EVENT_KIND, 0);
}

/// Task 5.3: the bridge legs. Typed leg — the guarded cast reads the typed
/// getter (ground cc:36-59); guard leg — a non-dns event returns 0 (ground's
/// static_cast would be UB there; the discriminant is the safe equivalent).
#[test]
fn num_bridge_guard_legs() {
    let mut data = DNSData::default();
    fill_dns_session(&mut data);
    let ev = DnsResponseEvent::with_session(&data, std::ptr::null());
    let flow = Flow::default();

    // the 5-entry table (ground cc:61-68 order: trans_id, qclass, qtype,
    // rcode, Z) with the expected ground values for the fixture.
    let names: Vec<&str> = DNS_NUM_GETTER_FIELDS.iter().map(|(n, _)| *n).collect();
    assert_eq!(names, vec!["trans_id", "qclass", "qtype", "rcode", "Z"]);
    for (name, f) in DNS_NUM_GETTER_FIELDS.iter() {
        let want: u64 = match *name {
            "trans_id" => 0x1234,
            "qclass" => 3,
            "qtype" => 1,
            "rcode" => 3,
            "Z" => 7,
            _ => 0,
        };
        assert_eq!(f(&ev, &flow), want, "bridge value for {name}");
    }

    // the settled factory shape (brief Task 4 template): the typed leg reads
    // the typed getter through the guard.
    let bridge = dns_num_bridge(get_trans_id);
    assert_eq!(bridge(&ev, &flow), 0x1234);

    // guard leg: a non-dns event (kind 0) -> 0, the cast never runs.
    let other = DefaultDataEvent;
    assert_eq!(bridge(&other, &flow), 0);
}

/// Task 5.4: the minimal dns_handle_typed run (ground cc:194-209: filter,
/// open_record, log the field maps) populates the logger with the 5 num
/// fields. close_record stays 0 (DOCUMENTED-DEFERRED, brief 3b). The filter
/// bit gets set (pick_by_default -> the dns bit, extractors.rs:537-538).
#[test]
fn dns_handle_typed_populates_logger() {
    let mut data = DNSData::default();
    fill_dns_session(&mut data);
    let mut ev = DnsResponseEvent::with_session(&data, std::ptr::null());
    let mut flow = Flow::default();

    let mut rec = RecordingLogger::default();
    // SAFETY (house pattern, extractors.rs:236-240 thin->wide widening):
    // rec outlives the seat (tterm() below resets it before rec drops).
    let thin: *mut RecordingLogger = &mut rec;
    set_logger(thin as *mut dyn ExtractorLoggerFace);

    dns_handle_typed(&mut ev, Some(&mut flow));

    // reset the thread_local seat (hygiene; tterm is the ground cc:37-40 face)
    ExtractorEvent::tterm();

    assert_eq!(rec.opened, 1);
    assert_eq!(rec.closed, 0); // close_record deferred (Task 3b)
    assert_eq!(
        rec.u64_fields,
        vec![
            ("trans_id".to_string(), 0x1234),
            ("qclass".to_string(), 3),
            ("qtype".to_string(), 1),
            ("rcode".to_string(), 3),
            ("Z".to_string(), 7),
        ]
    );
    // the filter gate ran (the dns bit set by pick_by_default)
    assert_ne!(flow.data_log_filtering_state, 0);
}

/// Task 5.4 guard leg: a non-dns event returns BEFORE the filter + cast
/// (extractor_dns.rs dns_handle_typed top-level kind guard) — no panic, no
/// log, the filter state untouched.
#[test]
fn dns_handle_typed_guard_leg() {
    let mut other = DefaultDataEvent;
    let mut flow = Flow::default();
    dns_handle_typed(&mut other, Some(&mut flow)); // must not panic
    assert_eq!(flow.data_log_filtering_state, 0);
}

/// A3.2 Task 3.1: the full dns_handle_typed run populates the logger with the
/// 5 num fields AND the 14 buf fields (ground cc:194-209 handle() logs
/// num_fields then buf_fields; the buf leg rides the A3.2 dns_buf_* bridge +
/// the log() BufField branch, extractors.rs:592-599). Fixture: fill_dns_session
/// (id 0x1234, qclass 3, qtype 1, flags 0x0073) + questions=1 (a real response
/// session carries a question; the class/qtype-name getters guard on
/// hdr.questions != 0, dns_events.rs:259-266) + a query string + pkt_type UDP.
/// Expected per the port's own getters on this fixture:
/// - proto "UDP" (cc:70-74 map); query = resp_query
/// - qclass_name "C_CHAOS" (class_name(3), dns_events.rs:129-140)
/// - qtype_name "A" (qtype_name(1), dns_rr_decoder_impl.rs:38-40)
/// - rcode_name "NXDOMAIN" (rcode 3 = flags & 0x000F, dns_events.rs:158-175)
/// - AA/TC/RD/RA/rejected "F" (flags 0x0073 sets none of 0x0400/0x0200/0x0100/
///   0x0080/0x8000; ground cc:102-135 renders bools "T"/"F")
/// - answers/TTLs/auth/addl "" (null packet -> the get_rr_data legs leave the
///   outputs empty, dns.rs:229-253)
#[test]
fn dns_buf_bridge_populates_logger() {
    let mut data = DNSData::default();
    fill_dns_session(&mut data);
    data.hdr.questions = 1;
    data.resp_query = "example.com.".to_string();
    let mut ev = DnsResponseEvent::with_session(&data, std::ptr::null());
    let mut flow = Flow::default();
    flow.pkt_type = PKT_TYPE_UDP; // cc:70-74: UDP -> "UDP"

    let mut rec = RecordingLogger::default();
    // SAFETY (house pattern, extractors.rs:236-240 thin->wide widening):
    // rec outlives the seat (tterm() below resets it before rec drops).
    let thin: *mut RecordingLogger = &mut rec;
    set_logger(thin as *mut dyn ExtractorLoggerFace);

    dns_handle_typed(&mut ev, Some(&mut flow));

    // reset the thread_local seat (hygiene; tterm is the ground cc:37-40 face)
    ExtractorEvent::tterm();

    assert_eq!(rec.opened, 1);
    // the 5 num fields still ride (A3.1 unchanged)
    assert_eq!(rec.u64_fields.len(), 5);
    // the 14 buf fields in ground order (cc:147-163) with the fixture values.
    // str_fields is empty on this path, so str_len_fields holds EXACTLY the
    // buf emissions (the num fields ride u64_fields instead).
    let got: Vec<(String, String)> = rec
        .str_len_fields
        .iter()
        .map(|(n, v, _)| (n.clone(), v.clone()))
        .collect();
    assert_eq!(
        got,
        vec![
            ("proto".to_string(), "UDP".to_string()),
            ("query".to_string(), "example.com.".to_string()),
            ("qclass_name".to_string(), "C_CHAOS".to_string()),
            ("qtype_name".to_string(), "A".to_string()),
            ("rcode_name".to_string(), "NXDOMAIN".to_string()),
            ("AA".to_string(), "F".to_string()),
            ("TC".to_string(), "F".to_string()),
            ("RD".to_string(), "F".to_string()),
            ("RA".to_string(), "F".to_string()),
            ("answers".to_string(), "".to_string()),
            ("TTLs".to_string(), "".to_string()),
            ("rejected".to_string(), "F".to_string()),
            ("auth".to_string(), "".to_string()),
            ("addl".to_string(), "".to_string()),
        ]
    );
    // every emitted len == the value's byte length (add_field_str_len contract,
    // extractors.rs:592-599: len = s.len())
    for (_, v, len) in &rec.str_len_fields {
        assert_eq!(*len, v.len(), "str_len must equal the value length");
    }
    assert_ne!(flow.data_log_filtering_state, 0);
}

/// A3.2 Task 3.2 guard leg: a non-dns event (kind 0) returns at the top-level
/// kind guard BEFORE the filter, before num/buf population, before log() —
/// the buf_fields leg never runs, so the logger gets NOTHING (0 fields of any
/// kind) and no panic.
#[test]
fn dns_buf_guard_leg() {
    let mut other = DefaultDataEvent;
    let mut flow = Flow::default();

    let mut rec = RecordingLogger::default();
    // SAFETY (house pattern, extractors.rs:236-240 thin->wide widening):
    // rec outlives the seat (tterm() below resets it before rec drops).
    let thin: *mut RecordingLogger = &mut rec;
    set_logger(thin as *mut dyn ExtractorLoggerFace);

    dns_handle_typed(&mut other, Some(&mut flow)); // must not panic

    ExtractorEvent::tterm();

    assert_eq!(rec.opened, 0);
    assert_eq!(rec.u64_fields.len(), 0);
    assert_eq!(rec.str_len_fields.len(), 0);
    assert_eq!(flow.data_log_filtering_state, 0);
}
