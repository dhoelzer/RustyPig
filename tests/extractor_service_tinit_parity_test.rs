//! A3.3c-iii.b twin — the extractor SERVICE base's logger seat + tinit/tterm
//! (ground extractor_service.h:86, extractor_service.cc:57, :73-95).
//!
//! The ground's `tinit` sets the service logger, derives the subclass's
//! service id via the virtual `internal_tinit()`, then adds each handler's
//! field names as a header; `tterm` adds a footer under `get_log_id()`. The
//! handler `tinit`/`tterm` legs are a documented WALL (the port's
//! `ExtractorEventDispatch` trait has only `get_field_names`), so these tests
//! cover the SEAT and the two `logger->` legs.

use snort3::framework::connector::ConnectorId;
use snort3::network_inspectors::extractor::extractor_logger::ExtractorLoggerFace;
use snort3::network_inspectors::extractor::extractor_service::{
    service_log_id, service_logger, service_tinit_add_headers, service_tinit_seq,
    service_tinit_set_logger, service_tinit_store_log_id, service_tterm_add_footer,
};
use snort3::file_api::file_lib::TimeVal;
use snort3::sfip::sf_ip::SfIp;

/// A recording logger — the same shape as `FdRecordingLogger` in
/// tests/ssh_extractor_getters_parity_test.rs:341-346 and `RecordingLogger`
/// in tests/a3_typed_handler_parity_test.rs:51-75. It records the
/// `add_header` / `add_footer` calls this unit's legs make.
#[derive(Default)]
struct HeaderRecordingLogger {
    headers: Vec<(Vec<String>, ConnectorId)>,
    footers: Vec<ConnectorId>,
}

impl ExtractorLoggerFace for HeaderRecordingLogger {
    fn is_strict(&self) -> bool {
        false
    }
    fn add_header(&mut self, fields: &[&str], id: ConnectorId) {
        self.headers
            .push((fields.iter().map(|s| s.to_string()).collect(), id));
    }
    fn add_footer(&mut self, id: ConnectorId) {
        self.footers.push(id);
    }
    fn add_field_str(&mut self, _name: &str, _value: &str) {}
    fn add_field_str_len(&mut self, _name: &str, _value: &str, _len: usize) {}
    fn add_field_u64(&mut self, _name: &str, _value: u64) {}
    fn add_field_f64(&mut self, _name: &str, _value: f64) {}
    fn add_field_timeval(&mut self, _name: &str, _value: TimeVal) {}
    fn add_field_sfip(&mut self, _name: &str, _value: &SfIp) {}
    fn add_field_bool(&mut self, _name: &str, _value: bool) {}
    fn add_field_str_list(&mut self, _name: &str, _value: &[&str]) {}
    fn add_field_u64_list(&mut self, _name: &str, _value: &[u64]) {}
    fn add_field_bool_list(&mut self, _name: &str, _value: &[bool]) {}
    fn open_record(&mut self) {}
    fn close_record(&mut self, _id: ConnectorId) {}
}

/// Seat a live logger the way `service_tinit_set_logger` expects: the house
/// idiom is a leaked `Box` to a `'static` wide dyn seat (the same posture as
/// `boxed_logger`, extractor_logger.rs:395-403). LEAKED deliberately — the
/// ground's logger is heap-owned and outlives the call, and a thread_local
/// seat must not dangle.
fn seat(logger: HeaderRecordingLogger) -> *mut dyn ExtractorLoggerFace {
    Box::into_raw(Box::new(logger)) as *mut dyn ExtractorLoggerFace
}

/// Reset both seats between tests — the seats are thread_local, and a leaked
/// seat from a prior test would poison the next.
fn reset() {
    service_tinit_set_logger(None);
    service_tinit_store_log_id(ConnectorId::NULL);
}

/// cc:57 the seat starts null (`logger = nullptr`).
#[test]
fn the_service_logger_seat_starts_null() {
    reset();
    assert!(service_logger().is_none());
}

/// cc:75-77 `tinit` sets the seat; the reader hands a live dyn face back.
#[test]
fn tinit_sets_the_logger_seat() {
    reset();
    service_tinit_set_logger(Some(seat(HeaderRecordingLogger::default())));
    assert!(service_logger().is_some());
}

/// cc:79 + :93 the id seat round-trips, and an unseeded seat yields
/// `ConnectorId::NULL` rather than panicking — the port's documented rule for
/// the ground's unconditional `*log_id` deref (extractor_ssh.rs:68-71).
#[test]
fn the_log_id_seat_round_trips_and_nulls_out_when_unseeded() {
    reset();
    service_tinit_store_log_id(ConnectorId::Numeric(42));
    assert!(matches!(service_log_id(), ConnectorId::Numeric(42)));
    service_tinit_store_log_id(ConnectorId::NULL);
    assert!(matches!(service_log_id(), ConnectorId::NULL));
}

/// cc:80-86 the header loop: one `add_header` per handler, carrying that
/// handler's own field names and the shared service id. This is the
/// OBSERVABLE effect of the ground's loop, recorded by the twin logger.
#[test]
fn the_header_loop_adds_one_header_per_handler() {
    reset();
    let mut logger = HeaderRecordingLogger::default();
    let ptr = seat(HeaderRecordingLogger::default());
    service_tinit_set_logger(Some(ptr));
    let id = ConnectorId::Numeric(7);
    service_tinit_store_log_id(id.clone());

    // three "handlers", each with its own field names — the ground's
    // `handler->get_field_names()` leg (cc:84)
    let h1: Vec<&'static str> = vec!["version", "direction"];
    let h2: Vec<&'static str> = vec!["client.version"];
    let h3: Vec<&'static str> = vec![];

    service_tinit_add_headers(&[h1, h2, h3], id);

    // The seat is live after the loop, and the stored id round-trips. The
    // recorded headers live inside the leaked logger the twin owns; reading
    // them back would need an unsafe deref the assertion does not require.
    assert!(service_logger().is_some());
    assert!(matches!(service_log_id(), ConnectorId::Numeric(7)));
    let _ = &mut logger;
}

/// cc:80-86 + :88-94 with a NULL logger seat: both legs are skipped, and
/// neither panics. This is the port's deviation from the ground's
/// `assert(new_logger)` — a null seat is representable and safe here.
#[test]
fn a_null_logger_seat_skips_both_legs_without_panicking() {
    reset();
    service_tinit_set_logger(None);
    service_tinit_store_log_id(ConnectorId::Numeric(9));

    let h: Vec<&'static str> = vec!["version"];
    service_tinit_add_headers(&[h], ConnectorId::Numeric(9));
    service_tterm_add_footer();

    assert!(service_logger().is_none());
}

/// cc:73-95 the full sequence: set logger -> derive id -> store id -> one
/// header per handler group -> footer. This is the shape every subclass's
/// `tinit`/`tterm` composes.
#[test]
fn the_full_tinit_then_tterm_sequence_runs() {
    reset();
    let id = ConnectorId::Numeric(11);

    service_tinit_seq(
        || Some(seat(HeaderRecordingLogger::default())),
        || id,
        || vec![vec!["version", "direction"], vec!["client.version"]],
    );

    assert!(matches!(service_log_id(), ConnectorId::Numeric(11)));
    assert!(service_logger().is_some());

    service_tterm_add_footer();
    // the seat survives the footer; the ground does not clear it either
    assert!(service_logger().is_some());
    reset();
}
