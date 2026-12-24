
//! A3.3c-iii.d twin — the `get_id` face on `ExtractorLoggerFace`.
//!
//! The ground's `ExtractorLogger::get_id` is a NON-virtual inline
//! (extractor_logger.h:63-64) delegating to `output_conn->get_id(...)`. The
//! port's `get_id` was inherent-only on the concrete `ExtractorLogger`
//! (extractor_logger.rs:219), so the service logger seat (iii.b,
//! `*mut dyn ExtractorLoggerFace`) could not reach it. This unit adds a
//! DEFAULTED `get_id` to the trait (default = `ConnectorId::NULL`, the
//! ground's `Connector::get_id` default, framework/connector.h:119) and an
//! override arm on `ExtractorLogger` delegating to the inherent.

use snort3::framework::connector::ConnectorId;
use snort3::framework::connector::Connector;
use snort3::network_inspectors::extractor::extractor_logger::{
    ExtractorLogger, ExtractorLoggerFace,
};
use snort3::file_api::file_lib::TimeVal;
use snort3::sfip::sf_ip::SfIp;

/// The ground's `Connector::get_id` default (framework/connector.h:119
/// `virtual const ID get_id(const char*) const { return null; }`) — a logger
/// with no connector seat yields the null id.
#[test]
fn the_trait_default_get_id_is_the_null_id() {
    struct NullLogger;
    impl ExtractorLoggerFace for NullLogger {
        fn is_strict(&self) -> bool { false }
        fn add_header(&mut self, _f: &[&str], _id: ConnectorId) {}
        fn add_footer(&mut self, _id: ConnectorId) {}
        fn add_field_str(&mut self, _n: &str, _v: &str) {}
        fn add_field_str_len(&mut self, _n: &str, _v: &str, _l: usize) {}
        fn add_field_u64(&mut self, _n: &str, _v: u64) {}
        fn add_field_f64(&mut self, _n: &str, _v: f64) {}
        fn add_field_timeval(&mut self, _n: &str, _v: TimeVal) {}
        fn add_field_sfip(&mut self, _n: &str, _v: &SfIp) {}
        fn add_field_bool(&mut self, _n: &str, _v: bool) {}
        fn add_field_str_list(&mut self, _n: &str, _v: &[&str]) {}
        fn add_field_u64_list(&mut self, _n: &str, _v: &[u64]) {}
        fn add_field_bool_list(&mut self, _n: &str, _v: &[bool]) {}
        fn open_record(&mut self) {}
        fn close_record(&mut self, _id: ConnectorId) {}
    }
    let lg = NullLogger;
    assert!(matches!(lg.get_id("ssh"), ConnectorId::NULL));
}

/// The concrete `ExtractorLogger` overrides the trait default with the real
/// `output_conn` delegation (extractor_logger.rs:219). Built over the house's
/// default-connector seat (`ExtractorLogger::get_connector`'s fallback,
/// extractor_logger.rs:294/305-313, the same path tests/extractor_logger_
/// parity_test.rs:395 uses), the delegation yields the null id — the ground's
/// `output_conn->get_id(...)` on the null connector
/// (framework/connector.rs:138-139).
#[test]
fn the_concrete_logger_overrides_with_the_output_conn_delegation() {
    // SAFETY: get_connector's fallback arm always yields a live
    // ExtractorNullConnector seat (extractor_logger.rs:305-313); the
    // concrete logger's `get_id` derefs it, which is program-lifetime.
    let conn = ExtractorLogger::get_connector("no_such_connector_xyz")
        .expect("fallback always yields a seat");
    let real = ExtractorLogger::new(conn);
    let id = ExtractorLoggerFace::get_id(&real, "ssh");
    assert!(matches!(id, ConnectorId::NULL));
}

/// The dyn-dispatch path the service subclasses reach (iii.c): a `*mut dyn
/// ExtractorLoggerFace` seat calls `get_id` through the vtable. With a real
/// logger seated over the default connector, the override arm fires.
#[test]
fn a_dyn_seat_reaches_get_id_through_the_vtable() {
    let conn = ExtractorLogger::get_connector("no_such_connector_xyz")
        .expect("fallback always yields a seat");
    let real = ExtractorLogger::new(conn);
    let seat: *mut dyn ExtractorLoggerFace =
        Box::into_raw(Box::new(real)) as *mut dyn ExtractorLoggerFace;
    // SAFETY: `seat` is a leaked Box the test owns; no other borrow is live.
    let id = unsafe { (*seat).get_id("ssh") };
    assert!(matches!(id, ConnectorId::NULL));
    // leak is intentional (the house's boxed_logger idiom, extractor_logger.rs:395-403)
}
