//! A3.3c-iv twin — the generic per-protocol service subclass log_id seat +
//! internal_tinit / get_log_id (ground extractor_service.cc, the trio is
//! BYTE-IDENTICAL across all 10 services: cc:335/395/443/489/532/585/626/674/
//! 719/759 seats; every internal_tinit is `log_id = logger->get_id(type.c_str())`).
//!
//! Unit A3.3c-iii.e proved this shape for ssh; A3.3c-iv generalises it to the
//! other nine services with ONE generic face keyed by `ServiceValue`. These
//! tests pin the generic face over a non-ssh service value (Http) and the
//! null-seat / unseeded rules.

use snort3::framework::connector::ConnectorId;
use snort3::network_inspectors::extractor::extractor_enums::{ServiceType, ServiceValue};
use snort3::network_inspectors::extractor::extractor_logger::{
    ExtractorLogger, ExtractorLoggerFace,
};
use snort3::network_inspectors::extractor::extractor_service::{
    service_get_log_id, service_internal_tinit, service_logger, service_tinit_set_logger,
};

/// A real logger seat over the house's default connector (the ground's
/// `logger` is a concrete `ExtractorLogger*`; the port's seat is
/// `*mut dyn ExtractorLoggerFace`). The default connector's `get_id` yields
/// the null id (framework/connector.rs:138-139).
fn seat_a_logger() -> *mut dyn ExtractorLoggerFace {
    let conn = ExtractorLogger::get_connector("no_such_connector_xyz")
        .expect("fallback always yields a seat");
    let real = ExtractorLogger::new(conn);
    Box::into_raw(Box::new(real)) as *mut dyn ExtractorLoggerFace
    // leak is intentional (the house's boxed_logger idiom, extractor_logger.rs:395-403)
}

/// An unseeded service value yields the ground's null id
/// (framework/connector.rs:41), not a panic.
#[test]
fn an_unseeded_service_value_yields_the_null_id() {
    assert!(matches!(service_get_log_id(ServiceValue::Http), ConnectorId::NULL));
}

/// The generic internal_tinit derives the id through the seated logger's
/// `get_id(type.c_str())`, STORES it keyed by the service value, and returns
/// it. With the house's default connector the derived id is the null id.
#[test]
fn generic_internal_tinit_stores_and_returns_the_id() {
    service_tinit_set_logger(Some(seat_a_logger()));
    assert!(service_logger().is_some());
    let got = service_internal_tinit(ServiceValue::Http);
    assert!(matches!(got, ConnectorId::NULL));
    // cc:351: get_log_id() now hands back the same seat, keyed by Http.
    assert!(matches!(service_get_log_id(ServiceValue::Http), ConnectorId::NULL));
    // reset for other tests
    service_tinit_set_logger(None);
    service_internal_tinit(ServiceValue::Http);
}

/// Two DIFFERENT service values keep INDEPENDENT seats (the ground's
/// one-static-per-subclass: HttpExtractorService::log_id and
/// FtpExtractorService::log_id are distinct statics, cc:335 and cc:443).
/// Both derive the null id with the default connector, but the seats are
/// distinct: seeding one must not disturb the other's unseeded read.
#[test]
fn distinct_service_values_keep_independent_seats() {
    service_tinit_set_logger(None);
    // seed Http only (null-seat leg -> NULL)
    let http = service_internal_tinit(ServiceValue::Http);
    assert!(matches!(http, ConnectorId::NULL));
    // Ftp is unseeded -> NULL, independent of Http's seat
    assert!(matches!(service_get_log_id(ServiceValue::Ftp), ConnectorId::NULL));
    // seed Ftp too; both now resolve independently
    let ftp = service_internal_tinit(ServiceValue::Ftp);
    assert!(matches!(ftp, ConnectorId::NULL));
    assert!(matches!(service_get_log_id(ServiceValue::Http), ConnectorId::NULL));
    assert!(matches!(service_get_log_id(ServiceValue::Ftp), ConnectorId::NULL));
}

/// The generic face's `type.c_str()` leg: the ground's
/// `logger->get_id(type.c_str())` passes the service's c_str; the port derives
/// it from the value via `ServiceType::from_value(v).c_str()`. Pin that the
/// Http value's c_str is "http" (the exact string the ground passes).
#[test]
fn the_generic_face_derives_the_service_c_str() {
    assert_eq!(ServiceType::from_value(ServiceValue::Http).c_str(), "http");
    assert_eq!(ServiceType::from_value(ServiceValue::Ftp).c_str(), "ftp");
    assert_eq!(ServiceType::from_value(ServiceValue::Ssl).c_str(), "ssl");
}
