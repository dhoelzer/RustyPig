//! A3.3c-iii.c twin — the ssh SERVICE subclass's log_id seat + overrides
//! (ground extractor_service.h:113-127, extractor_service.cc:395, :410-414).
//!
//! The ground's `SshExtractorService` adds a `static THREAD_LOCAL
//! snort::Connector::ID log_id` seat (h:125) and two overrides:
//! `internal_tinit()` (cc:410-411, `log_id = logger->get_id(type.c_str())`)
//! and `get_log_id()` (cc:413-414, `return log_id`). The event->handler
//! mapping (cc:397-409) is a deliberate NOT-PORT — the port's `ExtractorSsh`
//! is an empty stub.
//!
//! REWIRE (A3.3c-iii.e): `ssh_service_internal_tinit` now takes NO parameter —
//! it reads the service logger seat (iii.b) and calls `get_id(type.c_str())`
//! through it, the ground's `logger->get_id(type.c_str())` leg (unit iii.d put
//! `get_id` on the `ExtractorLoggerFace` trait). The tests seat a logger first.

use snort3::framework::connector::ConnectorId;
use snort3::network_inspectors::extractor::extractor_enums::ServiceValue;
use snort3::network_inspectors::extractor::extractor_logger::{
    ExtractorLogger, ExtractorLoggerFace,
};
use snort3::network_inspectors::extractor::extractor_service::{
    service_logger, service_tinit_set_logger, ssh_service_get_log_id,
    ssh_service_internal_tinit, ssh_service_type, SSH_SERVICE_BLUEPRINT,
};

/// A real logger seat over the house's default connector (the ground's
/// `logger` is a concrete `ExtractorLogger*`; the port's seat is
/// `*mut dyn ExtractorLoggerFace`). The default connector's `get_id` yields
/// the null id (framework/connector.rs:138-139), so the derived id is NULL —
/// the ground's `output_conn->get_id("ssh")` on a null connector.
fn seat_a_logger() -> *mut dyn ExtractorLoggerFace {
    let conn = ExtractorLogger::get_connector("no_such_connector_xyz")
        .expect("fallback always yields a seat");
    let real = ExtractorLogger::new(conn);
    Box::into_raw(Box::new(real)) as *mut dyn ExtractorLoggerFace
    // leak is intentional (the house's boxed_logger idiom, extractor_logger.rs:395-403)
}

/// cc:413-414 `get_log_id()` on an unseeded seat yields the ground's null id
/// (framework/connector.rs:41), not a panic — the port's documented rule for
/// the ground's unconditional `*log_id` deref.
#[test]
fn the_ssh_service_log_id_starts_null() {
    assert!(matches!(ssh_service_get_log_id(), ConnectorId::NULL));
}

/// cc:410-411 `internal_tinit()` derives the id through the seated logger's
/// `get_id(type.c_str())`, STORES it, and returns it. With the house's default
/// connector the derived id is the null id (framework/connector.rs:138-139).
#[test]
fn ssh_service_internal_tinit_stores_and_returns_the_id() {
    service_tinit_set_logger(Some(seat_a_logger()));
    assert!(service_logger().is_some());
    let got = ssh_service_internal_tinit();
    // the default connector yields the null id
    assert!(matches!(got, ConnectorId::NULL));
    // cc:413-414: get_log_id() now hands back the same seat.
    assert!(matches!(ssh_service_get_log_id(), ConnectorId::NULL));
    // reset for other tests
    service_tinit_set_logger(None);
    ssh_service_internal_tinit();
}

/// cc:410-411 round-trips through an explicit re-derive: a second
/// `internal_tinit` OVERWRITES the seat (the ground assigns, not appends).
/// With no logger seated, both derives yield the null id (the port's
/// documented representable stand-in for the ground's `assert(new_logger)`).
#[test]
fn a_second_internal_tinit_overwrites_the_seat() {
    service_tinit_set_logger(None);
    let first = ssh_service_internal_tinit();
    let second = ssh_service_internal_tinit();
    assert!(matches!(first, ConnectorId::NULL));
    assert!(matches!(second, ConnectorId::NULL));
    assert!(matches!(ssh_service_get_log_id(), ConnectorId::NULL));
}

/// The ssh service's `ServiceType` (ground h:120 ctor param, cc:397-400
/// forwards it to the base's `type` member). The port's `ServiceType` is a
/// STRUCT wrapping `ServiceValue`, so the ground's `switch` cannot be a Rust
/// `match`; this face names the ssh arm's value.
#[test]
fn the_ssh_service_type_is_the_ssh_enum_value() {
    let t = ssh_service_type();
    assert!(matches!(t.value(), ServiceValue::Ssh));
    // and the c_str the ground's `logger->get_id(type.c_str())` uses
    assert_eq!(t.c_str(), "ssh");
}

/// The blueprint this subclass carries (h:115 `static const ServiceBlueprint
/// blueprint;`, cc:358-393) is the one iii.a landed — the ssh service's
/// 2 events + 25 fields. This pins the wiring.
#[test]
fn the_ssh_service_carries_the_ssh_blueprint() {
    assert_eq!(SSH_SERVICE_BLUEPRINT.supported_events.len(), 2);
    assert_eq!(SSH_SERVICE_BLUEPRINT.supported_fields.len(), 25);
}
