//! A3.3c-iii.c twin — the ssh SERVICE subclass's log_id seat + overrides
//! (ground extractor_service.h:113-127, extractor_service.cc:395, :410-414).
//!
//! The ground's `SshExtractorService` adds a `static THREAD_LOCAL
//! snort::Connector::ID log_id` seat (h:125) and two overrides:
//! `internal_tinit()` (cc:410-411, `log_id = logger->get_id(type.c_str())`)
//! and `get_log_id()` (cc:413-414, `return log_id`). The event->handler
//! mapping (cc:397-409) is a deliberate NOT-PORT — the port's `ExtractorSsh`
//! is an empty stub.

use snort3::framework::connector::ConnectorId;
use snort3::network_inspectors::extractor::extractor_enums::ServiceValue;
use snort3::network_inspectors::extractor::extractor_service::{
    ssh_service_get_log_id, ssh_service_internal_tinit, ssh_service_type,
    SSH_SERVICE_BLUEPRINT,
};

/// cc:413-414 `get_log_id()` on an unseeded seat yields the ground's null id
/// (framework/connector.rs:41), not a panic — the port's documented rule for
/// the ground's unconditional `*log_id` deref.
#[test]
fn the_ssh_service_log_id_starts_null() {
    assert!(matches!(ssh_service_get_log_id(), ConnectorId::NULL));
}

/// cc:410-411 `internal_tinit()` derives the id, STORES it, and returns it.
/// The port's seat is unseeded-NULL and the derived id rides the ground's
/// `output_conn->get_id(...)` result, which the caller supplies (the service
/// logger seat's `get_id` is a separate unit — see the brief's DEVIATION).
#[test]
fn ssh_service_internal_tinit_stores_and_returns_the_id() {
    let derived = ConnectorId::Numeric(31);
    let got = ssh_service_internal_tinit(derived.clone());
    assert!(matches!(got, ConnectorId::Numeric(31)));
    // cc:413-414: get_log_id() now hands back the same seat.
    assert!(matches!(ssh_service_get_log_id(), ConnectorId::Numeric(31)));
    // reset for other tests
    ssh_service_internal_tinit(ConnectorId::NULL);
}

/// cc:410-411 round-trips through an explicit re-derive: a second
/// `internal_tinit` OVERWRITES the seat (the ground assigns, not appends).
#[test]
fn a_second_internal_tinit_overwrites_the_seat() {
    ssh_service_internal_tinit(ConnectorId::Numeric(1));
    ssh_service_internal_tinit(ConnectorId::Numeric(2));
    assert!(matches!(ssh_service_get_log_id(), ConnectorId::Numeric(2)));
    ssh_service_internal_tinit(ConnectorId::NULL);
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