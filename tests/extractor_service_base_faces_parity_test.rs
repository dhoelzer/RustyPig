//! A3.3c-v twin — the extractor SERVICE base's add_events / add_fields /
//! find_event / find_field / show faces (ground extractor_service.cc:96-113,
//! :175-183, :185-205).
//!
//! The ground's instance methods close over the base's `sbp` member; the port's
//! ExtractorService does not carry an `sbp` field (the ctor deviation defers the
//! ServiceBlueprint face), so these faces take the blueprint explicitly — the
//! same representable stand-in the landed bp_find_event / bp_find_field free
//! functions use. show_options is the ground's virtual hook (h:71, empty base
//! default); the port rides a no-op default.

use snort3::network_inspectors::extractor::extractor_enums::{ServiceType, ServiceValue};
use snort3::network_inspectors::extractor::extractor_service::{
    ExtractorService, SSH_SERVICE_BLUEPRINT,
};

/// cc:96-101 add_events: push only the events the blueprint accepts. The ssh
/// blueprint supports ["algorithm", "exchange"]; an unrecognised event is
/// dropped.
#[test]
fn add_events_pushes_only_blueprint_accepted_events() {
    let mut svc = ExtractorService::new(
        7,
        vec![],
        vec![],
        ServiceType::from_value(ServiceValue::Ssh),
    );
    let vals = vec![
        "exchange".to_string(),
        "bogus".to_string(),
        "algorithm".to_string(),
    ];
    svc.add_events(&vals, &SSH_SERVICE_BLUEPRINT);
    // bogus dropped; exchange + algorithm kept in caller order
    assert_eq!(svc.get_events(), &vec![
        "exchange".to_string(),
        "algorithm".to_string(),
    ]);
}

/// cc:105-112 add_fields: push only the fields the blueprint OR the base's
/// common_fields accepts. "ts" is a common field (cc:47); a field in neither
/// is dropped.
#[test]
fn add_fields_pushes_only_accepted_fields() {
    let mut svc = ExtractorService::new(
        7,
        vec![],
        vec![],
        ServiceType::from_value(ServiceValue::Ssh),
    );
    // "ts" is a COMMON_FIELD (cc:47), not an ssh supported_field; the ssh
    // blueprint's own fields include "client.version" etc. Use both a common
    // and an ssh-supported field, plus a bogus one.
    let vals = vec!["ts".to_string(), "client.version".to_string(), "bogus".to_string()];
    svc.add_fields(&vals, &SSH_SERVICE_BLUEPRINT);
    assert_eq!(svc.get_fields(), &vec![
        "ts".to_string(),
        "client.version".to_string(),
    ]);
}

/// cc:175-183 find_event / find_field instance reads over the blueprint.
#[test]
fn find_event_and_find_field_read_the_blueprint() {
    let svc = ExtractorService::new(
        7,
        vec![],
        vec![],
        ServiceType::from_value(ServiceValue::Ssh),
    );
    assert!(svc.find_event("exchange", &SSH_SERVICE_BLUEPRINT));
    assert!(!svc.find_event("bogus", &SSH_SERVICE_BLUEPRINT));
    // "ts" is a common field -> find_field true even though it is not an ssh
    // supported_field (cc:180-183 ORs common_fields FIRST, cc:215).
    assert!(svc.find_field("ts", &SSH_SERVICE_BLUEPRINT));
    assert!(!svc.find_field("bogus", &SSH_SERVICE_BLUEPRINT));
}

/// cc:185-205 show: render the service's show() string. The base's
/// show_options is empty (h:71), so the string ends with the fields and " }".
#[test]
fn show_renders_the_service_string() {
    let mut svc = ExtractorService::new(
        7,
        vec!["client.version".to_string()],
        vec!["exchange".to_string()],
        ServiceType::from_value(ServiceValue::Ssh),
    );
    let mut out = String::new();
    svc.show(&mut out);
    // { service = ssh, tenant_id = 7, on_events =  exchange, fields =  client.version  }
    assert!(out.starts_with("{ service = ssh"));
    assert!(out.contains("tenant_id = 7"));
    assert!(out.contains("on_events = exchange"));
    assert!(out.contains("fields = client.version  "));
    assert!(out.ends_with(" }"));
}
