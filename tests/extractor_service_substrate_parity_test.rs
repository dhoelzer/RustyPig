//! Ground-behavior twin: ExtractorService substrate (extractor_service.h:44-96).
//!
//! Proves the unit-11 substrate:
//! - ExtractorServiceFace trait exists with the three ground virtual faces
//! - Default internal_tinit()/get_log_id() return ConnectorId::NULL
//! - Default show_options() is a no-op
//! - ExtractorService struct carries the handler dispatch seat (empty)
//! - make_service returns None on empty on_events (ground cc:116-120)
//!
//! NOT an identity pin (no byte/md5 assert on the port files).

use snort3::framework::connector::ConnectorId;
use snort3::network_inspectors::extractor::extractor_config::ServiceConfig;
use snort3::network_inspectors::extractor::extractor_enums::{ServiceType, ServiceValue};
use snort3::network_inspectors::extractor::extractor_service::{
    ExtractorEventDispatch, ExtractorService, ExtractorServiceFace, make_service,
};

#[test]
fn service_face_defaults() {
    struct TestService;
    impl ExtractorServiceFace for TestService {}
    let mut s = TestService;
    // Ground h:69/70 pure virtuals -> port default = ConnectorId::NULL
    assert!(matches!(s.internal_tinit(), ConnectorId::Numeric(-1)));
    assert!(matches!(s.get_log_id(), ConnectorId::Numeric(-1)));
    // Ground h:71 default no-op
    let mut out = String::new();
    s.show_options(&mut out);
    assert!(out.is_empty());
}

#[test]
fn dispatch_seat_starts_empty() {
    use snort3::network_inspectors::extractor::extractor_enums::{ServiceType, ServiceValue};
    let svc = ExtractorService::new(
        7,
        vec!["a".into()],
        vec!["e".into()],
        ServiceType::from_value(ServiceValue::Http),
    );
    assert!(svc.handlers.is_empty());
    assert_eq!(svc.get_tenant(), 7);
    assert_eq!(svc.get_events(), &vec!["e".to_string()]);
    assert_eq!(svc.get_fields(), &vec!["a".to_string()]);
}

#[test]
fn event_dispatch_trait_overridable() {
    use snort3::network_inspectors::extractor::extractor_enums::{ServiceType, ServiceValue};
    struct TestHandler;
    impl ExtractorEventDispatch for TestHandler {
        fn get_field_names(&mut self) -> Vec<&'static str> {
            vec!["id.orig_p", "id.resp_p"]
        }
    }
    let mut h = TestHandler;
    assert_eq!(h.get_field_names(), vec!["id.orig_p", "id.resp_p"]);
    // The seat accepts a boxed dispatch impl
    let mut svc = ExtractorService::new(
        1,
        vec![],
        vec![],
        ServiceType::from_value(ServiceValue::Http),
    );
    svc.handlers.push(Box::new(TestHandler));
    assert_eq!(svc.handlers.len(), 1);
    assert_eq!(svc.handlers[0].get_field_names().len(), 2);
}

#[test]
fn factory_skeleton_shape() {
    // Ground cc:116-120: empty on_events -> ErrorMessage + return nullptr.
    let empty = ServiceConfig::new();
    assert!(empty.on_events.is_empty());
    assert!(make_service(&(), &empty).is_none());

    // Ground cc:124-150: non-empty on_events reaches the switch; every
    // protocol arm is a documented-deferred seat until units 12+, so the
    // skeleton still returns None (the switch discriminant is read, not
    // dispatched). This leg proves the factory is wired and total.
    let mut cfg = ServiceConfig::new();
    cfg.on_events.push("id.orig_p".to_string());
    assert!(make_service(&(), &cfg).is_none());
}