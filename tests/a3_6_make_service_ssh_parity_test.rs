// ============================================================================
// A3.6 twin — the make_service SSH arm + SshExtractorService handler loop
// (ground extractor_service.cc:397-409 + the cc:130-132 SSH switch arm).
// ============================================================================

use snort3::network_inspectors::extractor::extractor_config::ServiceConfig;
use snort3::network_inspectors::extractor::extractor_enums::{ServiceType as St, ServiceValue};
use snort3::network_inspectors::extractor::extractor_service::{
    make_service, make_service_ssh_arm, make_ssh_service, ExtractorEventDispatch,
};
use snort3::network_inspectors::extractor::extractor_ssh::SshExtractor;

fn ssh_cfg(events: &[&str]) -> ServiceConfig {
    ServiceConfig {
        service: St::from_value(ServiceValue::Ssh),
        tenant_id: 5,
        on_events: events.iter().map(|s| s.to_string()).collect(),
        fields: vec!["ts".to_string()],
        sampling: Default::default(),
    }
}

/// cc:130-132 — the make_service SSH arm returns Some for an ssh ServiceConfig.
#[test]
fn make_service_ssh_arm_returns_some() {
    let cfg = ssh_cfg(&["exchange"]);
    let svc = make_service(&(), &cfg);
    assert!(svc.is_some(), "ssh arm must construct a service");
}

/// cc:397-409 — the handler loop pushes one SshExtractor per exchange/algorithm
/// event. Two events -> two handlers; an unknown event -> no handler.
#[test]
fn handler_loop_pushes_one_per_event() {
    let cfg = ssh_cfg(&["exchange", "algorithm"]);
    let svc = make_ssh_service(&cfg);
    assert_eq!(svc.handlers.len(), 2, "two events must yield two handlers");

    let cfg2 = ssh_cfg(&["exchange", "bogus_event", "algorithm"]);
    let svc2 = make_ssh_service(&cfg2);
    assert_eq!(svc2.handlers.len(), 2, "unknown event yields no handler");
}

/// cc:398-399 — the service seeds tenant/fields/events from the cfg.
#[test]
fn service_seeds_cfg_fields() {
    let cfg = ssh_cfg(&["exchange"]);
    let svc = make_ssh_service(&cfg);
    assert_eq!(svc.tenant_id, 5);
    assert_eq!(svc.fields, vec!["ts".to_string()]);
    assert_eq!(svc.events, vec!["exchange".to_string()]);
}

/// The SshExtractor's ExtractorEventDispatch impl (cc:346-357) — the port
/// rides the base's get_field_names (the fd vectors are a documented wall).
/// Feeding "ts" populates nts_fields, so get_field_names must include "ts".
#[test]
fn dispatch_impl_returns_base_field_names() {
    let fields = vec!["ts".to_string()];
    let mut ex = SshExtractor::new(5, &fields, false);
    let names = ex.get_field_names();
    assert!(names.contains(&"ts"), "base nts getter name must surface");
}

/// make_service_ssh_arm returns None for a non-ssh ServiceConfig.
#[test]
fn ssh_arm_returns_none_for_other_protocol() {
    let cfg = ServiceConfig {
        service: St::from_value(ServiceValue::Http),
        tenant_id: 5,
        on_events: vec!["exchange".to_string()],
        fields: vec![],
        sampling: Default::default(),
    };
    assert!(make_service_ssh_arm(&cfg).is_none(), "http arm is units 12+");
}
