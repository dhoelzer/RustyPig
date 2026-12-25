// ============================================================================
// A3.10 twin — the HttpExtractor handler class (ground
// extractor_http.cc:171-189). Exercises: (1) the ctor append-loop populates the
// base nts/sip/num vectors; (2) the ctor seeds tenant; (3) the ctor boxes the
// Eot handler; (4) the make_service HTTP arm + handler loop. The sub-getter
// append legs (sub_num/sub_buf/sub) are a DOCUMENTED wall (LAW #37), so the
// twin does not assert them.
// ============================================================================

use snort3::network_inspectors::extractor::extractor_http::HttpExtractor;

/// cc:174-187 — the ctor's base append-loop. Feeding the known getter-map names
/// ("ts", "id.orig_h", "id.orig_p") must land one entry in each of the three
/// base vectors.
#[test]
fn ctor_append_loop_populates_base_vectors() {
    let fields = vec![
        "ts".to_string(),
        "id.orig_h".to_string(),
        "id.orig_p".to_string(),
    ];
    let ex = HttpExtractor::new(3, &fields);
    assert_eq!(ex.base.nts_fields.len(), 1, "nts_fields must hold the ts getter");
    assert_eq!(ex.base.sip_fields.len(), 1, "sip_fields must hold id.orig_h");
    assert_eq!(ex.base.num_fields.len(), 1, "num_fields must hold id.orig_p");
    let ex2 = HttpExtractor::new(3, &vec!["no_such_field".to_string()]);
    assert_eq!(ex2.base.nts_fields.len(), 0);
    assert_eq!(ex2.base.sip_fields.len(), 0);
    assert_eq!(ex2.base.num_fields.len(), 0);
}

/// cc:172 — the ctor seeds the base ExtractorEvent with the given tenant.
#[test]
fn ctor_seeds_tenant() {
    let ex = HttpExtractor::new(9, &[]);
    assert_eq!(ex.base.tenant_id, 9, "base tenant_id must be the ctor arg");
}

/// cc:188-189 — the ctor boxes the Eot handler.
#[test]
fn ctor_boxes_eot_handler() {
    let ex = HttpExtractor::new(1, &["ts".to_string()]);
    assert!(ex.eot.is_some(), "Eot handler box must be populated");
}

/// A3.10 — the make_service HTTP arm + HttpExtractorService handler loop.
use snort3::network_inspectors::extractor::extractor_config::ServiceConfig as SC2;
use snort3::network_inspectors::extractor::extractor_enums::{ServiceType as St2, ServiceValue as Sv2};
use snort3::network_inspectors::extractor::extractor_service::{
    make_service as make_service2, make_http_service,
};

fn http_cfg(events: &[&str]) -> SC2 {
    SC2 {
        service: St2::from_value(Sv2::Http),
        tenant_id: 5,
        on_events: events.iter().map(|s| s.to_string()).collect(),
        fields: vec!["ts".to_string()],
        sampling: Default::default(),
    }
}

/// cc:140-141 — the make_service HTTP arm returns Some for an http ServiceConfig.
#[test]
fn make_service_http_arm_returns_some() {
    let cfg = http_cfg(&["eot"]);
    let svc = make_service2(&(), &cfg);
    assert!(svc.is_some(), "http arm must construct a service");
}

/// cc:341-345 — the handler loop pushes one HttpExtractor per "eot" event.
#[test]
fn http_handler_loop_pushes_one_per_eot() {
    let cfg = http_cfg(&["eot", "eot", "bogus"]);
    let svc = make_http_service(&cfg);
    assert_eq!(svc.handlers.len(), 2, "two eot events must yield two handlers");
}

/// make_service returns None for a non-http/ssh/conn/file/dns ServiceConfig.
#[test]
fn http_arm_not_taken_for_other_protocol() {
    let cfg = SC2 {
        service: St2::from_value(Sv2::IpsBuiltin),
        tenant_id: 5,
        on_events: vec!["eot".to_string()],
        fields: vec![],
        sampling: Default::default(),
    };
    assert!(make_service2(&(), &cfg).is_none(), "ips-builtin is not an extractor protocol");
}
