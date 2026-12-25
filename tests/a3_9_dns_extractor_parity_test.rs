// ============================================================================
// A3.9 twin — the DnsResponseExtractor handler class (ground
// extractor_dns.cc:167-184). Exercises: (1) the ctor append-loop populates the
// base nts/sip/num vectors; (2) the ctor boxes the Resp handler; (3) the
// make_service DNS arm + handler loop. The sub-getter append legs (sub_num/
// sub_buf) are a DOCUMENTED wall (LAW #37), so the twin does not assert them.
// ============================================================================

use snort3::network_inspectors::extractor::extractor_dns::DnsResponseExtractor;

/// cc:170-181 — the ctor's base append-loop. Feeding the known getter-map names
/// ("ts", "id.orig_h", "id.orig_p") must land one entry in each of the three
/// base vectors.
#[test]
fn ctor_append_loop_populates_base_vectors() {
    let fields = vec![
        "ts".to_string(),
        "id.orig_h".to_string(),
        "id.orig_p".to_string(),
    ];
    let ex = DnsResponseExtractor::new(3, &fields);
    assert_eq!(ex.base.nts_fields.len(), 1, "nts_fields must hold the ts getter");
    assert_eq!(ex.base.sip_fields.len(), 1, "sip_fields must hold id.orig_h");
    assert_eq!(ex.base.num_fields.len(), 1, "num_fields must hold id.orig_p");
    let ex2 = DnsResponseExtractor::new(3, &vec!["no_such_field".to_string()]);
    assert_eq!(ex2.base.nts_fields.len(), 0);
    assert_eq!(ex2.base.sip_fields.len(), 0);
    assert_eq!(ex2.base.num_fields.len(), 0);
}

/// cc:168 — the ctor seeds the base ExtractorEvent with the given tenant.
#[test]
fn ctor_seeds_tenant() {
    let ex = DnsResponseExtractor::new(9, &[]);
    assert_eq!(ex.base.tenant_id, 9, "base tenant_id must be the ctor arg");
}

/// cc:183-184 — the ctor boxes the Resp handler.
#[test]
fn ctor_boxes_resp_handler() {
    let ex = DnsResponseExtractor::new(1, &["ts".to_string()]);
    assert!(ex.resp.is_some(), "Resp handler box must be populated");
}

/// A3.9 — the make_service DNS arm + DnsExtractorService handler loop.
use snort3::network_inspectors::extractor::extractor_config::ServiceConfig as SC2;
use snort3::network_inspectors::extractor::extractor_enums::{ServiceType as St2, ServiceValue as Sv2};
use snort3::network_inspectors::extractor::extractor_service::{
    make_service as make_service2, make_dns_service,
};

fn dns_cfg(events: &[&str]) -> SC2 {
    SC2 {
        service: St2::from_value(Sv2::Dns),
        tenant_id: 5,
        on_events: events.iter().map(|s| s.to_string()).collect(),
        fields: vec!["ts".to_string()],
        sampling: Default::default(),
    }
}

/// cc:146-147 — the make_service DNS arm returns Some for a dns ServiceConfig.
#[test]
fn make_service_dns_arm_returns_some() {
    let cfg = dns_cfg(&["response"]);
    let svc = make_service2(&(), &cfg);
    assert!(svc.is_some(), "dns arm must construct a service");
}

/// cc:592-595 — the handler loop pushes one DnsResponseExtractor per "response" event.
#[test]
fn dns_handler_loop_pushes_one_per_response() {
    let cfg = dns_cfg(&["response", "response", "bogus"]);
    let svc = make_dns_service(&cfg);
    assert_eq!(svc.handlers.len(), 2, "two response events must yield two handlers");
}

/// make_service returns None for a non-dns/conn/file/ssh ServiceConfig.
#[test]
fn dns_arm_not_taken_for_other_protocol() {
    let cfg = SC2 {
        service: St2::from_value(Sv2::IpsBuiltin),
        tenant_id: 5,
        on_events: vec!["response".to_string()],
        fields: vec![],
        sampling: Default::default(),
    };
    assert!(make_service2(&(), &cfg).is_none(), "ips-builtin is not an extractor protocol");
}
