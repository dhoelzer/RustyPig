// ============================================================================
// A3.11 twin — the SslExtractor handler class (ground
// extractor_ssl.cc:598-614). Exercises: (1) the ctor append-loop populates the
// base nts/sip/num vectors; (2) the ctor seeds tenant; (3) the ctor boxes the
// Server handler; (4) the make_service SSL arm + handler loop. The buf append
// leg is a DOCUMENTED wall (block header), so the twin does not assert it.
// ============================================================================

use snort3::network_inspectors::extractor::extractor_ssl::SslExtractor;

/// cc:601-609 — the ctor's base append-loop. Feeding the known getter-map names
/// ("ts", "id.orig_h", "id.orig_p") must land one entry in each of the three
/// base vectors.
#[test]
fn ctor_append_loop_populates_base_vectors() {
    let fields = vec![
        "ts".to_string(),
        "id.orig_h".to_string(),
        "id.orig_p".to_string(),
    ];
    let ex = SslExtractor::new(3, &fields);
    assert_eq!(ex.base.nts_fields.len(), 1, "nts_fields must hold the ts getter");
    assert_eq!(ex.base.sip_fields.len(), 1, "sip_fields must hold id.orig_h");
    assert_eq!(ex.base.num_fields.len(), 1, "num_fields must hold id.orig_p");
    let ex2 = SslExtractor::new(3, &vec!["no_such_field".to_string()]);
    assert_eq!(ex2.base.nts_fields.len(), 0);
    assert_eq!(ex2.base.sip_fields.len(), 0);
    assert_eq!(ex2.base.num_fields.len(), 0);
}

/// cc:599 — the ctor seeds the base ExtractorEvent with the given tenant.
#[test]
fn ctor_seeds_tenant() {
    let ex = SslExtractor::new(9, &[]);
    assert_eq!(ex.base.tenant_id, 9, "base tenant_id must be the ctor arg");
}

/// cc:612-613 — the ctor boxes the Server handler.
#[test]
fn ctor_boxes_server_handler() {
    let ex = SslExtractor::new(1, &["ts".to_string()]);
    assert!(ex.server.is_some(), "Server handler box must be populated");
}

/// A3.11 — the make_service SSL arm + SslExtractorService handler loop.
use snort3::network_inspectors::extractor::extractor_config::ServiceConfig as SC2;
use snort3::network_inspectors::extractor::extractor_enums::{ServiceType as St2, ServiceValue as Sv2};
use snort3::network_inspectors::extractor::extractor_service::{
    make_service as make_service2, make_ssl_service,
};

fn ssl_cfg(events: &[&str]) -> SC2 {
    SC2 {
        service: St2::from_value(Sv2::Ssl),
        tenant_id: 5,
        on_events: events.iter().map(|s| s.to_string()).collect(),
        fields: vec!["ts".to_string()],
        sampling: Default::default(),
    }
}

/// cc:~148 — the make_service SSL arm returns Some for an ssl ServiceConfig.
#[test]
fn make_service_ssl_arm_returns_some() {
    let cfg = ssl_cfg(&["tls_metadata_event"]);
    let svc = make_service2(&(), &cfg);
    assert!(svc.is_some(), "ssl arm must construct a service");
}

/// cc:495-499 — the handler loop pushes one SslExtractor per "tls_metadata_event" event.
#[test]
fn ssl_handler_loop_pushes_one_per_tls_metadata() {
    let cfg = ssl_cfg(&["tls_metadata_event", "tls_metadata_event", "bogus"]);
    let svc = make_ssl_service(&cfg);
    assert_eq!(svc.handlers.len(), 2, "two tls_metadata_event events must yield two handlers");
}

/// make_service returns None for a non-ssl/ssh/conn/file/dns/http ServiceConfig.
#[test]
fn ssl_arm_not_taken_for_other_protocol() {
    let cfg = SC2 {
        service: St2::from_value(Sv2::IpsBuiltin),
        tenant_id: 5,
        on_events: vec!["tls_metadata_event".to_string()],
        fields: vec![],
        sampling: Default::default(),
    };
    assert!(make_service2(&(), &cfg).is_none(), "ips-builtin is not an extractor protocol");
}
