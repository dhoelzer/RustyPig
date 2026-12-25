// ============================================================================
// A3.12 twin — the QuicExtractor handler class (ground
// extractor_quic.cc:147-165). Exercises: (1) the ctor append-loop populates the
// base nts/sip/num vectors; (2) the ctor seeds tenant; (3) the ctor boxes BOTH
// the ClientHello + HandshakeComplete handlers; (4) the make_service QUIC arm +
// handler loop. The fd_str append leg is a DOCUMENTED wall (block header), so
// the twin does not assert it.
// ============================================================================

use snort3::network_inspectors::extractor::extractor_quic::QuicExtractor;

/// cc:150-158 — the ctor's base append-loop. Feeding the known getter-map names
/// ("ts", "id.orig_h", "id.orig_p") must land one entry in each of the three
/// base vectors.
#[test]
fn ctor_append_loop_populates_base_vectors() {
    let fields = vec![
        "ts".to_string(),
        "id.orig_h".to_string(),
        "id.orig_p".to_string(),
    ];
    let ex = QuicExtractor::new(3, &fields);
    assert_eq!(ex.base.nts_fields.len(), 1, "nts_fields must hold the ts getter");
    assert_eq!(ex.base.sip_fields.len(), 1, "sip_fields must hold id.orig_h");
    assert_eq!(ex.base.num_fields.len(), 1, "num_fields must hold id.orig_p");
    let ex2 = QuicExtractor::new(3, &vec!["no_such_field".to_string()]);
    assert_eq!(ex2.base.nts_fields.len(), 0);
    assert_eq!(ex2.base.sip_fields.len(), 0);
    assert_eq!(ex2.base.num_fields.len(), 0);
}

/// cc:148 — the ctor seeds the base ExtractorEvent with the given tenant.
#[test]
fn ctor_seeds_tenant() {
    let ex = QuicExtractor::new(9, &[]);
    assert_eq!(ex.base.tenant_id, 9, "base tenant_id must be the ctor arg");
}

/// cc:161-164 — the ctor boxes the ClientHello + HandshakeComplete handlers.
#[test]
fn ctor_boxes_both_handlers() {
    let ex = QuicExtractor::new(1, &["ts".to_string()]);
    assert!(ex.client_hello.is_some(), "ClientHello handler box must be populated");
    assert!(ex.handshake_complete.is_some(), "HandshakeComplete handler box must be populated");
}

/// A3.12 — the make_service QUIC arm + QuicExtractorService handler loop.
use snort3::network_inspectors::extractor::extractor_config::ServiceConfig as SC2;
use snort3::network_inspectors::extractor::extractor_enums::{ServiceType as St2, ServiceValue as Sv2};
use snort3::network_inspectors::extractor::extractor_service::{
    make_service as make_service2, make_quic_service,
};

fn quic_cfg(events: &[&str]) -> SC2 {
    SC2 {
        service: St2::from_value(Sv2::Quic),
        tenant_id: 5,
        on_events: events.iter().map(|s| s.to_string()).collect(),
        fields: vec!["ts".to_string()],
        sampling: Default::default(),
    }
}

/// cc:~149 — the make_service QUIC arm returns Some for a quic ServiceConfig.
#[test]
fn make_service_quic_arm_returns_some() {
    let cfg = quic_cfg(&["handshake"]);
    let svc = make_service2(&(), &cfg);
    assert!(svc.is_some(), "quic arm must construct a service");
}

/// cc:517-521 — the handler loop pushes one QuicExtractor per "handshake" event.
#[test]
fn quic_handler_loop_pushes_one_per_handshake() {
    let cfg = quic_cfg(&["handshake", "handshake", "bogus"]);
    let svc = make_quic_service(&cfg);
    assert_eq!(svc.handlers.len(), 2, "two handshake events must yield two handlers");
}

/// make_service returns None for a non-extractor ServiceConfig.
#[test]
fn quic_arm_not_taken_for_other_protocol() {
    let cfg = SC2 {
        service: St2::from_value(Sv2::IpsBuiltin),
        tenant_id: 5,
        on_events: vec!["handshake".to_string()],
        fields: vec![],
        sampling: Default::default(),
    };
    assert!(make_service2(&(), &cfg).is_none(), "ips-builtin is not an extractor protocol");
}
