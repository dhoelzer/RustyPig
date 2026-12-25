// ============================================================================
// A3.7 twin — the ConnExtractor handler class (ground extractor_conn.cc:149-166).
// Exercises: (1) the ctor append-loop populates the base nts/sip/num vectors
// from the getter maps; (2) the ctor boxes the Eof handler. The sub-getter
// append legs (sub_num_getters/sub_buf_getters) are a DOCUMENTED wall (LAW #37
// — the port's conn getters are (name, tag) tables, not DataField getters), so
// the twin does not assert them.
// ============================================================================

use snort3::network_inspectors::extractor::extractor_conn::ConnExtractor;

/// cc:152-163 — the ctor's base append-loop. Feeding the known getter-map names
/// ("ts", "id.orig_h", "id.orig_p") must land one entry in each of the three
/// base vectors (nts_fields/sip_fields/num_fields).
#[test]
fn ctor_append_loop_populates_base_vectors() {
    let fields = vec![
        "ts".to_string(),
        "id.orig_h".to_string(),
        "id.orig_p".to_string(),
    ];
    // tenant 3 (the owner seat rides nothing — block header).
    let ex = ConnExtractor::new(3, &fields);
    // cc:154  append(nts_fields, nts_getters, "ts") -> 1
    assert_eq!(ex.base.nts_fields.len(), 1, "nts_fields must hold the ts getter");
    // cc:156  append(sip_fields, sip_getters, "id.orig_h") -> 1
    assert_eq!(ex.base.sip_fields.len(), 1, "sip_fields must hold id.orig_h");
    // cc:158  append(num_fields, num_getters, "id.orig_p") -> 1
    assert_eq!(ex.base.num_fields.len(), 1, "num_fields must hold id.orig_p");
    // An unknown field lands nowhere (all three base append legs miss).
    let ex2 = ConnExtractor::new(3, &vec!["no_such_field".to_string()]);
    assert_eq!(ex2.base.nts_fields.len(), 0);
    assert_eq!(ex2.base.sip_fields.len(), 0);
    assert_eq!(ex2.base.num_fields.len(), 0);
}

/// cc:150 — the ctor seeds the base ExtractorEvent with the given tenant.
#[test]
fn ctor_seeds_tenant() {
    let ex = ConnExtractor::new(9, &[]);
    assert_eq!(ex.base.tenant_id, 9, "base tenant_id must be the ctor arg");
}

/// cc:165-166 — the ctor boxes the Eof handler. The ctor ALWAYS boxes it before
/// subscribing (the subscribe is a no-op when GLOBAL_DBUS is None, the ground
/// nullptr face).
#[test]
fn ctor_boxes_eof_handler() {
    let ex = ConnExtractor::new(1, &["ts".to_string()]);
    assert!(ex.eof.is_some(), "Eof handler box must be populated");
}
/// A3.7 — the make_service CONN arm + ConnExtractorService handler loop.
use snort3::network_inspectors::extractor::extractor_config::ServiceConfig as SC2;
use snort3::network_inspectors::extractor::extractor_enums::{ServiceType as St2, ServiceValue as Sv2};
use snort3::network_inspectors::extractor::extractor_service::{
    make_service as make_service2, make_conn_service,
};

fn conn_cfg(events: &[&str]) -> SC2 {
    SC2 {
        service: St2::from_value(Sv2::Conn),
        tenant_id: 5,
        on_events: events.iter().map(|s| s.to_string()).collect(),
        fields: vec!["ts".to_string()],
        sampling: Default::default(),
    }
}

/// cc:141-143 — the make_service CONN arm returns Some for a conn ServiceConfig.
#[test]
fn make_service_conn_arm_returns_some() {
    let cfg = conn_cfg(&["eof"]);
    let svc = make_service2(&(), &cfg);
    assert!(svc.is_some(), "conn arm must construct a service");
}

/// cc:538-542 — the handler loop pushes one ConnExtractor per "eof" event.
#[test]
fn conn_handler_loop_pushes_one_per_eof() {
    let cfg = conn_cfg(&["eof", "eof", "bogus"]);
    let svc = make_conn_service(&cfg);
    assert_eq!(svc.handlers.len(), 2, "two eof events must yield two handlers");
}

/// make_service returns None for a non-conn/non-ssh ServiceConfig.
#[test]
fn conn_arm_not_taken_for_other_protocol() {
    let cfg = SC2 {
        service: St2::from_value(Sv2::IpsBuiltin),
        tenant_id: 5,
        on_events: vec!["eof".to_string()],
        fields: vec![],
        sampling: Default::default(),
    };
    assert!(make_service2(&(), &cfg).is_none(), "ips-builtin is not an extractor protocol");
}
