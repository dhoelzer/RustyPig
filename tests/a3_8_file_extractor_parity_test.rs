// ============================================================================
// A3.8 twin — the FileExtractor handler class (ground extractor_file.cc:141-163).
// Exercises: (1) the ctor append-loop populates the base nts/sip/num vectors;
// (2) the ctor boxes the Eof handler; (3) the make_service FILE arm + handler
// loop. The sub-getter append legs (sub_num/sub_buf/sub_dbl/sub) are a
// DOCUMENTED wall (LAW #37), so the twin does not assert them.
// ============================================================================

use snort3::network_inspectors::extractor::extractor_file::FileExtractor;

/// cc:144-161 — the ctor's base append-loop. Feeding the known getter-map names
/// ("ts", "id.orig_h", "id.orig_p") must land one entry in each of the three
/// base vectors.
#[test]
fn ctor_append_loop_populates_base_vectors() {
    let fields = vec![
        "ts".to_string(),
        "id.orig_h".to_string(),
        "id.orig_p".to_string(),
    ];
    let ex = FileExtractor::new(3, &fields);
    assert_eq!(ex.base.nts_fields.len(), 1, "nts_fields must hold the ts getter");
    assert_eq!(ex.base.sip_fields.len(), 1, "sip_fields must hold id.orig_h");
    assert_eq!(ex.base.num_fields.len(), 1, "num_fields must hold id.orig_p");
    let ex2 = FileExtractor::new(3, &vec!["no_such_field".to_string()]);
    assert_eq!(ex2.base.nts_fields.len(), 0);
    assert_eq!(ex2.base.sip_fields.len(), 0);
    assert_eq!(ex2.base.num_fields.len(), 0);
}

/// cc:142 — the ctor seeds the base ExtractorEvent with the given tenant.
#[test]
fn ctor_seeds_tenant() {
    let ex = FileExtractor::new(9, &[]);
    assert_eq!(ex.base.tenant_id, 9, "base tenant_id must be the ctor arg");
}

/// cc:162-163 — the ctor boxes the Eof handler.
#[test]
fn ctor_boxes_eof_handler() {
    let ex = FileExtractor::new(1, &["ts".to_string()]);
    assert!(ex.eof.is_some(), "Eof handler box must be populated");
}

/// A3.8 — the make_service FILE arm + FileExtractorService handler loop.
use snort3::network_inspectors::extractor::extractor_config::ServiceConfig as SC2;
use snort3::network_inspectors::extractor::extractor_enums::{ServiceType as St2, ServiceValue as Sv2};
use snort3::network_inspectors::extractor::extractor_service::{
    make_service as make_service2, make_file_service,
};

fn file_cfg(events: &[&str]) -> SC2 {
    SC2 {
        service: St2::from_value(Sv2::File),
        tenant_id: 5,
        on_events: events.iter().map(|s| s.to_string()).collect(),
        fields: vec!["ts".to_string()],
        sampling: Default::default(),
    }
}

/// cc:144-146 — the make_service FILE arm returns Some for a file ServiceConfig.
#[test]
fn make_service_file_arm_returns_some() {
    let cfg = file_cfg(&["eof"]);
    let svc = make_service2(&(), &cfg);
    assert!(svc.is_some(), "file arm must construct a service");
}

/// the file handler loop pushes one FileExtractor per "eof" event.
#[test]
fn file_handler_loop_pushes_one_per_eof() {
    let cfg = file_cfg(&["eof", "eof", "bogus"]);
    let svc = make_file_service(&cfg);
    assert_eq!(svc.handlers.len(), 2, "two eof events must yield two handlers");
}

/// make_service returns None for a non-file/non-conn/non-ssh ServiceConfig.
#[test]
fn file_arm_not_taken_for_other_protocol() {
    let cfg = SC2 {
        service: St2::from_value(Sv2::IpsBuiltin),
        tenant_id: 5,
        on_events: vec!["eof".to_string()],
        fields: vec![],
        sampling: Default::default(),
    };
    assert!(make_service2(&(), &cfg).is_none(), "ips-builtin is not an extractor protocol");
}
