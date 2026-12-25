// ============================================================================
// A3.13 twin — the FtpExtractor handler class (ground
// extractor_ftp.cc:420-446). Exercises: (1) the ctor append-loop populates the
// base nts/sip/num vectors; (2) the ctor seeds tenant; (3) the ctor boxes BOTH
// the Req + Resp handlers; (4) the make_service FTP arm + handler loop. The
// fd_* append legs are DOCUMENTED walls (block header), so the twin does not
// assert them.
// ============================================================================

use snort3::network_inspectors::extractor::extractor_ftp::FtpExtractor;

/// cc:422-438 — the ctor's base append-loop. Feeding the known getter-map names
/// ("ts", "id.orig_h", "id.orig_p") must land one entry in each of the three
/// base vectors.
#[test]
fn ctor_append_loop_populates_base_vectors() {
    let fields = vec![
        "ts".to_string(),
        "id.orig_h".to_string(),
        "id.orig_p".to_string(),
    ];
    let ex = FtpExtractor::new(3, &fields);
    assert_eq!(ex.base.nts_fields.len(), 1, "nts_fields must hold the ts getter");
    assert_eq!(ex.base.sip_fields.len(), 1, "sip_fields must hold id.orig_h");
    assert_eq!(ex.base.num_fields.len(), 1, "num_fields must hold id.orig_p");
    let ex2 = FtpExtractor::new(3, &vec!["no_such_field".to_string()]);
    assert_eq!(ex2.base.nts_fields.len(), 0);
    assert_eq!(ex2.base.sip_fields.len(), 0);
    assert_eq!(ex2.base.num_fields.len(), 0);
}

/// cc:420 — the ctor seeds the base ExtractorEvent with the given tenant.
#[test]
fn ctor_seeds_tenant() {
    let ex = FtpExtractor::new(9, &[]);
    assert_eq!(ex.base.tenant_id, 9, "base tenant_id must be the ctor arg");
}

/// cc:441-444 — the ctor boxes the Req + Resp handlers.
#[test]
fn ctor_boxes_both_handlers() {
    let ex = FtpExtractor::new(1, &["ts".to_string()]);
    assert!(ex.req.is_some(), "Req handler box must be populated");
    assert!(ex.resp.is_some(), "Resp handler box must be populated");
}

/// A3.13 — the make_service FTP arm + FtpExtractorService handler loop.
use snort3::network_inspectors::extractor::extractor_config::ServiceConfig as SC2;
use snort3::network_inspectors::extractor::extractor_enums::{ServiceType as St2, ServiceValue as Sv2};
use snort3::network_inspectors::extractor::extractor_service::{
    make_service as make_service2, make_ftp_service,
};

fn ftp_cfg(events: &[&str]) -> SC2 {
    SC2 {
        service: St2::from_value(Sv2::Ftp),
        tenant_id: 5,
        on_events: events.iter().map(|s| s.to_string()).collect(),
        fields: vec!["ts".to_string()],
        sampling: Default::default(),
    }
}

/// cc:134-136 — the make_service FTP arm returns Some for an ftp ServiceConfig.
#[test]
fn make_service_ftp_arm_returns_some() {
    let cfg = ftp_cfg(&["eot"]);
    let svc = make_service2(&(), &cfg);
    assert!(svc.is_some(), "ftp arm must construct a service");
}

/// cc:455-456 — the handler loop pushes one FtpExtractor per "eot" event.
#[test]
fn ftp_handler_loop_pushes_one_per_eot() {
    let cfg = ftp_cfg(&["eot", "eot", "bogus"]);
    let svc = make_ftp_service(&cfg);
    assert_eq!(svc.handlers.len(), 2, "two eot events must yield two handlers");
}

/// make_service returns None for a non-extractor ServiceConfig.
#[test]
fn ftp_arm_not_taken_for_other_protocol() {
    let cfg = SC2 {
        service: St2::from_value(Sv2::IpsBuiltin),
        tenant_id: 5,
        on_events: vec!["eot".to_string()],
        fields: vec![],
        sampling: Default::default(),
    };
    assert!(make_service2(&(), &cfg).is_none(), "ips-builtin is not an extractor protocol");
}
