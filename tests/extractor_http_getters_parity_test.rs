//! Ground-behavior twin: extractor_http getters (extractor_http.cc:40-167).
//! Proves the unit-14 getters-only slice: the numeric getters delegate
//! REAL to HttpTransactionEndEvent (value assertions, not
//! delegation-only), the 9 Field-returning and 6 const char* getters
//! assert their DOCUMENTED-DEFERRED seat values (Field::FIELD_NULL /
//! ""), and all 3 field maps carry the ground's membership
//! (order-verbatim). NOT an identity pin.

use snort3::network_inspectors::extractor::extractor_http::*;
use snort3::pub_sub::http_transaction_end_event::HttpTransactionEndEvent;
use snort3::service_inspectors::http_inspect::http_common::StatusCode;
use snort3::service_inspectors::http_inspect::http_field::Field;

fn ev() -> HttpTransactionEndEvent {
    // HttpTransactionEndEvent::new takes transaction: *const c_void; no
    // zero-arg new, no Default.
    HttpTransactionEndEvent::new(std::ptr::null())
}

#[test]
fn numeric_getters_delegate() {
    let e = ev();
    // group C (ground cc:88-107): REAL delegations to the port event's
    // typed getters. The port event is a stub (all zeros), so these
    // assert the delegation identity.
    assert_eq!(get_trans_depth(&e), e.get_trans_depth());
    assert_eq!(get_request_body_len(&e), e.get_request_body_len());
    assert_eq!(get_response_body_len(&e), e.get_response_body_len());
    // ground returns uint64_t; the port face is u8 -> cast at the return
    // boundary (cc:103-106).
    assert_eq!(get_info_code(&e), e.get_info_code() as u64);
    assert_eq!(get_trans_depth(&e), 0);
    assert_eq!(get_request_body_len(&e), 0);
    assert_eq!(get_response_body_len(&e), 0);
    assert_eq!(get_info_code(&e), 0);
}

#[test]
fn field_returning_getters_are_deferred_seats() {
    // group A (ground cc:40-68, :78-86, :108-111): the port event face
    // returns *const c_void, NOT &Field — each getter returns the
    // documented-deferred seat Field::FIELD_NULL (http_field.rs:86).
    let e = ev();
    let getters: Vec<(&str, fn(&HttpTransactionEndEvent) -> &Field)> = vec![
        ("get_method", get_method),
        ("get_host", get_host),
        ("get_uri", get_uri),
        ("get_user_agent", get_user_agent),
        ("get_referrer", get_referrer),
        ("get_origin", get_origin),
        ("get_stat_code", get_stat_code),
        ("get_stat_msg", get_stat_msg),
        ("get_info_msg", get_info_msg),
    ];
    assert_eq!(getters.len(), 9);
    for (name, f) in getters {
        let field = f(&e);
        // Field::FIELD_NULL = Field { STAT_NO_SOURCE } (h:39 / cc:33).
        assert_eq!(field.length(), StatusCode::STAT_NO_SOURCE as i32, "{name}");
        assert!(field.start().is_none(), "{name}");
        assert!(!field.is_accumulated(), "{name}");
        // the seat IS the landed FIELD_NULL const (pointer identity)
        assert!(std::ptr::eq(field, &Field::FIELD_NULL), "{name}");
    }
}

#[test]
fn const_char_star_getters_are_deferred_seats() {
    // group B (ground cc:70-76, :113-136): the port event face returns
    // *const c_void (NOT a String), so there is no `.c_str()` — each
    // getter returns the documented-deferred seat "".
    let e = ev();
    let getters: Vec<(&str, fn(&HttpTransactionEndEvent) -> &str)> = vec![
        ("get_version", get_version),
        ("get_proxied", get_proxied),
        ("get_orig_filenames", get_orig_filenames),
        ("get_resp_filenames", get_resp_filenames),
        ("get_orig_mime_types", get_orig_mime_types),
        ("get_resp_mime_types", get_resp_mime_types),
    ];
    assert_eq!(getters.len(), 6);
    for (name, f) in getters {
        assert_eq!(f(&e), "", "{name}");
    }
}

#[test]
fn buf_map_membership() {
    // ground cc:138-146, order-verbatim (6 entries)
    let buf: Vec<_> = sub_buf_getters().into_iter().map(|(k, _)| k).collect();
    assert_eq!(
        buf,
        vec![
            "version",
            "proxied",
            "orig_filenames",
            "resp_filenames",
            "orig_mime_types",
            "resp_mime_types"
        ]
    );
    assert_eq!(sub_buf_getters().len(), 6);

    // value tags identify the ground's getter per key
    let buf_tags: Vec<_> = sub_buf_getters().into_iter().map(|(_, t)| t).collect();
    assert_eq!(
        buf_tags,
        vec![
            ExtractorHttpGetter::Version,
            ExtractorHttpGetter::Proxied,
            ExtractorHttpGetter::OrigFilenames,
            ExtractorHttpGetter::RespFilenames,
            ExtractorHttpGetter::OrigMimeTypes,
            ExtractorHttpGetter::RespMimeTypes,
        ]
    );
}

#[test]
fn num_map_membership() {
    // ground cc:148-154, order-verbatim (4 entries)
    let num: Vec<_> = sub_num_getters().into_iter().map(|(k, _)| k).collect();
    assert_eq!(
        num,
        vec!["trans_depth", "request_body_len", "response_body_len", "info_code"]
    );
    assert_eq!(sub_num_getters().len(), 4);

    let num_tags: Vec<_> = sub_num_getters().into_iter().map(|(_, t)| t).collect();
    assert_eq!(
        num_tags,
        vec![
            ExtractorHttpGetter::TransDepth,
            ExtractorHttpGetter::RequestBodyLen,
            ExtractorHttpGetter::ResponseBodyLen,
            ExtractorHttpGetter::InfoCode,
        ]
    );
}

#[test]
fn sub_map_membership() {
    // ground cc:156-167, order-verbatim (9 entries)
    let sub: Vec<_> = sub_getters().into_iter().map(|(k, _)| k).collect();
    assert_eq!(
        sub,
        vec![
            "method",
            "host",
            "uri",
            "user_agent",
            "referrer",
            "origin",
            "status_code",
            "status_msg",
            "info_msg"
        ]
    );
    assert_eq!(sub_getters().len(), 9);

    let sub_tags: Vec<_> = sub_getters().into_iter().map(|(_, t)| t).collect();
    assert_eq!(
        sub_tags,
        vec![
            ExtractorHttpGetter::Method,
            ExtractorHttpGetter::Host,
            ExtractorHttpGetter::Uri,
            ExtractorHttpGetter::UserAgent,
            ExtractorHttpGetter::Referrer,
            ExtractorHttpGetter::Origin,
            ExtractorHttpGetter::StatCode,
            ExtractorHttpGetter::StatMsg,
            ExtractorHttpGetter::InfoMsg,
        ]
    );
}
