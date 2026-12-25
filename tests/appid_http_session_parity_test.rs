// appid_http_session parity test — port of ground appid_http_session.h/.cc.
use snort3::network_inspectors::appid::appid_http_session::{AppIdHttpSession, TunnelDest};
use snort3::network_inspectors::appid::appid_types::HttpFieldIds;

#[test]
fn http_session_new_defaults() {
    let s = AppIdHttpSession::new(-1);
    assert_eq!(s.ids.stream_id, -1, "h:210 default -1");
    assert_eq!(s.scan_flags, 0, "h:179 default 0");
    assert!(!s.is_webdav, "h:194 default false");
    assert!(!s.chp_finished, "h:195 default false");
    assert_eq!(s.chp_candidate, 0, "h:196 default APP_ID_NONE");
    assert!(!s.is_tunnel, "h:213 default false");
    assert!(!s.rcvd_full_req_body, "h:212 default false");
    assert!(!s.is_payload_processed, "h:211 default false");
}

#[test]
fn http_session_setters_getters() {
    let mut s = AppIdHttpSession::new(42);
    assert_eq!(s.ids.stream_id, 42);
    s.set_is_webdav(true);
    assert!(s.is_webdav);
    s.set_chp_hold_flow(true);
    assert!(s.is_chp_hold_flow());
    s.set_chp_alt_candidate(123);
    assert_eq!(s.get_chp_alt_candidate(), 123);
    s.set_skip_simple_detect(true);
    assert!(s.is_skip_simple_detect());
    s.set_chp_finished(true);
    assert!(s.is_chp_finished());
    s.set_rcvd_full_req_body(true);
    assert!(s.get_rcvd_full_req_body());
    s.set_tunnel(true);
    assert!(s.get_tunnel());
}

#[test]
fn http_session_ptype_scan_count() {
    let mut s = AppIdHttpSession::new(0);
    // NUM_HTTP_FIELDS=9 (ground appid_types.h:57), so valid indices are 0-8.
    s.ptype_scan_counts[HttpFieldIds::ReqAgent as usize] = 7;
    assert_eq!(s.get_ptype_scan_count(HttpFieldIds::ReqAgent), 7);
    assert_eq!(s.get_ptype_scan_count(HttpFieldIds::RspBody), 0);
}

#[test]
fn http_session_clear_all_fields_counts() {
    let mut s = AppIdHttpSession::new(0);
    s.ptype_req_counts[0] = 5;
    s.ptype_scan_counts[1] = 3;
    s.clear_all_fields_counts();
    assert_eq!(s.ptype_req_counts[0], 0);
    assert_eq!(s.ptype_scan_counts[1], 0);
}

#[test]
fn tunnel_dest_default() {
    let t = TunnelDest::default();
    assert_eq!(t.port, 0);
}
