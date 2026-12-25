// appid_dns_session parity test — port of ground appid_dns_session.h.
use snort3::network_inspectors::appid::appid_dns_session::{AppIdDnsSession, DNS_GOT_QUERY, DNS_GOT_RESPONSE};
use snort3::pub_sub::appid_events::{AppidChangeBit, AppidChangeBits};

#[test]
fn dns_session_new_defaults() {
    let s = AppIdDnsSession::new();
    assert_eq!(s.state, 0);
    assert_eq!(s.id, 0);
    assert_eq!(s.record_type, 0);
    assert_eq!(s.ttl, 0);
    assert_eq!(s.response_type, 0);
    assert!(s.host.is_none());
    assert_eq!(s.host_offset, 0);
    assert_eq!(s.options_offset, 0);
    assert!(!s.doh);
}

#[test]
fn dns_session_setters_getters() {
    let mut s = AppIdDnsSession::new();
    s.set_state(DNS_GOT_QUERY);
    assert_eq!(s.get_state(), DNS_GOT_QUERY);
    s.set_id(42);
    assert_eq!(s.get_id(), 42);
    s.set_record_type(1);
    assert_eq!(s.get_record_type(), 1);
    s.set_ttl(300);
    assert_eq!(s.get_ttl(), 300);
    s.set_response_type(2);
    assert_eq!(s.get_response_type(), 2);
    s.set_host_offset(100);
    assert_eq!(s.get_host_offset(), 100);
    s.set_options_offset(200);
    assert_eq!(s.get_options_offset(), 200);
    s.set_doh(true);
    assert!(s.is_doh());
}

#[test]
fn dns_session_set_host_request() {
    let mut s = AppIdDnsSession::new();
    let mut cb: AppidChangeBits = [false; 24];
    s.set_host("example.com", &mut cb, true);
    assert_eq!(s.get_host(), Some("example.com"));
    assert!(cb[AppidChangeBit::APPID_DNS_REQUEST_HOST_BIT as usize]);
    assert!(!cb[AppidChangeBit::APPID_DNS_RESPONSE_HOST_BIT as usize]);
}

#[test]
fn dns_session_set_host_response() {
    let mut s = AppIdDnsSession::new();
    let mut cb: AppidChangeBits = [false; 24];
    s.set_host("example.com", &mut cb, false);
    assert_eq!(s.get_host(), Some("example.com"));
    assert!(cb[AppidChangeBit::APPID_DNS_RESPONSE_HOST_BIT as usize]);
    assert!(!cb[AppidChangeBit::APPID_DNS_REQUEST_HOST_BIT as usize]);
}

#[test]
fn dns_session_host_len() {
    let mut s = AppIdDnsSession::new();
    assert_eq!(s.get_host_len(), 0);
    s.host = Some("hello".to_string());
    assert_eq!(s.get_host_len(), 5);
}

#[test]
fn dns_session_reset() {
    let mut s = AppIdDnsSession::new();
    s.set_state(DNS_GOT_RESPONSE);
    s.set_id(99);
    s.host = Some("test.com".to_string());
    s.set_ttl(600);
    s.set_doh(true);
    s.reset();
    assert_eq!(s.state, 0);
    assert_eq!(s.id, 0);
    assert!(s.host.is_none());
    assert_eq!(s.ttl, 0);
    assert!(!s.doh);
}
