// http event handler data face parity test — C40.
use snort3::network_inspectors::appid::appid_http_event_handler::HttpEventType;

#[test]
fn http_event_type_discriminants() {
    // Ground appid_http_event_handler.h:41-44 (REQUEST_EVENT=0, RESPONSE_EVENT=1).
    assert_eq!(HttpEventType::RequestEvent as i32, 0);
    assert_eq!(HttpEventType::ResponseEvent as i32, 1);
}

#[test]
fn http_event_type_distinct() {
    // The two variants are distinct.
    assert_ne!(HttpEventType::RequestEvent, HttpEventType::ResponseEvent);
}
