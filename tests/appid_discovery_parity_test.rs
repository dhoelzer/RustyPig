// appid_discovery data types parity test — C35.
use snort3::network_inspectors::appid::appid_discovery::*;

#[test]
fn scan_flag_values() {
    // Ground appid_discovery.h:51-58.
    assert_eq!(SCAN_SSL_CERTIFICATE_FLAG, 1 << 1);
    assert_eq!(SCAN_SSL_HOST_FLAG, 1 << 2);
    assert_eq!(SCAN_HOST_PORT_FLAG, 1 << 3);
    assert_eq!(SCAN_CERTVIZ_ENABLED_FLAG, 1 << 4);
    assert_eq!(SCAN_SPOOFED_SNI_FLAG, 1 << 5);
    assert_eq!(SCAN_SSL_VERSION_FLAG, 1 << 6);
    assert_eq!(SCAN_SSL_ORG_UNIT_FLAG, 1 << 7);
    assert_eq!(SCAN_SSL_ALT_NAME, 1 << 8);
}

#[test]
fn first_pkt_discovered_discriminants() {
    // Ground appid_discovery.h:60-69.
    assert_eq!(FirstPktAppIdDiscovered::NoAppIdFound as u8, 0);
    assert_eq!(FirstPktAppIdDiscovered::FirstClientAppIdFound as u8, 1);
    assert_eq!(FirstPktAppIdDiscovered::FirstServiceAppIdFound as u8, 2);
    assert_eq!(FirstPktAppIdDiscovered::FirstPayloadAppIdFound as u8, 3);
    assert_eq!(FirstPktAppIdDiscovered::FirstClientPayloadAppIdFound as u8, 4);
    assert_eq!(FirstPktAppIdDiscovered::FirstServicePayloadAppIdFound as u8, 5);
    assert_eq!(FirstPktAppIdDiscovered::FirstServiceClientAppIdFound as u8, 6);
    assert_eq!(FirstPktAppIdDiscovered::FirstAllAppIdFound as u8, 7);
}

#[test]
fn pattern_match_node_valid_match() {
    // Ground appid_discovery.h:78-84.
    // Node with pattern_start_pos=-1 (no pattern) — always valid.
    let node = AppIdPatternMatchNode::new(core::ptr::null_mut(), -1, 10);
    assert!(node.valid_match(100));
    assert!(node.valid_match(0));

    // Node with pattern_start_pos=5, size=3: valid iff 5 == end-3.
    let node = AppIdPatternMatchNode::new(core::ptr::null_mut(), 5, 3);
    assert!(node.valid_match(8));   // 5 == 8-3 -> true
    assert!(!node.valid_match(9));  // 5 != 9-3 -> false
}

#[test]
fn service_match_defaults() {
    // Ground appid_discovery.h:91-97.
    let sm = ServiceMatch::new();
    assert!(sm.next.is_null());
    assert_eq!(sm.count, 0);
    assert_eq!(sm.size, 0);
    assert!(sm.service.is_null());
}
