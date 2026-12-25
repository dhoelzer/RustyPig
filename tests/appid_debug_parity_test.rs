// appid_debug parity test — port of ground appid_debug.h data structures.
use snort3::network_inspectors::appid::appid_debug::AppIdDebugSessionConstraints;
use snort3::sfip::sf_ip::SfIp;
use snort3::framework::codec::ip_protocol::PROTO_NOT_SET;

#[test]
fn debug_constraints_default() {
    let c = AppIdDebugSessionConstraints::default();
    assert!(!c.sip_flag);
    assert!(!c.dip_flag);
    assert_eq!(c.sport, 0);
    assert_eq!(c.dport, 0);
    assert_eq!(c.protocol, PROTO_NOT_SET);
    assert!(c.tenants.is_empty());
}

#[test]
fn debug_proto_match() {
    let mut c = AppIdDebugSessionConstraints::default();
    // PROTO_NOT_SET matches any proto
    assert!(c.proto_match(6)); // TCP
    assert!(c.proto_match(17)); // UDP

    c.protocol = 6;
    assert!(c.proto_match(6));
    assert!(!c.proto_match(17));
}

#[test]
fn debug_port_match() {
    let mut c = AppIdDebugSessionConstraints::default();
    c.sport = 80;
    c.dport = 8080;
    assert!(c.port_match(80, 8080));
    assert!(c.port_match(8080, 80));
    assert!(!c.port_match(80, 443));
}

#[test]
fn debug_ip_match() {
    let mut c = AppIdDebugSessionConstraints::default();
    let mut flag = false;
    // No flags set -> always matches, flag NOT set
    assert!(c.ip_match(&SfIp::new(), &mut flag));
    assert!(!flag); // flag should NOT be set when no constraints
}
