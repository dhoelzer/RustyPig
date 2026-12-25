// service_state parity test — port of ground service_state.h enums + key struct.
use snort3::network_inspectors::appid::service_state::{
    SEARCHING_PORT_PATTERN, SEARCHING_BRUTE_FORCE, FAILED, VALID, AppIdServiceStateKey,
};
use snort3::sfip::sf_ip::SfIp;

#[test]
fn service_state_constants() {
    assert_eq!(SEARCHING_PORT_PATTERN, 0);
    assert_eq!(SEARCHING_BRUTE_FORCE, 1);
    assert_eq!(FAILED, 2);
    assert_eq!(VALID, 3);
}

#[test]
fn service_state_key_new() {
    let ip = SfIp::new();
    let key = AppIdServiceStateKey::new(&ip, 6, 80, 0, 1, false);
    assert_eq!(key.port, 80);
    assert_eq!(key.asid, 1);
    assert_eq!(key.group, 0);
    assert!(!key.decrypted);
    assert_eq!(key.proto, 6);
}

#[test]
fn service_state_key_less_than() {
    let ip1 = SfIp::new();
    let ip2 = SfIp::new();
    let k1 = AppIdServiceStateKey::new(&ip1, 6, 80, 0, 1, false);
    let k2 = AppIdServiceStateKey::new(&ip2, 6, 443, 0, 1, false);
    // Different ports; ordering depends on ip8 which are both zero here.
    // Just verify the comparison doesn't panic and is consistent.
    let lt = k1.less_than(&k2);
    let lt_rev = k2.less_than(&k1);
    // At most one direction can be true for distinct keys (unless equal).
    assert!(lt != lt_rev || k1.port == k2.port);
}
