// host_port_app_cache parity test — port of ground host_port_app_cache.h data structures.
use snort3::network_inspectors::appid::host_port_app_cache::{HostPortKey, FirstPktkey, HostPortVal, HostAppIdsVal};
use snort3::sfip::sf_ip::SfIp;
use snort3::framework::codec::ip_protocol::PROTO_NOT_SET;

#[test]
fn host_port_key_default() {
    let key = HostPortKey::default();
    assert_eq!(key.port, 0);
    // Ground ctor sets proto=PROTO_NOT_SET; Rust Default gives 0 (IpProtocol::default()).
    assert_eq!(key.proto, 0);
    assert_eq!(key.padding, 0);
}

#[test]
fn first_pktkey_default() {
    let key = FirstPktkey::default();
    assert_eq!(key.netmask, [0; 4]);
    assert_eq!(key.port, 0);
    assert_eq!(key.proto, PROTO_NOT_SET);
    assert_eq!(key.padding, 0);
}

#[test]
fn host_port_val_default() {
    let val = HostPortVal::default();
    assert_eq!(val.app_id, 0);
    assert_eq!(val.type_, 0);
}

#[test]
fn host_app_ids_val_default() {
    let val = HostAppIdsVal::default();
    assert_eq!(val.protocol_app_id, 0);
    assert_eq!(val.client_app_id, 0);
    assert_eq!(val.web_app_id, 0);
    assert_eq!(val.reinspect, 0);
}
