// OdpContext port/protocol service map parity test — C32.
use snort3::network_inspectors::appid::appid_config::{AppIdConfig, OdpContext};
use snort3::framework::codec::ip_protocol::{TCP, UDP};

#[test]
fn odp_port_service_add_get_tcp() {
    let cfg = AppIdConfig::new();
    let mut ctx = OdpContext::new(&cfg);
    ctx.add_port_service_id(TCP, 80, 1111);
    assert_eq!(ctx.get_port_service_id(TCP, 80), 1111);
    // UDP seat untouched
    assert_eq!(ctx.get_port_service_id(UDP, 80), 0);
}

#[test]
fn odp_port_service_add_get_udp() {
    let cfg = AppIdConfig::new();
    let mut ctx = OdpContext::new(&cfg);
    ctx.add_port_service_id(UDP, 53, 2222);
    assert_eq!(ctx.get_port_service_id(UDP, 53), 2222);
    // TCP seat untouched
    assert_eq!(ctx.get_port_service_id(TCP, 53), 0);
}

#[test]
fn odp_port_service_invalid_proto_noop() {
    let cfg = AppIdConfig::new();
    let mut ctx = OdpContext::new(&cfg);
    // Ground logs via APPID_LOG for invalid proto; port is a no-op.
    ctx.add_port_service_id(100, 9999, 3333);
    // No crash, no write to either seat.
    assert_eq!(ctx.get_port_service_id(TCP, 9999), 0);
}

#[test]
fn odp_protocol_service_add_get() {
    let cfg = AppIdConfig::new();
    let mut ctx = OdpContext::new(&cfg);
    ctx.add_protocol_service_id(6, 4444);
    assert_eq!(ctx.get_protocol_service_id(6), 4444);
    // Default zero elsewhere
    assert_eq!(ctx.get_protocol_service_id(17), 0);
}

#[test]
fn odp_port_service_default_zero() {
    let cfg = AppIdConfig::new();
    let ctx = OdpContext::new(&cfg);
    // Fresh context: all seats zero-initialised.
    assert_eq!(ctx.get_port_service_id(TCP, 443), 0);
    assert_eq!(ctx.get_port_service_id(UDP, 443), 0);
    assert_eq!(ctx.get_protocol_service_id(6), 0);
}
