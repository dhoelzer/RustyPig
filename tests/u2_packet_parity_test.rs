//! Parity tests for U2PseudoHeader (U68) — ground log/u2_packet.h (93 L,
//! md5 4c6ac6d74919e7395e92f34ecc36a636) + log/u2_packet.cc (205 L,
//! md5 7811eedaadd0edb821c1e2f614753177).

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}
fn md5(bytes: &[u8]) -> String {
    // the harness's OWN md5sum home (the act_parity_test.rs :50 precedent)
    let mut child = std::process::Command::new("md5sum")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    use std::io::Write;
    child.stdin.as_mut().unwrap().write_all(bytes).unwrap();
    let out = child.wait_with_output().unwrap();
    String::from_utf8(out.stdout).unwrap().split_whitespace().next().unwrap().to_string()
}

use snort3::flow::flow::Flow;
use snort3::log::u2_packet::{
    U2PseudoHeader, U2_TTL, IP_MAXPACKET, PSEUDO_DST_MAC, PSEUDO_SRC_MAC, TH_ACK, U2_ALIGN_OFFSET,
    U2_MAX_SIZE, U2_V4_SIZE, U2_V6_SIZE,
};
use snort3::protocols::packet::{Packet, PKT_FROM_CLIENT};
use snort3::sfip::sf_ip::SfIp;

const U2_PACKET_H_MD5: &str = "4c6ac6d74919e7395e92f34ecc36a636";
const U2_PACKET_CC_MD5: &str = "7811eedaadd0edb821c1e2f614753177";

fn ground(rel: &str) -> Vec<u8> {
    std::fs::read(format!("{}/src/log/{rel}", ground_base())).expect("read ground file")
}

// ---------------------------------------------------------------------------
// ground identity legs
// ---------------------------------------------------------------------------

#[test]
fn u01_ground_u2_packet_h_identity() {
    let b = ground("u2_packet.h");
    assert_eq!(md5(&b), U2_PACKET_H_MD5, "u2_packet.h md5 drift");
    assert_eq!(b.iter().filter(|&&x| x == b'\n').count(), 93, "u2_packet.h line count");
}

#[test]
fn u02_ground_u2_packet_cc_identity() {
    let b = ground("u2_packet.cc");
    assert_eq!(md5(&b), U2_PACKET_CC_MD5, "u2_packet.cc md5 drift");
    assert_eq!(b.iter().filter(|&&x| x == b'\n').count(), 205, "u2_packet.cc line count");
}

// ---------------------------------------------------------------------------
// fixture
// ---------------------------------------------------------------------------

fn make_ipv4_flow_packet(version: u8, from_client: bool) -> Packet {
    let mut flow = Box::new(Flow::new());
    flow.key.version = version;
    // client 10.0.0.1, server 10.0.0.2 (ip8 last word = network value)
    flow.client_ip.family = 2; // AF_INET
    // ip8 holds the LE-host word view: get_ip4_value() reads ip32_raw(3) =
    // u32::from_le_bytes(ip8[12..16]). For wire value 0x0A000001 (10.0.0.1),
    // store 0x0A000001.to_le_bytes() so get_ip4_value() returns 0x0A000001.
    flow.client_ip.ip8[12..16].copy_from_slice(&0x0A000001u32.to_le_bytes());
    flow.server_ip.family = 2;
    flow.server_ip.ip8[12..16].copy_from_slice(&0x0A000002u32.to_le_bytes());

    let mut p = Packet::new(vec![], 1);
    // Intentionally leak the Flow heap block: Packet owns it via the raw
    // ptr; never reconstruct the Box (double-free risk).
    p.flow = Box::into_raw(flow) as *mut Flow;
    if from_client {
        p.packet_flags |= PKT_FROM_CLIENT;
    }
    p
}

// ---------------------------------------------------------------------------
// ctor dispatch legs
// ---------------------------------------------------------------------------

#[test]
fn u03_ctor_v4_dispatch() {
    // ground u2_packet.cc:47-58: version 0x4 -> v4 view, size = sizeof(v4) - offset.
    let mut p = make_ipv4_flow_packet(0x4, true);
    p.ip_proto_next = 6; // TCP
    let h = U2PseudoHeader::new(&p);
    assert_eq!(h.get_size(), U2_V4_SIZE);
    assert_eq!(h.get_size(), 54); // 2+14+20+20 - 2
    assert!(h.get_data().is_some());
    assert!(!h.is_v6);
    // ground:51 proto union zeroed before cooking
    let d = h.get_data().unwrap();
    // d points at buf[2]; tcp header starts at buf[2+14+20] = d+34
    let tcp_off = 14 + 20;
    unsafe {
        assert_eq!(*d.add(tcp_off + 12), 0x50); // th_offx2 cooked
        assert_eq!(*d.add(tcp_off + 13), TH_ACK);
    }
}

#[test]
fn u04_ctor_v6_dispatch() {
    // ground u2_packet.cc:59-71: version 0x6 -> v6 view, size = sizeof(v6) - offset.
    let mut p = make_ipv4_flow_packet(0x6, true);
    p.ip_proto_next = 17; // UDP
    let h = U2PseudoHeader::new(&p);
    assert_eq!(h.get_size(), U2_V6_SIZE);
    assert_eq!(h.get_size(), 74); // 2+14+40+20 - 2
    assert!(h.get_data().is_some());
    assert!(h.is_v6);
}

#[test]
fn u05_ctor_other_version_zero_size() {
    // ground u2_packet.cc:72: else size = 0 -> get_data null.
    let mut p = make_ipv4_flow_packet(0x0, true);
    let h = U2PseudoHeader::new(&p);
    assert_eq!(h.get_size(), 0);
    assert!(h.get_data().is_none());
    assert_eq!(h.get_dsize(), 0);
}

#[test]
fn u06_ctor_null_flow_zero_size() {
    // deviation: ground asserts(p->flow); Rust degrades to size = 0.
    let p = Packet::new(vec![], 1);
    let h = U2PseudoHeader::new(&p);
    assert_eq!(h.get_size(), 0);
    assert!(h.get_data().is_none());
}

// ---------------------------------------------------------------------------
// cook legs
// ---------------------------------------------------------------------------

#[test]
fn u07_cook_eth_fixed_macs_and_etype() {
    // ground u2_packet.cc:89-106: fixed MACs; etype 0x0800 for v4, 0x86DD for v6.
    let mut p = make_ipv4_flow_packet(0x4, true);
    p.ip_proto_next = 6;
    let h = U2PseudoHeader::new(&p);
    let d = h.get_data().unwrap();
    unsafe {
        assert_eq!(std::slice::from_raw_parts(d, 6), PSEUDO_DST_MAC);
        assert_eq!(std::slice::from_raw_parts(d.add(6), 6), PSEUDO_SRC_MAC);
        assert_eq!(u16::from_be_bytes([*d.add(12), *d.add(13)]), 0x0800);
    }

    let mut p6 = make_ipv4_flow_packet(0x6, true);
    p6.ip_proto_next = 6;
    let h6 = U2PseudoHeader::new(&p6);
    let d6 = h6.get_data().unwrap();
    unsafe {
        assert_eq!(u16::from_be_bytes([*d6.add(12), *d6.add(13)]), 0x86DD);
    }
}

#[test]
fn u08_cook_ip4_fields() {
    // ground u2_packet.cc:111-147.
    let mut p = make_ipv4_flow_packet(0x4, true);
    p.ip_proto_next = 6; // TCP -> overhead 40
    p.dsize = 100;
    let h = U2PseudoHeader::new(&p);
    assert_eq!(h.get_dsize(), 100);
    let d = h.get_data().unwrap();
    // d points at buf[2]; ip4 header starts at buf[2+14] = d+14
    let ip4 = unsafe { d.add(14) };
    unsafe {
        assert_eq!(*ip4, 0x45); // ground:122
        assert_eq!(*ip4.add(1), 0); // ground:143 tos
        assert_eq!(u16::from_be_bytes([*ip4.add(2), *ip4.add(3)]), 40 + 100); // ground:123
        assert_eq!(u16::from_be_bytes([*ip4.add(4), *ip4.add(5)]), 0); // id
        assert_eq!(u16::from_be_bytes([*ip4.add(6), *ip4.add(7)]), 0); // off
        assert_eq!(*ip4.add(8), U2_TTL); // ground:130
        assert_eq!(*ip4.add(9), 6); // TCP
        assert_eq!(u16::from_be_bytes([*ip4.add(10), *ip4.add(11)]), 0); // csum
        // from-client: src = client, dst = server (ground:132-136)
        assert_eq!(u32::from_be_bytes([*ip4.add(12), *ip4.add(13), *ip4.add(14), *ip4.add(15)]), 0x0A000001);
        assert_eq!(u32::from_be_bytes([*ip4.add(16), *ip4.add(17), *ip4.add(18), *ip4.add(19)]), 0x0A000002);
    }
}

#[test]
fn u09_cook_ip4_direction_swap() {
    // ground u2_packet.cc:137-141: not-from-client -> src/dst swapped
    // (src = server 10.0.0.2, dst = client 10.0.0.1).
    let mut p = make_ipv4_flow_packet(0x4, false);
    p.ip_proto_next = 6;
    p.dsize = 10;
    let h = U2PseudoHeader::new(&p);
    let d = h.get_data().unwrap();
    let ip4 = unsafe { d.add(14) };
    unsafe {
        assert_eq!(u32::from_be_bytes([*ip4.add(12), *ip4.add(13), *ip4.add(14), *ip4.add(15)]), 0x0A000002);
        assert_eq!(u32::from_be_bytes([*ip4.add(16), *ip4.add(17), *ip4.add(18), *ip4.add(19)]), 0x0A000001);
    }
}

#[test]
fn u10_cook_ip4_dsize_clamp() {
    // ground u2_packet.cc:113-120: dsize clamped to IP_MAXPACKET - overhead.
    let mut p = make_ipv4_flow_packet(0x4, true);
    p.ip_proto_next = 17; // UDP -> overhead 28
    p.dsize = u16::MAX;
    let h = U2PseudoHeader::new(&p);
    assert_eq!(h.get_dsize() as u32, IP_MAXPACKET - 28);
}

#[test]
fn u11_cook_ip6_fields() {
    // ground u2_packet.cc:149-180.
    let mut flow = Box::new(Flow::new());
    flow.key.version = 0x6;
    flow.client_ip.family = 10; // AF_INET6
    flow.client_ip.ip8[0..4].copy_from_slice(&0x2001_0db8u32.to_le_bytes());
    flow.client_ip.ip8[15] = 1;
    flow.server_ip.family = 10;
    flow.server_ip.ip8[0..4].copy_from_slice(&0x2001_0db8u32.to_le_bytes());
    flow.server_ip.ip8[15] = 2;
    // Snapshot the addresses before the box is moved into the packet.
    let client_bytes = flow.client_ip.ip8;
    let server_bytes = flow.server_ip.ip8;

    let mut p = Packet::new(vec![], 1);
    p.flow = Box::into_raw(flow) as *mut Flow;
    p.packet_flags |= PKT_FROM_CLIENT;
    p.ip_proto_next = 6; // TCP -> overhead 20
    p.dsize = 50;
    let h = U2PseudoHeader::new(&p);
    assert_eq!(h.get_dsize(), 50);
    let d = h.get_data().unwrap();
    // d points at buf[2]; ip6 header starts at buf[2+14] = d+14
    let ip6 = unsafe { d.add(14) };
    unsafe {
        // ground:160 vtf = htonl(0x60 << 24)
        assert_eq!(u32::from_be_bytes([*ip6, *ip6.add(1), *ip6.add(2), *ip6.add(3)]), 0x60 << 24);
        assert_eq!(u16::from_be_bytes([*ip6.add(4), *ip6.add(5)]), 20 + 50); // ground:161
        assert_eq!(*ip6.add(6), 6); // ground:166 next = TCP
        assert_eq!(*ip6.add(7), U2_TTL); // ground:168
        // src address bytes = client ip8 (COPY4 host-word copy preserves bytes)
        assert_eq!(std::slice::from_raw_parts(ip6.add(8), 16), &client_bytes);
        assert_eq!(std::slice::from_raw_parts(ip6.add(24), 16), &server_bytes);
    }
}

#[test]
fn u12_cook_udp_fields() {
    // ground u2_packet.cc:182-188.
    let mut p = make_ipv4_flow_packet(0x4, true);
    p.ip_proto_next = 17; // UDP
    p.ptrs.sp = 1234;
    p.ptrs.dp = 80;
    p.dsize = 200;
    let h = U2PseudoHeader::new(&p);
    let d = h.get_data().unwrap();
    // d points at buf[2]; udp header starts at buf[2+14+20] = d+34
    let udp = unsafe { d.add(14 + 20) };
    unsafe {
        assert_eq!(u16::from_be_bytes([*udp, *udp.add(1)]), 1234); // ground:184
        assert_eq!(u16::from_be_bytes([*udp.add(2), *udp.add(3)]), 80); // ground:185
        assert_eq!(u16::from_be_bytes([*udp.add(4), *udp.add(5)]), 8 + 200); // ground:187
        assert_eq!(u16::from_be_bytes([*udp.add(6), *udp.add(7)]), 0); // chk
    }
}

#[test]
fn u13_cook_tcp_fields() {
    // ground u2_packet.cc:190-204.
    let mut p = make_ipv4_flow_packet(0x4, true);
    p.ip_proto_next = 6; // TCP
    p.ptrs.sp = 443;
    p.ptrs.dp = 55555;
    let h = U2PseudoHeader::new(&p);
    let d = h.get_data().unwrap();
    // d points at buf[2]; tcp header starts at buf[2+14+20] = d+34
    let tcp = unsafe { d.add(14 + 20) };
    unsafe {
        assert_eq!(u16::from_be_bytes([*tcp, *tcp.add(1)]), 443); // ground:192
        assert_eq!(u16::from_be_bytes([*tcp.add(2), *tcp.add(3)]), 55555); // ground:193
        assert_eq!(u32::from_be_bytes([*tcp.add(4), *tcp.add(5), *tcp.add(6), *tcp.add(7)]), 1); // ground:198
        assert_eq!(u32::from_be_bytes([*tcp.add(8), *tcp.add(9), *tcp.add(10), *tcp.add(11)]), 1); // ground:199 ack = seq
        assert_eq!(*tcp.add(12), 0x50); // ground:195
        assert_eq!(*tcp.add(13), TH_ACK); // ground:196
        assert_eq!(u16::from_be_bytes([*tcp.add(14), *tcp.add(15)]), 8192); // ground:200
        assert_eq!(u16::from_be_bytes([*tcp.add(16), *tcp.add(17)]), 0); // ground:202
        assert_eq!(u16::from_be_bytes([*tcp.add(18), *tcp.add(19)]), 0); // ground:203
    }
}

// ---------------------------------------------------------------------------
// constants / shape legs
// ---------------------------------------------------------------------------

#[test]
fn u14_constants_match_ground() {
    // ground u2_packet.h:67-69 and u2_packet.cc:37, tcp.h:36, ipv4.h:30.
    assert_eq!(U2_ALIGN_OFFSET, 2);
    assert_eq!(U2_MAX_SIZE, 2 + 14 + 40 + 20);
    assert_eq!(U2_V4_SIZE, 54);
    assert_eq!(U2_V6_SIZE, 74);
    assert_eq!(U2_TTL, 64);
    assert_eq!(IP_MAXPACKET, 65535);
    assert_eq!(TH_ACK, 0x10);
}

#[test]
fn u15_rust_shape() {
    let b = std::fs::read("/opt/data/snort3-rust/src/log/u2_packet.rs").expect("read u2_packet.rs");
    let s = std::str::from_utf8(&b).unwrap();
    assert!(s.contains("pub struct U2PseudoHeader"), "struct face");
    assert!(s.contains("pub fn new(p: &Packet)"), "ctor face");
    assert!(s.contains("pub fn get_data(&self)"), "get_data face");
    assert!(s.contains("pub fn get_size(&self)"), "get_size face");
    assert!(s.contains("pub fn get_dsize(&self)"), "get_dsize face");
    // ground identity doc pins
    assert!(s.contains("4c6ac6d74919e7395e92f34ecc36a636"), "h md5 doc");
    assert!(s.contains("7811eedaadd0edb821c1e2f614753177"), "cc md5 doc");
}