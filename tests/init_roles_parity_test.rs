// init_roles parity twin — flow/flow_control.cc:259-374
// (init_roles_ip :259, init_roles_tcp :266, init_roles_user :317, init_roles_udp :308,
// dispatcher init_roles :342).
//
// Ports the per-protocol client/server role assignment. Ground dereferences
// `*p->ptrs.ip_api.get_src()`/`get_dst()` (raw `const SfIp*`) and `p->ptrs.tcph`
// unconditionally; the Rust port guards both (Option<&SfIp> / null tcph) — recorded
// deviations. Ground identity is pinned against the read-only C source (the
// ground-read-only law); the role-assignment behavior is pinned against the Rust
// faces with ORDER-INDEPENDENT snapshot-before / assert-after.

use std::fs;
use std::path::Path;

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}

fn ground_lit_1() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src", ground_base())).as_str()
}
fn read(p: &Path) -> Vec<u8> {
    fs::read(p).expect("read ground")
}

fn md5_hex(bytes: &[u8]) -> String {
    // house std-only MD5 (no md5 crate; the house-md5 law)
    fn md5_rust(input: &[u8]) -> [u8; 16] {
        let mut s = [0x67452301u32, 0xefcdab89, 0x98badcfe, 0x10325476];
        let mut msg = input.to_vec();
        let bit_len = (msg.len() as u64) * 8;
        msg.push(0x80);
        while msg.len() % 64 != 56 {
            msg.push(0);
        }
        msg.extend_from_slice(&bit_len.to_le_bytes());
        const K: [u32; 64] = [
            0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613,
            0xfd469501, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193,
            0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d,
            0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
            0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122,
            0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa,
            0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244,
            0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
            0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb,
            0xeb86d391,
        ];
        const S: [u32; 64] = [
            7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20,
            5, 9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
            6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
        ];
        for chunk in msg.chunks(64) {
            let mut m = [0u32; 16];
            for i in 0..16 {
                m[i] = u32::from_le_bytes([
                    chunk[i * 4],
                    chunk[i * 4 + 1],
                    chunk[i * 4 + 2],
                    chunk[i * 4 + 3],
                ]);
            }
            let (mut a, mut b, mut c, mut d) = (s[0], s[1], s[2], s[3]);
            for i in 0..64 {
                let (f, g) = match i {
                    0..=15 => ((b & c) | ((!b) & d), i),
                    16..=31 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                    32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                    _ => (c ^ (b | (!d)), (7 * i) % 16),
                };
                let tmp = d;
                d = c;
                c = b;
                b = b.wrapping_add(
                    a.wrapping_add(f)
                        .wrapping_add(K[i])
                        .wrapping_add(m[g])
                        .rotate_left(S[i]),
                );
                a = tmp;
            }
            s[0] = s[0].wrapping_add(a);
            s[1] = s[1].wrapping_add(b);
            s[2] = s[2].wrapping_add(c);
            s[3] = s[3].wrapping_add(d);
        }
        let mut out = [0u8; 16];
        for i in 0..4 {
            out[i * 4..i * 4 + 4].copy_from_slice(&s[i].to_le_bytes());
        }
        out
    }
    md5_rust(bytes)
        .iter()
        .map(|b| format!("{:02x}", b))
        .collect()
}

fn ground(rel: &str) -> Vec<u8> {
    let p = Path::new(ground_lit_1()).join(rel);
    read(&p)
}

const CC_REL: &str = "flow/flow_control.cc";

fn cfg() -> snort3::flow::flow_config::FlowCacheConfig {
    snort3::flow::flow_config::FlowCacheConfig {
        max_flows: 100,
        pruning_timeout: 60,
        proto: vec![],
        prune_flows: 10,
        allowlist_cache: false,
        move_to_allowlist_on_excess: false,
        allowlist_max_excess_flows: 0,
    }
}

fn ip4(o1: u8, o2: u8, o3: u8, o4: u8) -> snort3::sfip::sf_ip::SfIp {
    let mut ip = snort3::sfip::sf_ip::SfIp::new();
    ip.set_raw(&[o1, o2, o3, o4], 2); // 2 = FAMILY_IP4 (sf_ip.rs)
    ip
}

/// Build a Packet with ip_api addresses + (optionally) a boxed tcph and pkth.
fn make_packet(
    src: &snort3::sfip::sf_ip::SfIp,
    dst: &snort3::sfip::sf_ip::SfIp,
    sp: u16,
    dp: u16,
    th_flags: Option<u8>,
    pkth: Option<snort3::detection::ips_context::DAQ_PktHdr_t>,
) -> snort3::protocols::packet::Packet {
    use snort3::protocols::packet::Packet;
    let mut p = Packet::new(vec![0u8; 0], 0);
    p.ptrs.ip_api.set_addresses(src, dst);
    p.ptrs.sp = sp;
    p.ptrs.dp = dp;
    if let Some(f) = th_flags {
        let h = Box::new(snort3::protocols::tcp::TCPHdr {
            th_sport: sp,
            th_dport: dp,
            th_seq: 0,
            th_ack: 0,
            th_offx2: 0,
            th_flags: f,
            th_win: 0,
            th_sum: 0,
            th_urp: 0,
        });
        p.ptrs.tcph = Box::into_raw(h);
    }
    if let Some(hdr) = pkth {
        p.pkth = Box::into_raw(Box::new(hdr));
    }
    p
}

fn free_packet(p: &mut snort3::protocols::packet::Packet) {
    if !p.ptrs.tcph.is_null() {
        drop(unsafe { Box::from_raw(p.ptrs.tcph as *mut snort3::protocols::tcp::TCPHdr) });
        p.ptrs.tcph = std::ptr::null();
    }
    if !p.pkth.is_null() {
        drop(unsafe { Box::from_raw(p.pkth as *mut snort3::detection::ips_context::DAQ_PktHdr_t) });
        p.pkth = std::ptr::null();
    }
}

/// Ground identity (the ground-read-only law): flow_control.cc is the init_roles
/// home. Pin byte count, line count, and md5.
#[test]
fn ground_identity_flow_control() {
    let bytes = ground(CC_REL);
    assert_eq!(bytes.len(), 24429, "flow_control.cc byte count");
    assert_eq!(
        String::from_utf8_lossy(&bytes).lines().count(),
        806,
        "flow_control.cc line count"
    );
    assert_eq!(
        md5_hex(&bytes),
        "a914651ae31252a23f483181e3dabb12",
        "flow_control.cc md5"
    );
}

/// cc:259-264 init_roles_ip (IP/ICMP): direction FROM_CLIENT, client=src, server=dst.
#[test]
fn init_roles_ip_sets_client_server() {
    use snort3::flow::flow_control::FlowControl;
    use snort3::flow::flow::{Flow, FROM_CLIENT};
    use snort3::framework::decode_data::PktType;

    let _fc = FlowControl::new(cfg());
    let mut flow = Flow::default();
    flow.pkt_type = PktType::Ip as u8;

    let mut p = make_packet(&ip4(10, 0, 0, 1), &ip4(10, 0, 0, 2), 0, 0, None, None);
    FlowControl::__init_roles_for_test(&p, &mut flow);

    assert_eq!(flow.ssn_state.direction, FROM_CLIENT as i8, "cc:261 FROM_CLIENT");
    assert_eq!(flow.client_ip, ip4(10, 0, 0, 1), "cc:262 client_ip = src");
    assert_eq!(flow.server_ip, ip4(10, 0, 0, 2), "cc:263 server_ip = dst");
    free_packet(&mut p);
}

/// cc:308-315 init_roles_udp: direction FROM_CLIENT, client=src:sp, server=dst:dp.
#[test]
fn init_roles_udp_sets_client_server_ports() {
    use snort3::flow::flow_control::FlowControl;
    use snort3::flow::flow::{Flow, FROM_CLIENT};
    use snort3::framework::decode_data::PktType;

    let _fc = FlowControl::new(cfg());
    let mut flow = Flow::default();
    flow.pkt_type = PktType::Udp as u8;

    let mut p = make_packet(&ip4(192, 168, 1, 1), &ip4(192, 168, 1, 2), 5000, 53, None, None);
    FlowControl::__init_roles_for_test(&p, &mut flow);

    assert_eq!(flow.ssn_state.direction, FROM_CLIENT as i8, "cc:310 FROM_CLIENT");
    assert_eq!(flow.client_ip, ip4(192, 168, 1, 1), "cc:311 client_ip = src");
    assert_eq!(flow.client_port, 5000, "cc:312 client_port = sp");
    assert_eq!(flow.server_ip, ip4(192, 168, 1, 2), "cc:313 server_ip = dst");
    assert_eq!(flow.server_port, 53, "cc:314 server_port = dp");
    free_packet(&mut p);
}

/// cc:266-276 init_roles_tcp SYN-only: FROM_CLIENT, client=src:sp, server=dst:dp,
/// swapped=false (no intf/group mirror).
#[test]
fn init_roles_tcp_syn_only() {
    use snort3::flow::flow_control::FlowControl;
    use snort3::flow::flow::{Flow, FROM_CLIENT};
    use snort3::framework::decode_data::PktType;
    use snort3::protocols::tcp::tcp_flags;

    let _fc = FlowControl::new(cfg());
    let mut flow = Flow::default();
    flow.pkt_type = PktType::Tcp as u8;

    // SYN only (no ACK): th_flags = SYN
    let mut p = make_packet(
        &ip4(10, 1, 1, 1),
        &ip4(10, 1, 1, 2),
        12345,
        80,
        Some(tcp_flags::SYN),
        None,
    );
    FlowControl::__init_roles_for_test(&p, &mut flow);

    assert_eq!(flow.ssn_state.direction, FROM_CLIENT as i8, "cc:269 FROM_CLIENT");
    assert_eq!(flow.client_port, 12345, "cc:270 client_port = sp");
    assert_eq!(flow.server_port, 80, "cc:272 server_port = dp");
    free_packet(&mut p);
}

/// cc:278-287 init_roles_tcp SYN-ACK: FROM_SERVER (swapped), client=dst:dp, server=src:sp,
/// and the swapped intf/group mirror (cc:366-371).
#[test]
fn init_roles_tcp_syn_ack_swaps() {
    use snort3::flow::flow_control::FlowControl;
    use snort3::flow::flow::{Flow, FROM_SERVER};
    use snort3::framework::decode_data::PktType;
    use snort3::protocols::tcp::tcp_flags;

    let _fc = FlowControl::new(cfg());
    let mut flow = Flow::default();
    flow.pkt_type = PktType::Tcp as u8;

    // SYN+ACK
    let hdr = snort3::detection::ips_context::DAQ_PktHdr_t {
        ts_sec: 0,
        ts_usec: 0,
        pktlen: 0,
        ingress_index: 7,
        egress_index: 9,
        ingress_group: 100,
        egress_group: 200,
        opaque: 0,
        flow_id: 0,
        flags: 0,
        address_space_id: 0,
        tenant_id: 0,
    };
    let mut p = make_packet(
        &ip4(10, 2, 2, 1),
        &ip4(10, 2, 2, 2),
        1111,
        2222,
        Some(tcp_flags::SYN | tcp_flags::ACK),
        Some(hdr),
    );
    FlowControl::__init_roles_for_test(&p, &mut flow);

    assert_eq!(flow.ssn_state.direction, FROM_SERVER as i8, "cc:280 FROM_SERVER");
    assert_eq!(flow.client_ip, ip4(10, 2, 2, 2), "cc:281 client_ip = dst");
    assert_eq!(flow.client_port, 2222, "cc:282 client_port = dp");
    assert_eq!(flow.server_ip, ip4(10, 2, 2, 1), "cc:283 server_ip = src");
    assert_eq!(flow.server_port, 1111, "cc:284 server_port = sp");
    // cc:366-371 swapped mirror: client=egress, server=ingress
    assert_eq!(flow.client_intf, 9, "cc:367 client_intf = egress_index");
    assert_eq!(flow.server_intf, 7, "cc:368 server_intf = ingress_index");
    assert_eq!(flow.client_group, 200, "cc:369 client_group = egress_group");
    assert_eq!(flow.server_group, 100, "cc:370 server_group = ingress_group");
    free_packet(&mut p);
}

/// cc:288-296 init_roles_tcp sp > dp (no SYN flags): FROM_CLIENT, client=src:sp.
#[test]
fn init_roles_tcp_sp_gt_dp() {
    use snort3::flow::flow_control::FlowControl;
    use snort3::flow::flow::{Flow, FROM_CLIENT};
    use snort3::framework::decode_data::PktType;

    let _fc = FlowControl::new(cfg());
    let mut flow = Flow::default();
    flow.pkt_type = PktType::Tcp as u8;

    // no SYN/ACK flags, sp=9000 > dp=80
    let mut p = make_packet(&ip4(10, 3, 3, 1), &ip4(10, 3, 3, 2), 9000, 80, Some(0), None);
    FlowControl::__init_roles_for_test(&p, &mut flow);

    assert_eq!(flow.ssn_state.direction, FROM_CLIENT as i8, "cc:290 FROM_CLIENT");
    assert_eq!(flow.client_port, 9000, "cc:291 client_port = sp");
    assert_eq!(flow.server_port, 80, "cc:293 server_port = dp");
    free_packet(&mut p);
}

/// cc:297-305 init_roles_tcp sp <= dp (no SYN flags): FROM_SERVER (swapped), client=dst:dp.
#[test]
fn init_roles_tcp_sp_le_dp_swaps() {
    use snort3::flow::flow_control::FlowControl;
    use snort3::flow::flow::{Flow, FROM_SERVER};
    use snort3::framework::decode_data::PktType;

    let _fc = FlowControl::new(cfg());
    let mut flow = Flow::default();
    flow.pkt_type = PktType::Tcp as u8;

    // no SYN/ACK flags, sp=80 <= dp=9000
    let mut p = make_packet(&ip4(10, 4, 4, 1), &ip4(10, 4, 4, 2), 80, 9000, Some(0), None);
    FlowControl::__init_roles_for_test(&p, &mut flow);

    assert_eq!(flow.ssn_state.direction, FROM_SERVER as i8, "cc:299 FROM_SERVER");
    assert_eq!(flow.client_port, 9000, "cc:300 client_port = dp");
    assert_eq!(flow.server_port, 80, "cc:302 server_port = sp");
    free_packet(&mut p);
}

/// cc:317-328 init_roles_user DECODE_C2S set: FROM_CLIENT, client=src:sp.
#[test]
fn init_roles_user_c2s() {
    use snort3::flow::flow_control::FlowControl;
    use snort3::flow::flow::{Flow, FROM_CLIENT};
    use snort3::framework::decode_data::PktType;

    let _fc = FlowControl::new(cfg());
    let mut flow = Flow::default();
    flow.pkt_type = PktType::User as u8;

    let mut p = make_packet(&ip4(172, 16, 0, 1), &ip4(172, 16, 0, 2), 3000, 4000, None, None);
    p.ptrs.decode_flags |= 0x200; // DECODE_C2S (cd_user.rs:73)
    FlowControl::__init_roles_for_test(&p, &mut flow);

    assert_eq!(flow.ssn_state.direction, FROM_CLIENT as i8, "cc:320 FROM_CLIENT");
    assert_eq!(flow.client_port, 3000, "cc:321 client_port = sp");
    assert_eq!(flow.server_port, 4000, "cc:323 server_port = dp");
    free_packet(&mut p);
}

/// cc:329-338 init_roles_user DECODE_C2S clear: FROM_SERVER (swapped), client=dst:dp.
#[test]
fn init_roles_user_no_c2s_swaps() {
    use snort3::flow::flow_control::FlowControl;
    use snort3::flow::flow::{Flow, FROM_SERVER};
    use snort3::framework::decode_data::PktType;

    let _fc = FlowControl::new(cfg());
    let mut flow = Flow::default();
    flow.pkt_type = PktType::File as u8;

    let mut p = make_packet(&ip4(172, 17, 0, 1), &ip4(172, 17, 0, 2), 3000, 4000, None, None);
    // decode_flags = 0 (no DECODE_C2S)
    FlowControl::__init_roles_for_test(&p, &mut flow);

    assert_eq!(flow.ssn_state.direction, FROM_SERVER as i8, "cc:331 FROM_SERVER");
    assert_eq!(flow.client_port, 4000, "cc:332 client_port = dp");
    assert_eq!(flow.server_port, 3000, "cc:334 server_port = sp");
    free_packet(&mut p);
}

/// cc:342-374 dispatcher: a pkt_type outside {IP,ICMP,TCP,UDP,FILE,USER} is a no-op
/// (swapped stays false, seats untouched).
#[test]
fn init_roles_dispatcher_default_noop() {
    use snort3::flow::flow_control::FlowControl;
    use snort3::flow::flow::Flow;
    use snort3::framework::decode_data::PktType;

    let _fc = FlowControl::new(cfg());
    let mut flow = Flow::default();
    flow.pkt_type = PktType::None as u8; // default arm

    let before = (flow.ssn_state.direction, flow.client_port, flow.server_port);
    let mut p = make_packet(&ip4(10, 9, 9, 1), &ip4(10, 9, 9, 2), 1, 2, None, None);
    FlowControl::__init_roles_for_test(&p, &mut flow);

    assert_eq!(flow.ssn_state.direction, before.0, "default arm: direction untouched");
    assert_eq!(flow.client_port, before.1, "default arm: client_port untouched");
    assert_eq!(flow.server_port, before.2, "default arm: server_port untouched");
    free_packet(&mut p);
}

/// Ground source anchors (the ground-read-only law).
#[test]
fn ground_source_anchors() {
    let cc = ground(CC_REL);
    let s = String::from_utf8_lossy(&cc);
    assert!(s.contains("static void init_roles_ip(const Packet* p, Flow* flow)"), "cc:259");
    assert!(s.contains("static bool init_roles_tcp(const Packet* p, Flow* flow)"), "cc:266");
    assert!(s.contains("static void init_roles_udp(const Packet* p, Flow* flow)"), "cc:308");
    assert!(s.contains("static bool init_roles_user(const Packet* p, Flow* flow)"), "cc:317");
    assert!(s.contains("static void init_roles(Packet* p, Flow* flow)"), "cc:342");
    assert!(s.contains("flow->client_intf = p->pkth->egress_index;"), "cc:367");
    assert!(s.contains("flow->server_group = p->pkth->ingress_group;"), "cc:370");
}