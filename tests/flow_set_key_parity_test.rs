// Parity twin: FlowControl::set_key
// (ground flow_control.h:119-120 `private: bool set_key(snort::FlowKey*, snort::Packet*);`,
//  body flow_control.cc:211-251) -> src/flow/flow_control.rs `FlowControl::set_key`.
//
// The twin drives set_key through the `#[doc(hidden)] __set_key_for_test` seam
// (house test-seam law, expect_cache.rs:576 precedent). set_key populates a
// FlowKey from the packet's decoded state and returns the `reversed` flag
// (ground cc:250 `return reversed;`).
//
// Delegation targets: FlowKey::init_from_pkthdr (flow_key.rs:190, the
// faithful port of ground's `DAQ_PktHdr_t&` init overload, flow_key.cc:284)
// and FlowKey::init_fragment_from_pkthdr (flow_key.rs:239, the FRAG overload,
// flow_key.cc:329).
//
// The conf leg dereferences `p->context->conf` (ground ips_context.h:151), so
// every fixture installs a non-NULL context with a leaked SnortConfig.

use std::fs;
use std::path::Path;

use snort3::detection::ips_context::{DAQ_PktHdr_t, IpsContext};
use snort3::flow::flow_control::FlowControl;
use snort3::flow::flow_key::FlowKey;
use snort3::framework::codec::ip_protocol;
use snort3::framework::decode_data::{PktType, PROTO_BIT__MPLS, PROTO_BIT__VLAN};
use snort3::main::snort_configp::SnortConfig;
use snort3::protocols::icmp4::ICMPHdr;
use snort3::protocols::layer::Layer;
use snort3::protocols::packet::Packet;
use snort3::sfip::sf_ip::SfIp;

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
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
                b = b
                    .wrapping_add(
                        a
                            .wrapping_add(f)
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

#[expect(non_snake_case)]
fn GROUND_DIR() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/flow", ground_base())).as_str()
}

#[test]
fn ground_cc_identity() {
    let path = format!("{}/flow_control.cc", GROUND_DIR());
    let bytes = read(std::path::Path::new(&path));
    assert_eq!(md5_hex(&bytes), "a914651ae31252a23f483181e3dabb12", "flow_control.cc md5");
    assert_eq!(String::from_utf8_lossy(&bytes).lines().count(), 806, "flow_control.cc line count");
}

#[test]
fn ground_header_identity() {
    let path = format!("{}/flow_control.h", GROUND_DIR());
    let bytes = read(std::path::Path::new(&path));
    assert_eq!(md5_hex(&bytes), "e7b7b7cd98c9da886518c86406410d22", "flow_control.h md5");
    assert_eq!(String::from_utf8_lossy(&bytes).lines().count(), 134, "flow_control.h line count");
}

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

/// A leaked SnortConfig with mpls_agnostic/vlan_agnostic forced false so the
/// init_mpls / init_vlan gates (snort_configp.rs:636-637 default mpls_agnostic
/// = true) keep the ids instead of zeroing them.
fn leaked_sc() -> *const SnortConfig {
    let mut sc = Box::new(SnortConfig::default());
    sc.mpls_agnostic = false;
    sc.vlan_agnostic = false;
    Box::into_raw(sc)
}

fn ip4(o1: u8, o2: u8, o3: u8, o4: u8) -> SfIp {
    let mut ip = SfIp::new();
    ip.set_raw(&[o1, o2, o3, o4], 2); // 2 = FAMILY_IP4 (sf_ip.rs)
    ip
}

/// Box a packet with the ip_api addresses set and a non-NULL context carrying
/// a leaked SnortConfig (set_key dereferences `p.context->conf`, DEVIATION 2).
fn boxed_packet(src: &SfIp, dst: &SfIp) -> *mut Packet {
    let mut p = Box::new(Packet::new(vec![0u8; 0], 0));
    p.ptrs.ip_api.set_addresses(src, dst);
    p.context = Box::into_raw(Box::new(IpsContext {
        conf: leaked_sc(),
        ..Default::default()
    }));
    Box::into_raw(p)
}

fn free_packet(p: *mut Packet) {
    if p.is_null() {
        return;
    }
    let p = unsafe { Box::from_raw(p) };
    if !p.context.is_null() {
        drop(unsafe { Box::from_raw(p.context) });
    }
    if !p.pkth.is_null() {
        drop(unsafe { Box::from_raw(p.pkth as *mut DAQ_PktHdr_t) });
    }
    if !p.layers.is_null() {
        drop(unsafe { Box::from_raw(p.layers) });
    }
}

/// DEVIATION 1: ground cc:213/232-243 has no NULL guards; the Rust port must
/// refuse NULL key/p and must NOT crash.
#[test]
fn set_key_null_guards() {
    let mut fc = FlowControl::new(cfg());
    let p = boxed_packet(&ip4(10, 0, 0, 1), &ip4(10, 0, 0, 2));
    let mut key = FlowKey::new();
    // null p -> false, key untouched
    assert!(!fc.__set_key_for_test(&mut key, std::ptr::null_mut()), "null p -> false");
    assert_eq!(key.version, 0, "null p: key untouched");
    // null key -> false (must not crash)
    assert!(!fc.__set_key_for_test(std::ptr::null_mut(), p), "null key -> false");
    free_packet(p);
}

/// DEVIATION 1: a NULL p.context is refused (ground would deref nullptr).
#[test]
fn set_key_null_context_guard() {
    let mut fc = FlowControl::new(cfg());
    let mut p = Box::new(Packet::new(vec![0u8; 0], 0));
    p.ptrs.ip_api.set_addresses(&ip4(10, 0, 0, 1), &ip4(10, 0, 0, 2));
    p.context = std::ptr::null_mut();
    let mut key = FlowKey::new();
    let pp = Box::into_raw(p);
    assert!(
        !fc.__set_key_for_test(&mut key, pp),
        "null context -> false (SAFETY-GUARD, DEVIATION 1/2)"
    );
    assert_eq!(key.version, 0, "null context: key untouched");
    drop(unsafe { Box::from_raw(pp) });
}

/// ground cc:216-217/240-243: the default (non-frag, non-ICMP) leg passes
/// sp/dp and returns the reversed flag. src 10.0.0.1 < dst 10.0.0.2 -> not
/// reversed; sp 1111 < dp 2222.
#[test]
fn set_key_basic_ipv4_leg() {
    let mut fc = FlowControl::new(cfg());
    let p = boxed_packet(&ip4(10, 0, 0, 1), &ip4(10, 0, 0, 2));
    unsafe {
        (*p).ptrs.set_pkt_type(PktType::Ip);
        (*p).ip_proto_next = ip_protocol::TCP;
        (*p).ptrs.sp = 1111;
        (*p).ptrs.dp = 2222;
        (*p).pkth = Box::into_raw(Box::new(DAQ_PktHdr_t::default())) as *const _;
    }
    let mut key = FlowKey::new();
    let reversed = fc.__set_key_for_test(&mut key, p);
    assert!(!reversed, "src < dst -> not reversed");
    assert_eq!(key.version, 4, "ipv4");
    assert_eq!(key.pkt_type, PktType::Ip as u8, "pkt_type from ptrs.get_pkt_type()");
    assert_eq!(key.ip_protocol, ip_protocol::TCP, "ip_proto from get_ip_proto_next()");
    assert_eq!(key.port_l, 1111, "port_l = sp");
    assert_eq!(key.port_h, 2222, "port_h = dp");
    free_packet(p);
}

/// ground cc:225-228: the MPLS proto bit routes mplsHdr.label into mpls_id.
#[test]
fn set_key_mpls_bit_sets_label() {
    let mut fc = FlowControl::new(cfg());
    let p = boxed_packet(&ip4(10, 0, 0, 1), &ip4(10, 0, 0, 2));
    unsafe {
        (*p).ptrs.set_pkt_type(PktType::Ip);
        (*p).ip_proto_next = ip_protocol::TCP;
        (*p).ptrs.sp = 0;
        (*p).ptrs.dp = 0;
        (*p).proto_bits |= PROTO_BIT__MPLS;
        (*p).ptrs.mpls_hdr.label = 4242;
        (*p).pkth = Box::into_raw(Box::new(DAQ_PktHdr_t::default())) as *const _;
    }
    let mut key = FlowKey::new();
    fc.__set_key_for_test(&mut key, p);
    assert_eq!(key.mpls_label, 4242, "MPLS bit -> label kept");
    free_packet(p);
}

/// ground cc:220-223: the VLAN proto bit reads vid from the layer
/// (vlan.h:40-41 `vid() = ntohs(vth_pri_cfi_vlan) & 0x0FFF`).
#[test]
fn set_key_vlan_bit_reads_vid() {
    let mut fc = FlowControl::new(cfg());
    let p = boxed_packet(&ip4(10, 0, 0, 1), &ip4(10, 0, 0, 2));
    unsafe {
        (*p).ptrs.set_pkt_type(PktType::Ip);
        (*p).ip_proto_next = ip_protocol::TCP;
        (*p).ptrs.sp = 0;
        (*p).ptrs.dp = 0;
        (*p).proto_bits |= PROTO_BIT__VLAN;
        (*p).num_layers = 1;
        // LEAK the 2-byte buffer so the layer start stays valid for the call.
        let layer_bytes: &'static mut [u8] = Box::leak(Box::new([0x00u8, 0xC8u8])); // vid 200, BE
        let layer = Box::new(Layer { start: layer_bytes.as_ptr(), prot_id: 0, length: 2 });
        (*p).layers = Box::into_raw(layer);
        (*p).vlan_idx = 0;
        (*p).pkth = Box::into_raw(Box::new(DAQ_PktHdr_t::default())) as *const _;
    }
    let mut key = FlowKey::new();
    fc.__set_key_for_test(&mut key, p);
    assert_eq!(key.vlan_tag, 200, "VLAN bit -> vid 200");
    free_packet(p);
}

/// ground cc:235-238: the ICMP leg substitutes `p->ptrs.icmph->type` for the
/// client port and passes 0 for the server port.
#[test]
fn set_key_icmp_leg_uses_icmph_type() {
    let mut fc = FlowControl::new(cfg());
    let p = boxed_packet(&ip4(10, 0, 0, 1), &ip4(10, 0, 0, 2));
    unsafe {
        (*p).ptrs.set_pkt_type(PktType::Icmp);
        (*p).ip_proto_next = ip_protocol::ICMPV4;
        (*p).ptrs.sp = 9999; // must be IGNORED on the ICMP leg
        (*p).ptrs.dp = 8888;
        (*p).pkth = Box::into_raw(Box::new(DAQ_PktHdr_t::default())) as *const _;
        let hdr = Box::leak(Box::new(ICMPHdr { type_: 8, code: 0, csum: 0, data: [0; 4] }));
        (*p).ptrs.icmph = hdr as *const ICMPHdr;
    }
    let mut key = FlowKey::new();
    let reversed = fc.__set_key_for_test(&mut key, p);
    assert!(!reversed, "src < dst -> not reversed");
    // DEVIATION-5-adjacent: init4's update_icmp4 (flow_key.rs:500-524, ground
    // cc:60-66) rewrites the ICMP pseudo-port. For type 8 (echo, neither
    // ECHOREPLY nor ROUTER_*), the else-arm sets dst_port = 0 and leaves the
    // client port at icmph->type = 8. src(10.0.0.1) < dst(10.0.0.2) so src
    // stays low: port_l = 8 (client type), port_h = 0 (server).
    assert_eq!(key.port_l, 8, "client port = icmph->type = 8 (src stays low)");
    assert_eq!(key.port_h, 0, "server port zeroed by update_icmp4 else-arm");
    free_packet(p);
}

/// DEVIATION 5: a NULL icmph falls back to sp instead of crashing (ground
/// would dereference nullptr).
#[test]
fn set_key_icmp_null_icmph_falls_back() {
    let mut fc = FlowControl::new(cfg());
    let p = boxed_packet(&ip4(10, 0, 0, 1), &ip4(10, 0, 0, 2));
    unsafe {
        (*p).ptrs.set_pkt_type(PktType::Icmp);
        (*p).ip_proto_next = ip_protocol::ICMPV4;
        (*p).ptrs.sp = 1111;
        (*p).ptrs.dp = 2222;
        (*p).ptrs.icmph = std::ptr::null();
        (*p).pkth = Box::into_raw(Box::new(DAQ_PktHdr_t::default())) as *const _;
    }
    let mut key = FlowKey::new();
    let reversed = fc.__set_key_for_test(&mut key, p);
    assert!(!reversed, "src < dst -> not reversed");
    // Fallback: client port = sp = 1111. update_icmp4 else-arm still zeroes the
    // server pseudo-port, so port_h = 0. src stays low: port_l = 1111.
    assert_eq!(key.port_l, 1111, "NULL icmph -> client port falls back to sp");
    assert_eq!(key.port_h, 0, "server port zeroed by update_icmp4 else-arm");
    free_packet(p);
}

/// ground cc:253-257 `is_bidirectional`: true iff session_flags carries BOTH
/// SSNFLAG_SEEN_CLIENT (0x01) and SSNFLAG_SEEN_SERVER (0x02).
#[test]
fn is_bidirectional_both_flags() {
    let mut f = snort3::flow::flow::Flow::default();
    // neither -> false
    f.ssn_state.session_flags = 0;
    assert!(!FlowControl::is_bidirectional(&f), "no flags -> not bidirectional");
    // client only -> false
    f.ssn_state.session_flags = snort3::flow::flow::SSNFLAG_SEEN_CLIENT;
    assert!(!FlowControl::is_bidirectional(&f), "client only -> not bidirectional");
    // server only -> false
    f.ssn_state.session_flags = snort3::flow::flow::SSNFLAG_SEEN_SERVER;
    assert!(!FlowControl::is_bidirectional(&f), "server only -> not bidirectional");
    // both -> true
    f.ssn_state.session_flags = snort3::flow::flow::SSNFLAG_SEEN_CLIENT
        | snort3::flow::flow::SSNFLAG_SEEN_SERVER;
    assert!(FlowControl::is_bidirectional(&f), "both -> bidirectional");
    // both + an unrelated high flag -> still true (the & mask ignores extras)
    f.ssn_state.session_flags |= 0x4000_0000;
    assert!(FlowControl::is_bidirectional(&f), "both + extra -> bidirectional");
}

/// ground cc:250 `return reversed;` — the reversed flag is the init return.
/// Pinned via the basic leg: src 10.0.0.1 < dst 10.0.0.2 -> reversed == false.
#[test]
fn set_key_returns_reversed_flag() {
    let mut fc = FlowControl::new(cfg());
    // src > dst -> reversed true
    let p = boxed_packet(&ip4(10, 0, 0, 9), &ip4(10, 0, 0, 2));
    unsafe {
        (*p).ptrs.set_pkt_type(PktType::Ip);
        (*p).ip_proto_next = ip_protocol::TCP;
        (*p).ptrs.sp = 1111;
        (*p).ptrs.dp = 2222;
        (*p).pkth = Box::into_raw(Box::new(DAQ_PktHdr_t::default())) as *const _;
    }
    let mut key = FlowKey::new();
    let reversed = fc.__set_key_for_test(&mut key, p);
    assert!(reversed, "src > dst -> reversed true");
    free_packet(p);
}

/// ground cc:230-233: the DECODE_FRAG leg routes through the fragment overload,
/// passing `ip_api.id()` and NO ports. DEVIATION 4 pins the u64->u32 cast.
#[test]
fn set_key_frag_leg() {
    let mut fc = FlowControl::new(cfg());
    let p = boxed_packet(&ip4(10, 0, 0, 1), &ip4(10, 0, 0, 2));
    unsafe {
        (*p).ptrs.set_pkt_type(PktType::Ip);
        (*p).ip_proto_next = ip_protocol::TCP;
        (*p).ptrs.sp = 1111;
        (*p).ptrs.dp = 2222;
        // DECODE_FRAG = 0x00000040 (ground decode_data.h:141; cd_frag.rs:80)
        (*p).ptrs.decode_flags |= 0x0000_0040u32;
        (*p).pkth = Box::into_raw(Box::new(DAQ_PktHdr_t::default())) as *const _;
    }
    let mut key = FlowKey::new();
    let _reversed = fc.__set_key_for_test(&mut key, p);
    // The FRAG overload splits id into src/dst ports; with a default pkt_hdr
    // id() is 0, so both ports land at 0 and addresses are NOT ordered.
    assert_eq!(key.version, 4, "frag leg still ipv4");
    assert_eq!(key.pkt_type, PktType::Ip as u8, "frag leg pkt_type");
    assert_eq!(key.port_l, 0, "frag leg: id 0 -> low port 0");
    assert_eq!(key.port_h, 0, "frag leg: id 0 -> high port 0");
    free_packet(p);
}

// ---------------------------------------------------------------------------
// FlowControl::is_packet_stale (ground flow_control.cc:481-484)
//   `return timercmp(&flow->prev_packet_time, &p->pkth->ts, >);`
// A packet is stale when its timestamp is EARLIER than the flow's last-seen
// packet timestamp. Rust seat: timercmp_gt (analyzer_command.rs:309).
// ---------------------------------------------------------------------------

fn stale_packet(ts_sec: i64, ts_usec: i64) -> *mut Packet {
    let p = boxed_packet(&ip4(10, 0, 0, 1), &ip4(10, 0, 0, 2));
    unsafe {
        (*p).pkth = Box::into_raw(Box::new(DAQ_PktHdr_t {
            ts_sec,
            ts_usec,
            ..Default::default()
        })) as *const _;
    }
    p
}

#[test]
fn is_packet_stale_pkt_earlier_than_prev() {
    // prev_packet_time = 100.5s; packet ts = 100.4s -> stale (cur < prev)
    let mut f = snort3::flow::flow::Flow::default();
    f.prev_packet_time.tv_sec = 100;
    f.prev_packet_time.tv_usec = 500000;

    let p = stale_packet(100, 400000);
    assert!(
        FlowControl::is_packet_stale(&f, unsafe { &*p }),
        "packet ts earlier than prev -> stale"
    );
    free_packet(p);
}

#[test]
fn is_packet_stale_pkt_later_than_prev() {
    // prev_packet_time = 100.5s; packet ts = 100.6s -> NOT stale (cur > prev)
    let mut f = snort3::flow::flow::Flow::default();
    f.prev_packet_time.tv_sec = 100;
    f.prev_packet_time.tv_usec = 500000;

    let p = stale_packet(100, 600000);
    assert!(
        !FlowControl::is_packet_stale(&f, unsafe { &*p }),
        "packet ts later than prev -> not stale"
    );
    free_packet(p);
}

#[test]
fn is_packet_stale_pkt_equal_to_prev() {
    // prev_packet_time == packet ts -> NOT stale (timercmp '>' is strict)
    let mut f = snort3::flow::flow::Flow::default();
    f.prev_packet_time.tv_sec = 100;
    f.prev_packet_time.tv_usec = 500000;

    let p = stale_packet(100, 500000);
    assert!(
        !FlowControl::is_packet_stale(&f, unsafe { &*p }),
        "equal timestamps -> not stale (strict >)"
    );
    free_packet(p);
}

#[test]
fn is_packet_stale_sec_only_difference() {
    // prev = 200.0s; packet = 199.9s -> stale across the second boundary
    let mut f = snort3::flow::flow::Flow::default();
    f.prev_packet_time.tv_sec = 200;
    f.prev_packet_time.tv_usec = 0;

    let p = stale_packet(199, 900000);
    assert!(
        FlowControl::is_packet_stale(&f, unsafe { &*p }),
        "sec-boundary earlier -> stale"
    );
    free_packet(p);
}

// ---------------------------------------------------------------------------
// FlowControl::log_stale_packet (ground flow_control.cc:467-479)
//   ts_print both timestamps, flow_log the drop/disabled notice.
// flow_log is the house's declared no-op sink (DEVIATION row 17z), so the
// twin can only verify the function runs without panic on both branches.
// ---------------------------------------------------------------------------

#[test]
fn log_stale_packet_drop_branch_no_panic() {
    let f = snort3::flow::flow::Flow::default();
    let f_ptr = Box::into_raw(Box::new(f));
    let p = stale_packet(100, 400000);
    // drop_packet = true -> "Dropping stale packet" branch
    snort3::flow::flow_control::FlowControl::__log_stale_packet_for_test(p, f_ptr, true);
    free_packet(p);
    drop(unsafe { Box::from_raw(f_ptr) });
}

#[test]
fn log_stale_packet_disabled_branch_no_panic() {
    let mut f = snort3::flow::flow::Flow::default();
    f.prev_packet_time.tv_sec = 50;
    f.prev_packet_time.tv_usec = 123456;
    let f_ptr = Box::into_raw(Box::new(f));
    let p = stale_packet(49, 999999);
    // drop_packet = false -> "dropping disabled" branch
    snort3::flow::flow_control::FlowControl::__log_stale_packet_for_test(p, f_ptr, false);
    free_packet(p);
    drop(unsafe { Box::from_raw(f_ptr) });
}

// ---------------------------------------------------------------------------
// DAQ_PKT_FLAG_NEW_FLOW constant + FlowControl::stale_flow_cleanup
// (ground flow_control.cc:185-205)
//   If the packet carries DAQ_PKT_FLAG_NEW_FLOW, the half-built session is
//   released (PruneReason::Stale) and p->flow nulled; returns the flow ptr.
// ---------------------------------------------------------------------------

#[test]
fn daq_pkt_flag_new_flow_constant() {
    // daq_common.h:126 `#define DAQ_PKT_FLAG_NEW_FLOW 0x1000`
    use snort3::packet_io::sfdaq::DAQ_PKT_FLAG_NEW_FLOW;
    assert_eq!(DAQ_PKT_FLAG_NEW_FLOW, 0x1000, "DAQ_PKT_FLAG_NEW_FLOW == 0x1000");
}

#[test]
fn stale_flow_cleanup_no_flag_returns_flow_unchanged() {
    // pkth.flags = 0 -> the NEW_FLOW bit is clear -> flow returned as-is,
    // p->flow untouched.
    let mut fc = FlowControl::new(cfg());
    let f = snort3::flow::flow::Flow::new();
    let f_ptr = Box::into_raw(Box::new(f));
    let p = stale_packet(100, 200000);
    unsafe {
        // clear NEW_FLOW flag; set p->flow to a sentinel we can observe.
        let pkth_mut = (*p).pkth as *mut DAQ_PktHdr_t;
        (*pkth_mut).flags = 0;
        (*p).flow = f_ptr;
    }
    let ret = fc.stale_flow_cleanup(f_ptr, p);
    assert_eq!(ret, f_ptr, "no NEW_FLOW flag -> flow returned unchanged");
    unsafe {
        assert_eq!((*p).flow, f_ptr, "no NEW_FLOW flag -> p->flow untouched");
    }
    free_packet(p);
    drop(unsafe { Box::from_raw(f_ptr) });
}

#[test]
fn stale_flow_cleanup_with_flag_nulls_p_flow_and_returns_null() {
    // pkth.flags carries NEW_FLOW -> release(Stale) succeeds -> p->flow nulled,
    // returns null. (release() does NOT free the flow in the Rust port —
    // flow_cache.rs remove() "Rust does not free here" DEVIATION — so the
    // Box ownership stays with the test.)
    let mut fc = FlowControl::new(cfg());
    let f = snort3::flow::flow::Flow::new();
    let f_ptr = Box::into_raw(Box::new(f));
    let p = stale_packet(100, 200000);
    unsafe {
        let pkth_mut = (*p).pkth as *mut DAQ_PktHdr_t;
        (*pkth_mut).flags = snort3::packet_io::sfdaq::DAQ_PKT_FLAG_NEW_FLOW;
        (*p).flow = f_ptr;
    }
    let ret = fc.stale_flow_cleanup(f_ptr, p);
    assert!(ret.is_null(), "NEW_FLOW set -> release succeeds -> returns null");
    unsafe {
        assert!((*p).flow.is_null(), "NEW_FLOW set -> p->flow nulled");
    }
    free_packet(p);
    drop(unsafe { Box::from_raw(f_ptr) });
}

// ---------------------------------------------------------------------------
// drop_stale_packet (ground flow_control.cc:486-495) — the ActiveCtx lever.
//
// ground:
//   static void drop_stale_packet(snort::Packet *p, snort::Flow *flow)
//   {
//       p->active->set_drop_reason("snort");   // cc:490 (active.cc:1050-1054)
//       p->active->drop_packet(p);             // cc:491 (active.cc:766-772)
//       p->disable_inspect = true;             // cc:493
//       if ( PacketTracer::is_active() )       // cc:494
//           log_stale_packet(p, flow, true);   // cc:495
//   }
//
// The Rust port rides the __drop_stale_packet_for_test seam (ground is a
// file-private `static`). The tracer leg (cc:494-495) is DEV-011: `pt` is
// None, so the log never fires. With SnortConfig::default() (policy_map
// None, run_flags 0) every ips-mode leg reads false, so update_status_
// actionable is a no-op and active_status stays AST_MAX; the drop legs
// still escalate active_action to ACT_DROP and set drop_reason "snort".
// ---------------------------------------------------------------------------

/// cc:490-493 + cc:494 false leg: drop_reason becomes "snort" and
/// disable_inspect flips. The cc:491 action leg is the "only escalate"
/// law (active.cc:769 `if ( active_action < ACT_DROP )`): a COLD Active
/// seeds active_action = ACT_MAX (active.h:224), and ACT_MAX(8) is NOT
/// < ACT_DROP(5), so the action is LEFT UNCHANGED on a cold packet -- the
/// port is ground-faithful. (The tracer leg, cc:494-495, is DEV-011: pt
/// None, so the stale-packet log never fires.)
#[test]
fn drop_stale_packet_sets_drop_reason_and_disables_inspect() {
    let p = boxed_packet(&ip4(10, 0, 0, 1), &ip4(10, 0, 0, 2));
    let mut active = snort3::packet_io::active::Active::new();
    // cold face: no drop reason, action at the ACT_MAX seed.
    assert!(active.drop_reason.is_none(), "cold Active: drop_reason None");
    assert_eq!(
        active.active_action,
        snort3::packet_io::active::ACT_MAX,
        "cold Active: active_action ACT_MAX"
    );

    // ground cc:494 PacketTracer::is_active() -> false (pt None, DEV-011).
    FlowControl::__drop_stale_packet_for_test(p, &mut active, None);

    unsafe {
        // cc:490 set_drop_reason("snort") (active.cc:1050-1054 first-wins).
        assert_eq!(
            active.drop_reason,
            Some("snort"),
            "cc:490 -> drop_reason \"snort\""
        );
        // cc:491 "only escalate": cold ACT_MAX is not < ACT_DROP, so the
        // action is unchanged (active.cc:769 ground-faithful).
        assert_eq!(
            active.active_action,
            snort3::packet_io::active::ACT_MAX,
            "cc:491 only-escalate: cold ACT_MAX unchanged (not < ACT_DROP)"
        );
        // cc:493 disable_inspect = true.
        assert!(
            (*p).disable_inspect,
            "cc:493 -> disable_inspect set"
        );
    }
    free_packet(p);
}

/// cc:491 "only escalate" law (active.cc:769 `if ( active_action <
/// ACT_DROP )`): a seed BELOW ACT_DROP (e.g. ACT_ALLOW) escalates to
/// ACT_DROP. This is the positive leg of the escalation guard.
#[test]
fn drop_stale_packet_escalates_action_from_below_drop_seed() {
    let p = boxed_packet(&ip4(10, 0, 0, 1), &ip4(10, 0, 0, 2));
    let mut active = snort3::packet_io::active::Active::new();
    active.active_action = snort3::packet_io::active::ACT_ALLOW; // < ACT_DROP

    FlowControl::__drop_stale_packet_for_test(p, &mut active, None);

    assert_eq!(
        active.active_action,
        snort3::packet_io::active::ACT_DROP,
        "cc:491: ACT_ALLOW seed escalates to ACT_DROP"
    );
    free_packet(p);
}

/// cc:490 first-wins law (active.cc:1050-1054 `if ( !drop_reason ... )`):
/// a pre-set drop reason is NOT overwritten by "snort".
#[test]
fn drop_stale_packet_first_wins_preserves_preexisting_drop_reason() {
    let p = boxed_packet(&ip4(10, 0, 0, 1), &ip4(10, 0, 0, 2));
    let mut active = snort3::packet_io::active::Active::new();
    active.drop_reason = Some("preexisting");

    FlowControl::__drop_stale_packet_for_test(p, &mut active, None);

    assert_eq!(
        active.drop_reason,
        Some("preexisting"),
        "cc:490 first-wins: pre-set drop_reason preserved"
    );
    // the cold ACT_MAX action is unchanged (only-escalate, active.cc:769).
    assert_eq!(
        active.active_action,
        snort3::packet_io::active::ACT_MAX,
        "cc:491 only-escalate: cold ACT_MAX unchanged"
    );
    free_packet(p);
}

/// DEVIATION 1 (the ActiveCtx lever): ground derefs the packet's own
/// `p->active` back-pointer; the Rust port threads `active` as an explicit
/// argument. Verify the caller-supplied Active is the one driven (the
/// cold seat Active inside with_ctx is NOT the observable verdict).
#[test]
fn drop_stale_packet_drives_the_caller_supplied_active() {
    let p = boxed_packet(&ip4(10, 0, 0, 1), &ip4(10, 0, 0, 2));
    let mut supplied = snort3::packet_io::active::Active::new();
    let other = snort3::packet_io::active::Active::new();

    FlowControl::__drop_stale_packet_for_test(p, &mut supplied, None);

    assert_eq!(
        supplied.drop_reason,
        Some("snort"),
        "DEVIATION 1: the supplied Active carries the verdict"
    );
    assert!(
        other.drop_reason.is_none(),
        "DEVIATION 1: a different Active is untouched"
    );
    free_packet(p);
}

/// The ctx seat is re-entrant-safe: two sequential drop_stale_packet calls
/// on the same thread both complete (the take()/restore() legs in
/// with_ctx return cleanly). A second call on a FRESH Active re-escalates.
#[test]
fn drop_stale_packet_seat_reentrant_two_calls() {
    let p = boxed_packet(&ip4(10, 0, 0, 1), &ip4(10, 0, 0, 2));
    let mut a1 = snort3::packet_io::active::Active::new();
    let mut a2 = snort3::packet_io::active::Active::new();

    FlowControl::__drop_stale_packet_for_test(p, &mut a1, None);
    FlowControl::__drop_stale_packet_for_test(p, &mut a2, None);

    assert_eq!(a1.drop_reason, Some("snort"), "call 1 verdict");
    assert_eq!(a2.drop_reason, Some("snort"), "call 2 verdict");
    // both cold Actives keep ACT_MAX (only-escalate, active.cc:769).
    assert_eq!(
        a1.active_action,
        snort3::packet_io::active::ACT_MAX,
        "call 1 action unchanged (only-escalate)"
    );
    assert_eq!(
        a2.active_action,
        snort3::packet_io::active::ACT_MAX,
        "call 2 action unchanged (only-escalate)"
    );
    free_packet(p);
}

/// The production assembly surface (flow/active_ctx.rs) is reachable and
/// object-safe: with_ctx assembles an ActiveCtx over the thread-local seat
/// and the closure observes the conf face + the no-op seam legs. This is
/// the structural counterpart of the twin's cx() builder.
#[test]
fn active_ctx_with_ctx_assembles_over_seat() {
    let sc = SnortConfig::default();
    let conf: &dyn snort3::packet_io::active::ActiveConfigReadFace = &sc;
    // default conf: no ips inline/test/passive, no read mode.
    assert!(!conf.ips_inline_mode(), "default: not inline");
    assert!(!conf.ips_passive_mode(), "default: not passive");

    // with_ctx borrows the seat, builds the ctx, runs the closure, restores.
    let saw_suspended = snort3::flow::active_ctx::with_ctx(conf, |ctx| {
        // the world leg starts unsuspended (ActiveWorld::new, s_suspend false).
        snort3::packet_io::active::Active::is_suspended(&ctx.world)
    });
    assert!(!saw_suspended, "cold seat: world unsuspended");
}