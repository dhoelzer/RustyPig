// Parity twin: Stream::populate_flow_key
// (ground stream/stream.cc:145-164, static member stream/stream.h:240) ->
// src/stream/stream_impl.rs free function stream_populate_flow_key.
//
// Delegation target: FlowKey::init_from_pkthdr (flow_key.rs:190), the
// faithful port of ground's `DAQ_PktHdr_t&` init overload (flow_key.cc:284).
//
// The twin drives the REAL global conf seat (SNORT_CONF via set_conf), so the
// conf Rc stays alive for the whole call (the DEVIATION-3 hold pattern).

use std::cell::RefCell;
use std::fs;
use std::path::Path;
use std::rc::Rc;

use snort3::detection::ips_context::DAQ_PktHdr_t;
use snort3::flow::flow::Flow;
use snort3::flow::flow_key::FlowKey;
use snort3::framework::codec::ip_protocol;
use snort3::framework::decode_data::{PktType, PROTO_BIT__MPLS, PROTO_BIT__VLAN};
use snort3::main::snort_configp::{SnortConfig, SnortConfigWorld};
use snort3::protocols::layer::Layer;
use snort3::protocols::packet::Packet;
use snort3::sfip::sf_ip::SfIp;
use snort3::stream::stream_impl::stream_populate_flow_key;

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
    V.get_or_init(|| format!("{}/src/stream", ground_base())).as_str()
}

#[test]
fn ground_cc_identity() {
    let path = format!("{}/stream.cc", GROUND_DIR());
    let bytes = read(std::path::Path::new(&path));
    assert_eq!(md5_hex(&bytes), "eab3ca3c4af37f23c3c6bcc81dd4a294", "stream.cc md5");
    let text = String::from_utf8_lossy(&bytes);
    assert_eq!(text.lines().count(), 1063, "stream.cc line count");
}

struct TwinWorld;
impl SnortConfigWorld for TwinWorld {}

fn ip4(o1: u8, o2: u8, o3: u8, o4: u8) -> SfIp {
    let mut ip = SfIp::new();
    ip.set_raw(&[o1, o2, o3, o4], 2); // 2 = FAMILY_IP4 (sf_ip.rs)
    ip
}

/// Install a global conf with the given agnostic flags; returns the Rc so the
/// caller keeps it alive (SNORT_CONF holds a clone anyway).
fn install_conf(vlan_agnostic: bool, mpls_agnostic: bool) -> Rc<RefCell<SnortConfig>> {
    let sc = Rc::new(RefCell::new(SnortConfig::default()));
    sc.borrow_mut().vlan_agnostic = vlan_agnostic;
    sc.borrow_mut().mpls_agnostic = mpls_agnostic;
    let mut w = TwinWorld;
    SnortConfig::set_conf(Some(sc.clone()), &mut w);
    sc
}

/// Box a packet with the ip_api addresses set (so get_src/get_dst are Some).
fn boxed_packet(src: &SfIp, dst: &SfIp) -> *mut Packet {
    let mut p = Box::new(Packet::new(vec![0u8; 0], 0));
    p.ptrs.ip_api.set_addresses(src, dst);
    Box::into_raw(p)
}

fn free_packet(p: *mut Packet) {
    if p.is_null() {
        return;
    }
    let p = unsafe { Box::from_raw(p) };
    if !p.pkth.is_null() {
        drop(unsafe { Box::from_raw(p.pkth as *mut DAQ_PktHdr_t) });
    }
    if !p.layers.is_null() {
        drop(unsafe { Box::from_raw(p.layers) });
    }
}

#[test]
fn populate_flow_key_null_guards() {
    // ground cc:147-148: if (!key || !p) return;
    let p = boxed_packet(&ip4(10, 0, 0, 1), &ip4(10, 0, 0, 2));
    let mut key = FlowKey::new();
    stream_populate_flow_key(std::ptr::null(), &mut key); // null p -> no-op
    assert_eq!(key.version, 0, "null p: key untouched");
    stream_populate_flow_key(p, std::ptr::null_mut()); // null key -> no-op (must not crash)
    free_packet(p);
}

#[test]
fn populate_flow_key_unset_conf_is_noop() {
    // SAFETY-GUARD (DEVIATION 3): no global conf installed -> early return.
    // The ground would pass nullptr into init_vlan/init_mpls (UB); Rust must
    // NOT crash and must leave the key untouched.
    SnortConfig::set_conf(None, &mut TwinWorld);
    let p = boxed_packet(&ip4(10, 0, 0, 1), &ip4(10, 0, 0, 2));
    let mut key = FlowKey::new();
    stream_populate_flow_key(p, &mut key);
    assert_eq!(key.version, 0, "unset conf: key untouched (safety guard)");
    free_packet(p);
}

#[test]
fn populate_flow_key_basic_ipv4_no_tunnel() {
    // conf installed: vlan_agnostic=false, mpls_agnostic=true (defaults).
    let _sc = install_conf(false, true);

    let p = boxed_packet(&ip4(10, 0, 0, 1), &ip4(10, 0, 0, 2));
    unsafe {
        (*p).ptrs.set_pkt_type(PktType::Ip);
        (*p).ip_proto_next = ip_protocol::TCP;
        (*p).ptrs.sp = 1111;
        (*p).ptrs.dp = 2222;
        // pkth: no significant groups -> group_used false
        (*p).pkth = Box::into_raw(Box::new(DAQ_PktHdr_t::default())) as *const _;
    }

    let mut key = FlowKey::new();
    stream_populate_flow_key(p, &mut key);

    // init4 normalizes: src 10.0.0.1 < dst 10.0.0.2 -> not reversed.
    assert_eq!(key.version, 4, "ipv4");
    assert_eq!(key.pkt_type, PktType::Ip as u8, "pkt_type from ptrs.get_pkt_type()");
    assert_eq!(key.ip_protocol, ip_protocol::TCP, "ip_proto from get_ip_proto_next()");
    // sp < dp -> port_l = sp, port_h = dp, not reversed
    assert_eq!(key.port_l, 1111, "port_l = sp");
    assert_eq!(key.port_h, 2222, "port_h = dp");
    assert!(!key.flags.group_used, "no significant groups -> group_used false");
    assert_eq!(key.group_l, -1, "group_used false -> group_l = DAQ_PKTHDR_UNKNOWN");
    assert_eq!(key.group_h, -1, "group_used false -> group_h = DAQ_PKTHDR_UNKNOWN");
    // no VLAN/MPLS proto bits -> vlan_tag/mpls_label stay 0
    assert_eq!(key.vlan_tag, 0, "no VLAN bit -> vlan_tag 0");
    assert_eq!(key.mpls_label, 0, "mpls agnostic + no MPLS bit -> label 0");
    // flow is null -> tunnel leg = p.is_tunnel_encapsulated() (proto_bits 0)
    assert!(!key.flags.tunnel_encapsulated, "null flow, no tunnel decap bit");

    free_packet(p);
}

#[test]
fn populate_flow_key_mpls_bit_sets_label_when_not_agnostic() {
    // mpls_agnostic=false -> init_mpls keeps the label even for mpls_id 0?
    // No: the MPLS bit is clear, so mpls_id passed is 0 -> label 0 either way.
    // Instead set the MPLS proto bit AND a label, with mpls_agnostic=false.
    let _sc = install_conf(false, false);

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
    stream_populate_flow_key(p, &mut key);

    // MPLS bit set + not agnostic -> init_mpls keeps 4242.
    assert_eq!(key.mpls_label, 4242, "MPLS bit + not agnostic -> label kept");
    free_packet(p);
}

#[test]
fn populate_flow_key_vlan_bit_reads_vid_from_layer() {
    // vlan_agnostic=false -> init_vlan keeps the vid.
    let _sc = install_conf(false, true);

    let p = boxed_packet(&ip4(10, 0, 0, 1), &ip4(10, 0, 0, 2));
    unsafe {
        (*p).ptrs.set_pkt_type(PktType::Ip);
        (*p).ip_proto_next = ip_protocol::TCP;
        (*p).ptrs.sp = 0;
        (*p).ptrs.dp = 0;
        (*p).proto_bits |= PROTO_BIT__VLAN;
        (*p).num_layers = 1;
        // one layer whose start points at a big-endian vth_pri_cfi_vlan = 0x00C8 (vid 200).
        // LEAK the 2-byte buffer so the layer start stays valid for the call
        // (a stack local would dangle before stream_populate_flow_key reads it).
        let layer_bytes: &'static mut [u8] =
            Box::leak(Box::new([0x00u8, 0xC8u8])); // vid = 200, big-endian
        let layer = Box::new(Layer { start: layer_bytes.as_ptr(), prot_id: 0, length: 2 });
        (*p).layers = Box::into_raw(layer);
        (*p).vlan_idx = 0;
        (*p).pkth = Box::into_raw(Box::new(DAQ_PktHdr_t::default())) as *const _;
    }

    let mut key = FlowKey::new();
    stream_populate_flow_key(p, &mut key);

    assert_eq!(key.vlan_tag, 200, "VLAN bit -> vid 200 kept (not agnostic)");
    free_packet(p);
}

#[test]
fn populate_flow_key_tunnel_prefers_flow_key() {
    // ground cc:161-163: a non-null flow's key wins over p->is_tunnel_encapsulated().
    let _sc = install_conf(false, true);

    // flow with tunnel_encapsulated = true in its key
    let mut flow = Box::new(Flow::new());
    flow.key.flags.tunnel_encapsulated = true;
    let flow_ptr = Box::into_raw(flow);

    let p = boxed_packet(&ip4(10, 0, 0, 1), &ip4(10, 0, 0, 2));
    unsafe {
        (*p).ptrs.set_pkt_type(PktType::Ip);
        (*p).ip_proto_next = ip_protocol::TCP;
        (*p).ptrs.sp = 0;
        (*p).ptrs.dp = 0;
        // packet itself has NO tunnel decap bit, but the flow key says true
        (*p).flow = flow_ptr;
        (*p).pkth = Box::into_raw(Box::new(DAQ_PktHdr_t::default())) as *const _;
    }

    let mut key = FlowKey::new();
    stream_populate_flow_key(p, &mut key);

    assert!(key.flags.tunnel_encapsulated, "flow key tunnel wins over packet bit");
    free_packet(p);
    drop(unsafe { Box::from_raw(flow_ptr) });
}

#[test]
fn populate_flow_key_tunnel_falls_back_to_packet_bit() {
    // null flow -> tunnel leg = p.is_tunnel_encapsulated() (proto_bits bit set).
    let _sc = install_conf(false, true);

    let p = boxed_packet(&ip4(10, 0, 0, 1), &ip4(10, 0, 0, 2));
    unsafe {
        (*p).ptrs.set_pkt_type(PktType::Ip);
        (*p).ip_proto_next = ip_protocol::TCP;
        (*p).ptrs.sp = 0;
        (*p).ptrs.dp = 0;
        (*p).proto_bits |= snort3::protocols::packet::PROTO_BIT__TUNNEL_DECAP;
        (*p).flow = std::ptr::null_mut();
        (*p).pkth = Box::into_raw(Box::new(DAQ_PktHdr_t::default())) as *const _;
    }

    let mut key = FlowKey::new();
    stream_populate_flow_key(p, &mut key);

    assert!(key.flags.tunnel_encapsulated, "null flow -> packet tunnel decap bit");
    free_packet(p);
}
