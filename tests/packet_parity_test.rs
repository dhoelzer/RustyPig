//! Parity tests for the packet-wall method batch (U67).
//!
//! Ground identities (measured at HEAD f0316ed0):
//!   src/protocols/packet.h          496 lines, md5 1be562b2779b7b8d21cdf6122893645a
//!   src/protocols/packet.cc         359 lines, md5 55824e734f3dbc58c9262cf5599e4705
//!   src/protocols/layer.h           224 lines, md5 4f02062b833180307b4e6518da00cfb1
//!   src/protocols/packet_manager.h  172 lines, md5 d6774515fffd0e1a105df7e65b30ac22
//!
//! Landed faces (Rust src/protocols/packet.rs):
//!   get_ip_proto_next_from (ground packet.cc:118-153, 2-arg overload)
//!   get_type (ground packet.cc:154-196)
//!   get_pseudo_type (ground packet.cc:198-230)
//!   is_from_application_client (ground packet.cc:330-336)
//!   is_from_application_server (ground packet.cc:338-344)
//!   get_flow_vlan_id (ground packet.cc:261-272)
//!   get_flow_vlan_id_outer (ground packet.cc:274-283)
//!   get_flow_geneve_vni (ground packet.cc:285-296)
//!   get_geneve_options (ground packet.cc:298-306)
//!   get_inner_pkt_offset (ground packet.cc:308-325)
//! and PacketManager::get_proto_name (ground packet_manager.cc:998-1002).

use snort3::framework::codec::protocol_id::{is_ip6_extension, IPV6, TCP, ProtocolId as CodecProtocolId};
use snort3::framework::codec::ip_protocol::IpProtocol;
use snort3::framework::decode_data::{PROTO_BIT__ARP, PROTO_BIT__GENEVE, PROTO_BIT__TCP, PROTO_BIT__UDP, PROTO_BIT__VLAN, PktType};
use snort3::protocols::packet::{PseudoPacketType, PKT_PSEUDO};
use snort3::flow::flow::Flow;
use snort3::managers::codec_manager::CodecManager;
use snort3::protocols::layer::Layer;
use snort3::protocols::packet::{Packet, PKT_FROM_CLIENT, PKT_FROM_SERVER};
use snort3::protocols::packet_manager::PacketManager;
use snort3::protocols::protocol_id::ProtocolId;

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}

fn ground_lit_1() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/protocols/packet.h", ground_base())).as_str()
}
fn ground_lit_2() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/protocols/packet.cc", ground_base())).as_str()
}
fn ground_lit_3() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/protocols/layer.h", ground_base())).as_str()
}
fn ground_lit_4() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/protocols/packet_manager.h", ground_base())).as_str()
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

const PKT_H_MD5: &str = "1be562b2779b7b8d21cdf6122893645a";
const PKT_CC_MD5: &str = "55824e734f3dbc58c9262cf5599e4705";
const LAYER_H_MD5: &str = "4f02062b833180307b4e6518da00cfb1";
const PKT_MGR_H_MD5: &str = "d6774515fffd0e1a105df7e65b30ac22";

// ---------------------------------------------------------------------------
// ground identity legs
// ---------------------------------------------------------------------------

#[test]
fn p01_ground_packet_h_identity() {
    let b = std::fs::read(ground_lit_1()).expect("read packet.h");
    assert_eq!(md5_hex(&b), PKT_H_MD5, "packet.h md5 drift");
    assert_eq!(b.iter().filter(|&&x| x == b'\n').count(), 496, "packet.h line count");
}

#[test]
fn p02_ground_packet_cc_identity() {
    let b = std::fs::read(ground_lit_2()).expect("read packet.cc");
    assert_eq!(md5_hex(&b), PKT_CC_MD5, "packet.cc md5 drift");
    assert_eq!(b.iter().filter(|&&x| x == b'\n').count(), 359, "packet.cc line count");
}

#[test]
fn p03_ground_layer_h_identity() {
    let b = std::fs::read(ground_lit_3()).expect("read layer.h");
    assert_eq!(md5_hex(&b), LAYER_H_MD5, "layer.h md5 drift");
    assert_eq!(b.iter().filter(|&&x| x == b'\n').count(), 224, "layer.h line count");
}

#[test]
fn p04_ground_packet_manager_h_identity() {
    let b =
        std::fs::read(ground_lit_4()).expect("read packet_manager.h");
    assert_eq!(md5_hex(&b), PKT_MGR_H_MD5, "packet_manager.h md5 drift");
    assert_eq!(b.iter().filter(|&&x| x == b'\n').count(), 172, "packet_manager.h line count");
}

// ---------------------------------------------------------------------------
// Rust-face presence legs (shape of the landed wall methods)
// ---------------------------------------------------------------------------

#[test]
fn p05_rust_packet_rs_shape() {
    let b = std::fs::read("/opt/data/snort3-rust/src/protocols/packet.rs").expect("read packet.rs");
    let s = std::str::from_utf8(&b).unwrap();
    assert!(s.contains("pub fn get_ip_proto_next_from("), "2-arg next-proto face");
    assert!(s.contains("pub fn get_type(&self)"), "get_type face");
    assert!(s.contains("pub fn get_pseudo_type(&self)"), "get_pseudo_type face");
    assert!(s.contains("pub fn is_from_application_client(&self)"), "client face");
    assert!(s.contains("pub fn is_from_application_server(&self)"), "server face");
    assert!(s.contains("pub fn get_flow_vlan_id(&self)"), "vlan id face");
    assert!(s.contains("pub fn get_flow_geneve_vni(&self)"), "geneve vni face");
    assert!(s.contains("pub fn get_geneve_options(&self, inner: bool)"), "geneve options face");
    assert!(s.contains("pub fn get_inner_pkt_offset(&self)"), "inner offset face");
}

#[test]
fn p06_rust_packet_manager_shape() {
    let b = std::fs::read("/opt/data/snort3-rust/src/protocols/packet_manager.rs")
        .expect("read packet_manager.rs");
    let s = std::str::from_utf8(&b).unwrap();
    assert!(s.contains("pub fn get_proto_name(prot_id: u16) -> &'static str"), "proto name face");
    assert!(s.contains("CodecManager::proto_map_lookup"), "codec map lookup leg");
}

// ---------------------------------------------------------------------------
// behavioral legs
// ---------------------------------------------------------------------------

/// Build a Packet with the given Layer records (start/prot_id/length).
fn make_packet(layers_spec: &[(usize, u32, u16)]) -> Packet {
    let mut layers: Vec<Layer> = Vec::new();
    for (off, prot_id, length) in layers_spec {
        layers.push(Layer {
            start: unsafe { (BASE.as_ptr() as *mut u8).add(*off) },
            prot_id: *prot_id,
            length: *length,
        });
    }
    let layers_ptr = layers.as_mut_ptr();
    std::mem::forget(layers);

    let mut p = Packet::new(vec![], 1);
    p.num_layers = layers_spec.len() as u8;
    p.layers = layers_ptr;
    p
}

/// One static base blob all fixture layers point into.
static BASE: [u8; 256] = [0u8; 256];

#[test]
fn p07_get_type_tcp_udp_arms() {
    // ground packet.cc:154-196: IP->"IP", ICMP->"ICMP", TCP->"TCP", UDP->"UDP",
    // PDU|USER|FILE -> "TCP" if TCP bit, "UDP" if UDP bit.
    use snort3::framework::decode_data::{PktType, PROTO_BIT__TCP, PROTO_BIT__UDP};
    let mut p = Packet::new(vec![], 1);

    p.ptrs.pkt_type = PktType::Ip;
    assert_eq!(p.get_type(), "IP");
    p.ptrs.pkt_type = PktType::Icmp;
    assert_eq!(p.get_type(), "ICMP");
    p.ptrs.pkt_type = PktType::Tcp;
    assert_eq!(p.get_type(), "TCP");
    p.ptrs.pkt_type = PktType::Udp;
    assert_eq!(p.get_type(), "UDP");

    p.ptrs.pkt_type = PktType::Pdu;
    p.proto_bits |= PROTO_BIT__TCP;
    assert_eq!(p.get_type(), "TCP");
    p.proto_bits &= !PROTO_BIT__TCP;
    p.proto_bits |= PROTO_BIT__UDP;
    assert_eq!(p.get_type(), "UDP");
    p.ptrs.pkt_type = PktType::User;
    assert_eq!(p.get_type(), "UDP");
    p.ptrs.pkt_type = PktType::File;
    p.proto_bits &= !PROTO_BIT__UDP;
    assert_eq!(p.get_type(), "Error");
}

#[test]
fn p08_get_type_none_arm_arp_proto_name() {
    // ground packet.cc:186-195: NONE -> "ARP" if ARP bit, else the last
    // layer's proto name via PacketManager::get_proto_name, else "None".
    use snort3::framework::decode_data::{PktType, PROTO_BIT__ARP};
    let mut p = Packet::new(vec![], 1);
    p.ptrs.pkt_type = PktType::None;

    // no layers, no ARP bit -> "None"
    assert_eq!(p.get_type(), "None");

    // ARP bit -> "ARP"
    p.proto_bits |= PROTO_BIT__ARP;
    assert_eq!(p.get_type(), "ARP");
    p.proto_bits &= !PROTO_BIT__ARP;

    // layers present, unmapped id -> PacketManager::get_proto_name fallback
    snort3::managers::codec_manager::CodecManager::thread_init();
    let p2 = make_packet(&[(0, 0xFFFF, 0)]);
    let mut p2 = p2;
    p2.ptrs.pkt_type = PktType::None;
    assert_eq!(p2.get_type(), "unknown");
}

#[test]
fn p09_get_pseudo_type_arms() {
    // ground packet.cc:198-230: raw / stream_* / dce2_* / other.
    use snort3::protocols::packet::{PseudoPacketType, PKT_PSEUDO};
    let mut p = Packet::new(vec![], 1);

    // PKT_PSEUDO not set -> "raw"
    assert_eq!(p.get_pseudo_type(), "raw");

    p.packet_flags |= PKT_PSEUDO;
    p.pseudo_type = PseudoPacketType::Ip;
    assert_eq!(p.get_pseudo_type(), "stream_ip");
    p.pseudo_type = PseudoPacketType::Tcp;
    assert_eq!(p.get_pseudo_type(), "stream_tcp");
    p.pseudo_type = PseudoPacketType::User;
    assert_eq!(p.get_pseudo_type(), "stream_user");
    p.pseudo_type = PseudoPacketType::DceSeg;
    assert_eq!(p.get_pseudo_type(), "dce2_rpc_deseg");
    p.pseudo_type = PseudoPacketType::DceFrag;
    assert_eq!(p.get_pseudo_type(), "dce2_rpc_defrag");
    p.pseudo_type = PseudoPacketType::SmbSeg;
    assert_eq!(p.get_pseudo_type(), "dce2_smb_deseg");
    p.pseudo_type = PseudoPacketType::SmbTrans;
    assert_eq!(p.get_pseudo_type(), "dce2_smb_transact");
}

#[test]
fn p10_application_direction_legs() {
    // ground packet.cc:330-336 / :338-344 with app_direction_swapped.
    use snort3::flow::flow::Flow;
    use snort3::protocols::packet::{PKT_FROM_CLIENT, PKT_FROM_SERVER};

    let flow = Box::leak(Box::new(Flow::new()));
    flow.flags.app_direction_swapped = false;

    let mut p = Packet::new(vec![], 1);
    p.flow = flow as *mut Flow;

    // from-client packet, not swapped -> application client
    p.packet_flags |= PKT_FROM_CLIENT;
    assert!(p.is_from_application_client());
    assert!(!p.is_from_application_server());

    // swapped flips the meaning
    flow.flags.app_direction_swapped = true;
    assert!(!p.is_from_application_client());
    assert!(p.is_from_application_server());

    p.packet_flags &= !PKT_FROM_CLIENT;
    p.packet_flags |= PKT_FROM_SERVER;
    // swapped=true + FROM_SERVER: application-client leg returns is_from_server() = true
    assert!(p.is_from_application_client());
    assert!(!p.is_from_application_server());

    unsafe { let _ = Box::from_raw(flow as *mut Flow); }
    p.flow = std::ptr::null_mut();
}

#[test]
fn p11_application_direction_null_flow() {
    // ground: null flow -> is_from_client() / is_from_server() fallbacks.
    use snort3::protocols::packet::PKT_FROM_SERVER;
    let mut p = Packet::new(vec![], 1);
    p.flow = std::ptr::null_mut();
    p.packet_flags |= PKT_FROM_SERVER;
    assert!(p.is_from_application_server());
    assert!(!p.is_from_application_client());
}

#[test]
fn p12_get_flow_geneve_vni_legs() {
    // ground packet.cc:285-296: GENEVE bit + geneve layer -> vni from bytes 4-6;
    // no geneve -> 0.
    use snort3::framework::decode_data::PROTO_BIT__GENEVE;
    use snort3::protocols::protocol_id::ProtocolId;

    let mut p = Packet::new(vec![], 1);
    assert_eq!(p.get_flow_geneve_vni(), 0);

    // Geneve header blob: ver/len, flags, proto, vni bytes 4-6.
    static HDR: [u8; 8] = [0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0xAB, 0x00];
    static HDR_STATIC: [u8; 1] = [0];
    let _ = &HDR_STATIC;
    let mut layers = vec![Layer {
        start: HDR.as_ptr(),
        prot_id: ProtocolId::GENEVE.0 as u32,
        length: 8,
    }];
    let layers_ptr = layers.as_mut_ptr();
    std::mem::forget(layers);

    let mut p2 = Packet::new(vec![], 1);
    p2.num_layers = 1;
    p2.layers = layers_ptr;
    p2.proto_bits |= PROTO_BIT__GENEVE;
    assert_eq!(p2.get_flow_geneve_vni(), 0xAB);

    // GENEVE bit clear -> 0 even with a geneve layer present
    let mut p3 = p2;
    p3.proto_bits &= !PROTO_BIT__GENEVE;
    assert_eq!(p3.get_flow_geneve_vni(), 0);
}

#[test]
fn p13_get_geneve_options_legs() {
    // ground packet.cc:298-306: no geneve layer -> empty.
    let p = Packet::new(vec![], 1);
    assert!(p.get_geneve_options(true).is_empty());
    assert!(p.get_geneve_options(false).is_empty());

    // One geneve layer, zero options (opts_len field 0) -> empty vec.
    use snort3::protocols::protocol_id::ProtocolId;
    static HDR: [u8; 8] = [0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00];
    let mut layers = vec![Layer {
        start: HDR.as_ptr(),
        prot_id: ProtocolId::GENEVE.0 as u32,
        length: 8,
    }];
    let layers_ptr = layers.as_mut_ptr();
    std::mem::forget(layers);

    let mut p2 = Packet::new(vec![], 1);
    p2.num_layers = 1;
    p2.layers = layers_ptr;
    assert!(p2.get_geneve_options(true).is_empty());
    assert!(p2.get_geneve_options(false).is_empty());
}

#[test]
fn p14_geneve_vni_helper_matches_wire_layout() {
    // cd_geneve::geneve_vni reads bytes 4-6 big-endian (ground GeneveHdr::vni()).
    let hdr: [u8; 8] = [0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0xAB, 0x00];
    assert_eq!(snort3::codecs::cd_geneve::geneve_vni(&hdr), 0xAB);
    let hdr2: [u8; 8] = [0x00, 0x00, 0x00, 0x01, 0x01, 0x02, 0x03, 0x00];
    assert_eq!(snort3::codecs::cd_geneve::geneve_vni(&hdr2), 0x010203);
}

#[test]
fn p15_get_inner_pkt_offset_legs() {
    // ground packet.cc:308-325: GENEVE bit + geneve layer -> offset past it;
    // offset >= len -> 0.
    use snort3::framework::decode_data::PROTO_BIT__GENEVE;
    use snort3::protocols::protocol_id::ProtocolId;

    let mut p = Packet::new(vec![], 1);
    assert_eq!(p.get_inner_pkt_offset(), 0);

    // No geneve bit -> 0 even with layers.
    let p2 = make_packet(&[(0, ProtocolId::GENEVE.0 as u32, 8)]);
    assert_eq!(p2.get_inner_pkt_offset(), 0);

    // Geneve bit set, one layer at offset 8, length 16 -> offset 8+16=24.
    static BUF: [u8; 32] = [0u8; 32];
    let mut layers = vec![Layer {
        start: unsafe { BUF.as_ptr().add(8) },
        prot_id: ProtocolId::GENEVE.0 as u32,
        length: 16,
    }];
    let layers_ptr = layers.as_mut_ptr();
    std::mem::forget(layers);

    let mut p3 = Packet::new(vec![0u8; 64], 1);
    p3.num_layers = 1;
    p3.layers = layers_ptr;
    p3.proto_bits |= PROTO_BIT__GENEVE;
    p3.len = 64;
    // base = layers[0].start = BUF+8; offset = (BUF+8) - (BUF+8) + 16 = 16 < 64.
    assert_eq!(p3.get_inner_pkt_offset(), 16);

    // offset >= len -> 0 (len 10 < 16).
    let mut p4 = p3;
    p4.len = 10;
    assert_eq!(p4.get_inner_pkt_offset(), 0);
}

#[test]
fn p16_get_flow_vlan_id_legs() {
    // ground packet.cc:261-272: flow path reads flow->key->vlan_tag; else the
    // vlan layer's vid when not vlan-agnostic and the VLAN bit is set.
    use snort3::flow::flow::Flow;
    use snort3::framework::decode_data::PROTO_BIT__VLAN;

    let flow = Box::leak(Box::new(Flow::new()));
    flow.key.vlan_tag = 0x123;

    let mut p = Packet::new(vec![], 1);
    p.flow = flow as *mut Flow;
    assert_eq!(p.get_flow_vlan_id(), 0x123);

    // no flow, no VLAN bit -> 0
    unsafe { let _ = Box::from_raw(flow as *mut Flow); }
    p.flow = std::ptr::null_mut();
    assert_eq!(p.get_flow_vlan_id(), 0);

    // no flow, VLAN bit set, vlan layer present, conf null (vlan_agnostic=false)
    // -> vid from the layer's first u16 BE & 0x0FFF.
    static TAG: [u8; 4] = [0x00, 0xFF, 0xF0, 0x00]; // 0x00FF -> vid 0x0FF
    let mut layers = vec![Layer {
        start: TAG.as_ptr(),
        prot_id: 0,
        length: 4,
    }];
    let layers_ptr = layers.as_mut_ptr();
    std::mem::forget(layers);

    let mut p2 = Packet::new(vec![], 1);
    p2.num_layers = 1;
    p2.layers = layers_ptr;
    p2.vlan_idx = 0;
    p2.proto_bits |= PROTO_BIT__VLAN;
    // context stays null -> vlan_agnostic false
    assert_eq!(p2.get_flow_vlan_id(), 0x0FF);
}

#[test]
fn p17_get_flow_vlan_id_outer_leg() {
    // ground packet.cc:274-283: vlan_idx_outer==0 -> 0; else the outer vlan
    // layer's vid when not vlan-agnostic.
    use snort3::framework::decode_data::PROTO_BIT__VLAN;

    static TAG: [u8; 4] = [0x01, 0x00, 0x00, 0x00]; // 0x0100 -> vid 0x100
    let mut layers = vec![Layer {
        start: TAG.as_ptr(),
        prot_id: 0,
        length: 4,
    }];
    let layers_ptr = layers.as_mut_ptr();
    std::mem::forget(layers);

    let mut p = Packet::new(vec![], 1);
    p.num_layers = 1;
    p.layers = layers_ptr;
    p.vlan_idx_outer = 0;
    p.proto_bits |= PROTO_BIT__VLAN;
    assert_eq!(p.get_flow_vlan_id_outer(), 0);

    p.vlan_idx_outer = 0; // get_outer_vlan_layer returns None when idx_outer==0
    assert_eq!(p.get_flow_vlan_id_outer(), 0);
}

#[test]
fn p18_get_proto_name_codec_map() {
    // ground packet_manager.cc:998-1002. Needs CodecManager::thread_init()
    // to populate s_proto_map; before that every lookup -> "unknown".
    snort3::managers::codec_manager::CodecManager::thread_init();
    // IPIP (4) maps to the ipv4 codec slot -> "ipv4".
    assert_eq!(snort3::protocols::packet_manager::PacketManager::get_proto_name(4), "ipv4");
    // An unmapped id -> "unknown".
    assert_eq!(snort3::protocols::packet_manager::PacketManager::get_proto_name(0xFFFF), "unknown");
}

#[test]
fn p19_ip6_extension_detection() {
    // ground is_ip6_extension gate used by get_ip_proto_next_from.
    use snort3::framework::codec::protocol_id::is_ip6_extension;
    use snort3::protocols::protocol_id::ProtocolId;
    assert!(is_ip6_extension(0));
    assert!(is_ip6_extension(60));
    assert!(is_ip6_extension(43));
    assert!(is_ip6_extension(44));
    assert!(is_ip6_extension(51));
    assert!(is_ip6_extension(50));
    assert!(is_ip6_extension(59));
    assert!(is_ip6_extension(135)); // MOBILITY_IPV6
    // TCP/UDP are not extensions.
    assert!(!is_ip6_extension(6));
    assert!(!is_ip6_extension(17));
    // EtherTypes are not ip protocols -> false.
    assert!(!is_ip6_extension(0x86DD));
}

#[test]
fn p20_get_ip_proto_next_from_legs() {
    // ground packet.cc:118-153 (2-arg overload): walk extension headers from
    // a starting layer id. Signature: get_ip_proto_next_from(lyr: u8) -> Option<u8>.
    use snort3::framework::codec::ip_protocol;

    // IPv6 with no extensions: next_hdr byte at offset 6 = TCP (6).
    static V6: [u8; 40] = {
        let mut a = [0u8; 40];
        a[6] = ip_protocol::TCP; // next header = TCP
        a
    };
    let mut layers = vec![Layer {
        start: V6.as_ptr(),
        prot_id: 41, // IPV6
        length: 40,
    }];
    let layers_ptr = layers.as_mut_ptr();
    std::mem::forget(layers);

    let mut p = Packet::new(vec![], 1);
    p.num_layers = 1;
    p.layers = layers_ptr;

    // Start from layer 0 (the IPV6 layer): walk one hop, next = TCP.
    let got = p.get_ip_proto_next_from(0);
    assert_eq!(got, Some(ip_protocol::TCP));

    // Start past the last layer -> None (ground: lyr > num_layers guard).
    assert_eq!(p.get_ip_proto_next_from(2), None);
}