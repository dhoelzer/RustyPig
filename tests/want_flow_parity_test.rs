// want_flow lever parity twin — flow/flow_control.cc (want_flow, cc:402-464) +
// stream/stream.h (require_3whs h:232-234, midstream_allowed h:235) +
// stream/stream.cc (midstream_allowed cc:183-205) -> src/flow/flow_control.rs
// (want_flow) + src/stream/stream.rs (require_3whs / midstream_allowed) +
// src/main/policy.rs (active_network_policy_hs_timeout seat) +
// src/framework/decode_data.rs (DECODE_TCP_MSS/TS/WS bare consts).
//
// Ground identities are pinned against the read-only C sources (the
// ground-read-only law); the want_flow decision behavior is pinned against the
// Rust port through the __want_flow_for_test seam.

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
    let digest = md5_rust(bytes);
    digest.iter().map(|b| format!("{:02x}", b)).collect()
}

fn ground(rel: &str) -> Vec<u8> {
    let p = Path::new(ground_lit_1()).join(rel);
    read(&p)
}

const FC_REL: &str = "flow/flow_control.cc";
const STREAM_CC_REL: &str = "stream/stream.cc";
const STREAM_H_REL: &str = "stream/stream.h";

/// Ground identities (the ground-read-only law): want_flow home
/// (flow_control.cc), midstream_allowed home (stream.cc) + decls (stream.h).
#[test]
fn ground_triple_identity() {
    let fc = ground(FC_REL);
    let scc = ground(STREAM_CC_REL);
    let sh = ground(STREAM_H_REL);
    assert_eq!(fc.len(), 24429, "flow_control.cc byte count");
    assert_eq!(scc.len(), 29971, "stream.cc byte count");
    assert_eq!(sh.len(), 11580, "stream.h byte count");
    assert_eq!(
        md5_hex(&fc),
        "a914651ae31252a23f483181e3dabb12",
        "flow_control.cc md5"
    );
    assert_eq!(
        md5_hex(&scc),
        "eab3ca3c4af37f23c3c6bcc81dd4a294",
        "stream.cc md5"
    );
    assert_eq!(
        md5_hex(&sh),
        "c6bf6b8deca24e2eea9273021b6338d3",
        "stream.h md5"
    );
}

// ---------------------------------------------------------------------------
// want_flow behavior twins (ground flow_control.cc:402-464)
// ---------------------------------------------------------------------------

/// Build a control Packet with a real SnortConfig + IpsContext, so want_flow's
/// track_on_syn deref (cc:435) is live, and a boxed TCPHdr for ptrs.tcph.
fn boxed_ctrl_with_context_and_tcph(th_flags: u8) -> *mut snort3::protocols::packet::Packet {
    let mut ctrl = snort3::protocols::packet::Packet::new(vec![0u8; 0], 0);
    let sc = Box::leak(Box::new(snort3::main::snort_configp::SnortConfig::default()));
    ctrl.context = Box::into_raw(Box::new(snort3::detection::ips_context::IpsContext {
        conf: sc as *const snort3::main::snort_configp::SnortConfig,
        ..Default::default()
    }));
    let tcph = Box::leak(Box::new(snort3::protocols::tcp::TCPHdr {
        th_sport: 0,
        th_dport: 0,
        th_seq: 0,
        th_ack: 0,
        th_offx2: 0,
        th_flags,
        th_win: 0,
        th_sum: 0,
        th_urp: 0,
    }));
    ctrl.ptrs.tcph = tcph as *const snort3::protocols::tcp::TCPHdr;
    Box::into_raw(Box::new(ctrl))
}

/// cc:404-405 `if ( type != PktType::TCP ) return true;` — a non-TCP packet
/// always wants a flow (true), regardless of any other state.
#[test]
fn want_flow_non_tcp_returns_true() {
    // SAFETY: boxed_ctrl_with_context_and_tcph returns a live Box pointer.
    let p = boxed_ctrl_with_context_and_tcph(0);
    // cc:404: type != PktType::TCP -> true (even a RST packet, cc:419, is moot).
    let r = unsafe {
        snort3::flow::flow_control::FlowControl::want_flow(
            snort3::framework::decode_data::PktType::Udp,
            p,
            false,
        )
    };
    assert!(r, "cc:404 non-TCP -> want_flow true");
    // Cleanup.
    unsafe {
        let pkt = Box::from_raw(p);
        let _ = Box::from_raw(pkt.ptrs.tcph as *mut snort3::protocols::tcp::TCPHdr);
        if !pkt.context.is_null() {
            let _ = Box::from_raw(pkt.context);
        }
    }
}

/// cc:419-429 `if ( p->ptrs.tcph->is_rst() ) { ...; return false; }` — a TCP
/// RST packet never starts a new flow.
#[test]
fn want_flow_tcp_rst_returns_false() {
    use snort3::protocols::tcp::tcp_flags;
    let p = boxed_ctrl_with_context_and_tcph(tcp_flags::RST);
    let r = unsafe {
        snort3::flow::flow_control::FlowControl::want_flow(
            snort3::framework::decode_data::PktType::Tcp,
            p,
            false,
        )
    };
    assert!(!r, "cc:419 TCP RST -> want_flow false");
    // SAFETY: boxed_ctrl_with_context_and_tcph returns a live Box pointer.
    unsafe {
        let pkt = Box::from_raw(p);
        let _ = Box::from_raw(pkt.ptrs.tcph as *mut snort3::protocols::tcp::TCPHdr);
        if !pkt.context.is_null() {
            let _ = Box::from_raw(pkt.context);
        }
    }
}

/// cc:431-441 `if ( p->ptrs.tcph->is_syn_only() )` — a SYN-only packet wants a
/// flow ONLY if require_3whs() OR track_on_syn() OR the MSS/TS/WS decode flags
/// are set. With a cold policy (hs_timeout=-1 -> require_3whs false) and a
/// default config (track_on_syn false) and no decode flags, it does NOT want a
/// flow (falls through to the cc:444 gate; a bare SYN is not syn_ack and dsize
/// 0, so it lands on cc:457 -> false).
#[test]
fn want_flow_syn_only_cold_policy_no_options_returns_false() {
    use snort3::protocols::tcp::tcp_flags;
    let p = boxed_ctrl_with_context_and_tcph(tcp_flags::SYN);
    let r = unsafe {
        snort3::flow::flow_control::FlowControl::want_flow(
            snort3::framework::decode_data::PktType::Tcp,
            p,
            false,
        )
    };
    // cc:432 require_3whs()=false (cold), cc:435 track_on_syn()=false (default),
    // cc:438 decode_flags=0 (no MSS/TS/WS) -> not returned true.
    // cc:444 is_syn_ack()=false, dsize=0 -> falls to cc:457 -> false.
    assert!(!r, "cc:431 SYN-only cold policy, no options -> want_flow false");
    // SAFETY: boxed_ctrl_with_context_and_tcph returns a live Box pointer.
    unsafe {
        let pkt = Box::from_raw(p);
        let _ = Box::from_raw(pkt.ptrs.tcph as *mut snort3::protocols::tcp::TCPHdr);
        if !pkt.context.is_null() {
            let _ = Box::from_raw(pkt.context);
        }
    }
}

/// cc:438-439 `if ( p->ptrs.decode_flags & (DECODE_TCP_MSS | DECODE_TCP_TS |
/// DECODE_TCP_WS) ) return true;` — a SYN-only packet WITH a TCP option decode
/// flag wants a flow even under a cold policy (the MSS/TS/WS escape hatch).
#[test]
fn want_flow_syn_only_with_mss_decode_flag_returns_true() {
    use snort3::framework::decode_data::{DECODE_TCP_MSS, PktType};
    use snort3::protocols::tcp::tcp_flags;
    let p = boxed_ctrl_with_context_and_tcph(tcp_flags::SYN);
    // SAFETY: p is a live Box pointer owned by this test.
    unsafe { (*p).ptrs.decode_flags = DECODE_TCP_MSS };
    let r = unsafe {
        snort3::flow::flow_control::FlowControl::want_flow(PktType::Tcp, p, false)
    };
    assert!(r, "cc:438 SYN-only + DECODE_TCP_MSS -> want_flow true");
    // SAFETY: p is a live Box pointer owned by this test.
    unsafe {
        let pkt = Box::from_raw(p);
        let _ = Box::from_raw(pkt.ptrs.tcph as *mut snort3::protocols::tcp::TCPHdr);
        if !pkt.context.is_null() {
            let _ = Box::from_raw(pkt.context);
        }
    }
}

/// cc:457 `p->packet_flags |= PKT_FROM_CLIENT;` — a TCP packet that reaches the
/// fall-through (not retry/rst/syn_only/syn_ack, dsize 0) sets PKT_FROM_CLIENT
/// and returns false.
#[test]
fn want_flow_fallthrough_sets_pkt_from_client() {
    use snort3::protocols::packet::PKT_FROM_CLIENT;
    use snort3::protocols::tcp::tcp_flags;
    // A bare ACK (not syn_only, not syn_ack, not rst) with dsize 0.
    let p = boxed_ctrl_with_context_and_tcph(tcp_flags::ACK);
    let r = unsafe {
        snort3::flow::flow_control::FlowControl::want_flow(
            snort3::framework::decode_data::PktType::Tcp,
            p,
            false,
        )
    };
    assert!(!r, "cc:464 fall-through -> want_flow false");
    // SAFETY: p is a live Box pointer owned by this test.
    unsafe {
        let pkt = Box::from_raw(p);
        assert_ne!(
            pkt.packet_flags & PKT_FROM_CLIENT,
            0,
            "cc:457 packet_flags |= PKT_FROM_CLIENT"
        );
        let _ = Box::from_raw(pkt.ptrs.tcph as *mut snort3::protocols::tcp::TCPHdr);
        if !pkt.context.is_null() {
            let _ = Box::from_raw(pkt.context);
        }
    }
}

/// cc:444-452 `if ( p->ptrs.tcph->is_syn_ack() or p->dsize )` — a SYN-ACK (or
/// any packet with dsize) goes through the midstream_allowed gate. Under a
/// cold policy (hs_timeout=-1) midstream_allowed returns true (stream.cc:186
/// `t < 0` -> true), so want_flow returns true.
#[test]
fn want_flow_syn_ack_cold_policy_returns_true() {
    use snort3::protocols::tcp::tcp_flags;
    let p = boxed_ctrl_with_context_and_tcph(tcp_flags::SYN | tcp_flags::ACK);
    let r = unsafe {
        snort3::flow::flow_control::FlowControl::want_flow(
            snort3::framework::decode_data::PktType::Tcp,
            p,
            false,
        )
    };
    // cc:444 is_syn_ack()=true -> midstream_allowed; cold policy t<0 -> true.
    assert!(r, "cc:444 SYN-ACK cold policy -> midstream_allowed true -> want_flow true");
    // SAFETY: boxed_ctrl_with_context_and_tcph returns a live Box pointer.
    unsafe {
        let pkt = Box::from_raw(p);
        let _ = Box::from_raw(pkt.ptrs.tcph as *mut snort3::protocols::tcp::TCPHdr);
        if !pkt.context.is_null() {
            let _ = Box::from_raw(pkt.context);
        }
    }
}

/// stream.h:232-234 `require_3whs() { return get_network_policy()->hs_timeout >= 0; }`
/// — the RECORD seat. Cold (None) resolves to the ground NSDMI hs_timeout=-1
/// (policy.h:237) -> require_3whs false.
#[test]
fn require_3whs_cold_seat_is_false() {
    // The seat starts cold (None) -> active_network_policy_hs_timeout() = -1.
    let hs = snort3::main::policy::active_network_policy_hs_timeout();
    assert_eq!(hs, -1, "cold seat -> hs_timeout=-1 (policy.h:237 NSDMI)");
    assert!(
        !snort3::stream::stream::Stream::require_3whs(),
        "stream.h:233 cold -1 >= 0 -> require_3whs false"
    );
}

/// stream.cc:183-205 `midstream_allowed` — with a cold policy (hs_timeout=-1),
/// the `t < 0` branch (stream.cc:186) returns true unconditionally.
#[test]
fn midstream_allowed_cold_policy_returns_true() {
    let p = boxed_ctrl_with_context_and_tcph(0);
    // SAFETY: p is a live Box pointer owned by this test.
    let r = unsafe {
        snort3::stream::stream::Stream::midstream_allowed(
            p as *const snort3::protocols::packet::Packet,
            false,
        )
    };
    assert!(
        r,
        "stream.cc:186 cold t<0 -> midstream_allowed true"
    );
    // SAFETY: p is a live Box pointer owned by this test.
    unsafe {
        let pkt = Box::from_raw(p);
        if !pkt.context.is_null() {
            let _ = Box::from_raw(pkt.context);
        }
    }
}

/// The DECODE_TCP_MSS/TS/WS bare consts must match the ground values
/// (framework/decode_data.h:151-153) — the want_flow cc:438 bitwise-OR depends
/// on them.
#[test]
fn decode_tcp_option_const_values() {
    use snort3::framework::decode_data::{DECODE_TCP_MSS, DECODE_TCP_TS, DECODE_TCP_WS};
    assert_eq!(DECODE_TCP_MSS, 0x00002000, "decode_data.h:151 DECODE_TCP_MSS");
    assert_eq!(DECODE_TCP_TS, 0x00004000, "decode_data.h:152 DECODE_TCP_TS");
    assert_eq!(DECODE_TCP_WS, 0x00008000, "decode_data.h:153 DECODE_TCP_WS");
}