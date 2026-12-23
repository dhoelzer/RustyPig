//! parity twin — src/service_inspectors/wizard/dce_curse.rs
//! (service_inspectors/wizard/dce_curse.{h,cc}).
//!
//! Parity method (TWIN-FROM-GROUND law):
//!
//! - The ground carries NO CppUTest TEST_CASEs in dce_curse.h or dce_curse.cc
//!   (grep census: zero matches in both files), so there is no ground test
//!   fixture to re-parse for this unit. Instead the twin pins the ground
//!   identity of the pair (TWIN PIN LAW — ground side), mechanically re-parses
//!   the ground enum discriminants (cc:28-52 pdu types, cc:56-60 protocol
//!   major versions, cc:62-66 protocol minor versions), and drives the ported
//!   curses over synthetic DCE/RPC PDUs whose field layout is cited to the
//!   ground reader (udp cc:68-101, tcp cc:103-193, smb cc:195-271).
//! - The ported module's landing identity (size + md5) is pinned in the
//!   `landing_identity` test at the bottom, per the TWIN PIN LAW: the twin
//!   pins the production file as it stands after landing.
//! - `md5_hex` is the twin-local MD5 implementation (same shape as
//!   tests/ssl_curse_parity_test.rs) — the port crate has exactly one
//!   external dep (libc) and no new deps are allowed.
//!
//! Ground deviations (mirrored from the port's header doc): the curses land as
//! free functions rather than CurseBook static members (curse_book.h:67-69);
//! the udp curse's third ground parameter is unnamed (cc:68) and unused —
//! cite-only seam; WORDS_BIGENDIAN resolves to the little-endian host arms
//! (cc:80-87, cc:163-167), precedent src/service_inspectors/dce_rpc/
//! dce_utils.rs:10,345; CurseTracker (curse_book.h:35-44) is narrowed to
//! DceTracker alone — cite-only seam for the unported peers (tracker pegs
//! cc:106, cc:200).

use snort3::service_inspectors::wizard::dce_curse::{
    DceState, DceTracker, dce_smb_curse, dce_tcp_curse, dce_udp_curse, pdu_type, proto_major_vers,
    proto_minor_vers,
};
use std::fs;
use std::path::Path;

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}
/// The ground's src/service_inspectors/wizard/ tree.
#[expect(non_snake_case)]
fn GROUND_DIR() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/service_inspectors/wizard", ground_base())).as_str()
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

// ---------------------------------------------------------------------------
// ground identity pins (TWIN PIN LAW — ground side)
// ---------------------------------------------------------------------------

#[test]
fn ground_header_identity() {
    let text = fs::read_to_string(format!("{}/dce_curse.h", GROUND_DIR()))
        .unwrap_or_else(|e| panic!("cannot read dce_curse.h: {e}"));
    assert_eq!(
        md5_hex(text.as_bytes()),
        "dd423c268d864e78ecb7ed4f3db05c11",
        "dce_curse.h md5 drifted"
    );
    assert_eq!(text.as_bytes().len(), 1548, "dce_curse.h byte count drifted");
}

#[test]
fn ground_cc_identity() {
    let text = fs::read_to_string(format!("{}/dce_curse.cc", GROUND_DIR()))
        .unwrap_or_else(|e| panic!("cannot read dce_curse.cc: {e}"));
    assert_eq!(
        md5_hex(text.as_bytes()),
        "df94d706f4011f11e2948264fba60b82",
        "dce_curse.cc md5 drifted"
    );
    assert_eq!(text.as_bytes().len(), 7627, "dce_curse.cc byte count drifted");
}

// ---------------------------------------------------------------------------
// enum re-parses (TWIN-FROM-GROUND: expected values come from the ground text)
// ---------------------------------------------------------------------------

/// Mechanically re-parse `enum <name> { ... }` discriminants from ground text.
/// Entries without an explicit `= value` continue the previous discriminant +1
/// (C enum semantics — the ground relies on this in the pdu-type enum).
fn parse_enum_discriminants(text: &str, enum_name: &str) -> Vec<(String, u32)> {
    let marker = format!("enum {enum_name}");
    let start = text
        .find(&marker)
        .unwrap_or_else(|| panic!("enum {enum_name} not found in ground"))
        + marker.len();
    let open = text[start..]
        .find('{')
        .map(|p| start + p)
        .expect("enum has no opening brace");
    let close = text[open..]
        .find('}')
        .map(|p| open + p)
        .expect("enum has no closing brace");
    let body = &text[open + 1..close];
    let mut out: Vec<(String, u32)> = Vec::new();
    let mut next: i64 = 0;
    for raw in body.split(',') {
        let entry = raw.split("//").next().unwrap().trim();
        if entry.is_empty() {
            continue;
        }
        let (name, val) = match entry.split_once('=') {
            Some((n, v)) => (n.trim(), v.trim().parse::<u32>().expect("non-integer enum value")),
            None => (entry, next as u32),
        };
        out.push((name.to_string(), val));
        next = val as i64 + 1;
    }
    out
}

#[test]
fn pdu_type_enum_reparse() {
    let cc = fs::read_to_string(format!("{}/dce_curse.cc", GROUND_DIR())).unwrap();
    let ground = parse_enum_discriminants(&cc, "DceRpcPduType");
    // ground cc:28-52 — twenty-two entries, sequential from 0
    assert_eq!(ground.len(), 22, "DceRpcPduType entry count (cc:28-52)");
    assert_eq!(ground[0], ("DCERPC_PDU_TYPE__REQUEST".into(), 0), "cc:30");
    assert_eq!(ground[1], ("DCERPC_PDU_TYPE__PING".into(), 1), "cc:31");
    assert_eq!(ground[2], ("DCERPC_PDU_TYPE__RESPONSE".into(), 2), "cc:32");
    assert_eq!(ground[3], ("DCERPC_PDU_TYPE__FAULT".into(), 3), "cc:33");
    assert_eq!(ground[6], ("DCERPC_PDU_TYPE__REJECT".into(), 6), "cc:36");
    assert_eq!(ground[9], ("DCERPC_PDU_TYPE__FACK".into(), 9), "cc:39");
    assert_eq!(ground[11], ("DCERPC_PDU_TYPE__BIND".into(), 11), "cc:41");
    assert_eq!(ground[12], ("DCERPC_PDU_TYPE__BIND_ACK".into(), 12), "cc:42");
    assert_eq!(
        ground[20],
        ("DCERPC_PDU_TYPE__MICROSOFT_PROPRIETARY_OUTLOOK2003_RPC_OVER_HTTP".into(), 20),
        "cc:50"
    );
    assert_eq!(ground[21], ("DCERPC_PDU_TYPE__MAX".into(), 21), "cc:51");
    // the port's pdu_type constants mirror the ground table (cc:30-51)
    assert_eq!(pdu_type::REQUEST, ground[0].1 as u8);
    assert_eq!(pdu_type::PING, ground[1].1 as u8);
    assert_eq!(pdu_type::RESPONSE, ground[2].1 as u8);
    assert_eq!(pdu_type::FAULT, ground[3].1 as u8);
    assert_eq!(pdu_type::WORKING, ground[4].1 as u8);
    assert_eq!(pdu_type::NOCALL, ground[5].1 as u8);
    assert_eq!(pdu_type::REJECT, ground[6].1 as u8);
    assert_eq!(pdu_type::ACK, ground[7].1 as u8);
    assert_eq!(pdu_type::CL_CANCEL, ground[8].1 as u8);
    assert_eq!(pdu_type::FACK, ground[9].1 as u8);
    assert_eq!(pdu_type::CANCEL_ACK, ground[10].1 as u8);
    assert_eq!(pdu_type::BIND, ground[11].1 as u8);
    assert_eq!(pdu_type::BIND_ACK, ground[12].1 as u8);
    assert_eq!(pdu_type::BIND_NACK, ground[13].1 as u8);
    assert_eq!(pdu_type::ALTER_CONTEXT, ground[14].1 as u8);
    assert_eq!(pdu_type::ALTER_CONTEXT_RESP, ground[15].1 as u8);
    assert_eq!(pdu_type::AUTH3, ground[16].1 as u8);
    assert_eq!(pdu_type::SHUTDOWN, ground[17].1 as u8);
    assert_eq!(pdu_type::CO_CANCEL, ground[18].1 as u8);
    assert_eq!(pdu_type::ORPHANED, ground[19].1 as u8);
    assert_eq!(
        pdu_type::MICROSOFT_PROPRIETARY_OUTLOOK2003_RPC_OVER_HTTP,
        ground[20].1 as u8
    );
    assert_eq!(pdu_type::MAX, ground[21].1 as u8);
}

#[test]
fn protocol_version_enum_reparse() {
    let cc = fs::read_to_string(format!("{}/dce_curse.cc", GROUND_DIR())).unwrap();
    let major = parse_enum_discriminants(&cc, "DceRpcProtoMajorVers");
    assert_eq!(major.len(), 2, "DceRpcProtoMajorVers entry count (cc:56-60)");
    assert_eq!(major[0], ("DCERPC_PROTO_MAJOR_VERS__4".into(), 4), "cc:58");
    assert_eq!(major[1], ("DCERPC_PROTO_MAJOR_VERS__5".into(), 5), "cc:59");
    let minor = parse_enum_discriminants(&cc, "DceRpcProtoMinorVers");
    assert_eq!(minor.len(), 2, "DceRpcProtoMinorVers entry count (cc:62-66)");
    assert_eq!(minor[0], ("DCERPC_PROTO_MINOR_VERS__0".into(), 0), "cc:64");
    assert_eq!(minor[1], ("DCERPC_PROTO_MINOR_VERS__1".into(), 1), "cc:65");
    assert_eq!(proto_major_vers::FOUR, major[0].1 as u8);
    assert_eq!(proto_major_vers::FIVE, major[1].1 as u8);
    assert_eq!(proto_minor_vers::ZERO, minor[0].1 as u8);
    assert_eq!(proto_minor_vers::ONE, minor[1].1 as u8);
}

// ---------------------------------------------------------------------------
// synthetic-fixture behavioral tests (ground has no TEST_CASEs for this unit;
// every expectation is cited to the ground arm it mirrors)
// ---------------------------------------------------------------------------

// --- udp curse (cc:68-101) ---------------------------------------------------

/// A 96-byte DCERPC connectionless PDU (cc:73 gate: len >= 80): byte 0 major
/// version, byte 1 pdu type, byte 4 drep flag bit 0x10 = little-endian marker
/// (cc:77), bytes 74-75 cl_len (cc:71, cc:85-87).
fn dce_cl_pdu(major: u8, ty: u8, drep: u8, cl_len: u16) -> Vec<u8> {
    let mut pdu = vec![0u8; 96];
    pdu[0] = major;
    pdu[1] = ty;
    pdu[4] = drep;
    // LE packet: cl_len little-endian at offset 74 (cc:85)
    pdu[74] = (cl_len & 0xff) as u8;
    pdu[75] = (cl_len >> 8) as u8;
    pdu
}

#[test]
fn udp_curse_accepts_valid_request() {
    // cc:89-97 — version 4 + REQUEST + cl_len != 0 + cl_len + 80 <= len
    let pdu = dce_cl_pdu(proto_major_vers::FOUR, pdu_type::REQUEST, 0x10, 16);
    assert!(dce_udp_curse(&pdu, &mut DceTracker::new()));
}

#[test]
fn udp_curse_accepts_the_five_accepted_pdu_types() {
    // cc:90-94 — REQUEST, RESPONSE, FAULT, REJECT, FACK
    for ty in [
        pdu_type::REQUEST,
        pdu_type::RESPONSE,
        pdu_type::FAULT,
        pdu_type::REJECT,
        pdu_type::FACK,
    ] {
        let pdu = dce_cl_pdu(proto_major_vers::FOUR, ty, 0x10, 16);
        assert!(
            dce_udp_curse(&pdu, &mut DceTracker::new()),
            "pdu type {ty} must be accepted (cc:90-94)"
        );
    }
}

#[test]
fn udp_curse_rejects_unaccepted_pdu_types() {
    // cc:90-94 — everything else (PING, BIND, MAX, ...) is not accepted
    for ty in [
        pdu_type::PING,
        pdu_type::WORKING,
        pdu_type::NOCALL,
        pdu_type::ACK,
        pdu_type::CL_CANCEL,
        pdu_type::CANCEL_ACK,
        pdu_type::BIND,
        pdu_type::BIND_ACK,
        pdu_type::BIND_NACK,
        pdu_type::ALTER_CONTEXT,
        pdu_type::ALTER_CONTEXT_RESP,
        pdu_type::AUTH3,
        pdu_type::SHUTDOWN,
        pdu_type::CO_CANCEL,
        pdu_type::ORPHANED,
        pdu_type::MICROSOFT_PROPRIETARY_OUTLOOK2003_RPC_OVER_HTTP,
        pdu_type::MAX,
    ] {
        let pdu = dce_cl_pdu(proto_major_vers::FOUR, ty, 0x10, 16);
        assert!(
            !dce_udp_curse(&pdu, &mut DceTracker::new()),
            "pdu type {ty} must be rejected (cc:90-94)"
        );
    }
}

#[test]
fn udp_curse_rejects_wrong_major_version() {
    // cc:89 — version must be DCERPC_PROTO_MAJOR_VERS__4
    let pdu = dce_cl_pdu(proto_major_vers::FIVE, pdu_type::REQUEST, 0x10, 16);
    assert!(!dce_udp_curse(&pdu, &mut DceTracker::new()));
}

#[test]
fn udp_curse_rejects_zero_cl_len() {
    // cc:95 — cl_len != 0 required
    let pdu = dce_cl_pdu(proto_major_vers::FOUR, pdu_type::REQUEST, 0x10, 0);
    assert!(!dce_udp_curse(&pdu, &mut DceTracker::new()));
}

#[test]
fn udp_curse_rejects_cl_len_overflow() {
    // cc:96 — cl_len + 80 must fit in len (96): cl_len = 17 overflows by 1
    let pdu = dce_cl_pdu(proto_major_vers::FOUR, pdu_type::REQUEST, 0x10, 17);
    assert!(!dce_udp_curse(&pdu, &mut DceTracker::new()));
    // cl_len = 16 is the boundary and must pass
    let pdu = dce_cl_pdu(proto_major_vers::FOUR, pdu_type::REQUEST, 0x10, 16);
    assert!(dce_udp_curse(&pdu, &mut DceTracker::new()));
}

#[test]
fn udp_curse_rejects_short_frame() {
    // cc:73 — len < dcerpc_cl_hdr_len (80) → false
    let short = vec![proto_major_vers::FOUR, pdu_type::REQUEST];
    assert!(!dce_udp_curse(&short, &mut DceTracker::new()));
}

#[test]
fn udp_curse_big_endian_frame_reads_length_big_endian() {
    // cc:77, cc:86-87 — drep bit clear → big-endian length read.
    // bytes 74-75 = 0x00, 0x10 → cl_len = 0x0010 = 16 → accepted.
    let mut pdu = dce_cl_pdu(proto_major_vers::FOUR, pdu_type::REQUEST, 0x00, 0);
    pdu[74] = 0x00;
    pdu[75] = 0x10;
    assert!(dce_udp_curse(&pdu, &mut DceTracker::new()));
}

#[test]
fn udp_curse_is_stateless() {
    // cc:68 — the third ground parameter is unnamed/unused; the udp curse must
    // leave the tracker untouched.
    let pdu = dce_cl_pdu(proto_major_vers::FOUR, pdu_type::REQUEST, 0x10, 16);
    let mut tracker = DceTracker::new();
    assert!(dce_udp_curse(&pdu, &mut tracker));
    assert_eq!(tracker.state, DceState::Zero, "udp curse must not move state");
    assert_eq!(tracker.helper, 0, "udp curse must not touch helper");
}

// --- tcp curse (cc:103-193) --------------------------------------------------

#[test]
fn tcp_curse_defaults_at_zero_state() {
    // h:46 — state default DCE_STATE__0; h:47 — helper default 0
    let tracker = DceTracker::new();
    assert_eq!(tracker.state, DceState::Zero);
    assert_eq!(tracker.helper, 0);
}

#[test]
fn tcp_curse_rejects_wrong_major_at_zero_state() {
    // cc:114-119 — data[0] != 5 → state 10, return false
    let mut tracker = DceTracker::new();
    assert!(!dce_tcp_curse(&[4], &mut tracker));
    assert_eq!(tracker.state, DceState::Ten, "cc:117");
}

#[test]
fn tcp_curse_accepts_major_five_advances_to_one() {
    // cc:122 — state += 1
    let mut tracker = DceTracker::new();
    assert!(!dce_tcp_curse(&[5], &mut tracker));
    assert_eq!(tracker.state, DceState::One, "cc:122");
}

#[test]
fn tcp_curse_rejects_wrong_minor_at_one_state() {
    // cc:126-131 — data[0] != 0 → state 10, return false
    let mut tracker = DceTracker::new();
    tracker.state = DceState::One;
    assert!(!dce_tcp_curse(&[1], &mut tracker));
    assert_eq!(tracker.state, DceState::Ten, "cc:129");
}

#[test]
fn tcp_curse_rejects_non_bind_at_two_state() {
    // cc:141-147 — pdu_type not BIND/BIND_ACK → state 10, return false
    let mut tracker = DceTracker::new();
    tracker.state = DceState::Two;
    assert!(!dce_tcp_curse(&[pdu_type::REQUEST], &mut tracker));
    assert_eq!(tracker.state, DceState::Ten, "cc:145");
}

#[test]
fn tcp_curse_walks_zero_one_two_three() {
    // cc:113-152 — 5, 0, BIND each advance one state
    let mut tracker = DceTracker::new();
    assert!(!dce_tcp_curse(&[5], &mut tracker));
    assert_eq!(tracker.state, DceState::One);
    assert!(!dce_tcp_curse(&[0], &mut tracker));
    assert_eq!(tracker.state, DceState::Two);
    assert!(!dce_tcp_curse(&[pdu_type::BIND], &mut tracker));
    assert_eq!(tracker.state, DceState::Three, "cc:150");
    // default arm (cc:184-186): state += 1
    assert!(!dce_tcp_curse(&[0], &mut tracker));
    assert_eq!(tracker.state, DceState::Four, "cc:185");
}

#[test]
fn tcp_curse_accepts_bind_ack_at_two_state() {
    // cc:141-142 — BIND_ACK also passes
    let mut tracker = DceTracker::new();
    tracker.state = DceState::Two;
    assert!(!dce_tcp_curse(&[pdu_type::BIND_ACK], &mut tracker));
    assert_eq!(tracker.state, DceState::Three, "cc:150");
}

#[test]
fn tcp_curse_parks_drep_flag_at_four_state() {
    // cc:155 — helper = (data[n] & 0x10) << 20; state += 1 → Five
    let mut tracker = DceTracker::new();
    tracker.state = DceState::Four;
    assert!(!dce_tcp_curse(&[0x10], &mut tracker));
    assert_eq!(tracker.helper, 0x10 << 20, "cc:155");
    assert_eq!(tracker.state, DceState::Five, "cc:156");
    // bit clear → helper stays 0
    let mut tracker = DceTracker::new();
    tracker.state = DceState::Four;
    assert!(!dce_tcp_curse(&[0x00], &mut tracker));
    assert_eq!(tracker.helper, 0, "cc:155");
}

#[test]
fn tcp_curse_or_accumulates_at_eight_state() {
    // cc:159 — helper |= data[n]; state += 1 → Nine
    let mut tracker = DceTracker::new();
    tracker.state = DceState::Eight;
    tracker.helper = 0x10 << 20;
    assert!(!dce_tcp_curse(&[0x03], &mut tracker));
    assert_eq!(tracker.helper, (0x10 << 20) | 0x03, "cc:159");
    assert_eq!(tracker.state, DceState::Nine, "cc:160");
}

#[test]
fn tcp_curse_nine_state_le_host_folds_length_and_accepts() {
    // cc:166-172 (LE-host arm) — helper >> 24 clear → helper <<= 8 | data[n];
    // helper >= 16 → return true (cc:175-176).
    // helper = 0x10<<20 | 0x03 → >>24 = 0x10 ≠ 0 → the OTHER arm fires:
    // helper = (data[n] << 8) | (helper & 0xFF) = (0x00 << 8) | 0x03 = 3 < 16
    // → state 10, return false (cc:178). Use helper without bit 24 for the
    // accept path instead.
    let mut tracker = DceTracker::new();
    tracker.state = DceState::Nine;
    tracker.helper = 0x0000_0000;
    assert!(!dce_tcp_curse(&[0x00], &mut tracker)); // helper <<= 8 | 0 → 0 < 16
    assert_eq!(tracker.state, DceState::Ten, "cc:178");

    let mut tracker = DceTracker::new();
    tracker.state = DceState::Nine;
    tracker.helper = 0x0000_1000; // >>24 clear; after <<= 8 | 0x10 → 0x100010 ≥ 16
    assert!(dce_tcp_curse(&[0x10], &mut tracker), "cc:175-176");
}

#[test]
fn tcp_curse_nine_state_helper_bit24_set_folds_high_byte() {
    // cc:164-168 — helper >> 24 set → helper = (data[n] << 8) | (helper & 0xFF)
    let mut tracker = DceTracker::new();
    tracker.state = DceState::Nine;
    tracker.helper = 0x10_0000_00 | 0xAB; // >>24 = 0x10 ≠ 0
    // data[n] = 0x01 → helper = (0x01 << 8) | 0xAB = 0x01AB = 427 ≥ 16 → true
    assert!(dce_tcp_curse(&[0x01], &mut tracker), "cc:168, cc:175-176");
}

#[test]
fn tcp_curse_bad_state_returns_false_immediately() {
    // cc:181-183 — state 10: no match, return false
    let mut tracker = DceTracker::new();
    tracker.state = DceState::Ten;
    assert!(!dce_tcp_curse(&[5], &mut tracker));
    assert_eq!(tracker.state, DceState::Ten, "state untouched");
}

#[test]
fn tcp_curse_empty_frame_returns_false() {
    // cc:108-109 — while (n < len) never entered → cc:192 return false
    let mut tracker = DceTracker::new();
    assert!(!dce_tcp_curse(&[], &mut tracker));
    assert_eq!(tracker.state, DceState::Zero);
}

#[test]
fn tcp_curse_default_chain_walks_to_eight() {
    // cc:184-186 — default: state += 1. Three→Four→Five→Six→Seven→Eight.
    let mut tracker = DceTracker::new();
    tracker.state = DceState::Three;
    for expect in [DceState::Four, DceState::Five, DceState::Six, DceState::Seven, DceState::Eight] {
        assert!(!dce_tcp_curse(&[0x00], &mut tracker));
        assert_eq!(tracker.state, expect, "cc:185");
    }
}

// --- smb curse (cc:195-271) --------------------------------------------------

const DCE_SMB_ID: u32 = 0xff534d42;  // cc:197 — \xffSMB
const DCE_SMB2_ID: u32 = 0xfe534d42; // cc:198 — \xfeSMB

#[test]
fn smb_curse_session_message_skips_to_two_state() {
    // cc:208-211 — session_message (0x00) → state += 2 (Two), continue loop
    let mut tracker = DceTracker::new();
    assert!(!dce_smb_curse(&[0x00], &mut tracker));
    assert_eq!(tracker.state, DceState::Two, "cc:210");
}

#[test]
fn smb_curse_session_request_returns_false_at_one_state() {
    // cc:214-218 — 0x81 → state += 1 (One), return false immediately
    let mut tracker = DceTracker::new();
    assert!(!dce_smb_curse(&[0x81], &mut tracker));
    assert_eq!(tracker.state, DceState::One, "cc:216");
}

#[test]
fn smb_curse_session_response_returns_false_at_one_state() {
    // cc:214-218 — 0x82 → state += 1 (One), return false immediately
    let mut tracker = DceTracker::new();
    assert!(!dce_smb_curse(&[0x82], &mut tracker));
    assert_eq!(tracker.state, DceState::One, "cc:216");
}

#[test]
fn smb_curse_unknown_byte_at_zero_state_goes_to_nine() {
    // cc:221-223 — anything else → state 9, return false
    let mut tracker = DceTracker::new();
    assert!(!dce_smb_curse(&[0x7f], &mut tracker));
    assert_eq!(tracker.state, DceState::Nine, "cc:221");
}

#[test]
fn smb_curse_one_state_message_advances_to_two() {
    // cc:226-229 — state 1 + 0x00 → state += 1 (Two)
    let mut tracker = DceTracker::new();
    tracker.state = DceState::One;
    assert!(!dce_smb_curse(&[0x00], &mut tracker));
    assert_eq!(tracker.state, DceState::Two, "cc:228");
}

#[test]
fn smb_curse_one_state_other_byte_goes_to_nine() {
    // cc:232-234 — state 1 + non-message → state 9, return false
    let mut tracker = DceTracker::new();
    tracker.state = DceState::One;
    assert!(!dce_smb_curse(&[0x01], &mut tracker));
    assert_eq!(tracker.state, DceState::Nine, "cc:232");
}

#[test]
fn smb_curse_default_chain_two_to_five() {
    // cc:262-264 — default: state += 1. Two→Three→Four→Five.
    let mut tracker = DceTracker::new();
    tracker.state = DceState::Two;
    for expect in [DceState::Three, DceState::Four, DceState::Five] {
        assert!(!dce_smb_curse(&[0x00], &mut tracker));
        assert_eq!(tracker.state, expect, "cc:263");
    }
}

#[test]
fn smb_curse_five_state_seeds_helper() {
    // cc:237 — helper = data[n]; state += 1 → Six
    let mut tracker = DceTracker::new();
    tracker.state = DceState::Five;
    assert!(!dce_smb_curse(&[0xff], &mut tracker));
    assert_eq!(tracker.helper, 0xff, "cc:237");
    assert_eq!(tracker.state, DceState::Six, "cc:238");
}

#[test]
fn smb_curse_six_seven_state_shifts_helper() {
    // cc:243-245 — helper <<= 8 | data[n]; state += 1
    let mut tracker = DceTracker::new();
    tracker.state = DceState::Six;
    tracker.helper = 0xff;
    assert!(!dce_smb_curse(&[0x53], &mut tracker));
    assert_eq!(tracker.helper, 0xff53, "cc:243-244");
    assert_eq!(tracker.state, DceState::Seven, "cc:245");

    let mut tracker = DceTracker::new();
    tracker.state = DceState::Seven;
    tracker.helper = 0xff53;
    assert!(!dce_smb_curse(&[0x4d], &mut tracker));
    assert_eq!(tracker.helper, 0xff534d, "cc:243-244");
    assert_eq!(tracker.state, DceState::Eight, "cc:245");
}

#[test]
fn smb_curse_eight_state_accepts_ff_smb() {
    // cc:249-253 — helper <<= 8 | data[n] == 0xff534d42 → return true
    let mut tracker = DceTracker::new();
    tracker.state = DceState::Eight;
    tracker.helper = 0xff534d;
    assert!(dce_smb_curse(&[0x42], &mut tracker), "cc:252-253");
}

#[test]
fn smb_curse_eight_state_accepts_fe_smb() {
    // cc:249-253 — helper == 0xfe534d42 → return true
    let mut tracker = DceTracker::new();
    tracker.state = DceState::Eight;
    tracker.helper = 0xfe534d;
    assert!(dce_smb_curse(&[0x42], &mut tracker), "cc:252-253");
}

#[test]
fn smb_curse_eight_state_other_id_advances_to_nine() {
    // cc:255 — magic mismatch → state += 1 (Nine), loop continues
    let mut tracker = DceTracker::new();
    tracker.state = DceState::Eight;
    tracker.helper = 0xdeadbe;
    assert!(!dce_smb_curse(&[0xef], &mut tracker));
    assert_eq!(tracker.state, DceState::Nine, "cc:255");
    // state 9 → return false (cc:258-260)
    assert!(!dce_smb_curse(&[0x00], &mut tracker));
}

#[test]
fn smb_curse_full_ff_smb_frame_from_zero_state() {
    // End-to-end: 0x00 session message, then the four magic bytes accumulate
    // through Two→Three→Four→Five→Six→Seven→Eight and the frame hits.
    // cc:208-211 (state += 2), cc:262-264 (default +1), cc:237, cc:243-245,
    // cc:249-253. The magic spans Four..Eight inclusive (four bytes: Five
    // seeds, Six/Seven/Eight accumulate), so the frame needs 8 bytes.
    let frame = [0x00, 0x00, 0x00, 0x00, 0xff, 0x53, 0x4d, 0x42];
    let mut tracker = DceTracker::new();
    assert!(dce_smb_curse(&frame, &mut tracker), "full \\xffSMB frame must hit");
}

#[test]
fn smb_curse_frame_exhaustion_returns_false() {
    // cc:270 — loop ends without a hit → return false. Two bytes from Zero:
    // 0x00 → Two (cc:210), then default +1 → Three (cc:263).
    let frame = [0x00, 0x00];
    let mut tracker = DceTracker::new();
    assert!(!dce_smb_curse(&frame, &mut tracker));
    assert_eq!(tracker.state, DceState::Three, "state parked mid-walk");
}

// ---------------------------------------------------------------------------
// TWIN PIN LAW — production landing identity (pinned LAST)
// ---------------------------------------------------------------------------

/// Pin the production file's landing identity (size + md5). Any later edit to
/// src/service_inspectors/wizard/dce_curse.rs invalidates this pin and
/// requires re-measure + re-pin + re-run.
#[test]
fn landing_identity() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("src/service_inspectors/wizard/dce_curse.rs");
    let bytes = fs::read(&path).unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()));
    assert_eq!(
        bytes.len(),
        14003,
        "dce_curse.rs byte count drifted — re-measure and re-pin"
    );
    assert_eq!(
        md5_hex(&bytes),
        "1971f90cded6b9e546af7dc4af358501",
        "dce_curse.rs md5 drifted — re-measure and re-pin"
    );
}
