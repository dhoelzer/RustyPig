//! U62 parity: `log/unified2.h` Unified2 record-format constants +
//! `Serial_Unified2_Header` POD (unified2.h:38-60).
//!
//! Ground identity: unified2.h 236 L md5 c046b23be08fa4aa38d11fac9644ad80.
//!
//! The Unified2 shared header is the binary wire-format for Unified2 logging.
//! Landed: the record-type constants, the fixed-length field limits, and the
//! Serial_Unified2_Header POD. The Unified2 log-module class is walled.

use std::fs;
use std::path::Path;
fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}

fn ground_lit_1() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| ground_base()).as_str()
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
use snort3::log::unified2::{
    Serial_Unified2_Header,
    UNIFIED2_PACKET, UNIFIED2_BUFFER, UNIFIED2_IDS_EVENT_VLAN,
    UNIFIED2_IDS_EVENT_IPV6_VLAN, UNIFIED2_IDS_EVENT_VLAN_V2,
    UNIFIED2_IDS_EVENT_IPV6_VLAN_V2, UNIFIED2_EXTRA_DATA, UNIFIED2_EVENT3,
    MAX_EVENT_APPNAME_LEN, MAX_HTTP_METHOD_LEN, MAX_HTTP_VERSION_LEN,
    MAX_HTTP_USER_AGENT_LEN, MAX_HTTP_REFERER_LEN, MAX_MESSAGE_DETAIL_LEN,
};

fn ground(rel: &str) -> String {
    let p = Path::new(ground_lit_1()).join(rel);
    fs::read_to_string(&p).unwrap_or_else(|e| panic!("read {}: {e}", p.display()))
}
const H: &str = "src/log/unified2.h";

#[test]
fn ground_unified2_identity() {
    let s = ground(H);
    assert_eq!(md5_hex(s.as_bytes()), "c046b23be08fa4aa38d11fac9644ad80");
    assert_eq!(s.lines().count(), 236);
}

#[test]
fn ground_record_type_constants_shape() {
    // unified2.h:38-46
    let s = ground(H);
    let body: String = s.lines().skip(37).take(9).collect();
    assert!(body.contains("#define UNIFIED2_PACKET                2"), "packet=2");
    assert!(body.contains("#define UNIFIED2_BUFFER                3"), "buffer=3");
    assert!(body.contains("#define UNIFIED2_IDS_EVENT_VLAN      104"), "vlan=104");
    assert!(body.contains("#define UNIFIED2_EXTRA_DATA          110"), "extra=110");
    assert!(body.contains("#define UNIFIED2_EVENT3              114"), "event3=114");
}

#[test]
fn ground_max_len_constants_shape() {
    // unified2.h:48-53
    let s = ground(H);
    let body: String = s.lines().skip(47).take(6).collect();
    assert!(body.contains("#define MAX_EVENT_APPNAME_LEN         64"), "appname=64");
    assert!(body.contains("#define MAX_HTTP_METHOD_LEN           80"), "method=80");
    assert!(body.contains("#define MAX_MESSAGE_DETAIL_LEN       256"), "detail=256");
}

#[test]
fn ground_serial_header_shape() {
    // unified2.h:56-60: struct Serial_Unified2_Header { uint32_t type; uint32_t length; };
    let s = ground(H);
    let body: String = s.lines().skip(55).take(5).collect();
    assert!(body.contains("struct Serial_Unified2_Header"), "struct decl");
    assert!(body.contains("uint32_t type"), "type field");
    assert!(body.contains("uint32_t length"), "length field");
}

#[test]
fn record_type_constant_values() {
    assert_eq!(UNIFIED2_PACKET, 2);
    assert_eq!(UNIFIED2_BUFFER, 3);
    assert_eq!(UNIFIED2_IDS_EVENT_VLAN, 104);
    assert_eq!(UNIFIED2_IDS_EVENT_IPV6_VLAN, 105);
    assert_eq!(UNIFIED2_IDS_EVENT_VLAN_V2, 106);
    assert_eq!(UNIFIED2_IDS_EVENT_IPV6_VLAN_V2, 107);
    assert_eq!(UNIFIED2_EXTRA_DATA, 110);
    assert_eq!(UNIFIED2_EVENT3, 114);
}

#[test]
fn max_len_constant_values() {
    assert_eq!(MAX_EVENT_APPNAME_LEN, 64);
    assert_eq!(MAX_HTTP_METHOD_LEN, 80);
    assert_eq!(MAX_HTTP_VERSION_LEN, 16);
    assert_eq!(MAX_HTTP_USER_AGENT_LEN, 256);
    assert_eq!(MAX_HTTP_REFERER_LEN, 256);
    assert_eq!(MAX_MESSAGE_DETAIL_LEN, 256);
}

#[test]
fn serial_header_size_is_8_bytes() {
    // 2 x uint32_t = 8 bytes (packed, no padding)
    assert_eq!(std::mem::size_of::<Serial_Unified2_Header>(), 8);
    assert_eq!(Serial_Unified2_Header::SIZE, 8);
}

#[test]
fn serial_header_round_trip() {
    let h = Serial_Unified2_Header { typ: UNIFIED2_PACKET, length: 0x20 };
    assert_eq!(h.typ, 2);
    assert_eq!(h.length, 0x20);
}
