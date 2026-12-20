//! U66 parity: `main/snort_types.h` — the Port type alias (snort_types.h:29).
//!
//! Ground identity: snort_types.h 82 L md5 ac24606d6048c00e1a3786b65ec132e5.
//!
//! The ground header is almost entirely preprocessor macros (format strings,
//! visibility, THREAD_LOCAL) with no Rust analogue; the one real type is
//! `typedef uint16_t Port` (snort_types.h:29), landed as `pub type Port = u16`.

use std::fs;
use std::path::Path;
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
use snort3::main::snort_types::Port;

fn ground(rel: &str) -> String {
    let p = Path::new("/opt/data/snort3-src").join(rel);
    fs::read_to_string(&p).unwrap_or_else(|e| panic!("read {}: {e}", p.display()))
}
const H: &str = "src/main/snort_types.h";

#[test]
fn ground_snort_types_identity() {
    let s = ground(H);
    assert_eq!(md5_hex(s.as_bytes()), "ac24606d6048c00e1a3786b65ec132e5");
    assert_eq!(s.lines().count(), 82);
}

#[test]
fn ground_port_typedef_shape() {
    let s = ground(H);
    // snort_types.h:29
    assert!(s.contains("typedef uint16_t Port;"), "Port typedef");
}

#[test]
fn ground_macros_present_not_ported() {
    // The ground's preprocessor macros — present in ground, NOT ported to Rust.
    // NOTE: SO_PUBLIC/THREAD_LOCAL use "#    define" (indented) in the ground.
    let s = ground(H);
    assert!(s.contains("#define STDu64"), "STDu64 macro");
    assert!(s.contains("#define UNUSED(x)"), "UNUSED macro");
    assert!(s.contains("#    define SO_PUBLIC"), "SO_PUBLIC macro");
    assert!(s.contains("#    define THREAD_LOCAL thread_local"), "THREAD_LOCAL macro");
}

#[test]
fn port_is_u16() {
    let p: Port = 8080;
    assert_eq!(p, 8080u16);
    assert_eq!(std::mem::size_of::<Port>(), 2);
}

#[test]
fn port_round_trip_values() {
    // Port covers the full u16 range
    assert_eq!(Port::MAX, 65535);
    let p: Port = 443;  // https
    assert_eq!(p as u32, 443);
}
