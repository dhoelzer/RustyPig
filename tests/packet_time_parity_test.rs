//! Row 106 parity twin: time/packet_time.{cc,h} -> src/time/packet_time.rs.
//! Reads the ground at RUNTIME (the row-61 law — never include_str! the
//! ground); house std-only MD5 block spliced from
//! tests/rpc_module_parity_test.rs (the house-md5 law).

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
    md5_rust(bytes)
        .iter()
        .map(|b| format!("{:02x}", b))
        .collect()
}

fn ground(rel: &str) -> Vec<u8> {
    let p = Path::new(ground_lit_1()).join(rel);
    read(&p)
}

#[test]
fn ground_pair_identity() {
    let cc = ground("time/packet_time.cc");
    let h = ground("time/packet_time.h");
    // WC-L LAW: wc -l authoritative; both files end WITH a trailing newline.
    assert!(cc.ends_with(b"\n"), "cc trailing newline");
    assert!(h.ends_with(b"\n"), "h trailing newline");
    let cc_lines = cc.iter().filter(|&&b| b == b'\n').count();
    let h_lines = h.iter().filter(|&&b| b == b'\n').count();
    assert_eq!(cc_lines, 84, "the cc wc face");
    assert_eq!(h_lines, 38, "the h wc face");
    assert_eq!(cc.len(), 2682, "the cc byte face");
    assert_eq!(h.len(), 1436, "the h byte face");
    assert_eq!(
        md5_hex(&cc),
        "64fd24a783757b4b52739a8ba624b90c",
        "the cc md5 face"
    );
    assert_eq!(
        md5_hex(&h),
        "52b9273657d8fc7d96292f2476ded5c4",
        "the h md5 face"
    );
    // the dependency face: time/timersub.h (the TIMERSUB macro, cc:38 include)
    let ts = ground("time/timersub.h");
    assert_eq!(ts.len(), 1674, "timersub.h byte face");
    assert_eq!(
        md5_hex(&ts),
        "364d32e6bcc3e70ad688436e5648d83d",
        "timersub.h md5 face"
    );
}

#[test]
fn landing_identity() {
    let p = Path::new("/opt/data/snort3-rust/src/time/packet_time.rs");
    let landing = fs::read_to_string(p).expect("landing module");
    // the row-61 law: NO include_str! of the ground in the landing
    assert!(!landing.contains("include_str!"), "the landing never includes the ground");
    // the five C names ride VERBATIM (misc9 :461)
    for name in [
        "packet_gettimeofday",
        "packet_time",
        "timersub_ms",
        "packet_time_update",
        "packet_first_time",
    ] {
        assert!(landing.contains(name), "the verbatim C name {}", name);
    }
    // the two thread-local seats ride the periodic.rs :47 precedent
    assert!(landing.contains("thread_local!"), "the THREAD_LOCAL seats");
    assert!(landing.contains("S_RECENT_PACKET"), "cc:40 seat");
    assert!(landing.contains("S_FIRST_PACKET"), "cc:41 seat");
    // struct timeval rides the landed TimeVal face (file_lib.rs:181)
    assert!(
        landing.contains("use crate::file_api::file_lib::TimeVal;"),
        "the TimeVal import (file_lib.rs:181 seat)"
    );
    // no NEW time representation: TimeVal is defined nowhere in this module
    assert!(!landing.contains("struct TimeVal"), "TimeVal is the LANDED face, not redefined");
}

#[test]
fn mod_rs_wiring() {
    let mrs = fs::read_to_string("/opt/data/snort3-rust/src/time/mod.rs").expect("time/mod.rs");
    assert!(
        mrs.contains("pub mod packet_time;"),
        "the ONE wiring line (the 62d6fac law)"
    );
    assert_eq!(
        mrs.lines().filter(|l| l.trim_start().starts_with("pub mod")).count(),
        6,
        "time/mod.rs 5 -> 6 arms (row 1047 timersub)"
    );
}

#[test]
fn clock_semantics() {
    // THE ONE mutator test: thread_local state is per-thread fresh for it
    // (the other four tests are read-only), so the C {0,0} init is honest.
    use snort3::time::packet_time::{packet_first_time, packet_gettimeofday, packet_time, packet_time_update};
    use snort3::file_api::file_lib::TimeVal;
    // cc:45-:48 fresh state: recent = {0, 0}
    let mut tv = TimeVal { tv_sec: 0, tv_usec: 0 };
    packet_gettimeofday(&mut tv);
    assert_eq!((tv.tv_sec, tv.tv_usec), (0, 0), "fresh recent packet");
    assert_eq!(packet_time(), 0, "cc:50-:53 fresh");
    assert_eq!(packet_first_time(), 0, "cc:81-:84 fresh");
    // cc:69-:79 first accepted packet latches s_first_packet
    packet_time_update(&TimeVal { tv_sec: 100, tv_usec: 500_000 });
    assert_eq!(packet_time(), 100, "cc:50-:53 after update");
    assert_eq!(packet_first_time(), 100, "cc:74-:75 the first latch");
    packet_gettimeofday(&mut tv);
    assert_eq!((tv.tv_sec, tv.tv_usec), (100, 500_000), "cc:45-:48 after update");
    // cc:72 timercmp(<) FALSE on older/equal: {50, 0} rejected
    packet_time_update(&TimeVal { tv_sec: 50, tv_usec: 0 });
    assert_eq!(packet_time(), 100, "the older packet never wins");
    // cc:72 equal sec, SMALLER usec: rejected
    packet_time_update(&TimeVal { tv_sec: 100, tv_usec: 400_000 });
    assert_eq!(packet_time(), 100, "the smaller-usec packet never wins");
    // cc:72 equal sec, LARGER usec: accepted; first stays latched at 100
    packet_time_update(&TimeVal { tv_sec: 100, tv_usec: 600_000 });
    assert_eq!(packet_time(), 100, "cc:50-:53");
    assert_eq!(packet_first_time(), 100, "cc:74 the latch never re-fires");
    packet_gettimeofday(&mut tv);
    assert_eq!((tv.tv_sec, tv.tv_usec), (100, 600_000), "cc:45-:48");
}

#[test]
fn timersub_ms_faces() {
    // PURE faces only (the None-start legs return 0 regardless of the
    // thread-local recent clock, so this test never mutates or reads
    // clock state the mutator test owns).
    use snort3::time::packet_time::timersub_ms;
    use snort3::file_api::file_lib::TimeVal;
    let t = |s: i64, u: i64| TimeVal { tv_sec: s, tv_usec: u };
    // cc:60 !start -> 0 (None rides the C null seat)
    assert_eq!(timersub_ms(Some(&t(100, 0)), None), 0, "the null start");
    // cc:60 !start or !start->tv_sec -> 0
    assert_eq!(timersub_ms(Some(&t(100, 0)), Some(&t(0, 5))), 0, "the zero start sec");
    assert_eq!(timersub_ms(Some(&t(0, 5)), Some(&t(100, 0))), 0, "the zero end sec");
    // cc:60-:61 (None, None): start None -> 0
    assert_eq!(timersub_ms(None, None), 0, "both null");
    // cc:63-:65 plain: {10,500000} - {3,200000} = 7s300000us -> 7300 ms
    assert_eq!(timersub_ms(Some(&t(10, 500_000)), Some(&t(3, 200_000))), 7_300, "the plain diff");
    // TIMERSUB borrow: {10,100000} - {3,900000} = 6s200000us -> 6200 ms
    assert_eq!(timersub_ms(Some(&t(10, 100_000)), Some(&t(3, 900_000))), 6_200, "the borrow diff");
    // exact zero
    assert_eq!(timersub_ms(Some(&t(5, 0)), Some(&t(5, 0))), 0, "the equal faces");
}
