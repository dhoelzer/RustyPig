// expect_flow_parity_test.rs — ExpectFlow sub-lever twin.
// Ground: flow/expect_flow.h 95 L / md5 1a33cce235a58c8a9736ee32a41d63ee;
// the method bodies live in flow/expect_cache.cc:51-115.

use std::fs;
use std::path::Path;

// ---------------------------------------------------------------------------
// house MD5 block (spliced from tests/expect_cache_parity_test.rs)
// ---------------------------------------------------------------------------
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
fn ground_header_identity() {
    let path = format!("{}/expect_flow.h", GROUND_DIR());
    let bytes = read(std::path::Path::new(&path));
    assert_eq!(
        md5_hex(&bytes),
        "1a33cce235a58c8a9736ee32a41d63ee",
        "expect_flow.h md5"
    );
    let text = String::from_utf8_lossy(&bytes);
    assert_eq!(text.lines().count(), 95, "expect_flow.h line count");
}

// ---------------------------------------------------------------------------
// behavioural tests
// ---------------------------------------------------------------------------

use snort3::flow::expect_flow::ExpectFlow;
use snort3::flow::flow_data::FlowData;

fn fd_ptr(id: u32) -> *mut FlowData {
    Box::into_raw(Box::new(FlowData::new(id)))
}

#[test]
fn add_flow_data_keeps_sorted_by_id() {
    // ground expect_cache.cc:63-85 — lower_bound insert by get_id().
    let mut ef = ExpectFlow::new();
    ef.add_flow_data(fd_ptr(30));
    ef.add_flow_data(fd_ptr(10));
    ef.add_flow_data(fd_ptr(20));
    assert_eq!(ef.data.len(), 3);
    let ids: Vec<u32> = ef.data.iter().map(|&p| unsafe { (*p).get_id() }).collect();
    assert_eq!(ids, vec![10, 20, 30], "data must stay sorted by id");
}

#[test]
fn add_flow_data_replaces_equal_id() {
    // ground expect_cache.cc:76-82 — equal id deletes the old entry.
    let mut ef = ExpectFlow::new();
    ef.add_flow_data(fd_ptr(10));
    ef.add_flow_data(fd_ptr(10)); // duplicate id -> replace
    assert_eq!(ef.data.len(), 1, "equal id must replace, not append");
}

#[test]
fn get_flow_data_finds_and_misses() {
    // ground expect_cache.cc:106-115.
    let mut ef = ExpectFlow::new();
    ef.add_flow_data(fd_ptr(10));
    ef.add_flow_data(fd_ptr(20));
    assert!(!ef.get_flow_data(10).is_null());
    assert!(!ef.get_flow_data(20).is_null());
    assert!(ef.get_flow_data(99).is_null(), "missing id -> null");
    assert!(ef.get_flow_data(15).is_null(), "non-matching id -> null");
}

#[test]
fn clear_empties_data() {
    // ground expect_cache.cc:54-62.
    let mut ef = ExpectFlow::new();
    ef.add_flow_data(fd_ptr(10));
    ef.add_flow_data(fd_ptr(20));
    ef.clear();
    assert!(ef.data.is_empty(), "clear must empty the data vector");
}

#[test]
fn reset_expect_flows_empties_seat() {
    // ground expect_cache.cc:91-95.
    ExpectFlow::reset_expect_flows();
    // seat must be reachable and clearable without panic.
    let seat = ExpectFlow::get_expect_flows();
    assert!(!seat.is_null());
    ExpectFlow::reset_expect_flows();
}