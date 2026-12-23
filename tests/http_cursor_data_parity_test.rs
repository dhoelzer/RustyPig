// tests/http_cursor_data_parity_test.rs — row 899.
//
// The ground has NO dedicated test for
// `service_inspectors/http_inspect/http_cursor_data.h` (51 L, header-only) or
// its `framework/cursor.h` CursorData base. This twin pins the ground-header
// identity (md5 + line count) and the landed HttpCursorData faces: the static
// id via init(), clone(), retry() (the query/body counter walk), and the
// CursorData base id counter.
//
// House twin pattern: the house MD5 block is spliced verbatim from
// tests/ssl_flow_data_parity_test.rs (the house-md5 law).

use std::fs;
use std::path::Path;

// ---------------------------------------------------------------------------
// house MD5 block (spliced from tests/ssl_flow_data_parity_test.rs)
// ---------------------------------------------------------------------------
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

const CURSOR_DATA_REL: &str = "service_inspectors/http_inspect/http_cursor_data.h";
const CURSOR_H_REL: &str = "framework/cursor.h";

use snort3::framework::cursor::CursorData;
use snort3::service_inspectors::http_inspect::http_cursor_data::HttpCursorData;

// ---------------------------------------------------------------------------
// tests
// ---------------------------------------------------------------------------

#[test]
fn ground_cursor_data_header_identity() {
    let h = ground(CURSOR_DATA_REL);
    assert_eq!(h.len(), 1694, "http_cursor_data.h byte count");
    assert_eq!(
        h.iter().filter(|&&b| b == b'\n').count(),
        51,
        "http_cursor_data.h line count"
    );
    assert!(h.ends_with(b"\n"), "http_cursor_data.h trailing newline");
    assert_eq!(
        md5_hex(&h),
        "b2840d1f9c70a9ce9203b685e21a148f",
        "http_cursor_data.h md5"
    );
}

#[test]
fn ground_cursor_h_identity() {
    // The CursorData base rides framework/cursor.h (cursor.h:40-56).
    let h = ground(CURSOR_H_REL);
    assert_eq!(h.len(), 5466, "cursor.h byte count");
    assert_eq!(h.iter().filter(|&&b| b == b'\n').count(), 219, "cursor.h line count");
    assert!(h.ends_with(b"\n"), "cursor.h trailing newline");
    assert_eq!(
        md5_hex(&h),
        "e35df8f75d2695c4fc7a024b83effad1",
        "cursor.h md5"
    );
}

#[test]
fn cursor_data_id_counter_is_monotonic() {
    // C create_cursor_data_id() { return ++cursor_data_id; } (cursor.h:50-51).
    // Successive ids strictly increase by 1.
    let a = CursorData::create_cursor_data_id();
    let b = CursorData::create_cursor_data_id();
    let c = CursorData::create_cursor_data_id();
    assert!(b > a && c > b, "ids strictly increase: {} < {} < {}", a, b, c);
    assert_eq!(b, a + 1, "ids increment by 1");
}

#[test]
fn init_hands_out_a_fresh_id() {
    // C init() { id = CursorData::create_cursor_data_id(); } (http_cursor_data.h:29-30).
    // After init(), a new HttpCursorData binds that id (C ctor CursorData(id)).
    HttpCursorData::init();
    let d = HttpCursorData::new();
    // The bound id is the one init() handed out — a positive monotonic counter.
    assert!(d.get_id() > 0, "ctor binds a positive id after init()");
}

#[test]
fn clone_copies_counters() {
    // C clone() { return new HttpCursorData(*this); } (http_cursor_data.h:32-33).
    let mut d = HttpCursorData::new();
    d.set_num_query_params(3);
    d.set_num_body_params(2);
    d.set_query_index(1);
    d.set_body_index(0);
    let c = d.clone_data();
    assert_eq!(c.num_query_params(), 3, "clone copies num_query_params");
    assert_eq!(c.num_body_params(), 2, "clone copies num_body_params");
    assert_eq!(c.query_index(), 1, "clone copies query_index");
    assert_eq!(c.body_index(), 0, "clone copies body_index");
}

#[test]
fn retry_walks_query_and_body_counters() {
    // C retry() { return query_index < num_query_params ||
    //              body_index < num_body_params; } (http_cursor_data.h:35-38).
    let mut d = HttpCursorData::new();
    // No params -> no retry.
    assert!(!d.retry(), "no params => no retry");
    // A query param left -> retry.
    d.set_num_query_params(2);
    assert!(d.retry(), "query_index 0 < 2 => retry");
    d.set_query_index(2);
    assert!(!d.retry(), "query_index 2 == 2 => no retry (no body params)");
    // A body param left -> retry.
    d.set_num_body_params(1);
    assert!(d.retry(), "body_index 0 < 1 => retry");
    d.set_body_index(1);
    assert!(!d.retry(), "both indices exhausted => no retry");
}