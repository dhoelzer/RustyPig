// tests/http_param_parity_test.rs — row 898.
//
// The ground has NO dedicated test for `service_inspectors/http_inspect/
// http_param.h` (88 L, header-only, no .cc). This twin pins the ground-header
// identity (md5 + line count) and the landed HttpParam faces: ctor (uppercasing
// + the hardcoded-nocase engine quirk), the accessors, operator==, and
// search_nocase against the LiteralSearch BM backend.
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

const PARAM_REL: &str = "service_inspectors/http_inspect/http_param.h";

use snort3::service_inspectors::http_inspect::http_param::HttpParam;

// ---------------------------------------------------------------------------
// tests
// ---------------------------------------------------------------------------

#[test]
fn ground_param_header_identity() {
    let h = ground(PARAM_REL);
    assert_eq!(h.len(), 2692, "http_param.h byte count");
    assert_eq!(
        h.iter().filter(|&&b| b == b'\n').count(),
        88,
        "http_param.h line count"
    );
    assert!(h.ends_with(b"\n"), "http_param.h trailing newline");
    assert_eq!(
        md5_hex(&h),
        "be9e31087c5fc4249b69822d2fe4ef2c",
        "http_param.h md5"
    );
}

#[test]
fn ctor_uppercases_param() {
    // http_param.h:39-40 — param_upper is the toupper'd param; param stays raw.
    let p = HttpParam::new("Foo-Bar", false, std::ptr::null());
    assert_eq!(p.str(), "Foo-Bar", "str() returns the raw param");
    assert_eq!(p.str_upper(), "FOO-BAR", "str_upper() is the uppercased param");
    assert_eq!(p.length(), 7, "length() is the param byte length");
}

#[test]
fn ctor_stores_nocase_flag_independently() {
    // http_param.h:34 + :70-71 — is_nocase() reads the STORED flag, not the engine.
    let pn = HttpParam::new("abc", true, std::ptr::null());
    assert!(pn.is_nocase(), "nocase flag stored true");
    let pc = HttpParam::new("abc", false, std::ptr::null());
    assert!(!pc.is_nocase(), "nocase flag stored false");
}

#[test]
fn search_nocase_is_always_case_insensitive() {
    // GROUND QUIRK (http_param.h:46): instantiate(..., true) hardcodes nocase,
    // so search_nocase() matches case-insensitively REGARDLESS of the nocase_
    // flag. A nocase=false param still finds an uppercased pattern in a
    // lowercase buffer.
    let p = HttpParam::new("Session", false, std::ptr::null());
    assert_eq!(p.search_nocase(b"header:session-id"), 7, "case-insensitive hit at offset 7");
    assert_eq!(p.search_nocase(b"nothing here"), -1, "miss returns -1");
}

#[test]
fn search_nocase_offset_and_miss() {
    // The engine searches the UPPERCASED pattern against the buffer (BM NoCase
    // uppercases the buffer on the fly), so an exact-case buffer also matches.
    let p = HttpParam::new("Cookie", true, std::ptr::null());
    assert_eq!(p.search_nocase(b"Cookie: x"), 0, "exact-case hit at offset 0");
    assert_eq!(p.search_nocase(b"aCookie"), 1, "hit after one byte");
    assert_eq!(p.search_nocase(b"abc"), -1, "no match returns -1");
}

#[test]
fn operator_eq_compares_param_and_nocase_only() {
    // http_param.h:55-56 — param == rhs.param && nocase == rhs.nocase.
    let a = HttpParam::new("abc", true, std::ptr::null());
    let b = HttpParam::new("abc", true, std::ptr::null());
    let c = HttpParam::new("abc", false, std::ptr::null());
    let d = HttpParam::new("abd", true, std::ptr::null());
    assert!(a.eq_param(&b), "same param + same nocase => equal");
    assert!(!a.eq_param(&c), "nocase differs => not equal");
    assert!(!a.eq_param(&d), "param differs => not equal");
}