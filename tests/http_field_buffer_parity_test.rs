// tests/http_field_buffer_parity_test.rs — row 896.
//
// The ground has NO dedicated test for
// `service_inspectors/http_inspect/http_field_buffer.h` (49 L) +
// `service_inspectors/http_inspect/http_field_buffer.cc` (865 L).
// This twin pins the ground-pair identity (md5 + line counts) and the
// three landed self-contained string faces: append_escaped,
// append_header_detail, append_content_type_detail.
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

use snort3::service_inspectors::http_inspect::http_field_buffer::{
    append_escaped, append_header_detail, append_content_type_detail,
};

const H_REL: &str = "service_inspectors/http_inspect/http_field_buffer.h";
const C_REL: &str = "service_inspectors/http_inspect/http_field_buffer.cc";

#[test]
fn ground_header_identity() {
    let data = ground(H_REL);
    assert_eq!(data.len(), 2033, "ground header byte count");
    assert_eq!(data.iter().filter(|&&b| b == b'\n').count(), 49, "ground header line count");
    assert_eq!(md5_hex(&data), "242e3030e7ed6fd8c18d9513ef945c3c", "ground header md5");
}

#[test]
fn ground_source_identity() {
    let data = ground(C_REL);
    assert_eq!(data.len(), 28991, "ground source byte count");
    assert_eq!(data.iter().filter(|&&b| b == b'\n').count(), 865, "ground source line count");
    assert_eq!(md5_hex(&data), "72669ea9beca773f48ae576eded16220", "ground source md5");
}

#[test]
fn append_escaped_basic() {
    let mut out = String::new();
    append_escaped(&mut out, b"hello", 100);
    assert_eq!(out, "hello");
}

#[test]
fn append_escaped_backslash() {
    let mut out = String::new();
    append_escaped(&mut out, b"a\\b", 100);
    // cc:56-:61: backslash escapes to \x5c
    assert_eq!(out, "a\\x5cb");
}

#[test]
fn append_escaped_nonprintable() {
    let mut out = String::new();
    append_escaped(&mut out, b"a\x01b", 100);
    // cc:62-:69: non-printable escapes to \xNN
    assert_eq!(out, "a\\x01b");
}

#[test]
fn append_escaped_max_append() {
    let mut out = String::new();
    append_escaped(&mut out, b"abcdefghij", 5);
    // cc:49-:53: limit = out.len() + max_append; stop when remaining <= 0
    assert_eq!(out, "abcde");
}

#[test]
fn append_header_detail_non_credential() {
    let mut out = String::new();
    append_header_detail(&mut out, b"Host: example.com", 100);
    // cc:138-:143: non-credential token name -> append_escaped (no redaction)
    assert_eq!(out, "Host: example.com");
}

#[test]
fn append_header_detail_credential() {
    let mut out = String::new();
    append_header_detail(&mut out, b"Authorization: Bearer token123", 100);
    // cc:138-:151: credential header -> redact the value
    assert!(out.contains("<redacted>"));
    assert!(out.contains("Authorization:"));
    assert!(!out.contains("Bearer"));
}

#[test]
fn append_header_detail_no_colon() {
    let mut out = String::new();
    append_header_detail(&mut out, b"no-colon-here", 100);
    // cc:132-:136: name_len == len -> redact entirely
    assert_eq!(out, "<redacted>");
}

#[test]
fn append_content_type_detail_basic() {
    let mut out = String::new();
    append_content_type_detail(&mut out, b"text/html", 100);
    // cc:169-:171: non-empty value -> append_escaped
    assert_eq!(out, "text/html");
}

#[test]
fn append_content_type_detail_empty() {
    let mut out = String::new();
    append_content_type_detail(&mut out, b"", 100);
    // cc:169-:170: empty value -> <no value>
    assert_eq!(out, "<no value>");
}

#[test]
fn append_content_type_detail_obs_fold() {
    let mut out = String::new();
    append_content_type_detail(&mut out, b"text/html\r\nextra", 100);
    // cc:158-:161: cut at obs-fold; redacted_len = 9 (sizeof(REDACTED)-1)
    // cc:176: out.append(REDACTED, 9) = "<redacted" (9 chars, NO closing >)
    assert!(out.contains("text/html"));
    assert!(out.contains("<redacted"));
    assert!(!out.contains("extra"));
}

#[test]
fn append_content_type_detail_trim_spaces() {
    let mut out = String::new();
    append_content_type_detail(&mut out, b"  text/html  ", 100);
    // cc:163-:167: trim leading/trailing sp_tab
    assert_eq!(out, "text/html");
}
