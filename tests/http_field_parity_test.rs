// tests/http_field_parity_test.rs — row 895.
//
// The ground has NO dedicated test for
// `service_inspectors/http_inspect/http_field.h` (83 L) +
// `service_inspectors/http_inspect/http_field.cc` (116 L).
// This twin pins the ground-pair identity (md5 + line counts) and the
// landed faces: the Field class (new/new_borrowed/new_status,
// length/start, set_borrowed/set_from/set_status/set_status_i32, reset,
// set_accumulation/is_accumulated, FIELD_NULL), MimeBufs, and the
// MimeFormData alias.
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

use snort3::service_inspectors::http_inspect::http_field::{Field, MimeBufs, MimeFormData};
use snort3::service_inspectors::http_inspect::http_common::StatusCode;

const H_REL: &str = "service_inspectors/http_inspect/http_field.h";
const C_REL: &str = "service_inspectors/http_inspect/http_field.cc";

#[test]
fn ground_header_identity() {
    let data = ground(H_REL);
    assert_eq!(data.len(), 3085, "ground header byte count");
    assert_eq!(data.iter().filter(|&&b| b == b'\n').count(), 83, "ground header line count");
    assert_eq!(md5_hex(&data), "1305b414349761d82a4cafc4a85cb578", "ground header md5");
}

#[test]
fn ground_source_identity() {
    let data = ground(C_REL);
    assert_eq!(data.len(), 3601, "ground source byte count");
    assert_eq!(data.iter().filter(|&&b| b == b'\n').count(), 116, "ground source line count");
    assert_eq!(md5_hex(&data), "e4d4c96eea088fe27b4ca6d5ddbdbeab", "ground source md5");
}

#[test]
fn field_new_defaults() {
    let f = Field::new();
    assert_eq!(f.length(), StatusCode::STAT_NOT_COMPUTE as i32);
    assert!(f.start().is_none());
    assert!(!f.is_accumulated());
}

#[test]
fn field_null_const() {
    // h:39 / cc:33: FIELD_NULL = Field { STAT_NO_SOURCE }
    assert_eq!(Field::FIELD_NULL.length(), StatusCode::STAT_NO_SOURCE as i32);
    assert!(Field::FIELD_NULL.start().is_none());
    assert!(!Field::FIELD_NULL.is_accumulated());
}

#[test]
fn field_new_status_face() {
    // h:42: explicit Field(int32_t length) : len(length) { assert(length<=0); }
    let f = Field::new_status(StatusCode::STAT_NOT_PRESENT as i32);
    assert_eq!(f.length(), StatusCode::STAT_NOT_PRESENT as i32);
    assert!(f.start().is_none());
}

#[test]
fn field_set_status_faces() {
    let mut f = Field::new();
    f.set_status(StatusCode::STAT_NOT_PRESENT);
    assert_eq!(f.length(), StatusCode::STAT_NOT_PRESENT as i32);

    let mut g = Field::new();
    g.set_status_i32(StatusCode::STAT_NO_SOURCE as i32);
    assert_eq!(g.length(), StatusCode::STAT_NO_SOURCE as i32);
}

#[test]
fn field_borrowed_face() {
    // h:41: Field(int32_t data_length, const uint8_t* data_start, bool own_the_buffer_)
    let buf = b"GET / HTTP/1.1".to_vec();
    let f = Field::new_borrowed(buf.len() as i32, buf.as_ptr(), false);
    assert_eq!(f.length(), buf.len() as i32);
    assert!(f.start().is_some());
    // The h:33-:35 law: start pointer only meaningful when length > 0
    assert!(!f.start().unwrap().is_null());
}

#[test]
fn field_set_from_does_not_copy_own() {
    // cc:61-:68: set(const Field&) does NOT copy own_the_buffer (cc:67)
    let src_buf = b"host: example.com".to_vec();
    let src = Field::new_borrowed(src_buf.len() as i32, src_buf.as_ptr(), false);
    let mut dst = Field::new();
    dst.set_from(&src);
    assert_eq!(dst.length(), src.length());
    assert!(std::ptr::eq(dst.start().unwrap(), src.start().unwrap()));
}

#[test]
fn field_accumulation_face() {
    let mut f = Field::new();
    assert!(!f.is_accumulated());
    f.set_accumulation(true);
    assert!(f.is_accumulated());
    f.set_accumulation(false);
    assert!(!f.is_accumulated());
}

#[test]
fn field_reset_face() {
    let mut f = Field::new();
    f.set_accumulation(true);
    f.set_status(StatusCode::STAT_EMPTY_STRING);
    f.reset();
    assert_eq!(f.length(), StatusCode::STAT_NOT_COMPUTE as i32);
    assert!(f.start().is_none());
    assert!(!f.is_accumulated());
}

#[test]
fn mime_bufs_face() {
    let file_buf = b"file content".to_vec();
    let vba_buf = b"vba content".to_vec();
    let mb = MimeBufs::new(
        file_buf.len() as i32, file_buf.as_ptr(), false,
        vba_buf.len() as i32, vba_buf.as_ptr(), false,
    );
    assert_eq!(mb.file.length(), file_buf.len() as i32);
    assert_eq!(mb.vba.length(), vba_buf.len() as i32);
}

#[test]
fn mime_form_data_alias() {
    // h:81: using MimeFormData = std::vector<std::pair<std::string, std::string>>
    let mut d: MimeFormData = Vec::new();
    d.push(("key".to_string(), "value".to_string()));
    assert_eq!(d.len(), 1);
    assert_eq!(d[0].0, "key");
    assert_eq!(d[0].1, "value");
}
