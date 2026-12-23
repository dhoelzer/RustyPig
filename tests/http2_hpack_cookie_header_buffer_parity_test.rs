// tests/http2_hpack_cookie_header_buffer_parity_test.rs — row 95.
//
// The ground has NO dedicated test for
// `service_inspectors/http2_inspect/http2_hpack_cookie_header_buffer.cc`
// (75 L) or its header (54 L). This twin pins the ground-pair identity
// (md5 + line counts) and the landed faces: the cookie key seat, append_value,
// append_header_in_decoded_headers (the capacity-check + copy faces),
// has_headers, and is_cookie.
//
// House twin pattern: the house MD5 block is spliced verbatim from
// tests/norm_stats_parity_test.rs (the house-md5 law).

use std::fs;
use std::path::Path;

// ---------------------------------------------------------------------------
// house MD5 block (spliced from tests/norm_stats_parity_test.rs)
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


const CC_REL: &str = "service_inspectors/http2_inspect/http2_hpack_cookie_header_buffer.cc";
const H_REL: &str = "service_inspectors/http2_inspect/http2_hpack_cookie_header_buffer.h";

#[test]
fn ground_pair_identity() {
    let cc = ground(CC_REL);
    let h = ground(H_REL);
    assert_eq!(
        md5_hex(&cc),
        "da74079864e74b93e72fbab0f55e8c0a",
        "http2_hpack_cookie_header_buffer.cc md5"
    );
    assert_eq!(
        md5_hex(&h),
        "1b1ae3c57d7bde64407027b59a86c8f5",
        "http2_hpack_cookie_header_buffer.h md5"
    );
    assert_eq!(cc.iter().filter(|&&b| b == b'\n').count(), 75, "cc line count");
    assert_eq!(h.iter().filter(|&&b| b == b'\n').count(), 54, "h line count");
    assert!(cc.ends_with(b"\n") && h.ends_with(b"\n"), "both trailing newline");
}

#[test]
fn cookie_key_seats() {
    use snort3::service_inspectors::http2_inspect::http2_hpack_cookie_header_buffer::{
        COOKIE_KEY, COOKIE_KEY_SIZE, INITIAL_BUFFER_SIZE, INF_DECODED_HEADER_BUFF_OUT_OF_SPACE,
    };
    // cc:20 cookie_key = "cookie"; h:46-:48 initial_buffer_size 1024, size 6.
    assert_eq!(COOKIE_KEY, b"cookie");
    assert_eq!(COOKIE_KEY_SIZE, 6);
    assert_eq!(INITIAL_BUFFER_SIZE, 1024);
    assert_eq!(INF_DECODED_HEADER_BUFF_OUT_OF_SPACE, 6);
}

#[test]
fn append_value_ladder() {
    use snort3::service_inspectors::http2_inspect::http2_hpack_cookie_header_buffer::Http2CookieHeaderBuffer;
    let mut b = Http2CookieHeaderBuffer::default();
    // cc:22-:36: first append inits "cookie: " + reserve; later joins "; ".
    let v1 = b"sid=123";
    unsafe { b.append_value(v1.as_ptr(), v1.len() as i32) };
    assert_eq!(b.buffer, b"cookie: sid=123");
    let v2 = b"a=b";
    unsafe { b.append_value(v2.as_ptr(), v2.len() as i32) };
    assert_eq!(b.buffer, b"cookie: sid=123; a=b");
    assert!(b.has_headers());
}

#[test]
fn append_header_capacity_and_copy() {
    use snort3::service_inspectors::http2_inspect::http2_hpack_cookie_header_buffer::{
        Http2CookieHeaderBuffer, Http2Infractions,
    };
    let mut b = Http2CookieHeaderBuffer::default();
    let v = b"x=1";
    unsafe { b.append_value(v.as_ptr(), v.len() as i32) };

    // cc:38-:71: capacity check + copy face.
    let mut out = vec![0u8; 64];
    let mut written = 0u32;
    let mut inf = Http2Infractions::default();
    let ok = unsafe {
        b.append_header_in_decoded_headers(
            out.as_mut_ptr(),
            0,
            64,
            &mut written,
            &mut inf,
        )
    };
    assert!(ok);
    assert_eq!(written, b.buffer.len() as u32);
    assert_eq!(&out[..written as usize], &b.buffer[..]);

    // the capacity-overflow leg: the C's *infractions += face.
    let mut out2 = vec![0u8; 4];
    let mut written2 = 0u32;
    let mut inf2 = Http2Infractions::default();
    let ok2 = unsafe {
        b.append_header_in_decoded_headers(out2.as_mut_ptr(), 0, 4, &mut written2, &mut inf2)
    };
    assert!(!ok2);
    assert_eq!(inf2.ordinals, vec![6]); // INF_DECODED_HEADER_BUFF_OUT_OF_SPACE
}

#[test]
fn is_cookie_ladder() {
    use snort3::service_inspectors::http2_inspect::http2_hpack_cookie_header_buffer::Http2CookieHeaderBuffer;
    // h:37-:41: length > 0 && size == 6 && equal(start, cookie_key).
    let key = b"cookie";
    assert!(unsafe { Http2CookieHeaderBuffer::is_cookie(key.as_ptr(), 6) });
    let not_key = b"session";
    assert!(!unsafe { Http2CookieHeaderBuffer::is_cookie(not_key.as_ptr(), 7) });
    assert!(!unsafe { Http2CookieHeaderBuffer::is_cookie(key.as_ptr(), 0) });
    let short = b"cooki";
    assert!(!unsafe { Http2CookieHeaderBuffer::is_cookie(short.as_ptr(), 5) });
}
