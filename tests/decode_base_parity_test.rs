// tests/decode_base_parity_test.rs — row 91.
//
// The ground has NO dedicated test for `mime/decode_base.cc` (76 L) or
// `mime/decode_base.h` (61 L). This twin pins the ground-pair identity
// (md5 + line counts) and the landed faces: DecodeResult ordinals,
// DataDecode ctor field-init, the get_detection_depth ladder, and the
// get_decoded_data out-pointer protocol.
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


const CC_REL: &str = "mime/decode_base.cc";
const H_REL: &str = "mime/decode_base.h";

#[test]
fn ground_pair_identity() {
    let cc = ground(CC_REL);
    let h = ground(H_REL);
    assert_eq!(
        md5_hex(&cc),
        "2ec49e6df5a4b494d643a0c29e32e3ef",
        "decode_base.cc md5"
    );
    assert_eq!(
        md5_hex(&h),
        "028a58875fbab8b5b32febe765702c69",
        "decode_base.h md5"
    );
    assert_eq!(cc.iter().filter(|&&b| b == b'\n').count(), 76, "cc line count");
    assert_eq!(h.iter().filter(|&&b| b == b'\n').count(), 61, "h line count");
    assert!(cc.ends_with(b"\n") && h.ends_with(b"\n"), "both trailing newline");
}

#[test]
fn decode_result_ordinals() {
    use snort3::mime::decode_base::DecodeResult;
    // h:27-:32 verbatim ordinals
    assert_eq!(DecodeResult::DecodeSuccess as u32, 0);
    assert_eq!(DecodeResult::DecodeExceeded as u32, 1);
    assert_eq!(DecodeResult::DecodeFail as u32, 2);
}

#[test]
fn data_decode_ctor_and_resets() {
    use snort3::mime::decode_base::DataDecode;
    // cc:70-:75 ctor: max_depth ignored, detect_depth stored, counters zero
    let d = DataDecode::new(99, 42);
    assert_eq!(d.detection_depth, 42);
    assert_eq!(d.decoded_bytes, 0);
    assert_eq!(d.decode_bytes_read, 0);
    assert!(d.decode_ptr.is_null());
    // cc:27-:31 reset_decoded_bytes
    let mut d2 = DataDecode::new(0, 10);
    d2.decoded_bytes = 5;
    d2.decode_ptr = b"abc".as_ptr();
    d2.reset_decoded_bytes();
    assert_eq!(d2.decoded_bytes, 0);
    assert!(d2.decode_ptr.is_null());
    // cc:33-:37 reset_decode_state
    let mut d3 = DataDecode::new(0, 10);
    d3.decoded_bytes = 5;
    d3.decode_bytes_read = 7;
    d3.reset_decode_state();
    assert_eq!(d3.decoded_bytes, 0);
    assert_eq!(d3.decode_bytes_read, 0);
}

#[test]
fn detection_depth_ladder() {
    use snort3::mime::decode_base::DataDecode;
    // cc:39-:53 four-arm ladder
    // arm 1: unlimited (detection_depth == 0) -> decoded_bytes
    let mut d = DataDecode::new(0, 0);
    d.decoded_bytes = 12;
    assert_eq!(d.get_detection_depth(), 12);
    // arm 2: exceeded before -> 0
    //   detection_depth(5) < decode_bytes_read(10) - decoded_bytes(3) = 7
    let mut d = DataDecode::new(0, 5);
    d.decoded_bytes = 3;
    d.decode_bytes_read = 10;
    assert_eq!(d.get_detection_depth(), 0);
    // arm 3: lower than depth -> decoded_bytes
    //   detection_depth(20) > decode_bytes_read(4)
    let mut d = DataDecode::new(0, 20);
    d.decoded_bytes = 6;
    d.decode_bytes_read = 4;
    assert_eq!(d.get_detection_depth(), 6);
    // arm 4: cut off -> depth + decoded - read
    //   detection_depth(5), read(10), decoded(3): 5 >= 7 false, 5 > 10 false
    //   -> 5 + 3 - 10 = -2
    // cut-off arm: depth(6) >= read(10)-decoded(4)=6 is false for <, and
    // 6 > 10 false -> cut off: 6 + 4 - 10 = 0
    let mut d = DataDecode::new(0, 6);
    d.decoded_bytes = 4;
    d.decode_bytes_read = 10;
    // 6 < 10-4=6 false; 6 > 10 false -> cut off: 6 + 4 - 10 = 0
    assert_eq!(d.get_detection_depth(), 0);
    let mut d = DataDecode::new(0, 8);
    d.decoded_bytes = 3;
    d.decode_bytes_read = 10;
    // 8 < 7 false; 8 > 10 false -> cut off: 8 + 3 - 10 = 1
    assert_eq!(d.get_detection_depth(), 1);
}

#[test]
fn get_decoded_data_protocol() {
    use snort3::mime::decode_base::DataDecode;
    // cc:55-:68: fail when decoded_bytes == 0
    let d = DataDecode::new(0, 10);
    let mut buf: *const u8 = std::ptr::null();
    let mut size: u32 = 999;
    assert!(unsafe { d.get_decoded_data(&mut buf, &mut size) }.is_none());
    // fail when decodePtr null even with bytes
    let mut d2 = DataDecode::new(0, 10);
    d2.decoded_bytes = 5;
    assert!(unsafe { d2.get_decoded_data(&mut buf, &mut size) }.is_none());
    // success: size = decoded_bytes, buf = decodePtr
    let static_buf: [u8; 4] = *b"abcd";
    let mut d3 = DataDecode::new(0, 10);
    d3.decoded_bytes = 4;
    d3.decode_ptr = static_buf.as_ptr();
    let r = unsafe { d3.get_decoded_data(&mut buf, &mut size) };
    assert_eq!(r, Some(4));
    assert_eq!(size, 4);
    assert_eq!(unsafe { std::slice::from_raw_parts(buf, 4) }, &static_buf);
}
