// tests/decode_bit_parity_test.rs — row 92.
//
// The ground has NO dedicated test for `mime/decode_bit.cc` (70 L) or
// `mime/decode_bit.h` (42 L). This twin pins the ground-pair identity
// (md5 + line counts) and the landed faces: BitDecode ctor, the
// decode_data depth ladder (unlimited / remaining / exceeded), and the
// reset_decode_state override.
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


const CC_REL: &str = "mime/decode_bit.cc";
const H_REL: &str = "mime/decode_bit.h";

#[test]
fn ground_pair_identity() {
    let cc = ground(CC_REL);
    let h = ground(H_REL);
    assert_eq!(
        md5_hex(&cc),
        "88c5963b59ac105b7624645659370c98",
        "decode_bit.cc md5"
    );
    assert_eq!(
        md5_hex(&h),
        "a256b6028d65324ac9fd780d67be6d5e",
        "decode_bit.h md5"
    );
    assert_eq!(cc.iter().filter(|&&b| b == b'\n').count(), 70, "cc line count");
    assert_eq!(h.iter().filter(|&&b| b == b'\n').count(), 42, "h line count");
    assert!(cc.ends_with(b"\n") && h.ends_with(b"\n"), "both trailing newline");
}

#[test]
fn bit_decode_ctor() {
    use snort3::mime::decode_bit::BitDecode;
    // cc:63-:68: decode_depth = max_depth; counters zero
    let b = BitDecode::new(7, 3);
    assert_eq!(b.decode_depth, 7);
    assert_eq!(b.base.detection_depth, 3);
    assert_eq!(b.base.decoded_bytes, 0);
    assert_eq!(b.base.decode_bytes_read, 0);
    assert!(b.base.decode_ptr.is_null());
}

#[test]
fn decode_data_depth_ladder() {
    use snort3::mime::decode_base::DecodeResult;
    use snort3::mime::decode_bit::BitDecode;
    let payload: [u8; 8] = *b"abcdefgh";

    // unlimited (decode_depth == 0): all 8 bytes
    let mut b = BitDecode::new(0, 0);
    let r = unsafe { b.decode_data(payload.as_ptr(), payload.as_ptr().add(8)) };
    assert_eq!(r, DecodeResult::DecodeSuccess);
    assert_eq!(b.base.decoded_bytes, 8);
    assert_eq!(b.base.decode_bytes_read, 8);
    assert_eq!(unsafe { std::slice::from_raw_parts(b.base.decode_ptr, 8) }, &payload);

    // remaining: depth 10, read 4 -> avail 6, act 8 -> cut to 6
    let mut b = BitDecode::new(10, 0);
    b.base.decode_bytes_read = 4;
    let r = unsafe { b.decode_data(payload.as_ptr(), payload.as_ptr().add(8)) };
    assert_eq!(r, DecodeResult::DecodeSuccess);
    assert_eq!(b.base.decoded_bytes, 6);
    assert_eq!(b.base.decode_bytes_read, 10);

    // exceeded: depth 5, read 5 -> reset + EXCEEDED
    let mut b = BitDecode::new(5, 0);
    b.base.decode_bytes_read = 5;
    b.base.decoded_bytes = 9;
    let r = unsafe { b.decode_data(payload.as_ptr(), payload.as_ptr().add(8)) };
    assert_eq!(r, DecodeResult::DecodeExceeded);
    assert_eq!(b.base.decoded_bytes, 0);
    // cc:47 rides the OVERRIDDEN reset (cc:27-:30 -> base
    // reset_decoded_bytes), so decode_bytes_read SURVIVES (house
    // composition law: the C override is not virtual through the base).
    assert_eq!(b.base.decode_bytes_read, 5);
    assert!(b.base.decode_ptr.is_null());

    // second call under remaining: read 10, depth 10 -> exceeded
    let mut b = BitDecode::new(10, 0);
    b.base.decode_bytes_read = 10;
    let r = unsafe { b.decode_data(payload.as_ptr(), payload.as_ptr().add(3)) };
    assert_eq!(r, DecodeResult::DecodeExceeded);
}

#[test]
fn reset_decode_state_override() {
    use snort3::mime::decode_bit::BitDecode;
    // cc:27-:30: rides base reset_decoded_bytes (NOT the full base
    // reset_decode_state — decode_bytes_read survives)
    let mut b = BitDecode::new(4, 1);
    b.base.decoded_bytes = 5;
    b.base.decode_ptr = b"xy".as_ptr();
    b.base.decode_bytes_read = 9;
    b.reset_decode_state();
    assert_eq!(b.base.decoded_bytes, 0);
    assert!(b.base.decode_ptr.is_null());
    assert_eq!(b.base.decode_bytes_read, 9, "decode_bytes_read must survive (cc:29)");
}
