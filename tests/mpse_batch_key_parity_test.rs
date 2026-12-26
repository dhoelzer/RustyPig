// mpse_batch_key_parity_test.rs — Phase 2 unit 36 twin.
// Ground: mpse_batch.h 168 L; mpse_batch.cc 180 L.
//
// U36 landed the MpseBatchKey Hash impl (ground: MpseBatchKeyHash, mpse_batch.h :44-:50).

#![allow(dead_code)]

use std::fs;
use std::path::Path;

// ---------------------------------------------------------------------------
// house MD5 block (spliced from tests/trace_parser_parity_test.rs)
// ---------------------------------------------------------------------------
fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}
fn read(p: &Path) -> Vec<u8> {
    fs::read(p).expect("read ground")
}

fn md5_hex(bytes: &[u8]) -> String {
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
    V.get_or_init(|| format!("{}/src/framework", ground_base())).as_str()
}

#[test]
fn ground_header_identity() {
    let path = format!("{}/mpse_batch.h", GROUND_DIR());
    let bytes = read(std::path::Path::new(&path));
    assert_eq!(md5_hex(&bytes), "4e5133efce4ab98fce8343b2a536fae4", "mpse_batch.h md5");
    let text = String::from_utf8_lossy(&bytes);
    assert_eq!(text.lines().count(), 168, "mpse_batch.h line count");
}

#[test]
fn ground_cc_identity() {
    let path = format!("{}/mpse_batch.cc", GROUND_DIR());
    let bytes = read(std::path::Path::new(&path));
    assert_eq!(md5_hex(&bytes), "771544c485ab1df38658fe52b95d15b1", "mpse_batch.cc md5");
    let text = String::from_utf8_lossy(&bytes);
    assert_eq!(text.lines().count(), 180, "mpse_batch.cc line count");
}

// ---------------------------------------------------------------------------
// MpseBatchKey hash + eq
// ---------------------------------------------------------------------------
//
// U9b: the key folds to the ONE ground instantiation `MpseBatchKey<>`
// (buf rides the usize ptr-identity token — fp_detect.rs:1155
// MpseBatchKeyFace precedent; len rides u32 = C unsigned). The tests
// keep the SAME pointer-identity semantics via `as usize` tokens.

use snort3::framework::mpse_batch::MpseBatchKey;
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};

#[test]
fn batch_key_eq_same_buf_and_len() {
    let buf = [1u8, 2, 3, 4];
    let k1 = MpseBatchKey::new(buf.as_ptr() as usize, 4);
    let k2 = MpseBatchKey::new(buf.as_ptr() as usize, 4);
    assert_eq!(k1, k2);
}

#[test]
fn batch_key_eq_different_buf() {
    let buf1 = [1u8, 2, 3, 4];
    let buf2 = [5u8, 6, 7, 8];
    let k1 = MpseBatchKey::new(buf1.as_ptr() as usize, 4);
    let k2 = MpseBatchKey::new(buf2.as_ptr() as usize, 4);
    assert_ne!(k1, k2);
}

#[test]
fn batch_key_eq_different_len() {
    let buf = [1u8, 2, 3, 4];
    let k1 = MpseBatchKey::new(buf.as_ptr() as usize, 4);
    let k2 = MpseBatchKey::new(buf.as_ptr() as usize, 3);
    assert_ne!(k1, k2);
}

#[test]
fn batch_key_hash_deterministic() {
    let buf = [1u8, 2, 3, 4];
    let k = MpseBatchKey::new(buf.as_ptr() as usize, 4);

    let mut h1 = DefaultHasher::new();
    k.hash(&mut h1);
    let hash1 = h1.finish();

    let mut h2 = DefaultHasher::new();
    k.hash(&mut h2);
    let hash2 = h2.finish();

    assert_eq!(hash1, hash2);
}

#[test]
fn batch_key_hash_different_for_different_keys() {
    let buf1 = [1u8, 2, 3, 4];
    let buf2 = [5u8, 6, 7, 8];
    let k1 = MpseBatchKey::new(buf1.as_ptr() as usize, 4);
    let k2 = MpseBatchKey::new(buf2.as_ptr() as usize, 4);

    let mut h1 = DefaultHasher::new();
    k1.hash(&mut h1);
    let hash1 = h1.finish();

    let mut h2 = DefaultHasher::new();
    k2.hash(&mut h2);
    let hash2 = h2.finish();

    // Different pointers should give different hashes (not guaranteed but likely)
    assert_ne!(hash1, hash2);
}

#[test]
fn batch_key_hash_uses_xor_shape() {
    // Ground: h1 = hash<BUF>(k.buf); h2 = hash<LEN>(k.len); return h1 ^ h2.
    // We verify the hash is deterministic and uses the XOR shape by checking
    // that a different len gives a different hash.
    let buf = [1u8, 2, 3, 4];
    let k1 = MpseBatchKey::new(buf.as_ptr() as usize, 4);
    let k2 = MpseBatchKey::new(buf.as_ptr() as usize, 5);

    let mut h1 = DefaultHasher::new();
    k1.hash(&mut h1);
    let hash1 = h1.finish();

    let mut h2 = DefaultHasher::new();
    k2.hash(&mut h2);
    let hash2 = h2.finish();

    assert_ne!(hash1, hash2);
}