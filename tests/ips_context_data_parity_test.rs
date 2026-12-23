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

// row 96: detection/ips_context_data.cc (71 L) + .h (64 L) -> src/detection/ips_context_data.rs
// the IpsContextData base seat (the context-data registry fold).
use snort3::detection::ips_context_data::{IpsContextData, MAX_IPS_ID};

const CC_REL: &str = "detection/ips_context_data.cc";
const H_REL: &str = "detection/ips_context_data.h";

#[test]
fn ground_pair_identity() {
    let cc = ground(CC_REL);
    let h = ground(H_REL);
    assert_eq!(cc.len(), 2069, "cc byte count");
    assert_eq!(h.len(), 1823, "h byte count");
    assert_eq!(md5_hex(&cc), "c8b469376831cad7177df6fac9cba9af");
    assert_eq!(md5_hex(&h), "baf780eb87c86ba0983cea7c3bf5d23f");
    assert_eq!(cc.iter().filter(|&&b| b == b'\n').count(), 71);
    assert_eq!(h.iter().filter(|&&b| b == b'\n').count(), 64);
    assert!(cc.ends_with(b"\n") && h.ends_with(b"\n"), "trailing newline");
}

#[test]
fn max_ips_id_seat() {
    // ips_context_data.cc :44 (`assert(ips_id < IpsContext::max_ips_id)`)
    assert_eq!(MAX_IPS_ID, 8);
}

#[test]
fn get_ips_id_ladder() {
    // cc :42-:47 `++ips_id; assert(ips_id < max_ips_id); return ips_id;`
    IpsContextData::clear_ips_id();
    assert_eq!(IpsContextData::get_ips_id(), 1);
    assert_eq!(IpsContextData::get_ips_id(), 2);
    assert_eq!(IpsContextData::get_ips_id(), 3);
}

#[test]
fn clear_ips_id_resets() {
    IpsContextData::get_ips_id();
    IpsContextData::get_ips_id();
    IpsContextData::clear_ips_id();
    // cc :49-:52 `ips_id = 0;`
    assert_eq!(IpsContextData::get_ips_id(), 1);
}

#[test]
fn get_registry_get_or_create() {
    // h :37-:47 `T* data = get_data(ips_id); if (!data) { new T; set_data; }`
    let a = IpsContextData::get(1);
    let b = IpsContextData::get(1);
    assert_eq!(a, b, "the registry must echo the same seat");
    let c = IpsContextData::get(2);
    assert_eq!(c, 2, "the second seat rides its own id");
    assert_eq!(IpsContextData::get(1), a, "the first seat is stable");
}

#[test]
fn clear_noop() {
    // h :48 `virtual void clear() {}` — the empty default rides a no-op
    let mut d = IpsContextData;
    d.clear();
    d.clear();
}
