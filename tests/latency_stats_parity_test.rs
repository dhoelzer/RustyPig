//! Row-117 parity twin — latency/latency_stats.h (the latency/ chapter
//! stats struct seat; rows 115/116 landed the config triple + GID/SID).
//! Ground is read at RUNTIME from /opt/data/snort3-src (row-61 law: NEVER
//! include_str! the ground).

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}
#[expect(non_snake_case)]
fn GROUND() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/latency/latency_stats.h", ground_base())).as_str()
}
const LANDING: &str = "/opt/data/snort3-rust/src/latency/latency_stats.rs";

// 33 L / 1306 B / md5 5b84bd747ce5b6951670a7ae39279437
const LANDING_MD5: &str = "5b84bd747ce5b6951670a7ae39279437";

// Ground identity @ fe29cbe7403a.
const GROUND_MD5: &str = "034d7fec6a964bd9d779c00435a76773";  // latency_stats.h 39 L / 1430 B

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

use std::fs;
use std::path::Path;

fn sread(p: &str) -> Vec<u8> {
    read(Path::new(p))
}

#[test]
fn t1_ground_identity()
{
    let b = sread(GROUND());
    assert_eq!(md5_hex(&b), GROUND_MD5, "ground latency_stats.h md5");
    assert_eq!(b.len(), 1430, "ground latency_stats.h bytes");
}

#[test]
fn t2_landing_identity()
{
    let b = sread(LANDING);
    assert_eq!(md5_hex(&b), LANDING_MD5, "landing md5");
    assert_eq!(b.len(), 1306, "landing bytes");
    let s = String::from_utf8_lossy(&b);
    assert_eq!(s.matches('\n').count(), 33, "landing lines");
}

#[test]
fn t3_struct_fields_verbatim()
{
    use snort3::latency::latency_stats::LatencyStats;
    let st = LatencyStats::default();
    // h:26-:34 — seven PegCount fields, all u64 zero-init
    assert_eq!(st.total_packets, 0);
    assert_eq!(st.total_usecs, 0);
    assert_eq!(st.max_usecs, 0);
    assert_eq!(st.packet_timeouts, 0);
    assert_eq!(st.total_rule_evals, 0);
    assert_eq!(st.rule_eval_timeouts, 0);
    assert_eq!(st.rule_tree_enables, 0);
}

#[test]
fn t4_ground_faces_present()
{
    let g = String::from_utf8_lossy(&sread(GROUND())).to_string();
    for face in ["total_packets", "total_usecs", "max_usecs", "packet_timeouts",
                 "total_rule_evals", "rule_eval_timeouts", "rule_tree_enables"]
    {
        assert!(g.contains(face), "ground field {}", face);
    }
    assert!(g.contains("PegCount"), "ground PegCount type");
    assert!(g.contains("extern THREAD_LOCAL LatencyStats latency_stats"), "ground seat");
}

#[test]
fn t5_thread_local_seat_left_open()
{
    // extern THREAD_LOCAL seat (h :36) LEFT-OPEN — no thread-local token
    // landed in the stats seat (memory_module.rs :192-:197 precedent).
    let landing = String::from_utf8_lossy(&sread(LANDING)).to_string();
    assert!(landing.contains("latency_module"), "left-open cite present");
    assert!(!landing.contains("thread_local!"), "no thread-local seat landed here");
}
