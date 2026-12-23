// normalize_parity_test.rs — normalize.h seat twin.
// Ground: network_inspectors/normalize/normalize.h 77 L / 3270 B / md5 ccf0767bd47b4ecfb76de9f3103198fa.
// Unit 1 of the normalize seat: NormFlags + NormMode enums (normalize.h:24-65).

use std::fs;
use std::path::Path;

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}

fn ground_lit_1() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/network_inspectors/normalize/normalize.h", ground_base())).as_str()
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


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ground_header_identity() {
        let ground_path = Path::new(ground_lit_1());
        assert!(ground_path.exists(), "ground header missing");

        let bytes = read(ground_path);
        let md5 = md5_hex(&bytes);

        let newline_count = bytes.iter().filter(|&&b| b == b'\n').count();
        let line_count = if bytes.last() == Some(&b'\n') {
            newline_count
        } else {
            newline_count + 1
        };

        // Ground: normalize.h 77 L / 3270 B / md5 ccf0767bd47b4ecfb76de9f3103198fa
        assert_eq!(md5, "ccf0767bd47b4ecfb76de9f3103198fa", "MD5 mismatch");
        assert_eq!(line_count, 77, "line count mismatch");
        assert_eq!(bytes.len(), 3270, "byte count mismatch");
    }

    #[test]
    fn norm_flags_constants() {
        use snort3::network_inspectors::normalize::normalize::norm_flags::*;

        // ground: enum NormFlags (normalize.h:24-58) — every value pinned.
        assert_eq!(NORM_IP4_BASE, 0x00000001, "h:26");
        assert_eq!(NORM_IP4_DF, 0x00000004, "h:28");
        assert_eq!(NORM_IP4_RF, 0x00000008, "h:29");
        assert_eq!(NORM_IP4_TTL, 0x00000010, "h:30");
        assert_eq!(NORM_IP4_TOS, 0x00000020, "h:31");
        assert_eq!(NORM_IP4_TRIM, 0x00000040, "h:32");
        assert_eq!(NORM_IP6_BASE, 0x00000100, "h:34");
        assert_eq!(NORM_IP6_TTL, 0x00000200, "h:35");
        assert_eq!(NORM_ICMP4, 0x00000400, "h:36");
        assert_eq!(NORM_ICMP6, 0x00000800, "h:37");
        assert_eq!(NORM_TCP_ECN_PKT, 0x00001000, "h:39");
        assert_eq!(NORM_TCP_ECN_STR, 0x00002000, "h:40");
        assert_eq!(NORM_TCP_URP, 0x00004000, "h:41");
        assert_eq!(NORM_TCP_OPT, 0x00008000, "h:42");
        assert_eq!(NORM_TCP_IPS, 0x00010000, "h:43");
        assert_eq!(NORM_TCP_TRIM_SYN, 0x00020000, "h:45");
        assert_eq!(NORM_TCP_TRIM_RST, 0x00040000, "h:46");
        assert_eq!(NORM_TCP_TRIM_WIN, 0x00080000, "h:47");
        assert_eq!(NORM_TCP_TRIM_MSS, 0x00100000, "h:48");
        assert_eq!(NORM_TCP_BLOCK, 0x00200000, "h:50");
        assert_eq!(NORM_TCP_RSV, 0x00400000, "h:51");
        assert_eq!(NORM_TCP_PAD, 0x00800000, "h:52");
        assert_eq!(NORM_TCP_REQ_URG, 0x01000000, "h:53");
        assert_eq!(NORM_TCP_REQ_PAY, 0x02000000, "h:54");
        assert_eq!(NORM_TCP_REQ_URP, 0x04000000, "h:55");
        assert_eq!(NORM_ALL, 0xFFFFFFFF, "h:57");
    }

    #[test]
    fn norm_mode_constants() {
        use snort3::network_inspectors::normalize::normalize::NormMode;

        // ground: enum NormMode (normalize.h:60-64) — TEST=0, ON=1, MAX=2.
        // Rust: MAX sentinel rides norm_stats.rs NORM_MODE_MAX (ONE-HOME).
        assert_eq!(NormMode::Test as u32, 0, "h:62");
        assert_eq!(NormMode::On as u32, 1, "h:63");
        assert_eq!(snort3::network_inspectors::normalize::norm_stats::NORM_MODE_MAX, 2, "h:64 sentinel");
    }
}
