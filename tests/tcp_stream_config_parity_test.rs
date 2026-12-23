// tests/tcp_stream_config_parity_test.rs — row 90.
//
// The ground has NO dedicated test for
// `stream/tcp/tcp_stream_config.cc` (76 L) or
// `stream/tcp/tcp_stream_config.h` (69 L).
// This twin pins the ground-pair identity (md5 + line counts) and
// the landed faces: TcpStreamConfig NSDMI defaults, Policy enum
// ordinals, POLICY_NAMES table, show() ladder.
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


const CC_REL: &str = "stream/tcp/tcp_stream_config.cc";
const H_REL: &str = "stream/tcp/tcp_stream_config.h";

#[test]
fn ground_pair_identity() {
    let cc = ground(CC_REL);
    let h = ground(H_REL);
    assert_eq!(
        md5_hex(&cc),
        "8039a1c16a430eff3c15c9e4ff6c10c3",
        "tcp_stream_config.cc md5"
    );
    assert_eq!(
        md5_hex(&h),
        "c3d3ad0c30d5abef60660fe5a0aaf89b",
        "tcp_stream_config.h md5"
    );
    assert_eq!(cc.iter().filter(|&&b| b == b'\n').count(), 76, "cc line count");
    assert_eq!(h.iter().filter(|&&b| b == b'\n').count(), 69, "h line count");
    assert!(cc.ends_with(b"\n") && h.ends_with(b"\n"), "both trailing newline");
}

#[test]
fn tcp_stream_config_defaults() {
    use snort3::stream::tcp::tcp_stream_config::{
        Policy, TcpStreamConfig, DEFAULT, STREAM_CONFIG_NO_REASSEMBLY,
        STREAM_CONFIG_SHOW_PACKETS, STREAM_DEFAULT_SSN_TIMEOUT,
        STREAM_DEFAULT_CONSEC_SMALL_SEGS, STREAM_DEFAULT_MAX_SMALL_SEG_SIZE,
    };
    let c = TcpStreamConfig::default();
    assert_eq!(c.policy, Policy::OsBsd, "policy = DEFAULT = OS_BSD");
    assert_eq!(c.policy, DEFAULT, "DEFAULT const == OsBsd");
    assert_eq!(c.flags, 0);
    assert_eq!(c.flush_factor, 0);
    assert_eq!(c.session_timeout, STREAM_DEFAULT_SSN_TIMEOUT);
    assert_eq!(c.max_window, 0);
    assert_eq!(c.overlap_limit, 0);
    assert_eq!(c.max_queued_bytes, 4194304);
    assert_eq!(c.max_queued_segs, 3072);
    assert_eq!(c.asymmetric_ids_flush_threshold, 65535);
    assert_eq!(c.max_consec_small_segs, STREAM_DEFAULT_CONSEC_SMALL_SEGS);
    assert_eq!(c.max_consec_small_seg_size, STREAM_DEFAULT_MAX_SMALL_SEG_SIZE);
    assert_eq!(c.paf_max, 16384);
    assert!(!c.no_ack);
    assert!(c.enforce_auto_window_trims);
    assert!(!c.proxy_mode_ooo_drop);
    assert!(!c.trace_seq_relative);
    assert_eq!(c.embryonic_timeout, STREAM_DEFAULT_SSN_TIMEOUT);
    assert_eq!(c.idle_timeout, 3600);
    // flag constants
    assert_eq!(STREAM_CONFIG_SHOW_PACKETS, 0x0000_0001);
    assert_eq!(STREAM_CONFIG_NO_REASSEMBLY, 0x0000_0002);
}

#[test]
fn policy_enum_ordinals_and_names() {
    use snort3::stream::tcp::tcp_stream_config::{Policy, POLICY_NAMES};
    // tcp_defs.h :70-:92 ordinals
    assert_eq!(Policy::First as u8, 0);
    assert_eq!(Policy::Last as u8, 1);
    assert_eq!(Policy::OsLinux as u8, 2);
    assert_eq!(Policy::OsOldLinux as u8, 3);
    assert_eq!(Policy::OsBsd as u8, 4);
    assert_eq!(Policy::OsMacos as u8, 5);
    assert_eq!(Policy::OsSolaris as u8, 6);
    assert_eq!(Policy::OsIrix as u8, 7);
    assert_eq!(Policy::OsHpux11 as u8, 8);
    assert_eq!(Policy::OsHpux10 as u8, 9);
    assert_eq!(Policy::OsWindows as u8, 10);
    assert_eq!(Policy::OsWindows2K3 as u8, 11);
    assert_eq!(Policy::OsVista as u8, 12);
    assert_eq!(Policy::Proxy as u8, 13);
    assert_eq!(Policy::Missed3Whs as u8, 14);
    assert_eq!(Policy::MaxNormPolicy as u8, 15);
    // cc:32-:34 the 14-entry table
    assert_eq!(POLICY_NAMES.len(), 14);
    assert_eq!(POLICY_NAMES[0], "first");
    assert_eq!(POLICY_NAMES[4], "bsd");
    assert_eq!(POLICY_NAMES[13], "proxy");
}

#[test]
fn show_ladder_runs() {
    use snort3::stream::tcp::tcp_stream_config::{TcpStreamConfig, Policy};
    use snort3::log::messages::LogEngine;
    let mut e = LogEngine::default();
    let c = TcpStreamConfig::default();
    c.show(&mut e);
    // also exercise a non-default policy arm
    let c2 = TcpStreamConfig { policy: Policy::Proxy, ..Default::default() };
    c2.show(&mut e);
}
