//! Row-115 parity twin — latency/latency_config.h, packet_latency_config.h
//! and rule_latency_config.h (the NEW latency/ chapter config-data seat).
//! Ground is read at RUNTIME from /opt/data/snort3-src (row-61 law: NEVER
//! include_str! the ground).

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}
#[expect(non_snake_case)]
fn GROUND_CFG() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/latency/latency_config.h", ground_base())).as_str()
}
#[expect(non_snake_case)]
fn GROUND_PKT() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/latency/packet_latency_config.h", ground_base())).as_str()
}
#[expect(non_snake_case)]
fn GROUND_RULE() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/latency/rule_latency_config.h", ground_base())).as_str()
}

const LANDING: &str = "/opt/data/snort3-rust/src/latency/latency_config.rs";

// 148 L / 5546 B / md5 9bb2879bbd1c58eb91a1c4132a537751
const LANDING_MD5: &str = "9bb2879bbd1c58eb91a1c4132a537751";

// Ground identity (both @ fe29cbe7403a).
const GROUND_CFG_MD5: &str = "7ea04cecad07d319e70c05f6bbdd2aaa";    // latency_config.h 40 L / 1385 B
const GROUND_PKT_MD5: &str = "507ad4cbffcdb5dd4498dbebd8f759be";    // packet_latency_config.h 45 L / 1511 B
const GROUND_RULE_MD5: &str = "00c9aaebc8fa7ca46625f23801fcdcae";   // rule_latency_config.h 48 L / 1616 B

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
    // both ground headers @ fe29cbe7403a
    assert_eq!(md5_hex(&sread(GROUND_CFG())), GROUND_CFG_MD5, "ground latency_config.h md5");
    assert_eq!(md5_hex(&sread(GROUND_PKT())), GROUND_PKT_MD5, "ground packet_latency_config.h md5");
    assert_eq!(md5_hex(&sread(GROUND_RULE())), GROUND_RULE_MD5, "ground rule_latency_config.h md5");

    let lb = sread(GROUND_CFG());
    assert_eq!(lb.len(), 1385, "ground latency_config.h bytes");
    let lb = sread(GROUND_PKT());
    assert_eq!(lb.len(), 1511, "ground packet_latency_config.h bytes");
    let lb = sread(GROUND_RULE());
    assert_eq!(lb.len(), 1616, "ground rule_latency_config.h bytes");
}

#[test]
fn t2_landing_identity()
{
    let b = sread(LANDING);
    assert_eq!(md5_hex(&b), LANDING_MD5, "landing md5");
    assert_eq!(b.len(), 5546, "landing bytes");
    let s = String::from_utf8_lossy(&b);
    assert_eq!(s.matches('\n').count(), 148, "landing lines");
}

#[test]
fn t3_packet_latency_config_verbatim()
{
    use snort3::latency::latency_config::PacketLatencyConfig;
    let c = PacketLatencyConfig::default();
    // h:28 max_time = CLOCK_ZERO (= 0_ticks = 0)
    assert_eq!(c.max_time, 0);
    // h:29-:30 fastpath/plugin_forced default false
    assert!(!c.fastpath);
    assert!(!c.plugin_forced);
    // h:35-:42 enabled() = max_time > CLOCK_ZERO
    assert!(!c.enabled(), "default max_time 0 -> not enabled");
    let c2 = PacketLatencyConfig { max_time: 1, ..Default::default() };
    assert!(c2.enabled(), "max_time 1 > 0 -> enabled");
}

#[test]
fn t4_rule_latency_config_verbatim()
{
    use snort3::latency::latency_config::RuleLatencyConfig;
    let c = RuleLatencyConfig::default();
    // h:28-:31 four NSDMI faces
    assert_eq!(c.max_time, 0);
    assert!(!c.suspend);
    assert_eq!(c.suspend_threshold, 0);
    assert_eq!(c.max_suspend_time, 0);
    // h:36-:43 enabled()
    assert!(!c.enabled());
    let c2 = RuleLatencyConfig { max_time: 5, ..Default::default() };
    assert!(c2.enabled());
    // h:45 allow_reenable()
    assert!(!c.allow_reenable());
    let c3 = RuleLatencyConfig { max_suspend_time: 1, ..Default::default() };
    assert!(c3.allow_reenable());
}

#[test]
fn t5_latency_config_aggregate()
{
    use snort3::latency::latency_config::LatencyConfig;
    let lc = LatencyConfig::default();
    // h:36-:37 both members NSDMI-default
    assert_eq!(lc.packet_latency.max_time, 0);
    assert_eq!(lc.rule_latency.max_time, 0);
    assert!(!lc.packet_latency.enabled());
    assert!(!lc.rule_latency.enabled());
}

#[test]
fn t6_ground_faces_present()
{
    // the ground headers carry the verbatim faces the twin pins
    let cfg = String::from_utf8_lossy(&sread(GROUND_CFG())).to_string();
    assert!(cfg.contains("struct LatencyConfig"), "ground LatencyConfig");
    assert!(cfg.contains("PacketLatencyConfig packet_latency;"), "ground packet member");
    assert!(cfg.contains("RuleLatencyConfig rule_latency;"), "ground rule member");
    assert!(cfg.contains("extern THREAD_LOCAL const snort::Trace* latency_trace;"), "ground latency_trace seat");

    let pkt = String::from_utf8_lossy(&sread(GROUND_PKT())).to_string();
    assert!(pkt.contains("hr_duration max_time = CLOCK_ZERO;"), "ground max_time NSDMI");
    assert!(pkt.contains("return max_time > CLOCK_ZERO;"), "ground enabled() body");

    let rule = String::from_utf8_lossy(&sread(GROUND_RULE())).to_string();
    assert!(rule.contains("hr_duration max_time = 0_ticks;"), "ground rule max_time NSDMI");
    assert!(rule.contains("bool allow_reenable() const { return max_suspend_time > 0_ticks; }"), "ground allow_reenable");
}

#[test]
fn t7_trace_seat_bool_presence()
{
    use snort3::latency::latency_config::{latency_trace_present, latency_trace_set};
    // the Trace type is NEVER landed (memory_module.rs:192-:197 posture);
    // the seat rides bool-presence.
    let before = latency_trace_present();
    latency_trace_set();
    assert!(latency_trace_present(), "set() flips presence on");
    let _ = before;
}
