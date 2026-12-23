//! U61 parity: `tracer/syslog_trace_logger.h` `SyslogTraceConfig` + the
//! `get_priority` level→syslog-priority mapping (syslog_trace_logger.cc:39-53).
//!
//! Ground identity: syslog_trace_logger.h 71 L md5 631f520f8baf8be94b61c41012dc3696;
//! syslog_trace_logger.cc 154 L md5 a1d27c3215ee572425cce057c11e4d6b.
//!
//! The trace logger's get_priority maps trace levels 0..7 to syslog priorities,
//! with DEBUG at case 7 and INFO as the lvl==6 fallthrough (distinct from
//! alert_syslog's get_level).

use std::fs;
use std::path::Path;
fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}

fn ground_lit_1() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| ground_base()).as_str()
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
use snort3::tracer::syslog_trace_logger::{
    SyslogTraceConfig, get_priority,
    LOG_EMERG, LOG_ALERT, LOG_CRIT, LOG_ERR, LOG_WARNING, LOG_NOTICE, LOG_INFO, LOG_DEBUG,
    S_NAME, S_HELP,
};

fn ground(rel: &str) -> String {
    let p = Path::new(ground_lit_1()).join(rel);
    fs::read_to_string(&p).unwrap_or_else(|e| panic!("read {}: {e}", p.display()))
}
const H: &str = "src/tracer/syslog_trace_logger.h";
const CC: &str = "src/tracer/syslog_trace_logger.cc";

#[test]
fn ground_syslog_trace_config_shape() {
    // syslog_trace_logger.h:32-35: struct SyslogTraceConfig { int priority; };
    let s = ground(H);
    let body: String = s.lines().skip(31).take(4).collect();
    assert!(body.contains("struct SyslogTraceConfig"), "struct decl");
    assert!(body.contains("int priority"), "priority field");
}

#[test]
fn ground_get_priority_shape() {
    // syslog_trace_logger.cc:39-53: static int get_priority(unsigned lvl)
    // { switch(lvl) { case 0..5, 7: return LOG_*; } assert(lvl==6); return LOG_INFO; }
    let s = ground(CC);
    let body: String = s.lines().skip(38).take(15).collect();
    assert!(body.contains("static int get_priority(unsigned lvl)"), "decl");
    assert!(body.contains("case 0: return LOG_EMERG"), "case 0");
    assert!(body.contains("case 7: return LOG_DEBUG"), "case 7 debug");
    assert!(body.contains("assert(lvl == 6)"), "assert lvl 6");
    assert!(body.contains("return LOG_INFO"), "info fallthrough");
}

#[test]
fn ground_identity() {
    let h = ground(H);
    let cc = ground(CC);
    assert_eq!(md5_hex(h.as_bytes()), "631f520f8baf8be94b61c41012dc3696", "syslog_trace_logger.h md5");
    assert_eq!(md5_hex(cc.as_bytes()), "a1d27c3215ee572425cce057c11e4d6b", "syslog_trace_logger.cc md5");
}

#[test]
fn syslog_trace_config_default_is_info() {
    // ground ctor: config.priority = LOG_INFO; (cc:67)
    let cfg = SyslogTraceConfig::default();
    assert_eq!(cfg.priority, LOG_INFO, "default priority is LOG_INFO");
    assert_eq!(LOG_INFO, 6, "LOG_INFO == 6");
}

#[test]
fn get_priority_maps_levels() {
    // ground get_priority(cc:39-53): 0=EMERG,1=ALERT,2=CRIT,3=ERR,4=WARNING,
    // 5=NOTICE,7=DEBUG, 6(fallthrough)=INFO.
    assert_eq!(get_priority(0), LOG_EMERG);
    assert_eq!(get_priority(1), LOG_ALERT);
    assert_eq!(get_priority(2), LOG_CRIT);
    assert_eq!(get_priority(3), LOG_ERR);
    assert_eq!(get_priority(4), LOG_WARNING);
    assert_eq!(get_priority(5), LOG_NOTICE);
    assert_eq!(get_priority(7), LOG_DEBUG, "case 7 -> DEBUG (NOT INFO)");
    assert_eq!(get_priority(6), LOG_INFO, "lvl 6 fallthrough -> INFO");
}

#[test]
fn syslog_priority_constants_are_standard() {
    // standard <syslog.h> values 0..7
    assert_eq!(LOG_EMERG, 0);
    assert_eq!(LOG_ALERT, 1);
    assert_eq!(LOG_CRIT, 2);
    assert_eq!(LOG_ERR, 3);
    assert_eq!(LOG_WARNING, 4);
    assert_eq!(LOG_NOTICE, 5);
    assert_eq!(LOG_INFO, 6);
    assert_eq!(LOG_DEBUG, 7);
}

#[test]
fn syslog_trace_module_name_and_help() {
    // syslog_trace_logger.h:29-30: S_NAME "syslog_trace", S_HELP "syslog trace logger"
    assert_eq!(S_NAME, "syslog_trace");
    assert_eq!(S_HELP, "syslog trace logger");
}
