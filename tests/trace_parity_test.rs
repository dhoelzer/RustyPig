// trace_parity_test.rs — Phase 2 row 993 twin.
// Ground: trace.h 101 L / md5 67cf5f07bd09c668ce0310132f0c64fc;
// trace.cc 195 L / md5 1c65f73eee9d0c28e18f633f384c0edb.

#![allow(dead_code)]

// http_msg_start_parity_test.rs — row 906 twin.
// Ground: http_msg_start.h 65 L / 2716 B / md5 fc5d7a47e9b2c0525442edab4cb16d74;
// http_msg_start.cc 123 L / 4216 B / md5 a0c04da8621c6db78e270615c9b587b8.

use std::fs;
use std::path::Path;

// ---------------------------------------------------------------------------
// house MD5 block (spliced from tests/ssl_flow_data_parity_test.rs)
// ---------------------------------------------------------------------------
fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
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


#[expect(non_snake_case)]
fn GROUND_DIR() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/trace", ground_base())).as_str()
}

#[test]
fn ground_header_identity() {
    let path = format!("{}/trace.h", GROUND_DIR());
    let bytes = read(std::path::Path::new(&path));
    assert_eq!(md5_hex(&bytes), "67cf5f07bd09c668ce0310132f0c64fc", "trace.h md5");
    let text = String::from_utf8_lossy(&bytes);
    assert_eq!(text.lines().count(), 101, "trace.h line count");
}

#[test]
fn ground_cc_identity() {
    let path = format!("{}/trace.cc", GROUND_DIR());
    let bytes = read(std::path::Path::new(&path));
    assert_eq!(md5_hex(&bytes), "1c65f73eee9d0c28e18f633f384c0edb", "trace.cc md5");
    let text = String::from_utf8_lossy(&bytes);
    assert_eq!(text.lines().count(), 195, "trace.cc line count");
}

#[test]
fn trace_callable_faces() {
    use snort3::trace::trace::{Trace, TraceOption, DEFAULT_TRACE_LOG_LEVEL, TRACE_CRITICAL_LEVEL};
    
    let opt = TraceOption::new("test", 1, "test option");
    assert_eq!(opt.name, "test");
    assert_eq!(opt.id, 1);
    
    // Unit 22: new(module_name, module_options). None options == ground
    // nullptr => falls back to s_default_trace_options (trace.cc:33-38).
    let tracer = Trace::new("test_trace_module", None);
    assert_eq!(tracer.module_name(), "test_trace_module");
    assert!(!tracer.enabled(0, DEFAULT_TRACE_LOG_LEVEL));
    // default table has exactly one row ("all", id 0)
    assert_eq!(tracer.option_name(0), Some("all"));
    
    assert_eq!(DEFAULT_TRACE_LOG_LEVEL, 1);
    assert_eq!(TRACE_CRITICAL_LEVEL, 2);
}

/// Ground TEST_CASE("default option", "[Trace]") (trace.cc:129-138):
/// TraceOption(nullptr, 0, nullptr) sentinel table; set(DEFAULT name) == true;
/// enabled(DEFAULT id) == true.
#[test]
fn trace_default_option() {
    use snort3::trace::trace::{Trace, TraceOption, DEFAULT_TRACE_LOG_LEVEL, DEFAULT_TRACE_OPTION_ID, DEFAULT_TRACE_OPTION_NAME};
    // ground's test table is the null-name sentinel => falls back to default.
    let mut trace = Trace::new("test_trace_module", None);
    assert!(trace.set(DEFAULT_TRACE_OPTION_NAME, DEFAULT_TRACE_LOG_LEVEL));
    assert!(trace.enabled(DEFAULT_TRACE_OPTION_ID, DEFAULT_TRACE_LOG_LEVEL));
}

/// Ground TEST_CASE("multiple options", "[Trace]") (trace.cc:140-183):
/// four named options; each set() enables that option AND every prior one
/// (each set writes option_levels[id], ids are distinct).
#[test]
fn trace_multiple_options() {
    use snort3::trace::trace::{Trace, TraceOption, DEFAULT_TRACE_LOG_LEVEL};
    const OPT1: u8 = 0;
    const OPT2: u8 = 1;
    const OPT3: u8 = 2;
    const OPT4: u8 = 3;
    let values = [
        TraceOption::new("option1", OPT1, "help_option1"),
        TraceOption::new("option2", OPT2, "help_option2"),
        TraceOption::new("option3", OPT3, "help_option3"),
        TraceOption::new("option4", OPT4, "help_option4"),
    ];

    let mut trace = Trace::new("test_trace_module", Some(&values));

    assert!(trace.set("option1", DEFAULT_TRACE_LOG_LEVEL));
    assert!(trace.enabled(OPT1, DEFAULT_TRACE_LOG_LEVEL));

    assert!(trace.set("option2", DEFAULT_TRACE_LOG_LEVEL));
    assert!(trace.enabled(OPT1, DEFAULT_TRACE_LOG_LEVEL));
    assert!(trace.enabled(OPT2, DEFAULT_TRACE_LOG_LEVEL));

    assert!(trace.set("option3", DEFAULT_TRACE_LOG_LEVEL));
    assert!(trace.enabled(OPT1, DEFAULT_TRACE_LOG_LEVEL));
    assert!(trace.enabled(OPT2, DEFAULT_TRACE_LOG_LEVEL));
    assert!(trace.enabled(OPT3, DEFAULT_TRACE_LOG_LEVEL));

    assert!(trace.set("option4", DEFAULT_TRACE_LOG_LEVEL));
    assert!(trace.enabled(OPT1, DEFAULT_TRACE_LOG_LEVEL));
    assert!(trace.enabled(OPT2, DEFAULT_TRACE_LOG_LEVEL));
    assert!(trace.enabled(OPT3, DEFAULT_TRACE_LOG_LEVEL));
    assert!(trace.enabled(OPT4, DEFAULT_TRACE_LOG_LEVEL));
}

/// Ground TEST_CASE("invalid option", "[Trace]") (trace.cc:185-192):
/// set of a name not in the table returns false.
#[test]
fn trace_invalid_option() {
    use snort3::trace::trace::{Trace, TraceOption, DEFAULT_TRACE_LOG_LEVEL};
    let mut trace = Trace::new("test_trace_module", None);
    assert!(!trace.set("invalid_option", DEFAULT_TRACE_LOG_LEVEL));
}

/// Ground clear() (trace.cc:83) zeroes option_levels ONLY — option_names
/// survives (the pre-Unit-22 Rust body over-cleared it).
#[test]
fn trace_clear_keeps_names() {
    use snort3::trace::trace::{Trace, TraceOption, DEFAULT_TRACE_LOG_LEVEL};
    let values = [TraceOption::new("option1", 0, "help_option1")];
    let mut trace = Trace::new("m", Some(&values));
    assert!(trace.set("option1", DEFAULT_TRACE_LOG_LEVEL));
    trace.clear();
    assert_eq!(trace.option_name(0), Some("option1"), "names survive clear()");
    assert!(!trace.enabled(0, DEFAULT_TRACE_LOG_LEVEL), "levels zeroed by clear()");
}
