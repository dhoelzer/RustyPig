//! tests/perf_formatter_parity_test.rs — row 109 parity twin for
//! perf_formatter.{h,cc} (the PerfFormatter base face). Reads the
//! ground at runtime (row-61 law); NEVER include_str! the ground.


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

use std::fs;
use std::path::Path;

/// Test 1: ground pair identity — the two C faces (md5 + size).
#[test]
fn ground_pair_identity() {
    let cc = ground("network_inspectors/perf_monitor/perf_formatter.cc");
    let h = ground("network_inspectors/perf_monitor/perf_formatter.h");
    // cc: 72 L / 2233 B / md5 5578a38643d1fea4b03ea3a68f8bd3ce
    // h: 124 L / 3756 B / md5 8eed91bd88fedf988b99c74c943aff0f
    assert_eq!(cc.len(), 2233);
    assert_eq!(h.len(), 3756);
    assert_eq!(md5_hex(&cc), "5578a38643d1fea4b03ea3a68f8bd3ce");
    assert_eq!(md5_hex(&h), "8eed91bd88fedf988b99c74c943aff0f");
}

/// Test 2: landing identity — the Rust module md5.
#[test]
fn landing_identity() {
    let bytes = read(Path::new("/opt/data/snort3-rust/src/network_inspectors/perf_monitor/perf_formatter.rs"));
    // 209 L / 9206 B / md5 e8839c0eda3f8ca46fd378851e6f21ad
    assert_eq!(bytes.len(), 9206);
    assert_eq!(md5_hex(&bytes), "e8839c0eda3f8ca46fd378851e6f21ad");
}

/// Test 3: FormatterType discriminants match the C enum (h :59-:64).
#[test]
fn formatter_type_discriminants() {
    use snort3::network_inspectors::perf_monitor::perf_formatter::FormatterType;
    assert_eq!(FormatterType::FtPegCount as u8, 0);
    assert_eq!(FormatterType::FtString as u8, 1);
    assert_eq!(FormatterType::FtIdxPegCount as u8, 2);
}

/// Test 4: register_section / register_field semantics (cc :29-:70).
#[test]
fn register_semantics() {
    use snort3::network_inspectors::perf_monitor::perf_formatter::{
        FormatterValue, PerfFormatter,
    };
    let mut pf = PerfFormatter::new("test_tracker");
    // h :98 `unsigned last_section = -1` -> u32::MAX
    assert_eq!(pf.last_section, u32::MAX);
    pf.register_section("section_a");
    assert_eq!(pf.last_section, 0); // cc :36 wrapping_add
    assert_eq!(pf.section_names, vec!["section_a".to_string()]);
    pf.register_field_str("field_1", "hello");
    assert_eq!(pf.values.len(), 1);
    assert!(matches!(pf.values[0][0], FormatterValue::S("hello")));
    assert_eq!(pf.field_names[0], vec!["field_1".to_string()]);
    // second section
    pf.register_section("section_b");
    assert_eq!(pf.last_section, 1);
    pf.register_field_idx_peg("idx", &[7, 8]);
    assert!(matches!(pf.values[1][0], FormatterValue::Ipc(_)));
}

/// Test 5: the base faces (h :73-:80).
#[test]
fn base_faces() {
    use snort3::network_inspectors::perf_monitor::perf_formatter::PerfFormatter;
    let pf = PerfFormatter::new("my_tracker");
    assert_eq!(pf.get_tracker_name(), "my_tracker");
    assert!(pf.allow_append());
    assert_eq!(pf.get_extension(), "");
}

/// Test 6: the pure-virtual seat — PerfFormatterVirt is object-safe.
/// U85-prep gap 2: the write face is the ground's MUTABLE FILE* seat
/// (perf_formatter.h :88 `virtual void write(FILE*, time_t) = 0`), aligned
/// to the perf_tracker.rs `PerfFormatterIo::write(Option<&mut File>, i64)`
/// seam — one mutable write handle across the formatter seam.
#[test]
fn virt_trait_object_safe() {
    use snort3::network_inspectors::perf_monitor::perf_formatter::PerfFormatterVirt;
    struct Dummy;
    impl PerfFormatterVirt for Dummy {
        fn write(&mut self, _out: Option<&mut std::fs::File>, _when: i64) {}
    }
    let mut d = Dummy;
    d.write(None, 0);
}
