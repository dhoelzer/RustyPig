//! Row 146 twin — profiler/time_profiler_defs.h (168 L) parity.
//! Ground-header md5 identity + line counts + the TimeProfilerConfig/TimeProfilerStats/TimeContext/TimeExclude face.

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}
fn read(path: &str) -> String {
    std::fs::read_to_string(path).unwrap_or_else(|e| panic!("read {path}: {e}"))
}

fn md5_hex(bytes: &[u8]) -> String {
    md5_rust(bytes)
}

fn md5_rust(input: &[u8]) -> String {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5,
        9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10,
        15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    let kk: Vec<u32> = (0..64)
        .map(|i| ((i as f64 + 1.0).sin().abs() * (2u64.pow(32) as f64)) as u32)
        .collect();
    let mut msg = input.to_vec();
    let bitlen = (input.len() as u64) * 8;
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bitlen.to_le_bytes());
    let mut a0 = 0x67452301u32;
    let mut b0 = 0xefcdab89u32;
    let mut c0 = 0x98badcfeu32;
    let mut d0 = 0x10325476u32;
    for chunk in msg.chunks(64) {
        let mut m = [0u32; 16];
        for (i, w) in chunk.chunks(4).enumerate() {
            m[i] = u32::from_le_bytes([w[0], w[1], w[2], w[3]]);
        }
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i / 16 {
                0 => ((b & c) | ((!b) & d), i),
                1 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                2 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | (!d)), (7 * i) % 16),
            };
            let f2 = f.wrapping_add(a).wrapping_add(kk[i]).wrapping_add(m[g]);
            a = d;
            d = c;
            c = b;
            b = b.wrapping_add(f2.rotate_left(S[i]));
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        d0 = d0.wrapping_add(d);
        c0 = c0.wrapping_add(c);
    }
    let mut out = String::new();
    for v in [a0, b0, c0, d0] {
        for byte in v.to_le_bytes() {
            out.push_str(&format!("{byte:02x}"));
        }
    }
    out
}

fn ground(rel: &str) -> String {
    read(&format!("{}/src/{rel}", ground_base()))
}

const H_REL: &str = "profiler/time_profiler_defs.h";

/// Ground header md5 identity (measured 2026-12-08 @ fe29cbe7403a).
#[test]
fn ground_header_identity() {
    assert_eq!(md5_hex(ground(H_REL).as_bytes()), "689345258eb372e4bc90991513cfcc8d");
    // line count (wc -l authoritative): 168
    assert_eq!(ground(H_REL).lines().count(), 168);
}

/// The landing module's doc header cites the ground md5 + line count
/// verbatim (the re-pin-after-post-measurement law).
#[test]
fn landing_doc_cites_ground_identity() {
    let landing = read("/opt/data/snort3-rust/src/profiler/time_profiler_defs.rs");
    assert!(landing.contains("689345258eb372e4bc90991513cfcc8d"), "the landing doc cites the ground md5");
    assert!(landing.contains("168 L, md5"), "the landing doc cites the ground line count");
}

/// The time profiler definitions face: TimeProfilerConfig with Sort enum,
/// TimeProfilerStats with operators, TimeContext and TimeExclude with Drop impls.
#[test]
fn time_profiler_defs_faces() {
    let landing = read("/opt/data/snort3-rust/src/profiler/time_profiler_defs.rs");
    // TimeProfilerConfig struct and Sort enum
    assert!(landing.contains("pub enum Sort"), "the C TimeProfilerConfig::Sort enum (h:28-33)");
    assert!(landing.contains("SORT_NONE"), "the C SORT_NONE variant (h:30)");
    assert!(landing.contains("SORT_CHECKS"), "the C SORT_CHECKS variant (h:31)");
    assert!(landing.contains("SORT_AVG_CHECK"), "the C SORT_AVG_CHECK variant (h:32)");
    assert!(landing.contains("SORT_TOTAL_TIME"), "the C SORT_TOTAL_TIME variant (h:33)");
    assert!(landing.contains("pub struct TimeProfilerConfig"), "the C TimeProfilerConfig struct (h:26-38)");
    // TimeProfilerStats struct and methods
    assert!(landing.contains("pub struct TimeProfilerStats"), "the C snort::TimeProfilerStats struct (h:42-80)");
    assert!(landing.contains("pub elapsed:"), "the C elapsed field (h:44)");
    assert!(landing.contains("pub checks:"), "the C checks field (h:45)");
    assert!(landing.contains("pub ref_count:"), "the C ref_count field (h:46)");
    assert!(landing.contains("pub fn update"), "the C TimeProfilerStats::update method (h:60-61)");
    assert!(landing.contains("pub fn reset"), "the C TimeProfilerStats::reset method (h:63-64)");
    assert!(landing.contains("pub fn is_active"), "the C TimeProfilerStats::is_active method (h:66-67)");
    assert!(landing.contains("pub fn enter"), "the C TimeProfilerStats::enter method (h:69-70)");
    assert!(landing.contains("pub fn exit"), "the C TimeProfilerStats::exit method (h:71)");
    // TimeContext struct and Drop impl
    assert!(landing.contains("pub struct TimeContext"), "the C snort::TimeContext class (h:93-137)");
    assert!(landing.contains("impl<'a> Drop for TimeContext"), "the C TimeContext destructor (h:102-106)");
    // TimeExclude struct and Drop impl
    assert!(landing.contains("pub struct TimeExclude"), "the C snort::TimeExclude class (h:139-158)");
    assert!(landing.contains("impl<'a> Drop for TimeExclude"), "the C TimeExclude destructor (h:147-154)");
    // the mod.rs arm
    let modrs = read("/opt/data/snort3-rust/src/profiler/mod.rs");
    assert!(modrs.contains("pub mod time_profiler_defs;"), "profiler/mod.rs arm");
}

/// The functional face: construct TimeProfilerConfig with Default, exercise
/// TimeProfilerStats methods, TimeContext and TimeExclude with Drop.
#[test]
fn time_profiler_defs_functional() {
    use snort3::profiler::time_profiler_defs::{
        TimeContext, TimeExclude, TimeProfilerConfig, TimeProfilerStats, Sort
    };

    // TimeProfilerConfig with Default
    let config = TimeProfilerConfig::default();
    assert_eq!(config.sort, Sort::SORT_TOTAL_TIME);
    assert!(!config.show);
    assert_eq!(config.count, 0);
    assert_eq!(config.max_depth, -1);

    // TimeProfilerStats with methods
    let mut stats = TimeProfilerStats::default();
    assert!(!stats.is_active());
    assert!(stats.enter());
    assert!(!stats.enter());
    stats.update(std::ptr::null_mut());
    assert!(stats.is_active());
    assert!(!stats.exit()); // ref_count goes 2 -> 1, not zero, returns false
    assert!(stats.exit()); // ref_count goes 1 -> 0, returns true
    stats.reset();
    assert!(!stats.is_active());

    // TimeContext with Drop
    {
        let _ctx = TimeContext::new(&mut stats);
        // _ctx drops here — the Drop impl calls stop()
    }

    // TimeExclude with Drop
    {
        let _excl = TimeExclude::new(&mut stats);
        // _excl drops here — the Drop impl is a no-op
    }
}