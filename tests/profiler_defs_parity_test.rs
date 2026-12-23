//! Row 147 twin — profiler/profiler_defs.h (176 L) parity.
//! Ground-header md5 identity + line counts + the ProfilerType/ProfilerConfig/ProfileStats/ProfileContext face.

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

const H_REL: &str = "profiler/profiler_defs.h";

/// Ground header md5 identity (measured 2026-12-08 @ fe29cbe7403a).
#[test]
fn ground_header_identity() {
    assert_eq!(md5_hex(ground(H_REL).as_bytes()), "40df2bc88451b0fd905414c95b8d831c");
    // line count (wc -l authoritative): 176
    assert_eq!(ground(H_REL).lines().count(), 176);
}

/// The landing module's doc header cites the ground md5 + line count
/// verbatim (the re-pin-after-post-measurement law).
#[test]
fn landing_doc_cites_ground_identity() {
    let landing = read("/opt/data/snort3-rust/src/profiler/profiler_defs.rs");
    assert!(landing.contains("40df2bc88451b0fd905414c95b8d831c"), "the landing doc cites the ground md5");
    assert!(landing.contains("176 L, md5"), "the landing doc cites the ground line count");
}

/// The profiler definitions face: ProfilerType enum, ProfilerConfig struct,
/// ProfileStats struct with operators, ProfileContext class with Drop,
/// NoMemContext, ProfileDisabled, and get_profile_stats_fn type alias.
#[test]
fn profiler_defs_faces() {
    let landing = read("/opt/data/snort3-rust/src/profiler/profiler_defs.rs");
    // ProfilerType enum
    assert!(landing.contains("pub enum ProfilerType"), "the C ProfilerType enum (h:38-42)");
    assert!(landing.contains("PROFILER_TYPE_TIME"), "the C PROFILER_TYPE_TIME variant (h:40)");
    assert!(landing.contains("PROFILER_TYPE_MEMORY"), "the C PROFILER_TYPE_MEMORY variant (h:41)");
    assert!(landing.contains("PROFILER_TYPE_BOTH"), "the C PROFILER_TYPE_BOTH variant (h:42)");
    // ProfilerConfig struct
    assert!(landing.contains("pub struct ProfilerConfig"), "the C snort::ProfilerConfig struct (h:44-48)");
    assert!(landing.contains("pub time:"), "the C time field (h:45)");
    assert!(landing.contains("pub rule:"), "the C rule field (h:46)");
    assert!(landing.contains("pub memory:"), "the C memory field (h:47)");
    // ProfileStats struct and methods
    assert!(landing.contains("pub struct ProfileStats"), "the C snort::ProfileStats struct (h:50-80)");
    assert!(landing.contains("pub fn reset"), "the C ProfileStats::reset method (h:55-58)");
    assert!(landing.contains("pub fn reset_time"), "the C ProfileStats::reset_time method (h:60-62)");
    // ProfileContext struct and Drop impl
    assert!(landing.contains("pub struct ProfileContext"), "the C snort::ProfileContext class (h:94-136)");
    assert!(landing.contains("impl Drop for ProfileContext"), "the C ProfileContext destructor (h:103-107)");
    // NoMemContext struct
    assert!(landing.contains("pub struct NoMemContext"), "the C snort::NoMemContext class (h:140-147)");
    // ProfileDisabled struct
    assert!(landing.contains("pub struct ProfileDisabled"), "the C snort::ProfileDisabled class (h:149-153)");
    // get_profile_stats_fn type alias
    assert!(landing.contains("pub type GetProfileStatsFn"), "the C snort::get_profile_stats_fn type (h:138)");
    // the mod.rs arm
    let modrs = read("/opt/data/snort3-rust/src/profiler/mod.rs");
    assert!(modrs.contains("pub mod profiler_defs;"), "profiler/mod.rs arm");
}

/// The functional face: construct ProfilerConfig with Default, exercise
/// ProfileStats methods, ProfileContext with Drop, NoMemContext, and ProfileDisabled.
#[test]
fn profiler_defs_functional() {
    use snort3::profiler::profiler_defs::{
        ProfileContext, ProfileDisabled, ProfileStats, ProfilerConfig, ProfilerType, NoMemContext
    };

    // ProfilerType enum
    assert_eq!(ProfilerType::PROFILER_TYPE_TIME as u32, 0);
    assert_eq!(ProfilerType::PROFILER_TYPE_MEMORY as u32, 1);
    assert_eq!(ProfilerType::PROFILER_TYPE_BOTH as u32, 2);

    // ProfilerConfig with Default
    let config = ProfilerConfig::default();
    assert!(config.time.is_null());
    assert!(config.rule.is_null());
    assert!(config.memory.is_null());

    // ProfileStats with methods
    let mut stats = ProfileStats::default();
    stats.reset();
    stats.reset_time();

    // ProfileContext with Drop
    {
        let _ctx = ProfileContext::new(&stats);
        // _ctx drops here — the Drop impl is a no-op
    }

    // NoMemContext
    let _no_mem = NoMemContext::new(&stats);

    // ProfileDisabled
    let _disabled = ProfileDisabled::new(&stats);
}