//! Row 144 twin — profiler/memory_profiler_defs.h (72 L) parity.
//! Ground-header md5 identity + line counts + the MemoryProfilerConfig/MemoryContext/MemoryExclude face.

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

const H_REL: &str = "profiler/memory_profiler_defs.h";

/// Ground header md5 identity (measured 2026-12-08 @ fe29cbe7403a).
#[test]
fn ground_header_identity() {
    assert_eq!(md5_hex(ground(H_REL).as_bytes()), "0b66567d2118f7e39bf03fbd27c57fa3");
    // line count (wc -l authoritative): 72
    assert_eq!(ground(H_REL).lines().count(), 72);
}

/// The landing module's doc header cites the ground md5 + line count
/// verbatim (the re-pin-after-post-measurement law).
#[test]
fn landing_doc_cites_ground_identity() {
    let landing = read("/opt/data/snort3-rust/src/profiler/memory_profiler_defs.rs");
    assert!(landing.contains("0b66567d2118f7e39bf03fbd27c57fa3"), "the landing doc cites the ground md5");
    assert!(landing.contains("72 L, md5"), "the landing doc cites the ground line count");
}

/// The memory profiler definitions face: MemoryProfilerConfig with Sort enum,
/// MemoryContext and MemoryExclude with Drop impls.
#[test]
fn memory_profiler_defs_faces() {
    let landing = read("/opt/data/snort3-rust/src/profiler/memory_profiler_defs.rs");
    // MemoryProfilerConfig struct and Sort enum
    assert!(landing.contains("pub enum Sort"), "the C MemoryProfilerConfig::Sort enum (h:28-33)");
    assert!(landing.contains("SORT_NONE"), "the C SORT_NONE variant (h:30)");
    assert!(landing.contains("SORT_ALLOCATIONS"), "the C SORT_ALLOCATIONS variant (h:31)");
    assert!(landing.contains("SORT_TOTAL_USED"), "the C SORT_TOTAL_USED variant (h:32)");
    assert!(landing.contains("SORT_AVG_ALLOCATION"), "the C SORT_AVG_ALLOCATION variant (h:33)");
    assert!(landing.contains("pub struct MemoryProfilerConfig"), "the C MemoryProfilerConfig struct (h:26-37)");
    assert!(landing.contains("pub sort: Sort"), "the C sort field (h:34)");
    assert!(landing.contains("pub show: bool"), "the C show field (h:36)");
    assert!(landing.contains("pub count: u32"), "the C count field (h:37)");
    assert!(landing.contains("pub max_depth: i32"), "the C max_depth field (h:38)");
    assert!(landing.contains("pub dump_file_size: u64"), "the C dump_file_size field (h:39)");
    // MemoryContext struct and Drop impl
    assert!(landing.contains("pub struct MemoryContext"), "the C snort::MemoryContext class (h:42-52)");
    assert!(landing.contains("impl Drop for MemoryContext"), "the C MemoryContext destructor (h:46)");
    // MemoryExclude struct and Drop impl
    assert!(landing.contains("pub struct MemoryExclude"), "the C snort::MemoryExclude class (h:54-64)");
    assert!(landing.contains("impl Drop for MemoryExclude"), "the C MemoryExclude destructor (h:58)");
    // the mod.rs arm
    let modrs = read("/opt/data/snort3-rust/src/profiler/mod.rs");
    assert!(modrs.contains("pub mod memory_profiler_defs;"), "profiler/mod.rs arm");
}

/// The functional face: construct MemoryProfilerConfig with Default, exercise
/// MemoryContext and MemoryExclude with Drop.
#[test]
fn memory_profiler_defs_functional() {
    use snort3::profiler::memory_profiler_defs::{MemoryContext, MemoryExclude, MemoryProfilerConfig, Sort};

    // MemoryProfilerConfig with Default
    let config = MemoryProfilerConfig::default();
    assert_eq!(config.sort, Sort::SORT_TOTAL_USED);
    assert!(!config.show);
    assert_eq!(config.count, 0);
    assert_eq!(config.max_depth, -1);
    assert_eq!(config.dump_file_size, 0);

    // MemoryContext with Drop
    let tracker = std::ptr::null_mut::<std::ffi::c_void>();
    {
        let _ctx = MemoryContext::new(tracker);
        // _ctx drops here — the Drop impl is a no-op
    }

    // MemoryExclude with Drop
    {
        let _excl = MemoryExclude::new(tracker);
        // _excl drops here — the Drop impl is a no-op
    }
}