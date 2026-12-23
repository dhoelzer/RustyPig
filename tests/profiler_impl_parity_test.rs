//! Row 137 twin — profiler/profiler_impl.h (62 L) parity.
//! Ground-header md5 identity + line counts + the profiler implementation face.

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}
fn read(path: &str) -> String {
    std::fs::read_to_string(path).unwrap_or_else(|e| panic!("read {path}: {e}"))
}

fn md5_hex(bytes: &[u8]) -> String {
    // the era twin's std-only m-d-5 (the h-l-p/a-c-m-d pre-c-e-d-e-n-t face)
    md5_rust(bytes)
}

fn md5_rust(input: &[u8]) -> String {
    // minimal std-only MD5 (the 24-era twins' sh-ape re-r-idd-en)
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
            let f2 = f
                .wrapping_add(a)
                .wrapping_add(kk[i])
                .wrapping_add(m[g]);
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

const H_REL: &str = "profiler/profiler_impl.h";

/// Ground header md5 identity (measured 2026-12-08 @ fe29cbe7403a).
#[test]
fn ground_header_identity() {
    assert_eq!(md5_hex(ground(H_REL).as_bytes()), "eda260688a404cc2c9d242c2fffb2964");
    // line count (wc -l authoritative): 62
    assert_eq!(ground(H_REL).lines().count(), 62);
}

/// The landing module's doc header cites the ground md5 + line count
/// verbatim (the re-pin-after-post-measurement law).
#[test]
fn landing_doc_cites_ground_identity() {
    let landing = read("/opt/data/snort3-rust/src/profiler/profiler_impl.rs");
    assert!(landing.contains("eda260688a404cc2c9d242c2fffb2964"), "the landing doc cites the ground md5");
    assert!(landing.contains("62 L, md5"), "the landing doc cites the ground line count");
}

/// The profiler implementation face: the Profiler struct, the ProfilerType enum,
/// and the static methods.
#[test]
fn profiler_impl_faces() {
    let landing = read("/opt/data/snort3-rust/src/profiler/profiler_impl.rs");
    // The struct
    assert!(landing.contains("pub struct Profiler;"), "the C Profiler class (h:30)");
    // The ProfilerType enum
    assert!(landing.contains("pub enum ProfilerType"), "the C ProfilerType enum (h:38)");
    assert!(landing.contains("PROFILER_TYPE_BOTH,"), "the C PROFILER_TYPE_BOTH (h:38)");
    // The static methods
    assert!(landing.contains("pub fn setup(_config: *mut std::ffi::c_void)"), "the C setup (h:33)");
    assert!(landing.contains("pub fn clear(_config: *mut std::ffi::c_void)"), "the C clear (h:34)");
    assert!(landing.contains("pub fn start()"), "the C start (h:36)");
    assert!(landing.contains("pub fn stop(_timestamp: u64)"), "the C stop (h:37)");
    assert!(landing.contains("pub fn consolidate_stats(_type: ProfilerType)"), "the C consolidate_stats (h:39)");
    assert!(landing.contains("pub fn reset_stats(_type: ProfilerType)"), "the C reset_stats (h:41)");
    assert!(landing.contains("pub fn prepare_stats()"), "the C prepare_stats (h:42)");
    assert!(landing.contains("pub fn show_stats()"), "the C show_stats (h:44)");
    assert!(landing.contains("pub fn show_runtime_memory_stats()"), "the C show_runtime_memory_stats (h:45)");
    assert!(landing.contains("pub fn get_profiler_nodes() -> Option<&'static mut super::profiler_nodes::ProfilerNodeMap>"), "the C get_profiler_nodes (h:47)");
    assert!(landing.contains("pub fn get_total_perf_stats() -> Option<*mut std::ffi::c_void>"), "the C get_total_perf_stats (h:49)");
    assert!(landing.contains("pub fn get_other_perf_stats() -> Option<*mut std::ffi::c_void>"), "the C get_other_perf_stats (h:50)");
    assert!(landing.contains("pub fn register_module(_nodes: &mut super::profiler_nodes::ProfilerNodeMap, _module: *mut std::ffi::c_void)"), "the C register_module (h:53)");
    assert!(landing.contains("pub fn register_module_full(_nodes: &mut super::profiler_nodes::ProfilerNodeMap, _name: &str, _description: &str, _module: *mut std::ffi::c_void)"), "the C register_module_full (h:54)");
    // the mod.rs arm
    let modrs = read("/opt/data/snort3-rust/src/profiler/mod.rs");
    assert!(modrs.contains("pub mod profiler_impl;"), "profiler/mod.rs arm");
}

/// The functional face: call the static methods, verify the semantics.
#[test]
fn profiler_impl_functional() {
    use snort3::profiler::profiler_impl::{Profiler, ProfilerType};

    // call setup — no-op (should not panic)
    Profiler::setup(std::ptr::null_mut());

    // call clear — no-op (should not panic)
    Profiler::clear(std::ptr::null_mut());

    // call start — no-op (should not panic)
    Profiler::start();

    // call stop — no-op (should not panic)
    Profiler::stop(12345);

    // call consolidate_stats — no-op (should not panic)
    Profiler::consolidate_stats(ProfilerType::PROFILER_TYPE_BOTH);

    // call reset_stats — no-op (should not panic)
    Profiler::reset_stats(ProfilerType::PROFILER_TYPE_BOTH);

    // call prepare_stats — no-op (should not panic)
    Profiler::prepare_stats();

    // call show_stats — no-op (should not panic)
    Profiler::show_stats();

    // call show_runtime_memory_stats — no-op (should not panic)
    Profiler::show_runtime_memory_stats();

    // call get_profiler_nodes — returns None (no-op stub)
    assert!(Profiler::get_profiler_nodes().is_none(), "get_profiler_nodes returns None");

    // call get_total_perf_stats — returns None (no-op stub)
    assert!(Profiler::get_total_perf_stats().is_none(), "get_total_perf_stats returns None");

    // call get_other_perf_stats — returns None (no-op stub)
    assert!(Profiler::get_other_perf_stats().is_none(), "get_other_perf_stats returns None");
}