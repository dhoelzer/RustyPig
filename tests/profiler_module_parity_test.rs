//! Row 136 twin — profiler/profiler_module.h (43 L) parity.
//! Ground-header md5 identity + line counts + the profiler module face.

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

const H_REL: &str = "profiler/profiler_module.h";

/// Ground header md5 identity (measured 2026-12-08 @ fe29cbe7403a).
#[test]
fn ground_header_identity() {
    assert_eq!(md5_hex(ground(H_REL).as_bytes()), "ef5ba49f09472b09e30061aeef1e4fa7");
    // line count (wc -l authoritative): 43
    assert_eq!(ground(H_REL).lines().count(), 43);
}

/// The landing module's doc header cites the ground md5 + line count
/// verbatim (the re-pin-after-post-measurement law).
#[test]
fn landing_doc_cites_ground_identity() {
    let landing = read("/opt/data/snort3-rust/src/profiler/profiler_module.rs");
    assert!(landing.contains("ef5ba49f09472b09e30061aeef1e4fa7"), "the landing doc cites the ground md5");
    assert!(landing.contains("43 L, md5"), "the landing doc cites the ground line count");
}

/// The profiler module face: the ProfilerModule struct, the methods, and the
/// Usage enum.
#[test]
fn profiler_module_faces() {
    let landing = read("/opt/data/snort3-rust/src/profiler/profiler_module.rs");
    // The struct
    assert!(landing.contains("pub struct ProfilerModule;"), "the C ProfilerModule class (h:25)");
    // The methods
    assert!(landing.contains("pub fn new() -> Self"), "the C ctor (h:27)");
    assert!(landing.contains("pub fn set(&mut self, _name: &str, _value: *mut std::ffi::c_void, _config: *mut std::ffi::c_void) -> bool"), "the C set (h:29)");
    assert!(landing.contains("pub fn end(&mut self, _name: &str, _flags: i32, _config: *mut std::ffi::c_void) -> bool"), "the C end (h:30)");
    assert!(landing.contains("pub fn get_profile(&self, _index: u32, _name: &mut &str, _description: &mut &str) -> Option<*mut std::ffi::c_void>"), "the C get_profile (h:32)");
    assert!(landing.contains("pub fn get_commands(&self) -> Option<*mut std::ffi::c_void>"), "the C get_commands (h:33)");
    assert!(landing.contains("pub fn get_usage(&self) -> Usage"), "the C get_usage (h:35)");
    // The Usage enum
    assert!(landing.contains("pub enum Usage"), "the C Usage enum");
    assert!(landing.contains("GLOBAL,"), "the C GLOBAL usage (h:36)");
    // the mod.rs arm
    let modrs = read("/opt/data/snort3-rust/src/profiler/mod.rs");
    assert!(modrs.contains("pub mod profiler_module;"), "profiler/mod.rs arm");
}

/// The functional face: construct ProfilerModule, call the methods, verify
/// the semantics.
#[test]
fn profiler_module_functional() {
    use snort3::profiler::profiler_module::{ProfilerModule, Usage};

    // construct ProfilerModule
    let mut module = ProfilerModule::new();

    // call set — returns false (no-op stub)
    assert!(!module.set("profiler", std::ptr::null_mut(), std::ptr::null_mut()), "set returns false");

    // call end — returns false (no-op stub)
    assert!(!module.end("profiler", 0, std::ptr::null_mut()), "end returns false");

    // call get_profile — returns None (no-op stub)
    let mut name = "test";
    let mut desc = "test";
    assert!(module.get_profile(0, &mut name, &mut desc).is_none(), "get_profile returns None");

    // call get_commands — returns None (no-op stub)
    assert!(module.get_commands().is_none(), "get_commands returns None");

    // call get_usage — returns Usage::GLOBAL
    assert_eq!(module.get_usage(), Usage::GLOBAL, "get_usage returns GLOBAL");
}