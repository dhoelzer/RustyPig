//! Row 143 twin — profiler/memory_defs.h (111 L) parity.
//! Ground-header md5 identity + line counts + the MemoryStats/MemoryTracker face.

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

const H_REL: &str = "profiler/memory_defs.h";

/// Ground header md5 identity (measured 2026-12-08 @ fe29cbe7403a).
#[test]
fn ground_header_identity() {
    assert_eq!(md5_hex(ground(H_REL).as_bytes()), "4ee6bf7baedad60a686048bb94efd983");
    // line count (wc -l authoritative): 111
    assert_eq!(ground(H_REL).lines().count(), 111);
}

/// The landing module's doc header cites the ground md5 + line count
/// verbatim (the re-pin-after-post-measurement law).
#[test]
fn landing_doc_cites_ground_identity() {
    let landing = read("/opt/data/snort3-rust/src/profiler/memory_defs.rs");
    assert!(landing.contains("4ee6bf7baedad60a686048bb94efd983"), "the landing doc cites the ground md5");
    assert!(landing.contains("111 L, md5"), "the landing doc cites the ground line count");
}

/// The memory definitions face: MemoryStats with four u64 fields and the C
/// operator methods; MemoryTracker with the stats member.
#[test]
fn memory_defs_faces() {
    let landing = read("/opt/data/snort3-rust/src/profiler/memory_defs.rs");
    // MemoryStats struct and its four u64 fields
    assert!(landing.contains("pub struct MemoryStats"), "the C MemoryStats struct (h:25-54)");
    assert!(landing.contains("pub allocs: u64"), "the C allocs field (h:27)");
    assert!(landing.contains("pub deallocs: u64"), "the C deallocs field (h:28)");
    assert!(landing.contains("pub allocated: u64"), "the C allocated field (h:29)");
    assert!(landing.contains("pub deallocated: u64"), "the C deallocated field (h:30)");
    // MemoryStats methods
    assert!(landing.contains("pub fn update_allocs"), "the C MemoryStats::update_allocs (h:32-33)");
    assert!(landing.contains("pub fn update_deallocs"), "the C MemoryStats::update_deallocs (h:35-36)");
    assert!(landing.contains("pub fn reset"), "the C MemoryStats::reset (h:56-62)");
    assert!(landing.contains("pub fn is_set"), "the C MemoryStats::operator bool (h:42-43)");
    // Arithmetic operators
    assert!(landing.contains("impl std::ops::Add for MemoryStats"), "the C MemoryStats::operator+ (h:72-81)");
    assert!(landing.contains("impl std::ops::AddAssign for MemoryStats"), "the C MemoryStats::operator+= (h:83-89)");
    assert!(landing.contains("impl PartialEq<MemoryStats> for MemoryStats"), "the C MemoryStats::operator== (h:64-70)");
    // MemoryTracker struct and methods
    assert!(landing.contains("pub struct MemoryTracker"), "the C MemoryTracker struct (h:88-100)");
    assert!(landing.contains("pub stats: MemoryStats"), "the C stats member (h:90)");
    assert!(landing.contains("pub const fn with_stats"), "the C MemoryTracker(const MemoryStats&) ctor (h:99)");
    // the mod.rs arm
    let modrs = read("/opt/data/snort3-rust/src/profiler/mod.rs");
    assert!(modrs.contains("pub mod memory_defs;"), "profiler/mod.rs arm");
}

/// The functional face: exercise update/reset/operators on both structs.
#[test]
fn memory_defs_functional() {
    use snort3::profiler::memory_defs::{MemoryStats, MemoryTracker};

    // MemoryStats zero ctor
    let mut stats = MemoryStats::zero();
    assert!(!stats.is_set());

    // update_allocs
    stats.update_allocs(128);
    assert_eq!(stats.allocs, 1);
    assert_eq!(stats.allocated, 128);
    assert!(stats.is_set());

    // update_deallocs
    stats.update_deallocs(64);
    assert_eq!(stats.deallocs, 1);
    assert_eq!(stats.deallocated, 64);

    // operator+
    let other = MemoryStats::new(2, 3, 256, 192);
    let sum = stats + other;
    assert_eq!(sum.allocs, 3);
    assert_eq!(sum.deallocs, 4);
    assert_eq!(sum.allocated, 384);
    assert_eq!(sum.deallocated, 256);

    // operator+=
    let mut acc = MemoryStats::zero();
    acc += stats;
    assert_eq!(acc.allocs, 1);
    assert_eq!(acc.allocated, 128);

    // operator== / !=
    assert_eq!(stats, MemoryStats::new(1, 1, 128, 64));
    assert_ne!(stats, other);

    // reset
    stats.reset();
    assert!(!stats.is_set());
    assert_eq!(stats, MemoryStats::zero());

    // MemoryTracker with_stats ctor
    let tracker = MemoryTracker::with_stats(MemoryStats::new(5, 6, 512, 384));
    assert_eq!(tracker.stats.allocs, 5);
    assert_eq!(tracker.stats.deallocated, 384);

    // MemoryTracker reset
    let mut tracker2 = MemoryTracker::new();
    tracker2.update_allocs(1024);
    assert_eq!(tracker2.stats.allocs, 1);
    tracker2.reset();
    assert_eq!(tracker2.stats, MemoryStats::zero());
}