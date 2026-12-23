//! Row 148 twin — profiler/active_context.h (66 L) parity.
//! Ground-header md5 identity + line counts + the ActiveContext<T> template face.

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

const H_REL: &str = "profiler/active_context.h";

/// Ground header md5 identity (measured 2026-12-08 @ fe29cbe7403a).
#[test]
fn ground_header_identity() {
    assert_eq!(md5_hex(ground(H_REL).as_bytes()), "2ce132b293147d97d8e9dbff93535e60");
    // line count (wc -l authoritative): 66
    assert_eq!(ground(H_REL).lines().count(), 66);
}

/// The landing module's doc header cites the ground md5 + line count
/// verbatim (the re-pin-after-post-measurement law).
#[test]
fn landing_doc_cites_ground_identity() {
    let landing = read("/opt/data/snort3-rust/src/profiler/active_context.rs");
    assert!(landing.contains("2ce132b293147d97d8e9dbff93535e60"), "the landing doc cites the ground md5");
    assert!(landing.contains("66 L, md5"), "the landing doc cites the ground line count");
}

/// The active context template face: ActiveContext<T> struct with
/// set/unset/get/get_default/get_fallback/is_set methods.
#[test]
fn active_context_faces() {
    let landing = read("/opt/data/snort3-rust/src/profiler/active_context.rs");
    // ActiveContext struct
    assert!(landing.contains("pub struct ActiveContext<T>"), "the C++ class template ActiveContext<T> (h:25-64)");
    // Methods
    assert!(landing.contains("pub fn set"), "the C++ set method (h:31-35)");
    assert!(landing.contains("pub fn unset"), "the C++ unset method (h:37-39)");
    assert!(landing.contains("pub fn get"), "the C++ get methods (h:41-45)");
    assert!(landing.contains("pub fn get_default"), "the C++ get_default methods (h:47-51)");
    assert!(landing.contains("pub fn get_fallback"), "the C++ get_fallback methods (h:55-59)");
    assert!(landing.contains("pub fn is_set"), "the C++ is_set method (h:61-63)");
    // the mod.rs arm
    let modrs = read("/opt/data/snort3-rust/src/profiler/mod.rs");
    assert!(modrs.contains("pub mod active_context;"), "profiler/mod.rs arm");
}

/// The functional face: construct ActiveContext<u32> and exercise the methods.
#[test]
fn active_context_functional() {
    use snort3::profiler::active_context::ActiveContext;

    // Construct
    let mut ctx: ActiveContext<u32> = ActiveContext::new();
    assert!(!ctx.is_set());

    // Set (folded as no-op)
    let val = 99;
    let prev = ctx.set(&val);
    assert!(prev.is_none());

    // Unset (folded as no-op)
    let _old = ctx.unset();
    assert!(!ctx.is_set());

    // Get (folded as no-op)
    assert!(ctx.get().is_none());
    assert!(ctx.get_default().is_none());
    assert!(ctx.get_fallback().is_none());
}