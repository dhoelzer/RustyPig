//! Row 129 twin — framework/lua_api.h (47 L) parity.
//! Ground-header md5 identity + line counts + the Lua-plugin API faces +
//! the ctor face (the C protected ctor rides the Rust `new`).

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

const H_REL: &str = "framework/lua_api.h";

/// Ground header md5 identity (measured 2026-12-08 @ fe29cbe7403a).
#[test]
fn ground_header_identity() {
    assert_eq!(md5_hex(ground(H_REL).as_bytes()), "84f1801ebd6f2436138b540c8d44b0bd");
    // line count (wc -l authoritative): 47
    assert_eq!(ground(H_REL).lines().count(), 47);
}

/// The landing module's doc header cites the ground md5 + line count
/// verbatim (the re-pin-after-post-measurement law).
#[test]
fn landing_doc_cites_ground_identity() {
    let landing = read("/opt/data/snort3-rust/src/framework/lua_api.rs");
    assert!(landing.contains("84f1801ebd6f2436138b540c8d44b0bd"), "the landing doc cites the ground md5");
    assert!(landing.contains("47 L, md5"), "the landing doc cites the ground line count");
}

/// The Lua-plugin API faces: struct, name/chunk members, get_base slot,
/// the C protected ctor riding the Rust `new`.
#[test]
fn lua_api_faces() {
    let landing = read("/opt/data/snort3-rust/src/framework/lua_api.rs");
    // the struct (h:30-45)
    assert!(landing.contains("pub struct LuaApi"), "LuaApi struct");
    assert!(landing.contains("pub name: String"), "the C name member");
    assert!(landing.contains("pub chunk: String"), "the C chunk member");
    assert!(landing.contains("pub base_api: Option<usize>"), "the C get_base() slot (fold posture)");
    // the ctor (h:43-44)
    assert!(landing.contains("pub fn new(name: &str, chunk: &str)"), "the new face");
    // the get_base accessor (h:37)
    assert!(landing.contains("pub fn get_base(&self) -> Option<usize>"), "the get_base face");
    // the framework/mod.rs arm
    let modrs = read("/opt/data/snort3-rust/src/framework/mod.rs");
    assert!(modrs.contains("pub mod lua_api;"), "framework/mod.rs arm");
}

/// The functional face: the ctor sets name/chunk; get_base() is null by
/// default; the base slot can carry a pointer value (the fold posture).
#[test]
fn lua_api_functional() {
    let api = snort3::framework::lua_api::LuaApi::new("my_script", "print('hi')");
    assert_eq!(api.name, "my_script", "the C name member mirrors");
    assert_eq!(api.chunk, "print('hi')", "the C chunk member mirrors");
    assert_eq!(api.get_base(), None, "the C get_base() null face mirrors (None slot)");
    let mut api2 = snort3::framework::lua_api::LuaApi::new("x", "y");
    api2.base_api = Some(0xdead_beef);
    assert_eq!(api2.get_base(), Some(0xdead_beef), "the base slot rides a pointer value");
}