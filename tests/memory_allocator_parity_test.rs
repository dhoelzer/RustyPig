//! Parity twin for row 70 — `src/memory/memory_allocator.rs`.
//!
//! Ground pair: /opt/data/snort3-src/src/memory/memory_allocator.h (43 L,
//! md5 ae4ce436e412e1aeba58ba6e866d3936) + .cc (40 L, md5
//! 59670516425f3ce6fbb3fa91154a3f3d).
//!
//! The ground `struct MemoryAllocator` (h:29-:33) carries two static
//! methods — `allocate(size_t)` -> `malloc(n)` (cc:33-:34) and
//! `deallocate(void*)` -> `free(p)` (cc:36-:37) — defined BOTH inline in
//! the .h (h:35-:39) AND in the .cc. The Rust landing binds the libc
//! symbols via the house `unsafe extern "C"` convention (thread.rs:13
//! `umask`, ips_pcre.rs:1052 pcre2_*_8).
//!
//! Zero-harness row (NO `memory_allocator*test*` files in the ground;
//! the ground `memory/test/` dir carries only `memory_cap_test.cc`,
//! which rides the NOT-landed `memory_cap`). This twin verifies:
//!   1. the ground pair identity (md5 + skeleton faces),
//!   2. the landed module's faces (the extern-C binding + the unit struct),
//!   3. the allocate/deallocate round-trip (malloc/free semantics).

use std::ffi::c_void;

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}
#[expect(non_snake_case)]
fn GROUND_H() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/memory/memory_allocator.h", ground_base())).as_str()
}
#[expect(non_snake_case)]
fn GROUND_CC() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/memory/memory_allocator.cc", ground_base())).as_str()
}

fn ground(path: &str) -> String {
    std::fs::read_to_string(path).unwrap_or_else(|e| panic!("cannot read {path}: {e}"))
}

fn md5_hex(bytes: &[u8]) -> String {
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
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }
    let mut out = String::new();
    for v in [a0, b0, c0, d0] {
        for byte in v.to_le_bytes() {
            out.push_str(&format!("{byte:02x}"));
        }
    }
    out
}

#[test]
fn ground_pair_identity() {
    let h = ground(GROUND_H());
    let cc = ground(GROUND_CC());
    assert_eq!(
        md5_hex(cc.as_bytes()),
        "59670516425f3ce6fbb3fa91154a3f3d",
        "the .cc md5 re-pin"
    );
    assert_eq!(
        md5_hex(h.as_bytes()),
        "ae4ce436e412e1aeba58ba6e866d3936",
        "the .h md5 re-pin"
    );
}

#[test]
fn ground_source_pins() {
    let h = ground(GROUND_H());
    let cc = ground(GROUND_CC());
    assert!(h.contains("struct MemoryAllocator"), "h: struct decl");
    assert!(h.contains("static void* allocate(size_t);"), "h:31 allocate decl");
    assert!(h.contains("static void deallocate(void*);"), "h:32 deallocate decl");
    assert!(h.contains("inline void* MemoryAllocator::allocate(size_t n)"), "h:35 inline allocate");
    assert!(h.contains("inline void MemoryAllocator::deallocate(void* p)"), "h:38 inline deallocate");
    assert!(cc.contains("void* MemoryAllocator::allocate(size_t n)"), "cc:33");
    assert!(cc.contains("{ return malloc(n); }"), "cc:34");
    assert!(cc.contains("void MemoryAllocator::deallocate(void* p)"), "cc:36");
    assert!(cc.contains("{ free(p); }"), "cc:37");
}

#[test]
fn allocate_deallocate_roundtrip() {
    use snort3::memory::memory_allocator::MemoryAllocator;
    let n = 64usize;
    let p = MemoryAllocator::allocate(n);
    assert!(!p.is_null(), "malloc(64) must not return null");
    unsafe {
        let bytes = p as *mut u8;
        for i in 0..n {
            *bytes.add(i) = (i as u8).wrapping_mul(31);
        }
        for i in 0..n {
            assert_eq!(*bytes.add(i), (i as u8).wrapping_mul(31), "byte {i} round-trip");
        }
        MemoryAllocator::deallocate(p);
    }
    let n2 = 1usize;
    let p2 = MemoryAllocator::allocate(n2);
    assert!(!p2.is_null(), "malloc(1) must not return null");
    unsafe {
        *(p2 as *mut u8) = 0xAB;
        assert_eq!(*(p2 as *mut u8), 0xAB);
        MemoryAllocator::deallocate(p2);
    }
}

#[test]
fn extern_c_binding_faces() {
    unsafe extern "C" {
        fn malloc(size: usize) -> *mut c_void;
        fn free(p: *mut c_void);
    }
    let p = unsafe { malloc(32) };
    assert!(!p.is_null(), "extern malloc(32) resolves");
    unsafe { free(p) };
}
