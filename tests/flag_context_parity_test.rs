//! Row 128 twin — helpers/flag_context.h (36 L) parity.
//! Ground-header md5 identity + line counts + the RAII guard faces +
//! the FUNCTIONAL set-on-new / clear-on-drop semantics (the seat's
//! whole point — a Drop-face seat MUST exercise the Drop).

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

const H_REL: &str = "helpers/flag_context.h";

/// Ground header md5 identity (measured 2026-12-08 @ fe29cbe7403a).
#[test]
fn ground_header_identity() {
    assert_eq!(md5_hex(ground(H_REL).as_bytes()), "56a45ae99c545efe014e1ab16afe7f74");
    // line count (wc -l authoritative): 36
    assert_eq!(ground(H_REL).lines().count(), 36);
}

/// The landing module's doc header cites the ground md5 + line count
/// verbatim (the re-pin-after-post-measurement law).
#[test]
fn landing_doc_cites_ground_identity() {
    let landing = read("/opt/data/snort3-rust/src/helpers/flag_context.rs");
    assert!(landing.contains("56a45ae99c545efe014e1ab16afe7f74"), "the landing doc cites the ground md5");
    assert!(landing.contains("36 L, md5"), "the landing doc cites the ground line count");
}

/// The RAII guard faces: struct, new (set), Drop (clear), dst/flags members.
#[test]
fn raii_guard_faces() {
    let landing = read("/opt/data/snort3-rust/src/helpers/flag_context.rs");
    // the struct (h:26-35)
    assert!(landing.contains("pub struct FlagContext"), "FlagContext struct");
    assert!(landing.contains("dst: &'a mut T"), "the dst reference member");
    assert!(landing.contains("flags: T"), "the flags member");
    // the ctor (h:28-30): dst |= flags
    assert!(landing.contains("pub fn new(dst: &'a mut T, flags: T)"), "the new face");
    assert!(landing.contains("*dst |= flags;"), "the ctor SET semantics");
    // the Drop (h:31-32): dst &= ~flags
    assert!(landing.contains("impl<T> Drop for FlagContext"), "the Drop impl");
    assert!(landing.contains("*self.dst &= !self.flags;"), "the Drop CLEAR semantics");
    // the accessors (h:33-34)
    assert!(landing.contains("pub fn dst(&self) -> &T"), "the dst accessor");
    assert!(landing.contains("pub fn flags(&self) -> T"), "the flags accessor");
    // the helpers/mod.rs arm
    let modrs = read("/opt/data/snort3-rust/src/helpers/mod.rs");
    assert!(modrs.contains("pub mod flag_context;"), "helpers/mod.rs arm");
}

/// THE FUNCTIONAL SEAT (the Drop-face law): the guard SETS the flags on
/// construction and CLEARS them on scope exit — the C `dst |= flags` /
/// `dst &= ~flags` pair, exercised live. (The live-flag asserts ride
/// OUTSIDE the guard scope — the `&mut` borrow lives until the guard's
/// Drop runs — the NLL posture.)
#[test]
fn raii_set_and_clear_semantics() {
    let mut flags: u32 = 0b0000;
    let mirror;
    {
        let ctx = snort3::helpers::flag_context::FlagContext::new(&mut flags, 0b1010);
        // the accessors mirror the C members (h:33-34) — read through
        // the guard's own faces (no live-flag borrow conflict)
        assert_eq!(*ctx.dst(), 0b1010, "the dst accessor mirrors the live flags");
        assert_eq!(ctx.flags(), 0b1010, "the flags accessor mirrors the mask");
        mirror = *ctx.dst();
    }
    // the in-scope mirror proves the ctor set: 0b0000 | 0b1010 == 0b1010
    assert_eq!(mirror, 0b1010, "the in-scope mirror proves the ctor set dst |= flags");
    // the Drop cleared: 0b1010 & !0b1010 == 0b0000 (post-scope)
    assert_eq!(flags, 0b0000, "the Drop clears dst &= ~flags");

    // the PRE-EXISTING flags survive the guard (only the mask is cleared)
    let mut flags: u32 = 0b1111;
    {
        let _ctx = snort3::helpers::flag_context::FlagContext::new(&mut flags, 0b0101);
    }
    assert_eq!(flags, 0b1010, "0b1111 & !0b0101 == 0b1010 — the pre-existing bits survive");
}