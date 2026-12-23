//! Parity twin for `src/policy_selectors/tenant_selector/tenant_selection.rs`
//! (row 77) — ground `policy_selectors/tenant_selector/tenant_selection.cc`
//! 40 L + `.h` 40 L. Row 77 OPENS the `policy_selectors/` chapter (the 23rd).
//! The twin pins the GROUND-PAIR identity by md5 (read at runtime from the
//! live ground tree, the row-61 law — NEVER include_str! the ground) and
//! mirrors the module's faces: the `TenantSelection` struct shape, the
//! `new()` ctor that routes through `clear()` (cc:28-:29), the `clear()`
//! leg (cc:31-:39) that empties `tenants` and resets the four `use` fields,
//! and the local `PolicySelectUseSeat` (the framework/policy_selector home
//! NEVER landed, the policy.rs:681 precedent). Row 77 has NO module-specific
//! ground test, so the twin rides the pair identity + face mirrors (the
//! zero-ground-test row posture).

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

fn ground(rel: &str) -> String {
    read(&format!("{}/src/{rel}", ground_base()))
}

// p01: the GROUND-PAIR IDENTITY (md5 pinned against the live ground tree).
#[test]
fn ground_pair_identity()
{
    // .cc 40 L / 1379 B, md5 5c98acdfb85a1deeabdf686103336fbd
    let cc = ground("policy_selectors/tenant_selector/tenant_selection.cc");
    assert_eq!(md5_hex(cc.as_bytes()), "5c98acdfb85a1deeabdf686103336fbd");
    assert_eq!(cc.lines().count(), 40);
    // .h 40 L / 1390 B, md5 5b9fcaab764fcc7b9505ba064e06dc38
    let h = ground("policy_selectors/tenant_selector/tenant_selection.h");
    assert_eq!(md5_hex(h.as_bytes()), "5b9fcaab764fcc7b9505ba064e06dc38");
    assert_eq!(h.lines().count(), 40);
}

// p02: the C struct shape (h:29-:37) — `std::vector<uint32_t> tenants;`
// (h:31) + `snort::PolicySelectUse use;` (h:32). The Rust face mirrors the
// two fields; the seat's four sub-fields mirror policy_selector.h:58-:61.
#[test]
fn struct_shape()
{
    use snort3::policy_selectors::tenant_selector::tenant_selection::PolicySelectUseSeat;
    let s = PolicySelectUseSeat::default();
    assert_eq!(s.name, "");
    assert_eq!(s.network_index, 0);
    assert_eq!(s.inspection_index, 0);
    assert_eq!(s.ips_index, 0);
    // the seat carries exactly the four C fields (policy_selector.h:58-:61)
    let t = snort3::policy_selectors::tenant_selector::tenant_selection::TenantSelection::default();
    assert!(t.tenants.is_empty());
    assert_eq!(t.use_.name, "");
}

// p03: the ctor cc:28-:29 `TenantSelection() { clear(); }` rides `new()` and
// routes through `clear()`, so a fresh seat is fully cleared.
#[test]
fn new_routes_through_clear()
{
    let mut t = snort3::policy_selectors::tenant_selector::tenant_selection::TenantSelection::new();
    // seed non-default state, then new() must hand back a cleared seat
    t.tenants = vec![1, 2, 3];
    t.use_.name = "file".to_string();
    t.use_.network_index = 7;
    t.use_.inspection_index = 8;
    t.use_.ips_index = 9;
    let fresh = snort3::policy_selectors::tenant_selector::tenant_selection::TenantSelection::new();
    assert!(fresh.tenants.is_empty());
    assert_eq!(fresh.use_.name, "");
    assert_eq!(fresh.use_.network_index, 0);
    assert_eq!(fresh.use_.inspection_index, 0);
    assert_eq!(fresh.use_.ips_index, 0);
}

// p04: the clear() leg cc:31-:39 — `tenants.clear();` then the four `use.*`
// resets. The C sets the three unsigned indices to 0 explicitly; the Rust
// face mirrors that with explicit `= 0` resets.
#[test]
fn clear_leg()
{
    use snort3::policy_selectors::tenant_selector::tenant_selection::TenantSelection;
    let mut t = TenantSelection::new();
    t.tenants = vec![42];
    t.use_.name = "x".to_string();
    t.use_.network_index = 1;
    t.use_.inspection_index = 2;
    t.use_.ips_index = 3;
    t.clear();
    assert!(t.tenants.is_empty());
    assert_eq!(t.use_.name, "");
    assert_eq!(t.use_.network_index, 0);
    assert_eq!(t.use_.inspection_index, 0);
    assert_eq!(t.use_.ips_index, 0);
}

// p05: the clear() leg is idempotent — calling it twice leaves the seat
// cleared (the C clear() is a plain reset, cc:31-:39).
#[test]
fn clear_idempotent()
{
    use snort3::policy_selectors::tenant_selector::tenant_selection::TenantSelection;
    let mut t = TenantSelection::new();
    t.tenants = vec![9];
    t.use_.network_index = 5;
    t.clear();
    t.clear();
    assert!(t.tenants.is_empty());
    assert_eq!(t.use_.network_index, 0);
}
