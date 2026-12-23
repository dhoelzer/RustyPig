// tests/address_space_selection_parity_test.rs -- row 78 parity twin.
// Ground pair: policy_selectors/address_space_selector/address_space_selection.cc
// (40 L / 1415 B, md5 eae363f5b31b2e1d41f7997f4acaec85) +
// address_space_selection.h (40 L / 1434 B, md5 2a0499a286d42e9f245a4b84211d5bff).
// Row 78 is the SECOND policy_selectors/ row (row 77 opened the chapter); the
// module mirrors the C struct (h:29-:37) and the ctor/clear legs (cc:28-:29,
// cc:31-:39) VERBATIM. `use` (h:32) rides the row-77 ONE-HOME
// PolicySelectUseSeat (imported from the tenant_selector home).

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

use snort3::policy_selectors::address_space_selector::address_space_selection::AddressSpaceSelection;

/// The ground pair identity pin: the C++ sources must still match the md5s
/// the module cites.
#[test]
fn ground_pair_identity() {
    assert_eq!(
        md5_hex(ground("policy_selectors/address_space_selector/address_space_selection.cc").as_bytes()),
        "eae363f5b31b2e1d41f7997f4acaec85"
    );
    assert_eq!(
        md5_hex(ground("policy_selectors/address_space_selector/address_space_selection.h").as_bytes()),
        "2a0499a286d42e9f245a4b84211d5bff"
    );
}

/// struct_shape mirrors h:29-:37: the C struct carries exactly `addr_spaces`
/// (std::vector<uint32_t>, h:31) and `use` (snort::PolicySelectUse, h:32); the
/// Rust face rides `addr_spaces: Vec<u32>` and the row-77 ONE-HOME
/// `PolicySelectUseSeat` as `use_` (C `use` is a Rust keyword).
#[test]
fn struct_shape() {
    let s = AddressSpaceSelection::default();
    assert!(s.addr_spaces.is_empty(), "addr_spaces defaults to the empty vector (h:31)");
    // The seat's four fields mirror policy_selector.h:58-:61 (String + 3 unsigned).
    assert!(s.use_.name.is_empty(), "use.name defaults empty (policy_selector.h:58)");
    assert_eq!(s.use_.network_index, 0, "use.network_index defaults 0 (h:59)");
    assert_eq!(s.use_.inspection_index, 0, "use.inspection_index defaults 0 (h:60)");
    assert_eq!(s.use_.ips_index, 0, "use.ips_index defaults 0 (h:61)");
}

/// new_routes_through_clear: the C ctor (cc:28-:29) is `{ clear(); }` -- the
/// Rust `new()` must route through `clear()` and land the same cleared state.
#[test]
fn new_routes_through_clear() {
    let s = AddressSpaceSelection::new();
    assert!(s.addr_spaces.is_empty());
    assert!(s.use_.name.is_empty());
    assert_eq!(s.use_.network_index, 0);
    assert_eq!(s.use_.inspection_index, 0);
    assert_eq!(s.use_.ips_index, 0);
}

/// clear_leg mirrors cc:31-:39: `addr_spaces.clear();` then the four `use.*`
/// resets. Populate both fields, clear, and assert the reset state.
#[test]
fn clear_leg() {
    let mut s = AddressSpaceSelection::new();
    s.addr_spaces.push(1);
    s.addr_spaces.push(2);
    s.use_.name = "file-x".to_string();
    s.use_.network_index = 7;
    s.use_.inspection_index = 8;
    s.use_.ips_index = 9;
    s.clear();
    assert!(s.addr_spaces.is_empty(), "cc:33 addr_spaces.clear()");
    assert!(s.use_.name.is_empty(), "cc:35 use.name.clear()");
    assert_eq!(s.use_.network_index, 0, "cc:36 use.network_index = 0");
    assert_eq!(s.use_.inspection_index, 0, "cc:37 use.inspection_index = 0");
    assert_eq!(s.use_.ips_index, 0, "cc:38 use.ips_index = 0");
}

/// clear_idempotent: clearing twice leaves the same cleared state (the C
/// clear() is idempotent on an already-cleared struct).
#[test]
fn clear_idempotent() {
    let mut s = AddressSpaceSelection::new();
    s.clear();
    let once = (s.addr_spaces.len(), s.use_.name.clone(), s.use_.network_index, s.use_.inspection_index, s.use_.ips_index);
    s.clear();
    let twice = (s.addr_spaces.len(), s.use_.name, s.use_.network_index, s.use_.inspection_index, s.use_.ips_index);
    assert_eq!(once, twice, "clear() is idempotent");
}
