// http_msg_start_parity_test.rs — row 906 twin.
// Ground: http_msg_start.h 65 L / 2716 B / md5 fc5d7a47e9b2c0525442edab4cb16d74;
// http_msg_start.cc 123 L / 4216 B / md5 a0c04da8621c6db78e270615c9b587b8.

use std::fs;
use std::path::Path;

// ---------------------------------------------------------------------------
// house MD5 block (spliced from tests/ssl_flow_data_parity_test.rs)
// ---------------------------------------------------------------------------
fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}
fn read(p: &Path) -> Vec<u8> {
    fs::read(p).expect("read ground")
}

fn md5_hex(bytes: &[u8]) -> String {
    // house std-only MD5 (no md5 crate; the house-md5 law)
    fn md5_rust(input: &[u8]) -> [u8; 16] {
        let mut s = [0x67452301u32, 0xefcdab89, 0x98badcfe, 0x10325476];
        let mut msg = input.to_vec();
        let bit_len = (msg.len() as u64) * 8;
        msg.push(0x80);
        while msg.len() % 64 != 56 {
            msg.push(0);
        }
        msg.extend_from_slice(&bit_len.to_le_bytes());
        const K: [u32; 64] = [
            0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613,
            0xfd469501, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193,
            0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d,
            0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
            0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122,
            0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa,
            0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244,
            0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
            0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb,
            0xeb86d391,
        ];
        const S: [u32; 64] = [
            7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20,
            5, 9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
            6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
        ];
        for chunk in msg.chunks(64) {
            let mut m = [0u32; 16];
            for i in 0..16 {
                m[i] = u32::from_le_bytes([
                    chunk[i * 4],
                    chunk[i * 4 + 1],
                    chunk[i * 4 + 2],
                    chunk[i * 4 + 3],
                ]);
            }
            let (mut a, mut b, mut c, mut d) = (s[0], s[1], s[2], s[3]);
            for i in 0..64 {
                let (f, g) = match i {
                    0..=15 => ((b & c) | ((!b) & d), i),
                    16..=31 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                    32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                    _ => (c ^ (b | (!d)), (7 * i) % 16),
                };
                let tmp = d;
                d = c;
                c = b;
                b = b
                    .wrapping_add(
                        a
                            .wrapping_add(f)
                            .wrapping_add(K[i])
                            .wrapping_add(m[g])
                            .rotate_left(S[i]),
                    );
                a = tmp;
            }
            s[0] = s[0].wrapping_add(a);
            s[1] = s[1].wrapping_add(b);
            s[2] = s[2].wrapping_add(c);
            s[3] = s[3].wrapping_add(d);
        }
        let mut out = [0u8; 16];
        for i in 0..4 {
            out[i * 4..i * 4 + 4].copy_from_slice(&s[i].to_le_bytes());
        }
        out
    }
    md5_rust(bytes)
        .iter()
        .map(|b| format!("{:02x}", b))
        .collect()
}


#[expect(non_snake_case)]
fn GROUND_DIR() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/managers", ground_base())).as_str()
}

#[test]
fn ground_header_identity() {
    let path = format!("{}/policy_selector_manager.h", GROUND_DIR());
    let bytes = read(std::path::Path::new(&path));
    assert_eq!(md5_hex(&bytes), "e00657c26933800c8bc172944c700fd8", "policy_selector_manager.h md5");
    let text = String::from_utf8_lossy(&bytes);
    assert_eq!(text.lines().count(), 44, "policy_selector_manager.h line count");
}

#[test]
fn ground_cc_identity() {
    let path = format!("{}/policy_selector_manager.cc", GROUND_DIR());
    let bytes = read(std::path::Path::new(&path));
    assert_eq!(md5_hex(&bytes), "5f9e543820d7b4fd91708dde5394e416", "policy_selector_manager.cc md5");
    let text = String::from_utf8_lossy(&bytes);
    assert_eq!(text.lines().count(), 76, "policy_selector_manager.cc line count");
}

#[test]
fn policy_selector_manager_get_interface_null_returns_null() {
    // cc:60-:61 get_interface(null) -> null (null guard). U41: the non-null leg
    // now returns a typed PsPlugIntf pin (covered below).
    assert!(snort3::managers::policy_selector_manager::PolicySelectorManager::get_interface(std::ptr::null_mut()).is_null(), "get_interface(null) should return null");
}

#[test]
fn policy_selector_manager_print_config_no_panic() {
    snort3::managers::policy_selector_manager::PolicySelectorManager::print_config(std::ptr::null_mut()); // should not panic
}

// ---------------------------------------------------------------------------
// U41: the typed PsPlugIntf wrapper + the upgraded PolicyMap.selector seat
// ---------------------------------------------------------------------------
// U41 landed the typed PsPlugIntf (the second typed PlugInterface wrapper after
// U40's ConnectorCommonElem) and upgraded PolicyMap.selector from Option<()> to
// a real *mut c_void seat. These tests exercise both: get_interface now returns
// a non-null typed pin for a real api, and instantiate_into actually CALLS
// api->ctor(mod) and stores the result on the map's selector seat.

use snort3::framework::policy_selector::PolicySelectorApi;
use snort3::managers::policy_selector_manager::{PsPlugIntf, PolicySelectorManager};
use snort3::main::policy::PolicyMap;

// A real ctor fn ptr so instantiate_into's ctor leg is exercised (ground
// SelectorNewFunc = PolicySelector* (*)(Module*), policy_selector.h:64/:70).
// PolicySelectorApi.ctor is Option<fn(*mut c_void) -> *mut c_void> (a plain Rust
// fn pointer, policy_selector.rs:41), so this is a plain fn, NOT extern "C".
fn u41_fake_ctor(_mod: *mut std::os::raw::c_void) -> *mut std::os::raw::c_void {
    0x1234 as *mut std::os::raw::c_void
}

fn u41_api() -> PolicySelectorApi {
    PolicySelectorApi {
        base: std::ptr::null(),
        ctor: Some(u41_fake_ctor),
        dtor: None,
    }
}

#[test]
fn u41_get_interface_returns_typed_pin() {
    // cc:60-:61 get_interface(api) -> new PsPlugIntf(api): a non-null typed pin.
    let api = u41_api();
    let pin = PolicySelectorManager::get_interface(&api as *const PolicySelectorApi);
    assert!(!pin.is_null(), "get_interface should return a typed PsPlugIntf pin");
    // The pin is a PsPlugIntf; its field 0 is the embedded PlugInterface base.
    let elem = unsafe { &*(pin as *const PsPlugIntf) };
    assert_eq!(elem.plug.instantiated, 0, "PlugInterface base starts uninstantiated");
    assert_eq!(elem.api, &api as *const PolicySelectorApi, "api stored on the wrapper");
    // Free the Box::into_raw allocation.
    drop(unsafe { Box::from_raw(pin as *mut PsPlugIntf) });
}

#[test]
fn u41_instantiate_into_calls_ctor_and_seats_selector() {
    // cc:48-:55 instantiate: get_policy_selector() is None -> call api->ctor(mod)
    // and set_policy_selector(result). U41's decisive leg: the ctor fn ptr is
    // REAL, so the result is actually stored on the upgraded selector seat.
    let api = u41_api();
    let mut map = PolicyMap::new();
    assert!(map.get_policy_selector().is_none(), "fresh map has no selector");

    let mut elem = PsPlugIntf::new(&api as *const PolicySelectorApi);
    let installed = elem.instantiate_into(0xdeadbeef as *mut std::os::raw::c_void, &mut map);
    assert!(installed, "instantiate_into should install the selector");
    assert_eq!(
        map.get_policy_selector(),
        Some(0x1234 as *mut std::os::raw::c_void),
        "selector seat holds api->ctor(mod) result"
    );
}

#[test]
fn u41_instantiate_into_refuses_second_selector() {
    // cc:50-:54: if a selector is ALREADY set, ground ParseErrors and returns
    // (does NOT overwrite). U41 returns false and leaves the seat untouched.
    let api = u41_api();
    let mut map = PolicyMap::new();
    map.set_policy_selector(Some(0x9999 as *mut std::os::raw::c_void));

    let mut elem = PsPlugIntf::new(&api as *const PolicySelectorApi);
    let installed = elem.instantiate_into(0 as *mut std::os::raw::c_void, &mut map);
    assert!(!installed, "second selector must be refused");
    assert_eq!(
        map.get_policy_selector(),
        Some(0x9999 as *mut std::os::raw::c_void),
        "existing selector must NOT be overwritten"
    );
}

#[test]
fn u41_instantiate_into_null_api_seats_null() {
    // A null api means ctor can't be called; the ground would crash, but the
    // Rust guard seats null (defensive posture, consistent with the null-guard
    // law across the manager faces).
    let mut map = PolicyMap::new();
    let mut elem = PsPlugIntf::new(std::ptr::null());
    let installed = elem.instantiate_into(0 as *mut std::os::raw::c_void, &mut map);
    assert!(installed, "null api still installs (null result)");
    assert!(map.get_policy_selector().is_some(), "seat is Some(null)");
}
