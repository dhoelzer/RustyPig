// ips_manager_get_interface_parity_test.rs — Phase 2 unit 49 twin.
// Ground: managers/ips_manager.cc (343 L / md5 beef2065c032b92a3a9526a9e6f4f440)
//         + managers/ips_manager.h (64 L / md5 63a397e21625af797852093202d2cc95).
//
// U49 landed IpsManager::get_interface -> the Option wrapper (the U44-pattern
// PlugInterface subclass). Ground ips_manager.cc:84-85 is UNCONDITIONAL
// (`return new Option(api);`); the Option ctor (:45) stores api, and the
// lifecycle faces (:47-69) null-check the matching api fn-ptr before calling.
// These tests re-parse the ground source.

#![allow(dead_code)]

use std::fs;
use std::path::Path;

// ---------------------------------------------------------------------------
// house MD5 block (spliced verbatim from tests/mpse_manager_parity_test.rs)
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

fn ground(path: &str) -> String {
    fs::read_to_string(format!("{}/{}", GROUND_DIR(), path)).expect("ground file missing")
}

use snort3::managers::ips_manager::*;
use snort3::framework::ips_option::IpsApiRecord;

#[test]
fn ground_ips_manager_identity() {
    // ips_manager.cc 343 L / ips_manager.h 64 L
    let cc = fs::read(format!("{}/ips_manager.cc", GROUND_DIR())).expect("cc missing");
    assert_eq!(md5_hex(&cc), "beef2065c032b92a3a9526a9e6f4f440", "ips_manager.cc md5");
    assert_eq!(String::from_utf8_lossy(&cc).lines().count(), 343, "ips_manager.cc lines");
    let h = fs::read(format!("{}/ips_manager.h", GROUND_DIR())).expect("h missing");
    assert_eq!(md5_hex(&h), "63a397e21625af797852093202d2cc95", "ips_manager.h md5");
    assert_eq!(String::from_utf8_lossy(&h).lines().count(), 64, "ips_manager.h lines");
}

#[test]
fn ground_get_interface_unconditional() {
    // ips_manager.cc:84-85 — no null guard in the ground
    let text = ground("ips_manager.cc");
    assert!(text.contains("PlugInterface* IpsManager::get_interface(const IpsApi* api)"));
    assert!(text.contains("{ return new Option(api); }"));
    // the Option class is a PlugInterface subclass (:42)
    assert!(text.contains("class Option : public PlugInterface"));
}

#[test]
fn ground_option_lifecycle_null_checks() {
    // ips_manager.cc:47-69 — each lifecycle face null-checks the api fn-ptr
    let text = ground("ips_manager.cc");
    assert!(text.contains("if ( api->pinit )"));
    assert!(text.contains("if ( api->pterm )"));
    assert!(text.contains("if ( api->tinit )"));
    assert!(text.contains("if ( api->tterm )"));
    // the Option seats (:71-73)
    assert!(text.contains("const IpsApi* api;"));
    assert!(text.contains("unsigned count = 0;"));
    assert!(text.contains("uint64_t curr_id = 0;"));
}

#[test]
fn get_interface_returns_non_null_even_for_null_api() {
    // Ground is unconditional: a null api still boxes an Option (the ctor stores it).
    let pin = IpsManager::get_interface(std::ptr::null());
    assert!(!pin.is_null(), "ground get_interface is unconditional — never returns null");
    unsafe { Box::from_raw(pin as *mut IpsOptionInterface); }
}

#[test]
fn get_interface_round_trip_carries_api() {
    // The Option wrapper embeds PlugInterface first + stores the api pointer.
    static REC: IpsApiRecord = IpsApiRecord {
        ptype: 3, size: 136, api_version: (29 << 16) | 4, version: 1, features: 0,
        options: 0, name: "test_ipsopt", help: "t", mod_ctor: false, mod_dtor: false,
        opt_type: 2, max_per_rule: 0, protos: 0, pinit: true, pterm: false,
        tinit: true, tterm: false, ctor: true, dtor: true, verify: false,
    };
    let api_ptr = &REC as *const IpsApiRecord as *const std::os::raw::c_void;
    let pin = IpsManager::get_interface(api_ptr);
    assert!(!pin.is_null());
    let opt = unsafe { &mut *(pin as *mut IpsOptionInterface) };
    // api seat preserved (:71)
    assert_eq!(opt.api as *const std::os::raw::c_void, api_ptr);
    // count/curr_id default (:72-73)
    assert_eq!(opt.count, 0);
    assert_eq!(opt.curr_id, 0);
    // lifecycle faces run without panic on the presence-bool seats
    opt.global_init();
    opt.global_term();
    opt.thread_init();
    opt.thread_term();
    unsafe { Box::from_raw(pin as *mut IpsOptionInterface); }
}
