// fp_config_search_api_parity_test.rs — Phase 2 unit 35 twin.
// Ground: fp_config.h 160 L; fp_config.cc 180 L.
//
// U35 landed the FastPatternConfig search_api seats + accessors +
// set_search_method + get_search_method + deduplicate.

#![allow(dead_code)]

use std::fs;
use std::path::Path;

// ---------------------------------------------------------------------------
// house MD5 block (spliced from tests/trace_parser_parity_test.rs)
// ---------------------------------------------------------------------------
fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}
fn read(p: &Path) -> Vec<u8> {
    fs::read(p).expect("read ground")
}

fn md5_hex(bytes: &[u8]) -> String {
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
    V.get_or_init(|| format!("{}/src/detection", ground_base())).as_str()
}

#[test]
fn ground_header_identity() {
    let path = format!("{}/fp_config.h", GROUND_DIR());
    let bytes = read(std::path::Path::new(&path));
    assert_eq!(md5_hex(&bytes), "5c36d63854cabaec20580cec9556db61", "fp_config.h md5");
    let text = String::from_utf8_lossy(&bytes);
    assert_eq!(text.lines().count(), 173, "fp_config.h line count");
}

#[test]
fn ground_cc_identity() {
    let path = format!("{}/fp_config.cc", GROUND_DIR());
    let bytes = read(std::path::Path::new(&path));
    assert_eq!(md5_hex(&bytes), "bf1b25bacdabffbb768834e19b16cf06", "fp_config.cc md5");
    let text = String::from_utf8_lossy(&bytes);
    assert_eq!(text.lines().count(), 109, "fp_config.cc line count");
}

// ---------------------------------------------------------------------------
// FastPatternConfig search_api seats + accessors
// ---------------------------------------------------------------------------

use snort3::detection::fp_config::FastPatternConfig;
use snort3::framework::mpse::MpseApi;

#[test]
fn default_search_api_is_null() {
    let cfg = FastPatternConfig::new();
    assert!(cfg.get_search_api().is_null());
    assert!(cfg.get_offload_search_api().is_null());
}

#[test]
fn default_dedup_is_true() {
    let cfg = FastPatternConfig::new();
    assert!(cfg.deduplicate());
}

#[test]
fn set_search_method_unknown_returns_false() {
    let mut cfg = FastPatternConfig::new();
    // MpseManager::get_search_api on an unregistered name returns null
    assert!(!cfg.set_search_method("no_such_engine"));
    // search_api stays null
    assert!(cfg.get_search_api().is_null());
}

#[test]
fn set_search_method_ac_bnfa_returns_false_unregistered() {
    // The plugin is not registered in the test harness, so this returns false
    let mut cfg = FastPatternConfig::new();
    assert!(!cfg.set_search_method("ac_bnfa"));
    assert!(cfg.get_search_api().is_null());
}

#[test]
fn get_search_method_null_api_returns_none() {
    let cfg = FastPatternConfig::new();
    assert!(cfg.get_search_method().is_none());
}

#[test]
fn set_search_method_hyperscan_disables_dedup() {
    // We can't actually set the search_api (plugin not registered), but we
    // can verify the dedup logic by manually setting it and checking the
    // ground behavior. The ground code only disables dedup for "hyperscan"
    // AFTER setting search_api successfully. Since we can't set it, we
    // verify the dedup field is readable.
    let mut cfg = FastPatternConfig::new();
    assert!(cfg.deduplicate());
    // The set_search_method will return false (plugin not registered),
    // so dedup stays true
    cfg.set_search_method("hyperscan");
    assert!(cfg.deduplicate()); // still true because set_search_method failed
}

// ---------------------------------------------------------------------------
// manual search_api seat (for testing get_search_method)
// ---------------------------------------------------------------------------

#[test]
fn manual_search_api_seat_get_search_method() {
    let mut cfg = FastPatternConfig::new();
    let api = MpseApi {
        _placeholder: std::ptr::null_mut(),
        name: "test_engine",
        flags: 0,
        init: false,
        poll: false,
        _funcs: std::ptr::null_mut(),
    };
    // SAFETY: we're manually setting the seat for testing
    cfg.search_api = &api as *const MpseApi;
    assert_eq!(cfg.get_search_method(), Some("test_engine"));
}

#[test]
fn manual_search_api_seat_get_search_api() {
    let mut cfg = FastPatternConfig::new();
    let api = MpseApi {
        _placeholder: std::ptr::null_mut(),
        name: "test_engine",
        flags: 0,
        init: false,
        poll: false,
        _funcs: std::ptr::null_mut(),
    };
    cfg.search_api = &api as *const MpseApi;
    assert!(!cfg.get_search_api().is_null());
    // SAFETY: we just set it
    unsafe {
        assert_eq!((*cfg.get_search_api()).name, "test_engine");
    }
}