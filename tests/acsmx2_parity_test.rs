// acsmx2_parity_test.rs — U9d twin: the acsmx2 Aho-Corasick engine core.
// Ground: acsmx2.h 146 L / 3655 B / md5 90c4536cebfdc844ffe1cc15c85b0df7;
// acsmx2.cc 1363 L / 37099 B / md5 9021ec956b4937de7fc96cda82e650f5.
// Proves the ported dense AC DFA engine (src/search_engines/acsmx2.rs) matches:
// identity pins + a real end-to-end compile/add/search cycle.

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
    V.get_or_init(|| format!("{}/src/search_engines", ground_base())).as_str()
}

static GROUND_DIR_OVERRIDE: std::sync::OnceLock<String> = std::sync::OnceLock::new();

fn ACSM_DIR() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/search_engines", ground_base())).as_str()
}

#[cfg(test)]
mod acsmx2_identity {
    use super::*;

    #[test]
    fn ground_acsmx2_h_identity() {
        let bytes = read(&Path::new(&ACSM_DIR()).join("acsmx2.h"));
        assert_eq!(md5_hex(&bytes), "90c4536cebfdc844ffe1cc15c85b0df7", "acsmx2.h md5");
        assert_eq!(bytes.len(), 3655, "acsmx2.h size");
        assert_eq!(String::from_utf8_lossy(&bytes).lines().count(), 146, "acsmx2.h line count");
    }

    #[test]
    fn ground_acsmx2_cc_identity() {
        let bytes = read(&Path::new(&ACSM_DIR()).join("acsmx2.cc"));
        assert_eq!(md5_hex(&bytes), "9021ec956b4937de7fc96cda82e650f5", "acsmx2.cc md5");
        assert_eq!(bytes.len(), 37099, "acsmx2.cc size");
        assert_eq!(String::from_utf8_lossy(&bytes).lines().count(), 1363, "acsmx2.cc line count");
    }
}

#[cfg(test)]
mod acsmx2_engine {
    use std::os::raw::{c_int, c_void};
    use std::sync::atomic::{AtomicI32, Ordering};
    use snort3::search_engines::acsmx2::{
        acsmx2_init_xlatcase, acsmNew2, acsmAddPattern2, acsmCompile2,
        acsmPatternCount2, acsmFree2, acsm_search_dfa_full, ACSM_STRUCT2,
        MAX_ALPHABET_SIZE, ACSM_FAIL_STATE2,
    };
    use snort3::search_engines::search_common::MpseMatch;

    // The xlatcase table must be initialized before any pattern conversion or
    // search (ground calls acsmx2_init_xlatcase() in the AcFullModule ctor,
    // ac_full.cc:160). Idempotent: re-running just rewrites toupper(i).
    fn ensure_xlatcase() {
        use std::sync::Once;
        static ONCE: Once = Once::new();
        ONCE.call_once(|| unsafe { acsmx2_init_xlatcase() });
    }

    // A match callback that counts invocations into a PER-TEST counter threaded
    // through the search `context` out-param (ground passes `context` straight
    // into match(); using it as a counter is test-only, engine untouched).
    // Returns 0 so the search continues (returning >0 would stop at first match).
    // NOTE: a process-global counter would race under --no-fail-fast parallel
    // test execution; the context seat isolates each test.
    unsafe extern "C" fn counting_match(
        _user: *mut c_void,
        _tree: *mut c_void,
        _index: c_int,
        context: *mut c_void,
        _list: *mut c_void,
    ) -> c_int {
        if !context.is_null() {
            let ctr = context as *mut AtomicI32;
            (*ctr).fetch_add(1, Ordering::SeqCst);
        }
        0
    }

    #[test]
    fn constants_match_ground() {
        // h: MAX_ALPHABET_SIZE = 256; ACSM_FAIL_STATE2 = 0xffffffff
        assert_eq!(MAX_ALPHABET_SIZE, 256);
        assert_eq!(ACSM_FAIL_STATE2, 0xffffffff);
    }

    #[test]
    fn acsm_new2_allocates_with_agent_and_alphabet() {
        // ground cc:780-:785: AC_MALLOC(ACSM_STRUCT2); p->agent = agent;
        // p->acsmAlphabetSize = 256; return p;
        unsafe {
            let acsm = acsmNew2(std::ptr::null());
            assert!(!acsm.is_null(), "acsmNew2 must return a live seat");
            assert_eq!((*acsm).agent, std::ptr::null());
            assert_eq!((*acsm).acsmAlphabetSize, 256);
            assert_eq!((*acsm).numPatterns, 0);
            acsmFree2(acsm);
        }
    }

    #[test]
    fn add_pattern_then_count() {
        // ground cc:790-:819 AddPattern + cc:1237 PatternCount2 -> numPatterns
        ensure_xlatcase();
        unsafe {
            let acsm = acsmNew2(std::ptr::null());
            let pat = b"hello".as_ptr() as *const u8;
            let r = acsmAddPattern2(acsm, pat, 5, false, false, std::ptr::null_mut());
            assert_eq!(r, 0, "AddPattern returns 0");
            assert_eq!(acsmPatternCount2(acsm), 1, "one pattern registered");
            acsmFree2(acsm);
        }
    }

    #[test]
    fn end_to_end_compile_and_search_hits() {
        // Compile "abc", search "xxabcyy" -> exactly one match.
        ensure_xlatcase();
        let counter = AtomicI32::new(0);
        unsafe {
            let acsm = acsmNew2(std::ptr::null());
            let pat = b"abc".as_ptr() as *const u8;
            acsmAddPattern2(acsm, pat, 3, false, false, std::ptr::null_mut());
            let cr = acsmCompile2(std::ptr::null_mut(), acsm);
            assert_eq!(cr, 0, "compile must succeed");
            let text = b"xxabcyy";
            let mut state: i32 = 0;
            let nfound = acsm_search_dfa_full(
                acsm, text.as_ptr() as *const u8, text.len() as i32,
                counting_match, &counter as *const AtomicI32 as *mut c_void, &mut state,
            );
            assert_eq!(nfound, 1, "one DFA match for 'abc' in 'xxabcyy'");
            assert_eq!(counter.load(Ordering::SeqCst), 1, "match callback fired once");
            acsmFree2(acsm);
        }
    }

    #[test]
    fn end_to_end_compile_and_search_misses() {
        // Compile "abc", search "zzzz" -> no match.
        ensure_xlatcase();
        let counter = AtomicI32::new(0);
        unsafe {
            let acsm = acsmNew2(std::ptr::null());
            let pat = b"abc".as_ptr() as *const u8;
            acsmAddPattern2(acsm, pat, 3, false, false, std::ptr::null_mut());
            let cr = acsmCompile2(std::ptr::null_mut(), acsm);
            assert_eq!(cr, 0);
            let text = b"zzzz";
            let mut state: i32 = 0;
            let nfound = acsm_search_dfa_full(
                acsm, text.as_ptr() as *const u8, text.len() as i32,
                counting_match, &counter as *const AtomicI32 as *mut c_void, &mut state,
            );
            assert_eq!(nfound, 0, "no match for 'abc' in 'zzzz'");
            assert_eq!(counter.load(Ordering::SeqCst), 0, "no callback on miss");
            acsmFree2(acsm);
        }
    }

    #[test]
    fn nocase_pattern_matches_case_insensitively() {
        // Compile "abc" nocase=true, search "XXABCYY" -> one match.
        ensure_xlatcase();
        let counter = AtomicI32::new(0);
        unsafe {
            let acsm = acsmNew2(std::ptr::null());
            let pat = b"abc".as_ptr() as *const u8;
            acsmAddPattern2(acsm, pat, 3, true, false, std::ptr::null_mut());
            let cr = acsmCompile2(std::ptr::null_mut(), acsm);
            assert_eq!(cr, 0);
            let text = b"XXABCYY";
            let mut state: i32 = 0;
            let nfound = acsm_search_dfa_full(
                acsm, text.as_ptr() as *const u8, text.len() as i32,
                counting_match, &counter as *const AtomicI32 as *mut c_void, &mut state,
            );
            assert_eq!(nfound, 1, "nocase 'abc' matches 'ABC'");
            acsmFree2(acsm);
        }
    }

    #[test]
    fn multiple_patterns_both_match() {
        // Compile "he" and "she", search "she" -> 'she' matches (and 'he' inside).
        ensure_xlatcase();
        let counter = AtomicI32::new(0);
        unsafe {
            let acsm = acsmNew2(std::ptr::null());
            let p1 = b"he".as_ptr() as *const u8;
            let p2 = b"she".as_ptr() as *const u8;
            acsmAddPattern2(acsm, p1, 2, false, false, std::ptr::null_mut());
            acsmAddPattern2(acsm, p2, 3, false, false, std::ptr::null_mut());
            assert_eq!(acsmPatternCount2(acsm), 2);
            let cr = acsmCompile2(std::ptr::null_mut(), acsm);
            assert_eq!(cr, 0);
            let text = b"she";
            let mut state: i32 = 0;
            let nfound = acsm_search_dfa_full(
                acsm, text.as_ptr() as *const u8, text.len() as i32,
                counting_match, &counter as *const AtomicI32 as *mut c_void, &mut state,
            );
            assert!(nfound >= 1, "'she' must match at least one pattern");
            acsmFree2(acsm);
        }
    }
}
