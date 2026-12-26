// ac_full_parity_test.rs — U9d-2 twin: the AcfMpse / AcBnfaMpse MPSE
// subclasses + the acf_api/bnfa_api MpseApi records + the se_ac_full[] /
// se_ac_bnfa[] registration faces.
// Ground: ac_full.cc 199 L / 5005 B / md5 bfd14a30de45663e1faa17ae731c60cb;
// ac_bnfa.cc 207 L / 5040 B / md5 af00efa4df445021ee9c0499d4e92a2f.
// Proves the ported subclasses (src/search_engines/ac_full.rs,
// src/search_engines/ac_bnfa.rs) match: identity pins + a real end-to-end
// compile/add/search cycle through the MpseBase faces + the registration
// record shape (PlugType/SEAPI_VERSION/MPSE_BASE/ctor-dtor-init-print seats).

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

fn SE_DIR() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/search_engines", ground_base())).as_str()
}

// ---------------------------------------------------------------------------
// identity pins (ground identity law: re-measured 2026-12-26)
// ---------------------------------------------------------------------------
#[cfg(test)]
mod ac_full_identity {
    use super::*;

    #[test]
    fn ground_ac_full_cc_identity() {
        let bytes = read(&Path::new(&SE_DIR()).join("ac_full.cc"));
        assert_eq!(md5_hex(&bytes), "bfd14a30de45663e1faa17ae731c60cb", "ac_full.cc md5");
        assert_eq!(bytes.len(), 5005, "ac_full.cc size");
        assert_eq!(String::from_utf8_lossy(&bytes).lines().count(), 199, "ac_full.cc line count");
    }
}

#[cfg(test)]
mod ac_bnfa_identity {
    use super::*;

    #[test]
    fn ground_ac_bnfa_cc_identity() {
        let bytes = read(&Path::new(&SE_DIR()).join("ac_bnfa.cc"));
        assert_eq!(md5_hex(&bytes), "af00efa4df445021ee9c0499d4e92a2f", "ac_bnfa.cc md5");
        assert_eq!(bytes.len(), 5040, "ac_bnfa.cc size");
        assert_eq!(String::from_utf8_lossy(&bytes).lines().count(), 207, "ac_bnfa.cc line count");
    }
}

// ---------------------------------------------------------------------------
// functional: AcfMpse end-to-end through the MpseBase faces
// ---------------------------------------------------------------------------
#[cfg(test)]
mod ac_full_mpse {
    use std::os::raw::{c_int, c_void};
    use std::sync::atomic::{AtomicI32, Ordering};
    use snort3::framework::mpse::{MpseBase, PatternDescriptor};
    use snort3::search_engines::ac_full::{acf_init, full_counts_snapshot, AcfMpse};

    // The xlatcase table must be initialized before any pattern conversion or
    // search. The twin calls acf_init() (ground ac_full.cc:158-:162:
    // acsmx2_init_xlatcase() + acsm_init_summary()), exactly like the engine
    // twin's ensure_xlatcase() precondition (acsmx2_parity_test.rs:145-:149).
    fn ensure_init() {
        use std::sync::Once;
        static ONCE: Once = Once::new();
        ONCE.call_once(|| unsafe { acf_init() });
    }

    // A match callback that counts invocations into a PER-TEST counter threaded
    // through the search `context` out-param (ground passes `context` straight
    // into match(); using it as a counter is test-only, engine untouched).
    // Returns 0 so the search continues (returning >0 would stop at first match).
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

    fn plain_desc() -> PatternDescriptor {
        PatternDescriptor::new(false, false, false, false, 0)
    }

    #[test]
    fn add_pattern_then_count() {
        // ground cc:93-:94 add_pattern -> acsmAddPattern2; cc:102-:103
        // get_pattern_count -> acsmPatternCount2.
        ensure_init();
        let mut mpse = unsafe { AcfMpse::new(std::ptr::null()) };
        let pat = b"abc".as_ptr() as *const u8;
        let r = mpse.add_pattern(pat, 3, &plain_desc(), std::ptr::null_mut());
        assert_eq!(r, 0, "add_pattern returns 0");
        assert_eq!(mpse.get_pattern_count(), 1, "one pattern registered");
    }

    #[test]
    fn end_to_end_compile_and_search_hits() {
        // The brief's required cycle: construct AcfMpse, add_pattern "abc",
        // prep_patterns, then search "xxabcyy" -> exactly 1 match.
        ensure_init();
        let counter = AtomicI32::new(0);
        let before = full_counts_snapshot();
        let mut mpse = unsafe { AcfMpse::new(std::ptr::null()) };
        let pat = b"abc".as_ptr() as *const u8;
        mpse.add_pattern(pat, 3, &plain_desc(), std::ptr::null_mut());
        let cr = mpse.prep_patterns(std::ptr::null_mut());
        assert_eq!(cr, 0, "prep_patterns must succeed");
        let text = b"xxabcyy";
        let mut state: i32 = 0;
        let found = mpse.search(
            text.as_ptr() as *const u8, text.len() as c_int,
            counting_match, &counter as *const AtomicI32 as *mut c_void, &mut state,
        );
        assert_eq!(found, 1, "one DFA match for 'abc' in 'xxabcyy'");
        assert_eq!(counter.load(Ordering::SeqCst), 1, "match callback fired once");
        // cc:113-:114 + cc:118-:119 counting legs ride the thread-local seat.
        let after = full_counts_snapshot();
        assert_eq!(after.searches - before.searches, 1, "searches counted");
        assert_eq!(after.bytes - before.bytes, text.len() as u64, "bytes counted");
        assert_eq!(after.matches - before.matches, 1, "matches counted");
    }

    #[test]
    fn end_to_end_compile_and_search_misses() {
        // The brief's required negative: search "zzzz" -> 0.
        ensure_init();
        let counter = AtomicI32::new(0);
        let mut mpse = unsafe { AcfMpse::new(std::ptr::null()) };
        let pat = b"abc".as_ptr() as *const u8;
        mpse.add_pattern(pat, 3, &plain_desc(), std::ptr::null_mut());
        let cr = mpse.prep_patterns(std::ptr::null_mut());
        assert_eq!(cr, 0);
        let text = b"zzzz";
        let mut state: i32 = 0;
        let found = mpse.search(
            text.as_ptr() as *const u8, text.len() as c_int,
            counting_match, &counter as *const AtomicI32 as *mut c_void, &mut state,
        );
        assert_eq!(found, 0, "no match for 'abc' in 'zzzz'");
        assert_eq!(counter.load(Ordering::SeqCst), 0, "no callback on miss");
    }

    #[test]
    fn search_all_hits_via_default_face() {
        // cc:122-:131 search_all -> acsm_search_dfa_full_all. The ground
        // AcfMpse DOES override search_all (unlike AcBnfaMpse's cc:124 FIXIT-L).
        ensure_init();
        let counter = AtomicI32::new(0);
        let mut mpse = unsafe { AcfMpse::new(std::ptr::null()) };
        let pat = b"abc".as_ptr() as *const u8;
        mpse.add_pattern(pat, 3, &plain_desc(), std::ptr::null_mut());
        let cr = mpse.prep_patterns(std::ptr::null_mut());
        assert_eq!(cr, 0);
        let text = b"xxabcyy";
        let mut state: i32 = 0;
        let found = mpse.search_all(
            text.as_ptr() as *const u8, text.len() as c_int,
            counting_match, &counter as *const AtomicI32 as *mut c_void, &mut state,
        );
        assert_eq!(found, 1, "one match via search_all");
    }

    #[test]
    fn method_seat_and_defaults() {
        // mpse.h:107 get_method -> method.c_str(); cc:87 Mpse("ac_full").
        // The NSDMI seats: verbose=0 (mpse.h:119), api=nullptr (mpse.h:120).
        let mpse = unsafe { AcfMpse::new(std::ptr::null()) };
        assert_eq!(mpse.get_method(), "ac_full");
        assert!(mpse.get_api().is_null(), "api NSDMI nullptr");
    }
}

// ---------------------------------------------------------------------------
// registration faces: the acf_api / bnfa_api MpseApi records + se_* arrays
// ---------------------------------------------------------------------------
#[cfg(test)]
mod registration_faces {
    use snort3::framework::base_api::{BaseApi, PlugType, BASE_API_VERSION};
    use snort3::framework::mpse::{MPSE_BASE, SEAPI_VERSION};
    use snort3::search_engines::ac_full::{
        se_ac_full, AC_FULL_API, AC_FULL_MOD_CTOR_LIVE, AC_FULL_MOD_DTOR_LIVE,
        MOD_NAME as FULL_MOD_NAME, MOD_HELP as FULL_MOD_HELP, MPSEAPI_SIZEOF_MPSE_API,
    };
    use snort3::search_engines::ac_bnfa::{
        se_ac_bnfa, AC_BNFA_API, AC_BNFA_MOD_CTOR_LIVE, AC_BNFA_MOD_DTOR_LIVE,
        MOD_NAME as BNFA_MOD_NAME, MOD_HELP as BNFA_MOD_HELP,
    };

    #[test]
    fn ac_full_api_record_shape() {
        // ground ac_full.cc:169-:193 acf_api field order.
        assert_eq!(AC_FULL_API.base.plugin_type, PlugType::PtSearchEngine);
        assert_eq!(AC_FULL_API.base.size, MPSEAPI_SIZEOF_MPSE_API);
        assert_eq!(MPSEAPI_SIZEOF_MPSE_API, 144, "sizeof(MpseApi) ground probe pin");
        assert_eq!(AC_FULL_API.base.api_version, SEAPI_VERSION);
        assert_eq!(SEAPI_VERSION, (BASE_API_VERSION << 16) | 3);
        assert_eq!(AC_FULL_API.base.version, 0);
        assert_eq!(AC_FULL_API.base.features, 0); // cc:184 API_RESERVED = 0
        assert_eq!(AC_FULL_API.base.name, Some("ac_full"));
        assert_eq!(AC_FULL_API.base.name.unwrap(), FULL_MOD_NAME);
        assert_eq!(AC_FULL_API.base.help, Some(FULL_MOD_HELP));
        assert!(AC_FULL_API.base.help.unwrap().contains("implements search_all()"));
        assert_eq!(AC_FULL_API.flags, MPSE_BASE);
        assert!(AC_FULL_API.activate.is_none());
        assert!(AC_FULL_API.setup.is_none());
        assert!(AC_FULL_API.start.is_none());
        assert!(AC_FULL_API.stop.is_none());
        assert!(AC_FULL_API.ctor.is_some()); // acf_ctor
        assert!(AC_FULL_API.dtor.is_some()); // acf_dtor
        assert!(AC_FULL_API.init.is_some()); // acf_init
        assert!(AC_FULL_API.print.is_some()); // acf_print
        assert!(AC_FULL_API.poll.is_none());
        // cc:188-:189 mod_ctor/mod_dtor liveness pins (BaseApi has no fn seat).
        assert!(AC_FULL_MOD_CTOR_LIVE);
        assert!(AC_FULL_MOD_DTOR_LIVE);
    }

    #[test]
    fn ac_bnfa_api_record_shape() {
        // ground ac_bnfa.cc:177-:201 bnfa_api field order.
        assert_eq!(AC_BNFA_API.base.plugin_type, PlugType::PtSearchEngine);
        assert_eq!(AC_BNFA_API.base.size, MPSEAPI_SIZEOF_MPSE_API);
        assert_eq!(AC_BNFA_API.base.api_version, SEAPI_VERSION);
        assert_eq!(AC_BNFA_API.base.version, 0);
        assert_eq!(AC_BNFA_API.base.features, 0);
        assert_eq!(AC_BNFA_API.base.name, Some("ac_bnfa"));
        assert_eq!(AC_BNFA_API.base.name.unwrap(), BNFA_MOD_NAME);
        assert_eq!(AC_BNFA_API.base.help, Some(BNFA_MOD_HELP));
        assert_eq!(AC_BNFA_API.flags, MPSE_BASE);
        assert!(AC_BNFA_API.ctor.is_some()); // bnfa_ctor
        assert!(AC_BNFA_API.dtor.is_some()); // bnfa_dtor
        assert!(AC_BNFA_API.init.is_some()); // bnfa_init
        assert!(AC_BNFA_API.print.is_some()); // bnfa_print
        assert!(AC_BNFA_API.poll.is_none());
        assert!(AC_BNFA_MOD_CTOR_LIVE);
        assert!(AC_BNFA_MOD_DTOR_LIVE);
    }

    #[test]
    fn se_ac_full_face_shape() {
        // ground ac_full.cc:195-:199 se_ac_full[] = { &acf_api.base, nullptr }.
        let refs = se_ac_full();
        assert_eq!(refs.len(), 1, "one real head; the nullptr terminator rides the length");
        let head: &'static BaseApi = refs[0];
        assert_eq!(head.name, Some("ac_full"));
        assert_eq!(head.plugin_type, PlugType::PtSearchEngine);
    }

    #[test]
    fn se_ac_bnfa_face_shape() {
        // ground ac_bnfa.cc:203-:207 se_ac_bnfa[] = { &bnfa_api.base, nullptr }.
        let refs = se_ac_bnfa();
        assert_eq!(refs.len(), 1);
        let head: &'static BaseApi = refs[0];
        assert_eq!(head.name, Some("ac_bnfa"));
        assert_eq!(head.plugin_type, PlugType::PtSearchEngine);
    }
}

// ---------------------------------------------------------------------------
// functional: AcBnfaMpse wiring (engine legs DOCUMENT-DEFERRED — the
// bnfa_search.rs stub has zero bnfa_* fns; the wiring faces still land)
// ---------------------------------------------------------------------------
#[cfg(test)]
mod ac_bnfa_mpse {
    use snort3::framework::mpse::{MpseBase, PatternDescriptor};
    use snort3::search_engines::ac_bnfa::{bnfa_counts_snapshot, bnfa_init, AcBnfaMpse};

    fn plain_desc() -> PatternDescriptor {
        PatternDescriptor::new(false, false, false, false, 0)
    }

    #[test]
    fn deferred_wiring_faces_are_sound() {
        // The ctor/Drop/MmseBase wiring lands even though the bnfa engine
        // legs are deferred (ground cites in ac_bnfa.rs): the null engine
        // seat rides the ground's own OOM arm (bnfa_search.cc:1192-:1194) and
        // the cc:99 `if (obj)` / cc:104 `if (obj)` guards ride verbatim.
        unsafe { bnfa_init() }; // cc:166-:170 — both callees deferred (void)
        let mut mpse = unsafe { AcBnfaMpse::new(std::ptr::null()) };
        assert_eq!(mpse.get_method(), "ac_bnfa");
        assert!(mpse.get_api().is_null());
        let r = mpse.add_pattern(b"abc".as_ptr() as *const u8, 3, &plain_desc(), std::ptr::null_mut());
        assert_eq!(r, 0, "deferred add_pattern rides the ground success return");
        assert_eq!(mpse.prep_patterns(std::ptr::null_mut()), 0);
        assert_eq!(mpse.get_pattern_count(), 0, "null engine seat has no patterns");
        assert_eq!(mpse.print_info(), 0, "cc:120 return 0");
    }

    #[test]
    fn search_counts_ride_the_thread_local_seat() {
        // cc:127-:139 AcBnfaMpse::search: searches++/bytes+=n then the
        // deferred _bnfa_search_csparse_nfa (bnfa_search.cc:1571, returns 0
        // == the ground no-match return) then matches+=found. The counting
        // structure lands even with the engine leg deferred.
        unsafe { bnfa_init() };
        let before = bnfa_counts_snapshot();
        let mut mpse = unsafe { AcBnfaMpse::new(std::ptr::null()) };
        let text = b"hello";
        let mut state: i32 = 0;
        unsafe extern "C" fn noop_match(
            _u: *mut std::os::raw::c_void,
            _t: *mut std::os::raw::c_void,
            _i: std::os::raw::c_int,
            _c: *mut std::os::raw::c_void,
            _l: *mut std::os::raw::c_void,
        ) -> std::os::raw::c_int {
            0
        }
        let found = mpse.search(
            text.as_ptr() as *const u8, text.len() as std::os::raw::c_int,
            noop_match, std::ptr::null_mut(), &mut state,
        );
        assert_eq!(found, 0, "deferred engine rides the ground no-match return");
        let after = bnfa_counts_snapshot();
        assert_eq!(after.searches - before.searches, 1, "searches counted (cc:131)");
        assert_eq!(after.bytes - before.bytes, text.len() as u64, "bytes counted (cc:132)");
        assert_eq!(after.matches - before.matches, 0, "matches += 0 (cc:137)");
    }
}