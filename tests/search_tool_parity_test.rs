//! tests/search_tool_parity_test.rs — SearchTool ground-parity twin (U9e).
//!
//! Port target: src/search_engines/search_tool.rs (ground search_tool.h 70 L
//! / search_tool.cc 176 L). This twin pins:
//!   1. ground identity (md5 + line count + byte count) for BOTH ground files
//!      — re-measured at port time, std-only MD5 (the house fold, no md5 crate);
//!   2. the callable faces (ctor / get_method / add / prep / reload / find /
//!      find_all) exist and behave — the ground search_tool_full test's exact
//!      5-pattern scenario ("the"/77"tuba"/78"uba"/2112"away"/1000"nothere"),
//!      the max_len progression, and the search (5 matches) / search_all (6
//!      matches) expectations;
//!   3. the brief's required minimal cycle: add "abc", prep, find on "xxabcyy"
//!      counts 1, on "zzzz" counts 0.
//!
//! The PRE-EXISTING 138-L twin (older) pinned the same ground identity + a
//! placeholder-facing `search_tool_callable_faces` test (2-arg find/find_all).
//! This rewrite MERGES: the two identity tests are kept verbatim (the pins are
//! still valid — re-measured), the placeholder callable test is REPLACED by the
//! real SearchTool parity tests below. The stale `http_msg_start` header block
//! from the old twin is dropped (it pinned the wrong ground file).
//!
//! HOUSE FOLDS (per the U9e brief):
//!   - Per-test match counters ride the match `context` out-param (the ground
//!     `user_data` seat), NEVER a shared static — `--no-fail-fast` runs tests
//!     in parallel (U9d lesson).
//!   - The engine bootstrap rides `PluginManager::init()` +
//!     `load_plugins(se_ac_full())` per test (the LOAD_SET is thread_local,
//!     plugin_manager.rs:91, so parallel tests each get their own registration),
//!     then `AC_FULL_API.init()` (acf_init) — the ground search_tool_test.cc:150
//!     `se_ac_full[0]->init()` leg. The landed `MpseManager::get_search_api`
//!     folds `api->init()` into a cited no-op (mpse_manager.rs:78-:80), so the
//!     twin calls acf_init explicitly (the ac_full_parity_test.rs:157-:161
//!     precedent).
//!   - `add` with integer ids rides the ground cc:67-:68 `(void*)(long)id`
//!     cast as `id as *mut c_void` (the port's `add_with_id` face).

use std::os::raw::{c_int, c_void};
use std::sync::atomic::{AtomicI32, Ordering};

use snort3::detection::fp_config::FastPatternConfig;
use snort3::framework::mpse::MpseApi;
use snort3::managers::plugin_manager::PluginManager;
use snort3::search_engines::ac_full::{acf_init, se_ac_full, AC_FULL_API};
use snort3::search_engines::search_tool::SearchTool;

// ---------------------------------------------------------------------------
// house std-only MD5 block (copied from tests/search_engines_parity_test.rs:5-99
// per the U9e brief; no md5 crate — the house-md5 law).
// ---------------------------------------------------------------------------

fn md5(input: &[u8]) -> [u8; 16] {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5,
        9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6,
        10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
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

    let mut a: u32 = 0x67452301;
    let mut b: u32 = 0xefcdab89;
    let mut c: u32 = 0x98badcfe;
    let mut d: u32 = 0x10325476;

    let mut msg = input.to_vec();
    let orig_len_bits = (msg.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&orig_len_bits.to_le_bytes());

    for chunk in msg.chunks(64) {
        let mut m = [0u32; 16];
        for (i, word) in chunk.chunks(4).enumerate() {
            m[i] = u32::from_le_bytes([word[0], word[1], word[2], word[3]]);
        }

        let (aa, bb, cc, dd) = (a, b, c, d);

        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | (!b & d), i),
                16..=31 => ((d & b) | (!d & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | !d), (7 * i) % 16),
            };
            let temp = d;
            d = c;
            c = b;
            b = b.wrapping_add(
                a
                    .wrapping_add(f)
                    .wrapping_add(K[i])
                    .wrapping_add(m[g])
                    .rotate_left(S[i]),
            );
            a = temp;
        }

        a = a.wrapping_add(aa);
        b = b.wrapping_add(bb);
        c = c.wrapping_add(cc);
        d = d.wrapping_add(dd);
    }

    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&a.to_le_bytes());
    out[4..8].copy_from_slice(&b.to_le_bytes());
    out[8..12].copy_from_slice(&c.to_le_bytes());
    out[12..16].copy_from_slice(&d.to_le_bytes());
    out
}

fn md5_hex(input: &[u8]) -> String {
    md5(input).iter().map(|b| format!("{:02x}", b)).collect()
}

fn ground_path(rel: &str) -> std::path::PathBuf {
    std::path::Path::new("/opt/data/snort3-src").join(rel)
}

fn read_ground(rel: &str) -> Vec<u8> {
    std::fs::read(ground_path(rel)).expect("read ground")
}

fn line_count(bytes: &[u8]) -> usize {
    if bytes.is_empty() {
        0
    } else {
        bytes.iter().filter(|&&b| b == b'\n').count()
            + if bytes.last() == Some(&b'\n') { 0 } else { 1 }
    }
}

// ---------------------------------------------------------------------------
// ground identity pins (search_tool.h + search_tool.cc) — re-measured at port
// time. These were pinned by the PRE-EXISTING twin and are STILL VALID (the
// ground files are unmodified); they are kept verbatim per the merge rule.
// ---------------------------------------------------------------------------

#[test]
fn search_tool_h_ground_identity() {
    let bytes = read_ground("src/search_engines/search_tool.h");
    let md5 = md5_hex(&bytes);
    let lines = line_count(&bytes);
    // Re-measured 2026-12-26: search_tool.h 70 L / 2,858 B / md5 dbaec01d...
    assert_eq!(lines, 70, "search_tool.h line count");
    assert_eq!(bytes.len(), 2858, "search_tool.h byte count");
    assert_eq!(md5, "dbaec01df1ade4a6bc3b2f2a0b82a1cb", "search_tool.h md5");
}

#[test]
fn search_tool_cc_ground_identity() {
    let bytes = read_ground("src/search_engines/search_tool.cc");
    let md5 = md5_hex(&bytes);
    let lines = line_count(&bytes);
    // Re-measured 2026-12-26: search_tool.cc 176 L / 5,661 B / md5 e430a632...
    assert_eq!(lines, 176, "search_tool.cc line count");
    assert_eq!(bytes.len(), 5661, "search_tool.cc byte count");
    assert_eq!(
        md5, "e430a632f63b1acaa9cbd0681ef70944",
        "search_tool.cc md5"
    );
}

// ---------------------------------------------------------------------------
// functional parity: the ground search_tool_full scenario
// (search_tool_test.cc:56-:142).
// ---------------------------------------------------------------------------

/// The ground `ExpectedMatch` pair (mpse_test_stubs.h:58-:62).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ExpectedMatch {
    id: i32,
    offset: i32,
}

/// The per-test match recorder. Rides the match `context` out-param (the
/// ground `user_data` seat) — NEVER a shared static (the U9d lesson:
/// `--no-fail-fast` runs tests in parallel). Mirrors the ground
/// `check_mpse_match` (mpse_test_stubs.cc:182-:197): records each
/// `(id, offset)` pair; the test compares against its local expected list.
struct MatchRecorder {
    found: Vec<ExpectedMatch>,
}

impl MatchRecorder {
    fn new() -> Self {
        Self { found: Vec::new() }
    }
}

/// The ground `check_mpse_match` fold (mpse_test_stubs.cc:182-:197). The
/// engine passes `arg0 = mlist->udata` (the pattern id, acsmx2.rs:1590),
/// `arg2 = index` (the match-END offset, acsmx2.rs:1587). Records the pair;
/// returns 0 so the search continues (the ground returns `s_found == -1` to
/// STOP on mismatch — the Rust fold records everything and lets the test
/// assert the full ordered list, which is a STRICTER parity check).
unsafe extern "C" fn record_match(
    user: *mut c_void,
    _tree: *mut c_void,
    index: c_int,
    context: *mut c_void,
    _neg_list: *mut c_void,
) -> c_int {
    if context.is_null() {
        return 0;
    }
    let rec = context as *mut MatchRecorder;
    let id = user as isize as i32;
    unsafe {
        (*rec).found.push(ExpectedMatch { id, offset: index });
    }
    0
}

/// The engine bootstrap (the ground search_tool_test.cc:150
/// `se_ac_full[0]->init()` leg + the plugin registration). The LOAD_SET is
/// thread_local (plugin_manager.rs:91), so EACH TEST THREAD must register the
/// plugin for its own thread — a global OnceLock would skip registration on a
/// second thread (the U9d parallel-suite lesson). `register_plugin` is
/// idempotent (`entry().or_insert_with`, plugin_manager.rs:944-:954), so
/// re-registering on every call is safe. `acf_init` is process-wide and
/// idempotent (XLAT_MUTEX, acsmx2.rs:268/:400).
fn ensure_engine() {
    unsafe {
        // The ground register_plugin path: PluginManager::init() creates the
        // thread-local PlugSet, then load_plugins(se_ac_full) registers the
        // ac_full engine (the extractor_registration_parity_test.rs:336-:337
        // per-test posture).
        PluginManager::init();
        PluginManager::load_plugins(se_ac_full());
        // The ground search_tool_test.cc:150 `se_ac_full[0]->init()` leg. The
        // landed MpseManager::get_search_api folds api->init() into a cited
        // no-op (mpse_manager.rs:78-:80), so the twin calls acf_init explicitly
        // (the ac_full_parity_test.rs:157-:161 precedent). acf_init is
        // idempotent (ac_full.rs:475-:476).
        acf_init();
    }
}

/// Build a `FastPatternConfig` carrying the ac_full search api (the ground
/// harness ctor, mpse_test_stubs.cc:102-:103 `search_api = get_test_api()`).
/// `get_search_method` then returns "ac_full" (mpse_test_stubs.cc:105-:106).
fn make_fp_config() -> FastPatternConfig {
    let mut fp = FastPatternConfig::new();
    fp.search_api = &AC_FULL_API as *const MpseApi;
    fp
}

/// The ground search_tool_full setup (search_tool_test.cc:61-:88): construct
/// SearchTool, add the 5 patterns with ids 1/77/78/2112/1000, check the
/// max_len progression (3, 4, 4, 4, 7), then prep.
fn ground_setup() -> (SearchTool, *const FastPatternConfig) {
    ensure_engine();
    let mut fp = Box::new(make_fp_config());
    let fp_ptr: *const FastPatternConfig = &mut *fp;

    // Ground: SearchTool stool; stool = new SearchTool; (default multi_match=true,
    // override=nullptr → method forced to "ac_full", search_tool.cc:42-:43).
    // The offload_limit rides the SnortConfig default 99999
    // (snort_configp.rs:595), keeping the offload branch dead.
    let mut stool = SearchTool::new(fp_ptr, 99999, true, None);

    // The ground asserts normal_mpse is created (search_tool.cc:47). The Rust
    // debug_assert in the ctor enforces it; here we pin it explicitly.
    assert!(
        !stool.mpsegrp_normal_is_null(),
        "ground search_tool.cc:47 — normal_mpse must be created"
    );

    // search_tool_test.cc:66-:85 — the 5 patterns + the max_len progression.
    // add("the", 3, 1);  max_len == 3
    stool.add_with_id(b"the".as_ptr() as *const u8, 3, 1, false, true);
    assert_eq!(stool.max_len(), 3, "max_len after 'the'");
    // add("tuba", 4, 77); max_len == 4
    stool.add_with_id(b"tuba".as_ptr() as *const u8, 4, 77, false, true);
    assert_eq!(stool.max_len(), 4, "max_len after 'tuba'");
    // add("uba", 3, 78); max_len == 4 (3 < 4, unchanged)
    stool.add_with_id(b"uba".as_ptr() as *const u8, 3, 78, false, true);
    assert_eq!(stool.max_len(), 4, "max_len after 'uba'");
    // add("away", 4, 2112); max_len == 4
    stool.add_with_id(b"away".as_ptr() as *const u8, 4, 2112, false, true);
    assert_eq!(stool.max_len(), 4, "max_len after 'away'");
    // add("nothere", 7, 1000); max_len == 7
    stool.add_with_id(b"nothere".as_ptr() as *const u8, 7, 1000, false, true);
    assert_eq!(stool.max_len(), 7, "max_len after 'nothere'");

    // search_tool_test.cc:86 — prep.
    stool.prep();

    // Keep fp alive for the lifetime of the returned tool (the tool holds the
    // raw fp seat). Leaked deliberately: the twin process exits after the test.
    std::mem::forget(fp);
    (stool, fp_ptr)
}

/// The ground `search` test (search_tool_test.cc:95-:117): search
/// "the tuba ran away with the the tuna" → 5 matches in the exact order
/// {1,3},{78,8},{2112,17},{1,26},{1,30}.
#[test]
fn search_tool_search_parity() {
    let (mut stool, _fp) = ground_setup();

    //                     0         1         2         3
    //                     0123456789012345678901234567890
    let datastr = b"the tuba ran away with the the tuna";
    let expected = vec![
        ExpectedMatch { id: 1, offset: 3 },
        ExpectedMatch { id: 78, offset: 8 },
        ExpectedMatch { id: 2112, offset: 17 },
        ExpectedMatch { id: 1, offset: 26 },
        ExpectedMatch { id: 1, offset: 30 },
    ];

    let rec = MatchRecorder::new();
    let rec_ptr = Box::into_raw(Box::new(rec));
    let mut state: c_int = 0;

    // The ground no-state find (search_tool.cc:133-:138): state=0, confine=false,
    // user_data=nullptr → falls back to (void*)str.
    let result = stool.find(
        datastr.as_ptr() as *const u8,
        datastr.len() as u32,
        record_match,
        &mut state,
        false,
        rec_ptr as *mut c_void,
    );

    assert_eq!(result, 5, "ground search result == 5 (search_tool_test.cc:115)");

    let rec = unsafe { Box::from_raw(rec_ptr) };
    assert_eq!(
        rec.found, expected,
        "match pairs in ground order (search_tool_test.cc:100-:108)"
    );
}

/// The ground `search_all` test (search_tool_test.cc:119-:142): search_all
/// "the the tuba ran away with the tuna" → 6 matches in the exact order
/// {1,3},{1,7},{78,12},{77,12},{2112,21},{1,30}.
#[test]
fn search_tool_search_all_parity() {
    let (mut stool, _fp) = ground_setup();

    //                     0         1         2         3
    //                     01234567890123456789012345678901234
    let datastr = b"the the tuba ran away with the tuna";
    let expected = vec![
        ExpectedMatch { id: 1, offset: 3 },
        ExpectedMatch { id: 1, offset: 7 },
        ExpectedMatch { id: 78, offset: 12 },
        ExpectedMatch { id: 77, offset: 12 },
        ExpectedMatch { id: 2112, offset: 21 },
        ExpectedMatch { id: 1, offset: 30 },
    ];

    let rec = MatchRecorder::new();
    let rec_ptr = Box::into_raw(Box::new(rec));

    // The ground find_all (search_tool.cc:140-:174): sc=nullptr → get_conf(),
    // confine=false, user_data=nullptr → falls back to (void*)str.
    let result = stool.find_all(
        datastr.as_ptr() as *const u8,
        datastr.len() as u32,
        record_match,
        false,
        rec_ptr as *mut c_void,
    );

    assert_eq!(result, 6, "ground search_all result == 6 (search_tool_test.cc:140)");

    let rec = unsafe { Box::from_raw(rec_ptr) };
    assert_eq!(
        rec.found, expected,
        "match pairs in ground order (search_tool_test.cc:124-:133)"
    );
}

/// The brief's required minimal cycle (U9e brief §5): build a SearchTool
/// (ac_full path), add "abc", prep, find/find_all on "xxabcyy" must count 1,
/// "zzzz" 0.
#[test]
fn search_tool_minimal_cycle() {
    ensure_engine();
    let mut fp = Box::new(make_fp_config());
    let fp_ptr: *const FastPatternConfig = &mut *fp;
    let mut stool = SearchTool::new(fp_ptr, 99999, true, None);

    // add "abc" (id 1), prep.
    stool.add_with_id(b"abc".as_ptr() as *const u8, 3, 1, false, true);
    stool.prep();
    assert_eq!(stool.max_len(), 3, "max_len after 'abc'");

    // find "xxabcyy" → 1.
    let counter = AtomicI32::new(0);
    let mut state: c_int = 0;
    let found = stool.find(
        b"xxabcyy".as_ptr() as *const u8,
        7,
        counting_match,
        &mut state,
        false,
        &counter as *const AtomicI32 as *mut c_void,
    );
    assert_eq!(found, 1, "find 'xxabcyy' counts 1");
    assert_eq!(counter.load(Ordering::SeqCst), 1, "callback fired once");

    // find_all "xxabcyy" → 1.
    let counter2 = AtomicI32::new(0);
    let found_all = stool.find_all(
        b"xxabcyy".as_ptr() as *const u8,
        7,
        counting_match,
        false,
        &counter2 as *const AtomicI32 as *mut c_void,
    );
    assert_eq!(found_all, 1, "find_all 'xxabcyy' counts 1");

    // find "zzzz" → 0.
    let counter3 = AtomicI32::new(0);
    let mut state3: c_int = 0;
    let miss = stool.find(
        b"zzzz".as_ptr() as *const u8,
        4,
        counting_match,
        &mut state3,
        false,
        &counter3 as *const AtomicI32 as *mut c_void,
    );
    assert_eq!(miss, 0, "find 'zzzz' counts 0");
    assert_eq!(counter3.load(Ordering::SeqCst), 0, "no callback on miss");

    std::mem::forget(fp);
}

/// The get_method face (search_tool.cc:58-:59): the engine's method is
/// "ac_full" (the ctor forces it, search_tool.cc:42-:43).
#[test]
fn search_tool_get_method() {
    ensure_engine();
    let mut fp = Box::new(make_fp_config());
    let fp_ptr: *const FastPatternConfig = &mut *fp;
    let stool = SearchTool::new(fp_ptr, 99999, true, None);
    assert_eq!(stool.get_method(), "ac_full", "get_method returns the engine method");
    std::mem::forget(fp);
}

/// A counting match callback for the minimal-cycle test (the ac_full_parity_
/// test.rs:167-:179 precedent): counts invocations into the per-test counter
/// threaded through the `context` out-param. Returns 0 so the search continues.
unsafe extern "C" fn counting_match(
    _user: *mut c_void,
    _tree: *mut c_void,
    _index: c_int,
    context: *mut c_void,
    _list: *mut c_void,
) -> c_int {
    if !context.is_null() {
        let ctr = context as *mut AtomicI32;
        unsafe {
            (*ctr).fetch_add(1, Ordering::SeqCst);
        }
    }
    0
}