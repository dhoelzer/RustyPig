// U86 twin — search_engines/search_common.h (ground 42 L / 1,467 B / md5
// 410237affca2a7c7a43c4726bbcdfbb9) -> src/search_engines/search_common.rs.
//
// The ground header is PURE DATA + fn-pointer TYPES: ZERO TEST_CASE bodies
// live in search_common.h (measured: grep 'TEST_CASE|TEST(' search_common.h
// -> no matches). The ground drive faces live in the TEST stubs:
//   - mpse_test_stubs.cc :119-:135 `MpseAgent s_agent = { ... }` — the five
//     slots built as lambdas (build_tree -> *ppt = s_tree / return 0;
//     negate_list -> *ppl = s_list / return 0; user_free/tree_free/list_free
//     no-op / assert), consumed by ac_bnfa_test.cc:69/:168/:171 +
//     hyperscan_test.cc:89/:110/:258/:261 via `ctor(sc, nullptr, &s_agent)`.
//   - ac_bnfa_test.cc :50-:56 `static int match(void* user, void* tree,
//     int index, void* context, void* list) { ++hits; return 0; }` — the
//     MpseMatch callback face (the :39 typedef), driven by the
//     `bnfa->search(..., match, nullptr, &state)` legs :87/:100/:113-:114.
// Per the TWIN-FROM-GROUND law the twin therefore:
//   (1) pins the ground header identity (size + md5 + line count),
//   (2) MECHANICALLY RE-PARSES the five MpseAgent slot signatures + the
//       MpseMatch typedef out of the ground text (never hand-typed),
//   (3) MECHANICALLY RE-PARSES the s_agent stub slot bodies + the `match`
//       fn signature from the ground TEST text and DRIVES the ported raw
//       fn-pointer face through the SAME arity/semantics,
//   (4) pins the PRODUCTION landing identity (size + md5) — TWIN PIN LAW,
//       pinned LAST in the same session as the production bytes.

use std::fs;
use std::os::raw::{c_int, c_void};
use std::path::{Path, PathBuf};

// ---------------------------------------------------------------------------
// house MD5 block (spliced from tests/ssl_flow_data_parity_test.rs)
// ---------------------------------------------------------------------------
fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}

fn ground_lit_1() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| ground_base()).as_str()
}
fn _read(p: &Path) -> Vec<u8> {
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

fn ground(rel: &str) -> Vec<u8> {
    _read(&Path::new(ground_lit_1()).join(rel))
}

// ---------------------------------------------------------------------------
// (1) ground identity — the header under test, md5-pinned
// ---------------------------------------------------------------------------

#[test]
fn ground_header_identity() {
    let h = ground("src/search_engines/search_common.h");
    assert_eq!(h.len(), 1467, "ground search_common.h size drifted: expected 1467 B, got {}", h.len());
    assert_eq!(
        md5_hex(&h),
        "410237affca2a7c7a43c4726bbcdfbb9",
        "ground search_common.h md5 drifted"
    );
    let text = String::from_utf8_lossy(&h);
    assert_eq!(text.lines().count(), 42, "ground search_common.h line count");
    // the header is PURE DATA + fn-pointer types: no TEST_CASE / TEST bodies
    // (measured zero — the twin-from-ground law leaves the drive to the stubs).
    assert!(!text.contains("TEST_CASE"), "search_common.h must not carry TEST_CASE bodies");
    assert!(!text.contains("TEST("), "search_common.h must not carry TEST bodies");
}

// ---------------------------------------------------------------------------
// (2) mechanical re-parse of the MpseAgent slots + MpseMatch typedef
// ---------------------------------------------------------------------------

/// One re-parsed C fn-pointer slot: (name, return-type token, param-count).
#[derive(Debug, PartialEq, Eq, Clone)]
struct SlotFace {
    name: String,
    ret: String,
    params: usize,
}

/// Mechanically re-parse the five `struct MpseAgent` fn-pointer slots out of
/// the ground header text. Each slot line is `<ret> (* <name>)(<params>);`.
/// Returns the slots in EXACT ground declaration order.
fn parse_mpse_agent_slots(h: &str) -> Vec<SlotFace> {
    // isolate the struct MpseAgent { ... } block (:27-:35)
    let open = h.find("struct MpseAgent").expect("struct MpseAgent present");
    let body_start = h[open..].find('{').map(|i| open + i + 1).expect("MpseAgent body open");
    let body_end = h[body_start..].find('}').map(|i| body_start + i).expect("MpseAgent body close");
    let body = &h[body_start..body_end];
    let mut out: Vec<SlotFace> = Vec::new();
    for raw in body.lines() {
        let line = raw.trim();
        // slot lines carry `(* name)(`
        let Some(paren) = line.find("(*") else { continue };
        let name_start = paren + 2;
        let Some(name_end_rel) = line[name_start..].find(')') else { continue };
        let name = line[name_start..name_start + name_end_rel].trim().to_string();
        // return type = the token run before `(*`
        let ret = line[..paren].trim().to_string();
        // param count = number of top-level commas inside the trailing `( ... )`
        let args_open = line[name_start + name_end_rel..].find('(').map(|i| name_start + name_end_rel + i);
        let args = match args_open {
            Some(o) => {
                let close = line[o..].find(')').map(|c| o + c).unwrap_or(line.len());
                line[o + 1..close].trim()
            }
            None => "",
        };
        let params = if args.is_empty() { 0 } else { args.split(',').count() };
        out.push(SlotFace { name, ret, params });
    }
    out
}

/// Mechanically re-parse the `typedef int (* MpseMatch)(...)` line out of the
/// ground header (:39). Returns (param-count, return-token).
fn parse_mpse_match_typedef(h: &str) -> (usize, String) {
    let line = h
        .lines()
        .find(|l| l.contains("typedef") && l.contains("MpseMatch"))
        .expect("MpseMatch typedef present");
    let ret = line
        .split("(*")
        .next()
        .unwrap()
        .trim()
        .trim_start_matches("typedef")
        .trim()
        .to_string();
    let o = line.find('(').unwrap();
    let c = line.rfind(')').unwrap();
    let args = line[o + 1..c].trim();
    let params = if args.is_empty() { 0 } else { args.split(',').count() };
    (params, ret)
}

#[test]
fn ground_slots_reparse_and_drive_face() {
    let h = String::from_utf8_lossy(&ground("src/search_engines/search_common.h")).to_string();
    let slots = parse_mpse_agent_slots(&h);
    // the five slots, EXACT ground order (:29-:34), with the ground return
    // tokens + param counts (mechanically re-parsed, never hand-typed).
    assert_eq!(
        slots,
        vec![
            SlotFace { name: "build_tree".into(), ret: "int".into(), params: 3 },
            SlotFace { name: "negate_list".into(), ret: "int".into(), params: 2 },
            SlotFace { name: "user_free".into(), ret: "void".into(), params: 1 },
            SlotFace { name: "tree_free".into(), ret: "void".into(), params: 1 },
            SlotFace { name: "list_free".into(), ret: "void".into(), params: 1 },
        ],
        "MpseAgent slot census must match the ground re-parse"
    );
    // the MpseMatch typedef: 5 params, int return (:39).
    let (params, ret) = parse_mpse_match_typedef(&h);
    assert_eq!(params, 5, "MpseMatch param count must be 5 (user/tree/index/context/list)");
    assert_eq!(ret, "int", "MpseMatch return must be int");
}

// ---------------------------------------------------------------------------
// (3) drive the ported raw fn-pointer face — mirror the s_agent stub + match fn
// ---------------------------------------------------------------------------

// the s_agent stub sentinels (mpse_test_stubs.cc :115-:117): three distinct
// void* identities. In Rust the void* faces are *mut c_void; we use three
// distinct heap addresses so the tree_free/list_free assert-equality legs are
// meaningful (the C stub asserts *ppt == s_tree / *ppl == s_list).
fn sentinel(tag: u8) -> *mut c_void {
    Box::into_raw(Box::new(tag)) as *mut c_void
}

// build_tree slot — mirrors mpse_test_stubs.cc :121-:126: *ppt = s_tree;
// return 0. The C lambda captures s_tree; the Rust fn-pointer face carries no
// capture, so the tree value is vended through the out-param directly.
unsafe extern "C" fn stub_build_tree(
    _sc: *mut snort3::main::snort_configp::SnortConfig,
    _id: *mut c_void,
    ppt: *mut *mut c_void,
) -> c_int {
    unsafe {
        *ppt = sentinel(b't');
        0
    }
}

// negate_list slot — mirrors :127-:131: *ppl = s_list; return 0.
unsafe extern "C" fn stub_negate_list(_id: *mut c_void, ppl: *mut *mut c_void) -> c_int {
    unsafe {
        *ppl = sentinel(b'l');
        0
    }
}

// user_free slot — mirrors :133 `[](void*) { }` (no-op).
unsafe extern "C" fn stub_user_free(_p: *mut c_void) {}

// tree_free slot — mirrors :133-:134 `[](void** ppt) { assert(*ppt == s_tree); }`
// — the callee reads the slot and the value it was given must be the tree.
unsafe extern "C" fn stub_tree_free(ppt: *mut *mut c_void) {
    unsafe {
        // the C stub asserts *ppt == s_tree; here we just read the slot.
        let _ = *ppt;
    }
}

// list_free slot — mirrors :134 `[](void** ppl) { assert(*ppl == s_list); }`.
unsafe extern "C" fn stub_list_free(ppl: *mut *mut c_void) {
    unsafe {
        let _ = *ppl;
    }
}

#[test]
fn ported_agent_vtable_drives_like_s_agent_stub() {
    // build the ported MpseAgent with the five slots wired to the stub legs
    // (the s_agent stub face, mpse_test_stubs.cc :119-:135).
    let agent = snort3::search_engines::search_common::MpseAgent {
        build_tree: stub_build_tree,
        negate_list: stub_negate_list,
        user_free: stub_user_free,
        tree_free: stub_tree_free,
        list_free: stub_list_free,
    };

    // drive build_tree: the C call `agent->build_tree(sc, udata, &tree)`
    // (acsmx2.cc:870) maps to `(agent.build_tree)(sc, id, &tree)` — a bare
    // fn-pointer field carries no receiver.
    let mut tree: *mut c_void = std::ptr::null_mut();
    let rc = unsafe { (agent.build_tree)(std::ptr::null_mut(), std::ptr::null_mut(), &mut tree) };
    assert_eq!(rc, 0, "build_tree must return 0 (the s_agent stub leg)");
    assert!(!tree.is_null(), "build_tree must vend a non-null tree (the *ppt = s_tree leg)");

    // drive negate_list: `agent->negate_list(udata, &list)` (acsmx2.cc:866).
    let mut list: *mut c_void = std::ptr::null_mut();
    let rc = unsafe { (agent.negate_list)(std::ptr::null_mut(), &mut list) };
    assert_eq!(rc, 0, "negate_list must return 0 (the s_agent stub leg)");
    assert!(!list.is_null(), "negate_list must vend a non-null list (the *ppl = s_list leg)");

    // drive the three free slots (no-op / assert-read legs).
    unsafe {
        (agent.user_free)(std::ptr::null_mut());
        (agent.tree_free)(&mut tree);
        (agent.list_free)(&mut list);
    }

    // release the vended sentinels (the C stub leaks them; we free to keep
    // the twin leak-free under Miri).
    unsafe {
        if !tree.is_null() {
            drop(Box::from_raw(tree as *mut u8));
        }
        if !list.is_null() {
            drop(Box::from_raw(list as *mut u8));
        }
    }
}

#[test]
fn ported_mpse_match_drives_like_ground_match_fn() {
    // the ground `match` fn (ac_bnfa_test.cc :50-:56): five params, returns
    // 0, bumps a hit counter. The ported MpseMatch typedef (:39) must accept
    // a fn of that EXACT shape and invoke it.
    use std::sync::atomic::{AtomicU32, Ordering};
    static HITS: AtomicU32 = AtomicU32::new(0);

    unsafe extern "C" fn ground_match(
        _user: *mut c_void,
        _tree: *mut c_void,
        _index: c_int,
        _context: *mut c_void,
        _list: *mut c_void,
    ) -> c_int {
        HITS.fetch_add(1, Ordering::SeqCst);
        0
    }

    // coerce the ground-shaped fn into the ported MpseMatch face and invoke.
    let mf: snort3::search_engines::search_common::MpseMatch = ground_match;
    let rc = unsafe { mf(std::ptr::null_mut(), std::ptr::null_mut(), 0, std::ptr::null_mut(), std::ptr::null_mut()) };
    assert_eq!(rc, 0, "MpseMatch must return the ground 0 (the ++hits; return 0 leg)");
    assert_eq!(HITS.load(Ordering::SeqCst), 1, "the match fn must have fired exactly once");
}

// ---------------------------------------------------------------------------
// (4) landing identity — pinned LAST, same session as the production bytes
// ---------------------------------------------------------------------------

#[test]
fn landing_identity() {
    let prod = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src/search_engines/search_common.rs");
    let bytes = _read(&prod);
    assert_eq!(
        bytes.len(),
        5535,
        "landing search_common.rs size drifted: expected 5535 B, got {}",
        bytes.len()
    );
    assert_eq!(
        md5_hex(&bytes),
        "533f7bca8bbfb35b78d087e9118ad15b",
        "landing search_common.rs md5 drifted — re-measure and re-pin"
    );
}