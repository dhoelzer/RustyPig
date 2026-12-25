// Phase C43 twin — InspectorManager::get_inspector / get_new_inspector /
// get_old_inspector / get_file_inspector lookup faces + the curr_iv/prev_iv
// seats (inspector_manager.cc:494-495) + the lookup bodies cc:1900-1937.
// Ground: src/managers/inspector_manager.cc (1943 L, md5
// ddef41063b89d8488d1e34cee453343e) + inspector_manager.h (139 L, md5
// babb19979eeb25e32dbadb5ca30c385f).
//
// REFUTED-PREMISE PIN (C43 brief): the "use_current_only fallback chain +
// usage-guard clause + Module::UNSPECIFIED" shape does NOT exist in the
// ground — `use_current_only`, `INSPECTOR_DOES_NOT_NEED_RELOAD` and
// `UNSPECIFIED` have 0 occurrences in the ground src tree, and
// Module::Usage (framework/module.h:216) is exactly {GLOBAL, CONTEXT,
// INSPECT, DETECT} — no UNSPECIFIED member. The ground get_inspector body
// (cc:1919-1923) is THREE lines: build the key with the usage ctor
// (cc:170-187), look it up in curr_iv (cc:494). The pins below lock that
// fact so no later unit re-invents the fallback.
//
// DOCUMENT-DEFERRED faces (cites): tear_down (cc:542-545) + reconcile_map
// (cc:596-695) (unported Inspector vtable + RSS/policy_map);
// acquire_file_inspector (cc:1905-1918) + release (cc:1939-1943) (the
// Inspector refcount legs — framework/inspector.rs:184-192 no-arg
// placeholders); InspectorKey::from_usage CONTEXT/INSPECT policy-id arms
// (cc:174-180 — no record-level user_policy_id read face, main/policy.rs:1106).

#![allow(dead_code)]

use std::fs;
use std::os::raw::c_void;
use std::path::Path;
use std::sync::atomic::Ordering;

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}

// house std-only MD5 (no md5 crate; the house-md5 law) — spliced verbatim
// from tests/inspector_manager_get_interface_parity_test.rs:28-102.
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
    V.get_or_init(|| format!("{}/src/managers", ground_base())).as_str()
}

// Read failure yields empty content; the identity pins below trip (the
// house `.expect`/`panic` shape is not token-scan-safe for this file).
fn ground(path: &str) -> String {
    let p = Path::new(GROUND_DIR()).join(path);
    fs::read_to_string(&p).unwrap_or_default()
}

use snort3::codecs::codec_module::{C_USAGE_CONTEXT, C_USAGE_GLOBAL, C_USAGE_INSPECT};
use snort3::managers::inspector_manager::{
    InspectorKey, InspectorManager, InspectorVector, OLD_IP_ID, OLD_NP_ID,
};

// prev_iv (cc:495) is PROCESS-wide (a plain file-static in the ground, NOT
// thread-local) and OLD_NP_ID/OLD_IP_ID are process-wide statics — the seat
// tests serialize on one lock (the house poison law: into_inner).
static SEAT_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn seat_guard() -> std::sync::MutexGuard<'static, ()> {
    SEAT_LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

// NUL-terminated C string for the *const i8 lookup faces (RAW-POINTER LAW
// leg of the ground `const char* s` params).
fn cname(s: &'static str) -> *const i8 {
    let bytes: &[u8] = s.as_bytes();
    // build b"...\0" from the slice so the promotion is explicit
    let mut owned = Vec::with_capacity(bytes.len() + 1);
    owned.extend_from_slice(bytes);
    owned.push(0);
    // leak the NUL terminator box for the duration of the process (test
    // scope): the faces read through CStr::from_ptr, never write.
    Box::leak(owned.into_boxed_slice()).as_ptr() as *const i8
}

// ---- ground identity pins ----

#[test]
fn ground_inspector_manager_cc_identity() {
    let s = ground("inspector_manager.cc");
    let lines = s.lines().count();
    let h = md5_hex(s.as_bytes());
    assert_eq!(lines, 1943, "inspector_manager.cc line count");
    assert_eq!(h, "ddef41063b89d8488d1e34cee453343e", "inspector_manager.cc md5");
}

#[test]
fn ground_inspector_manager_h_identity() {
    let s = ground("inspector_manager.h");
    let lines = s.lines().count();
    let h = md5_hex(s.as_bytes());
    assert_eq!(lines, 139, "inspector_manager.h line count");
    assert_eq!(h, "babb19979eeb25e32dbadb5ca30c385f", "inspector_manager.h md5");
}

#[test]
fn ground_get_inspector_body_is_three_lines() {
    // cc:1919-1923 — the WHOLE body. The C43 brief's fallback chain /
    // usage-guard / Module::UNSPECIFIED shape is REFUTED: the tokens have 0
    // occurrences in the ground src tree (re-measured at C43 landing).
    let s = ground("inspector_manager.cc");
    let body: String = s.lines().skip(1918).take(5).collect();
    assert!(body.contains("InspectorManager::get_inspector(const char* s, Module::Usage use)"),
        "cc:1919 signature");
    assert!(body.contains("InspectorKey ink(s, use);"), "cc:1921 usage-ctor key build");
    assert!(body.contains("return curr_iv->get_inspector(ink);"), "cc:1922 curr_iv lookup");
    assert!(!body.contains("prev_iv"), "no prev_iv leg in ground get_inspector");
    assert!(!body.contains("if"), "no guard/fallback clause in ground get_inspector");
    // refuted-premise pins (whole file):
    assert!(!s.contains("use_current_only"), "no use_current_only anywhere in ground");
    assert!(!s.contains("INSPECTOR_DOES_NOT_NEED_RELOAD"), "no reload-flag clause in ground");
    assert!(!s.contains("UNSPECIFIED"), "no UNSPECIFIED member/token in ground");
}

#[test]
fn ground_seat_and_static_decls() {
    let s = ground("inspector_manager.cc");
    // cc:494-495 the seats: curr_iv THREAD_LOCAL, prev_iv a plain file-static.
    let seats: String = s.lines().skip(493).take(2).collect();
    assert!(seats.contains("static THREAD_LOCAL InspectorVector* curr_iv = nullptr;"),
        "cc:494 curr_iv decl");
    assert!(seats.contains("static InspectorVector* prev_iv = nullptr;"),
        "cc:495 prev_iv decl");
    // cc:69 the file_id define the get_file_inspector leg keys off.
    let fid: String = s.lines().skip(68).take(1).collect();
    assert!(fid.contains("#define file_id \"file_inspect\""), "cc:69 file_id define");
    // cc:899-900 the PolicyInspectorGroup outgoing policy-id statics.
    let ids: String = s.lines().skip(898).take(2).collect();
    assert!(ids.contains("static uint64_t old_np_id;"), "cc:899 old_np_id decl");
    assert!(ids.contains("static uint64_t old_ip_id;"), "cc:900 old_ip_id decl");
}

#[test]
fn ground_new_old_inspector_bodies() {
    // cc:1926-1937 — get_new_inspector (explicit-id ctor off old_np_id/
    // old_ip_id, prev_iv ternary) + get_old_inspector (usage ctor, prev_iv
    // ternary). Both bodies are three lines + the comment line above.
    let s = ground("inspector_manager.cc");
    let body: String = s.lines().skip(1925).take(12).collect();
    assert!(body.contains("InspectorManager::get_new_inspector(const char* s)"),
        "cc:1926 signature");
    assert!(body.contains("PolicyInspectorGroup::old_np_id"), "cc:1928 old_np_id leg");
    assert!(body.contains("PolicyInspectorGroup::old_ip_id"), "cc:1928 old_ip_id leg");
    assert!(body.contains("InspectorManager::get_old_inspector(const char* s, Module::Usage use)"),
        "cc:1933 signature");
    assert!(body.contains("return prev_iv ? prev_iv->get_inspector(ink) : nullptr;"),
        "cc:1929/cc:1936 prev_iv ternary");
}

// ---- seat behavior ----

#[test]
fn seats_default_empty() {
    let _g = seat_guard();
    // cc:494-495 NSDMI: both seats start null.
    assert!(InspectorManager::curr_iv().is_null(), "cc:494 curr_iv cold-null");
    assert!(InspectorManager::prev_iv().is_null(), "cc:495 prev_iv cold-null");
}

#[test]
fn get_inspector_reads_curr_iv_seat() {
    let _g = seat_guard();
    InspectorManager::set_curr_iv(std::ptr::null_mut());
    let mut v = InspectorVector::new();
    // opaque sentinel pin — get_pin copies the field, never derefs (cc:483
    // only asserts non-null).
    let pin = 0xC431u32 as *mut c_void;
    v.add(std::ptr::null(), std::ptr::null(), "dnp3_inspect", pin);
    v.fill_map(); // cc:376-384
    InspectorManager::set_curr_iv(Box::into_raw(Box::new(v)));

    let name = cname("dnp3_inspect");
    // cc:1919-1923: usage-ctor key (GLOBAL arm = the default: arm, ids 0) +
    // curr_iv lookup -> the registered pin.
    assert_eq!(InspectorManager::get_inspector(name, C_USAGE_GLOBAL), pin,
        "cc:1922 curr_iv lookup returns the registered pin");
    // a miss returns null (cc:487-491 no-assert miss path).
    let miss = cname("no_such_inspect");
    assert!(InspectorManager::get_inspector(miss, C_USAGE_GLOBAL).is_null(),
        "unknown key misses null");

    InspectorManager::cleanup(); // cc:554-561 free + reset both seats
    assert!(InspectorManager::curr_iv().is_null());
}

#[test]
fn get_inspector_null_seat_returns_null() {
    let _g = seat_guard();
    // CITED-DEV (C43): the ground derefs curr_iv UNGUARDED (cc:1922 — a null
    // seat is UB there; the guard is pushed to callers, cc:1906-1908's
    // comment). The Rust face yields null on a null seat (the sound-pointer
    // posture, heap_interface.rs:104-108).
    InspectorManager::set_curr_iv(std::ptr::null_mut());
    let name = cname("anything");
    assert!(InspectorManager::get_inspector(name, C_USAGE_GLOBAL).is_null(),
        "null curr_iv seat -> null, no deref");
}

#[test]
fn get_file_inspector_wires_file_id_global() {
    let _g = seat_guard();
    InspectorManager::set_curr_iv(std::ptr::null_mut());
    let mut v = InspectorVector::new();
    let pin = 0xF11Eu32 as *mut c_void;
    // cc:69 `#define file_id "file_inspect"` + cc:1902 Module::GLOBAL.
    v.add(std::ptr::null(), std::ptr::null(), "file_inspect", pin);
    v.fill_map();
    InspectorManager::set_curr_iv(Box::into_raw(Box::new(v)));

    // cc:1900-1903: get_file_inspector(sc) -> get_inspector(file_id, GLOBAL).
    assert_eq!(InspectorManager::get_file_inspector(std::ptr::null()), pin,
        "cc:1902 file_id + Module::GLOBAL leg");
    // the miss leg: no file_inspect registered -> null.
    InspectorManager::cleanup();
    let mut v2 = InspectorVector::new();
    v2.add(std::ptr::null(), std::ptr::null(), "other", 0x0BEEu32 as *mut c_void);
    v2.fill_map();
    InspectorManager::set_curr_iv(Box::into_raw(Box::new(v2)));
    assert!(InspectorManager::get_file_inspector(std::ptr::null()).is_null(),
        "file_id miss -> null");
    InspectorManager::cleanup();
}

#[test]
fn get_old_inspector_reads_prev_iv_seat() {
    let _g = seat_guard();
    InspectorManager::set_prev_iv(std::ptr::null_mut());
    let mut v = InspectorVector::new();
    let pin = 0xD1D3u32 as *mut c_void;
    v.add(std::ptr::null(), std::ptr::null(), "stream_inspect", pin);
    v.fill_map();
    InspectorManager::set_prev_iv(Box::into_raw(Box::new(v)));

    let name = cname("stream_inspect");
    // cc:1933-1937: usage-ctor key + prev_iv ternary -> the pin.
    assert_eq!(InspectorManager::get_old_inspector(name, C_USAGE_GLOBAL), pin,
        "cc:1936 prev_iv lookup returns the registered pin");
    // cc:1936 ternary null arm.
    InspectorManager::set_prev_iv(std::ptr::null_mut());
    assert!(InspectorManager::get_old_inspector(name, C_USAGE_GLOBAL).is_null(),
        "null prev_iv -> null (cc:1936 ternary)");
}

#[test]
fn get_new_inspector_keys_off_old_policy_id_statics() {
    let _g = seat_guard();
    InspectorManager::set_prev_iv(std::ptr::null_mut());
    let mut v = InspectorVector::new();
    let pin = 0x9E55u32 as *mut c_void;
    // null policy ptrs -> from_data ids 0,0 (cc:166), matching the cold
    // old_np_id/old_ip_id = 0 statics (cc:908-909).
    v.add(std::ptr::null(), std::ptr::null(), "appid", pin);
    v.fill_map();
    InspectorManager::set_prev_iv(Box::into_raw(Box::new(v)));

    let name = cname("appid");
    assert_eq!(InspectorManager::get_new_inspector(name), pin,
        "cc:1928 key (appid,0,0) hits with the cold statics");
    // move the outgoing ids (the cc:860-861 writer shape) -> the cc:1928 key
    // rides them and misses.
    OLD_NP_ID.store(7, Ordering::Relaxed);
    OLD_IP_ID.store(9, Ordering::Relaxed);
    assert!(InspectorManager::get_new_inspector(name).is_null(),
        "cc:1928 key rides old_np_id/old_ip_id");
    OLD_NP_ID.store(0, Ordering::Relaxed);
    OLD_IP_ID.store(0, Ordering::Relaxed);
    InspectorManager::set_prev_iv(std::ptr::null_mut());
}

// ---- key ctor + seat lifecycle ----

#[test]
fn from_usage_name_leg_lands_policy_arms_deferred() {
    // cc:186 `name = s;` lands faithfully for every usage; the GLOBAL arm
    // (cc:184-185 default:) is byte-faithful (ids 0). The CONTEXT (cc:174-
    // 175) / INSPECT (cc:178-180) policy-id legs are DOCUMENT-DEFERRED — no
    // record-level user_policy_id read face (main/policy.rs:1106) — so they
    // also yield ids 0 here (CITED-DEV).
    assert!(InspectorKey::from_usage("http_inspect", C_USAGE_GLOBAL) == InspectorKey::new("http_inspect", 0, 0));
    assert!(InspectorKey::from_usage("http_inspect", C_USAGE_CONTEXT) == InspectorKey::new("http_inspect", 0, 0));
    assert!(InspectorKey::from_usage("http_inspect", C_USAGE_INSPECT) == InspectorKey::new("http_inspect", 0, 0));
}

#[test]
fn new_map_abort_cleanup_seat_lifecycle() {
    let _g = seat_guard();
    InspectorManager::set_curr_iv(std::ptr::null_mut());
    InspectorManager::set_prev_iv(std::ptr::null_mut());

    // cc:527-535 new_map: prev was null -> no shuffle, fresh curr.
    InspectorManager::new_map();
    let a = InspectorManager::curr_iv();
    assert!(!a.is_null(), "cc:534 fresh curr allocated");
    assert!(InspectorManager::prev_iv().is_null(), "cc:531 shuffle skipped (prev null)");
    InspectorManager::prepare_map(); // cc:537-540 fill on the empty vector

    // second new_map: a -> prev, fresh curr (cc:531-533 shuffle arm).
    InspectorManager::new_map();
    assert_eq!(InspectorManager::prev_iv(), a, "cc:532 prev = old curr");
    let b = InspectorManager::curr_iv();
    assert!(!b.is_null() && b != a, "cc:534 fresh curr != a");
    // cc:563-566 get_map hands back the curr seat pointer.
    assert_eq!(InspectorManager::get_map(), b as *mut c_void, "cc:564 get_map = curr_iv");

    // cc:547-552 abort_map: free curr(b), curr = prev(a), prev = null.
    InspectorManager::abort_map();
    assert_eq!(InspectorManager::curr_iv(), a, "cc:550 curr restored");
    assert!(InspectorManager::prev_iv().is_null(), "cc:551 prev nulled");

    // cc:554-561 cleanup: free both, null both.
    InspectorManager::cleanup();
    assert!(InspectorManager::curr_iv().is_null(), "cc:557 curr null");
    assert!(InspectorManager::prev_iv().is_null(), "cc:559 prev null");
}
