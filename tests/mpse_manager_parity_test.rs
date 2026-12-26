// mpse_manager_parity_test.rs — Phase 2 unit 34 twin.
// Ground: mpse_manager.h 62 L / md5 44c61b668854149a48efe1711136b772;
// mpse_manager.cc 131 L / md5 9b2a1a08e9f5925c76b39bb8ca75c57d.
//
// U34 landed the MPSE CAPABILITY CLUSTER: the four capability faces
// (is_async_capable cc:109-113, is_regex_capable cc:115-119,
// is_poll_capable cc:121-125, parallel_compiles cc:127-131) read the real
// MpseApi flag/poll seats, and get_search_api (cc:46-54) resolves through
// the landed PluginManager::get_api.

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
    let path = format!("{}/mpse_manager.h", GROUND_DIR());
    let bytes = read(std::path::Path::new(&path));
    assert_eq!(md5_hex(&bytes), "44c61b668854149a48efe1711136b772", "mpse_manager.h md5");
    let text = String::from_utf8_lossy(&bytes);
    assert_eq!(text.lines().count(), 62, "mpse_manager.h line count");
}

#[test]
fn ground_cc_identity() {
    let path = format!("{}/mpse_manager.cc", GROUND_DIR());
    let bytes = read(std::path::Path::new(&path));
    assert_eq!(md5_hex(&bytes), "9b2a1a08e9f5925c76b39bb8ca75c57d", "mpse_manager.cc md5");
    let text = String::from_utf8_lossy(&bytes);
    assert_eq!(text.lines().count(), 131, "mpse_manager.cc line count");
}

// ---------------------------------------------------------------------------
// capability faces — the four U34 reads
// ---------------------------------------------------------------------------

use snort3::framework::base_api::{BaseApi, PlugType};
use snort3::framework::mpse::{MpseApi, MPSE_ASYNC, MPSE_REGEX, MPSE_MTBLD, MPSE_BASE};
use snort3::managers::mpse_manager::MpseManager;

fn api(flags: u32, poll: bool) -> MpseApi {
    let mut a = MpseApi::new(PlugType::PtSearchEngine);
    a.base.name = Some("test_engine");
    a.flags = flags;
    if poll {
        // The poll seat rides as None in the null-arm posture; the ground
        // `is_poll_capable` reads `(api->poll) != 0` — a None seat is the
        // false arm, so for the `poll: true` test we need SOME fn. The
        // ground leaves the seat uninitialized (a plugin registers it);
        // the test uses a dummy fn-pointer to ride the `.is_some() == true`
        // arm (the fn is never called — is_poll_capable only reads .is_some()).
        unsafe extern "C" fn dummy_poll(_: *mut *mut std::os::raw::c_void, _: snort3::framework::mpse::MpseType) -> snort3::framework::mpse::MpseRespType {
            snort3::framework::mpse::MpseRespType::CompleteSuccess
        }
        a.poll = Some(dummy_poll);
    }
    a
}

#[test]
fn is_async_capable_reads_async_flag() {
    // ground cc:109-113: return (api->flags & MPSE_ASYNC) != 0;
    let a = api(MPSE_ASYNC, false);
    assert!(MpseManager::is_async_capable(&a));
    let b = api(MPSE_BASE, false);
    assert!(!MpseManager::is_async_capable(&b));
    // combined flags still read the async bit
    let c = api(MPSE_ASYNC | MPSE_REGEX, false);
    assert!(MpseManager::is_async_capable(&c));
}

#[test]
fn is_regex_capable_reads_regex_flag() {
    // ground cc:115-119: return (api->flags & MPSE_REGEX) != 0;
    let a = api(MPSE_REGEX, false);
    assert!(MpseManager::is_regex_capable(&a));
    let b = api(MPSE_BASE, false);
    assert!(!MpseManager::is_regex_capable(&b));
    let c = api(MPSE_ASYNC | MPSE_REGEX, false);
    assert!(MpseManager::is_regex_capable(&c));
}

#[test]
fn parallel_compiles_reads_mtbld_flag() {
    // ground cc:127-131: return (api->flags & MPSE_MTBLD) != 0;
    let a = api(MPSE_MTBLD, false);
    assert!(MpseManager::parallel_compiles(&a));
    let b = api(MPSE_BASE, false);
    assert!(!MpseManager::parallel_compiles(&b));
    let c = api(MPSE_ASYNC | MPSE_REGEX | MPSE_MTBLD, false);
    assert!(MpseManager::parallel_compiles(&c));
}

#[test]
fn is_poll_capable_reads_poll_seat() {
    // ground cc:121-125: return (api->poll);
    let a = api(MPSE_BASE, true);
    assert!(MpseManager::is_poll_capable(&a));
    let b = api(MPSE_BASE, false);
    assert!(!MpseManager::is_poll_capable(&b));
    // the poll seat is INDEPENDENT of the flag bits
    let c = api(MPSE_ASYNC | MPSE_REGEX | MPSE_MTBLD, false);
    assert!(!MpseManager::is_poll_capable(&c));
    let d = api(MPSE_BASE, true);
    assert!(MpseManager::is_poll_capable(&d));
}

#[test]
fn capability_faces_null_guard() {
    // ground rides assert(api); the Rust face rides the house is_null() guard
    // (release-safe; the ground assert is cited per face).
    assert!(!MpseManager::is_async_capable(std::ptr::null()));
    assert!(!MpseManager::is_regex_capable(std::ptr::null()));
    assert!(!MpseManager::parallel_compiles(std::ptr::null()));
    assert!(!MpseManager::is_poll_capable(std::ptr::null()));
}

// ---------------------------------------------------------------------------
// get_search_api — the PluginManager resolution leg
// ---------------------------------------------------------------------------

#[test]
fn get_search_api_unknown_name_returns_null() {
    // ground cc:46-54: PluginManager::get_api(name) on an unregistered name
    // returns null; get_search_api returns that null.
    assert!(MpseManager::get_search_api("ac_bnfa").is_null());
    assert!(MpseManager::get_search_api("no_such_engine").is_null());
}

// ---------------------------------------------------------------------------
// flag constant identity (mpse.h :131-:134)
// ---------------------------------------------------------------------------

#[test]
fn mpse_flag_constants_identity() {
    assert_eq!(MPSE_BASE, 0x00);
    assert_eq!(MPSE_REGEX, 0x02);
    assert_eq!(MPSE_ASYNC, 0x04);
    assert_eq!(MPSE_MTBLD, 0x08);
}
// ---------------------------------------------------------------------------
// U46 — get_interface: the BARE PlugInterface pin (ground cc:43-:44)
// ---------------------------------------------------------------------------
//
// Ground:
//
//   PlugInterface* MpseManager::get_interface(const MpseApi*)
//   { return new PlugInterface; }
//
// The MPSE arm is the SIMPLEST of the seven typed get_interface faces: the
// ground has NO typed wrapper class (unlike U40 ConnectorCommonElem, U41
// PsPlugIntf, U42 CodecApiWrapper, U43 SoPlug, U44 MPTPlugInterface) — it
// just boxes a fresh default PlugInterface and ignores its argument entirely.

#[test]
fn get_interface_returns_non_null_bare_pin() {
    // ground cc:43-:44: return new PlugInterface; — always non-null, no
    // guard, no wrapper. The arg is ignored, so even a null arg yields a pin.
    let pin = MpseManager::get_interface(std::ptr::null());
    assert!(!pin.is_null(), "get_interface must return a non-null bare PlugInterface");

    // The pin round-trips through a typed PlugInterface cast with the
    // default `instantiated` seat (the bare ctor leaves it 0).
    let plug = unsafe { &*(pin as *mut snort3::managers::plug_interface::PlugInterface) };
    assert_eq!(plug.instantiated, 0, "bare PlugInterface keeps instantiated == 0");
}

#[test]
fn get_interface_ignores_its_argument() {
    // ground signature get_interface(const MpseApi*) ignores the arg: two
    // calls with different (and even null) inputs both yield fresh pins.
    let p1 = MpseManager::get_interface(std::ptr::null());
    let p2 = MpseManager::get_interface(std::ptr::null());
    assert!(!p1.is_null() && !p2.is_null());
    assert_ne!(p1, p2, "each call boxes a FRESH PlugInterface (ground `new`)");
}

#[test]
fn ground_get_interface_body_is_bare_new_plug_interface() {
    // Mechanical re-parse: the ground body is exactly `{ return new PlugInterface; }`
    // on cc:43-:44 — no wrapper class, no guard, no api call-through.
    let text = fs::read_to_string(format!("{}/mpse_manager.cc", GROUND_DIR()))
        .expect("read ground mpse_manager.cc");
    let lines: Vec<&str> = text.lines().collect();
    // cc:43 (1-indexed) -> lines[42]; cc:44 -> lines[43]
    let sig = lines[42];
    let body = lines[43];
    assert!(
        sig.contains("PlugInterface* MpseManager::get_interface(const MpseApi*)"),
        "cc:43 signature mismatch: {sig}"
    );
    assert!(
        body.trim() == "{ return new PlugInterface; }",
        "cc:44 body mismatch: {}",
        body.trim()
    );
}
