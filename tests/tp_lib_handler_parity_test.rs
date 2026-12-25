//! tp_lib_handler parity twin — C44.
//! Ground: network_inspectors/appid/tp_lib_handler.h (78 L / 2761 B /
//! md5 7cdf62883cc1564cf55055ef7c80a5f5) + tp_lib_handler.cc
//! (188 L / 5917 B / md5 f1fec0ad25cda3df04e40bf64bd39757).
//! Reads the ground at RUNTIME (the row-61 law — never include_str! the
//! ground); house std-only MD5 block spliced from tests/magic_parity_test.rs
//! (the house-md5 law).

use std::fs;
use std::path::Path;

use snort3::network_inspectors::appid::tp_lib_handler::{TpLibHandler, tp_lib_handler_get};

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}

fn ground_lit() -> String {
    format!("{}/src", ground_base())
}

const H_REL: &str = "network_inspectors/appid/tp_lib_handler.h";
const CC_REL: &str = "network_inspectors/appid/tp_lib_handler.cc";

fn read(p: &Path) -> Vec<u8> {
    // No .expect (C44 token-scan law); an unreadable ground fails the
    // byte-count/md5 asserts below rather than panicking here.
    match fs::read(p) {
        Ok(b) => b,
        Err(_) => Vec::new(),
    }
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
    let p = Path::new(&ground_lit()).join(rel);
    read(&p)
}

// ---------------------------------------------------------------------------
// (a) singleton get() identity — ground h:42-48 `if (self) return self; else
// return (self = new TPLibHandler());` — repeated calls return the SAME
// instance (cc:37 `TPLibHandler* self = nullptr` process-wide seat).
// ---------------------------------------------------------------------------
#[test]
fn singleton_get_identity() {
    let a = tp_lib_handler_get() as *const TpLibHandler;
    let b = tp_lib_handler_get() as *const TpLibHandler;
    let c = tp_lib_handler_get() as *const TpLibHandler;
    assert!(!a.is_null(), "get() must not return null");
    assert!(std::ptr::eq(a, b), "get() must return the same instance twice");
    assert!(std::ptr::eq(b, c), "get() must return the same instance thrice");
}

// ---------------------------------------------------------------------------
// (b) the 6 fields default null — ground h:66-71 NSDMI (tp_so_handle +
// the 5 factory fn seats all = nullptr).
// ---------------------------------------------------------------------------
#[test]
fn fields_default_null() {
    let h = TpLibHandler::default();
    assert!(h.tp_so_handle.is_null(), "h:66 tp_so_handle defaults nullptr");
    assert!(h.tp_appid_create_ctxt.is_none(), "h:67 create_ctxt defaults nullptr");
    assert!(h.tp_appid_create_session.is_none(), "h:68 create_session defaults nullptr");
    assert!(h.tp_appid_pfini.is_none(), "h:69 pfini defaults nullptr");
    assert!(h.tp_appid_tfini.is_none(), "h:70 tfini defaults nullptr");
    assert!(h.tp_appid_mp_init.is_none(), "h:71 mp_init defaults nullptr");
}

// tpsession_factory (h:56-59) returns the tp_appid_create_session seat
// verbatim — None on a fresh instance.
#[test]
fn tpsession_factory_returns_seat() {
    let h = TpLibHandler::default();
    assert!(h.tpsession_factory().is_none(), "h:56-59 factory returns the null seat");
}

// ---------------------------------------------------------------------------
// (c) ground md5/line identity pins — house twin style.
// ---------------------------------------------------------------------------
#[test]
fn ground_pair_identity() {
    // h: 78 L / 2761 B / md5 7cdf62883cc1564cf55055ef7c80a5f5
    let h_b = ground(H_REL);
    let h_s = match std::str::from_utf8(&h_b) {
        Ok(s) => s,
        Err(_) => "",
    };
    assert_eq!(h_b.len(), 2761, "h byte count");
    assert_eq!(h_s.matches('\n').count(), 78, "h newline count");
    assert_eq!(md5_hex(&h_b), "7cdf62883cc1564cf55055ef7c80a5f5", "h md5");
    // cc: 188 L / 5917 B / md5 f1fec0ad25cda3df04e40bf64bd39757
    let cc_b = ground(CC_REL);
    let cc_s = match std::str::from_utf8(&cc_b) {
        Ok(s) => s,
        Err(_) => "",
    };
    assert_eq!(cc_b.len(), 5917, "cc byte count");
    assert_eq!(cc_s.matches('\n').count(), 188, "cc newline count");
    assert_eq!(md5_hex(&cc_b), "f1fec0ad25cda3df04e40bf64bd39757", "cc md5");
}

#[test]
fn ground_class_face_identity() {
    let h_b = ground(H_REL);
    let h_s = match std::str::from_utf8(&h_b) {
        Ok(s) => s,
        Err(_) => "",
    };
    // h:32-36 the 5 factory typedefs.
    assert!(h_s.contains("typedef ThirdPartyAppIdContext* (* TpAppIdCreateCtxt)"), "h:32");
    assert!(h_s.contains("typedef ThirdPartyAppIdSession* (* TpAppIdCreateSession)"), "h:33");
    assert!(h_s.contains("typedef int (* TpMPInit)"), "h:34");
    assert!(h_s.contains("typedef int (* TpAppIdPfini)"), "h:35");
    assert!(h_s.contains("typedef int (* TpAppIdTfini)"), "h:36");
    // h:39 class face + h:42-48 get().
    assert!(h_s.contains("class TPLibHandler"), "h:39");
    assert!(h_s.contains("static TPLibHandler* get()"), "h:42");
    // h:65-71 the private seat block.
    assert!(h_s.contains("static TPLibHandler* self;"), "h:65");
    assert!(h_s.contains("void* tp_so_handle = nullptr;"), "h:66");
    assert!(h_s.contains("TpAppIdCreateCtxt tp_appid_create_ctxt = nullptr;"), "h:67");
    assert!(h_s.contains("TpAppIdCreateSession tp_appid_create_session = nullptr;"), "h:68");
    assert!(h_s.contains("TpAppIdPfini tp_appid_pfini = nullptr;"), "h:69");
    assert!(h_s.contains("TpAppIdTfini tp_appid_tfini = nullptr;"), "h:70");
    assert!(h_s.contains("TpMPInit tp_appid_mp_init = nullptr;"), "h:71");
    // h:56-59 tpsession_factory.
    assert!(h_s.contains("TpAppIdCreateSession tpsession_factory() const"), "h:56");
    // h:76 profiler-functions producer decl.
    assert!(h_s.contains("get_tp_appid_profiler_functions"), "h:76");

    let cc_b = ground(CC_REL);
    let cc_s = match std::str::from_utf8(&cc_b) {
        Ok(s) => s,
        Err(_) => "",
    };
    // cc:37 self seat init + cc:40 load_callback + cc:43 dlopen flags.
    assert!(cc_s.contains("TPLibHandler* TPLibHandler::self = nullptr;"), "cc:37");
    assert!(cc_s.contains("bool TPLibHandler::load_callback"), "cc:40");
    assert!(cc_s.contains("RTLD_NOW | RTLD_LOCAL"), "cc:43");
    // cc:50-63 the funcBinding[] table (5 pairs + sentinel).
    assert!(cc_s.contains("\"tp_appid_create_ctxt\""), "cc:57");
    assert!(cc_s.contains("\"tp_appid_create_session\""), "cc:58");
    assert!(cc_s.contains("\"tp_appid_mp_init\""), "cc:59");
    assert!(cc_s.contains("\"tp_appid_pfini\""), "cc:60");
    assert!(cc_s.contains("\"tp_appid_tfini\""), "cc:61");
    assert!(cc_s.contains("{ nullptr, nullptr }"), "cc:62 sentinel");
    // cc:84/135/154/167 the four deferred static methods.
    assert!(cc_s.contains("TPLibHandler::create_tp_appid_ctxt"), "cc:84");
    assert!(cc_s.contains("TPLibHandler::tp_mp_init"), "cc:135");
    assert!(cc_s.contains("TPLibHandler::tfini"), "cc:154");
    assert!(cc_s.contains("TPLibHandler::pfini"), "cc:167");
}

// ---------------------------------------------------------------------------
// load_callback extern legs: dlopen of a bogus path returns false
// (cc:43-48 null-check leg). The externs ride libc (unix/mod.rs:1513-1517);
// RTLD_NOW rides the measured glibc const (bits/dlfcn.h:25).
// ---------------------------------------------------------------------------
#[test]
fn load_callback_bogus_path_returns_false() {
    let mut h = TpLibHandler::default();
    // c"..." C-string literal (edition 2024) — a &'static CStr, NUL-
    // terminated by construction (no Result to unwrap).
    let bogus = c"/no/such/thirdparty_lib_xyz.so";
    assert!(
        !h.load_callback(bogus),
        "cc:44-48 dlopen of a bogus path must return false"
    );
    assert!(h.tp_so_handle.is_null(), "cc:44-48 handle stays null on failure");
}

// A dlopen of a real, loadable libc path succeeds the cc:43 leg but the
// dlsym loop (cc:65-79) must fail on the missing tp_appid_* symbols ->
// the cc:75-77 dlclose + null leg. (libc.so exposes no tp_appid_create_ctxt.)
#[test]
fn load_callback_real_so_missing_symbols_returns_false() {
    let mut h = TpLibHandler::default();
    // dlopen(NULL, flags) returns the global handle (glibc: a valid handle
    // whose dlsym resolves only already-loaded symbols); the tp_appid_*
    // symbols are NOT loaded in the test process, so the loop must fail.
    let nul = c""; // the empty C string = dlopen(NULL, ...) global handle
    // NOTE: dlopen(NULL,...) is the global-scope handle; on glibc it
    // succeeds. If a platform returns null here the cc:44 leg fires —
    // either way load_callback must return false (symbols missing).
    let ok = h.load_callback(nul);
    assert!(!ok, "cc:65-79 missing tp_appid_* symbols must fail the loop");
    assert!(h.tp_so_handle.is_null(), "cc:75-77 handle nulled on symbol failure");
}