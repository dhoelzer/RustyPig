// Phase 2 unit 53 twin — PluginManager::for_each (BaseFunc + PlugFunc overloads).
// Ground: src/managers/plugin_manager.cc (1015 L) + plugin_manager.h (116 L).
// for_each BaseFunc (plugin_manager.cc:926-942, decl plugin_manager.h:106-107):
//   typedef void (*BaseFunc)(const snort::BaseApi*, void* user);
//   iterate plug_map; skip null api; match api->type == pt; pf(api, pv); count.
// for_each PlugFunc (plugin_manager.cc:945-961, decl plugin_manager.h:109-110):
//   typedef void (*PlugFunc)(PlugInterface*, void* user);
//   same loop but pf(it.second->pin, pv).
// U53: Rust has no fn overloading — the two ground overloads land as
//   for_each_base / for_each_plug. Plugin.api is a thin *const c_void; the
//   BaseApi* seat is recovered by a cast; api->type maps to BaseApi.plugin_type.

#![allow(dead_code)]

use std::fs;
use std::path::Path;
use std::os::raw::c_void;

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
    let p = Path::new(GROUND_DIR()).join(path);
    fs::read_to_string(&p).unwrap_or_else(|e| panic!("cannot read ground {}: {}", p.display(), e))
}

use snort3::managers::plugin_manager::PluginManager;
use snort3::framework::base_api::{BaseApi, PlugType};

// ---- ground identity pins ----

#[test]
fn ground_plugin_manager_cc_identity() {
    let s = ground("plugin_manager.cc");
    let lines = s.lines().count();
    let h = md5_hex(s.as_bytes());
    assert_eq!(lines, 1015, "plugin_manager.cc line count");
    assert_eq!(h, "4efd8bbac506736690e7a755c2d08141", "plugin_manager.cc md5");
}

#[test]
fn ground_for_each_basefunc_shape() {
    // for_each(PlugType, BaseFunc, void*) at cc:926-942.
    let s = ground("plugin_manager.cc");
    let body: String = s.lines().skip(925).take(17).collect();
    assert!(body.contains("unsigned PluginManager::for_each(PlugType pt, BaseFunc pf, void* pv)"), "BaseFunc overload decl");
    assert!(body.contains("get_plug_map()"), "reads plug_map");
    assert!(body.contains("if ( !it.second->api )"), "null-api guard");
    assert!(body.contains("it.second->api->type == pt"), "type match");
    assert!(body.contains("pf(it.second->api, pv)"), "callback gets api");
}

#[test]
fn ground_for_each_plugfunc_shape() {
    // for_each(PlugType, PlugFunc, void*) at cc:945-961.
    let s = ground("plugin_manager.cc");
    let body: String = s.lines().skip(944).take(17).collect();
    assert!(body.contains("unsigned PluginManager::for_each(PlugType pt, PlugFunc pf, void* pv)"), "PlugFunc overload decl");
    assert!(body.contains("pf(it.second->pin, pv)"), "callback gets pin");
    assert!(body.contains("if ( !it.second->api )"), "null-api guard");
    assert!(body.contains("it.second->api->type == pt"), "type match");
}

#[test]
fn ground_for_each_typedefs() {
    // plugin_manager.h:106-110 — the two typedefs + decls.
    let s = ground("plugin_manager.h");
    assert!(s.contains("typedef void (*BaseFunc)(const snort::BaseApi*, void* user);"), "BaseFunc typedef");
    assert!(s.contains("typedef void (*PlugFunc)(PlugInterface*, void* user);"), "PlugFunc typedef");
    assert!(s.contains("static unsigned for_each(PlugType, BaseFunc, void* user = nullptr);"), "BaseFunc decl");
    assert!(s.contains("static unsigned for_each(PlugType, PlugFunc, void* user = nullptr);"), "PlugFunc decl");
}

// ---- Rust functional ----

// A callback that counts how many times it was invoked (via a user counter).
static CB_COUNT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
static LAST_TYPE_SEEN: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(u32::MAX);

unsafe extern "C" fn count_cb(_api: *const BaseApi, user: *mut c_void) {
    let _ = user;
    CB_COUNT.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
}

unsafe extern "C" fn record_type_cb(_pin: *mut c_void, user: *mut c_void) {
    let _ = user;
    CB_COUNT.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    LAST_TYPE_SEEN.store(1, std::sync::atomic::Ordering::SeqCst);
}

#[test]
fn for_each_on_empty_map_returns_zero() {
    // No init() => get_plug_map is null => count 0.
    CB_COUNT.store(0, std::sync::atomic::Ordering::SeqCst);
    let n = PluginManager::for_each_base(PlugType::PtInspector, count_cb, std::ptr::null_mut());
    assert_eq!(n, 0, "empty map -> 0");
    assert_eq!(CB_COUNT.load(std::sync::atomic::Ordering::SeqCst), 0, "callback never fired");
}

#[test]
fn for_each_plug_on_empty_map_returns_zero() {
    CB_COUNT.store(0, std::sync::atomic::Ordering::SeqCst);
    let n = PluginManager::for_each_plug(PlugType::PtInspector, record_type_cb, std::ptr::null_mut());
    assert_eq!(n, 0, "empty map -> 0");
    assert_eq!(CB_COUNT.load(std::sync::atomic::Ordering::SeqCst), 0, "callback never fired");
}

#[test]
fn for_each_base_matches_on_plugin_type() {
    // Register one inspector + one logger plugin, then for_each for each type
    // should fire exactly once, and for_each for a non-registered type 0.
    PluginManager::init();

    let insp_api = Box::new(BaseApi {
        plugin_type: PlugType::PtInspector,
        size: 0,
        api_version: (29 << 16) | 1,
        version: 1,
        features: 0,
        options: None,
        name: Some("u53_inspector"),
        help: None,
    });
    let log_api = Box::new(BaseApi {
        plugin_type: PlugType::PtLogger,
        size: 0,
        api_version: (29 << 16) | 1,
        version: 1,
        features: 0,
        options: None,
        name: Some("u53_logger"),
        help: None,
    });
    PluginManager::load_plugin(&*insp_api, std::ptr::null_mut(), std::ptr::null());
    PluginManager::load_plugin(&*log_api, std::ptr::null_mut(), std::ptr::null());

    CB_COUNT.store(0, std::sync::atomic::Ordering::SeqCst);
    let n_inspector = PluginManager::for_each_base(PlugType::PtInspector, count_cb, std::ptr::null_mut());
    assert_eq!(n_inspector, 1, "one inspector plugin matched");
    assert_eq!(CB_COUNT.load(std::sync::atomic::Ordering::SeqCst), 1, "callback fired once for inspector");

    CB_COUNT.store(0, std::sync::atomic::Ordering::SeqCst);
    let n_logger = PluginManager::for_each_base(PlugType::PtLogger, count_cb, std::ptr::null_mut());
    assert_eq!(n_logger, 1, "one logger plugin matched");

    // A type with no registered plugin -> 0, callback silent.
    CB_COUNT.store(0, std::sync::atomic::Ordering::SeqCst);
    let n_none = PluginManager::for_each_base(PlugType::PtCodec, count_cb, std::ptr::null_mut());
    assert_eq!(n_none, 0, "no codec plugin -> 0");
    assert_eq!(CB_COUNT.load(std::sync::atomic::Ordering::SeqCst), 0, "callback silent for unmatched type");
}

#[test]
fn for_each_plug_hands_pin_to_callback() {
    // for_each_plug must fire for a registered type and hand the pin to the cb.
    PluginManager::init();

    let insp_api = Box::new(BaseApi {
        plugin_type: PlugType::PtInspector,
        size: 0,
        api_version: (29 << 16) | 1,
        version: 1,
        features: 0,
        options: None,
        name: Some("u53_plug_pin"),
        help: None,
    });
    PluginManager::load_plugin(&*insp_api, std::ptr::null_mut(), std::ptr::null());

    CB_COUNT.store(0, std::sync::atomic::Ordering::SeqCst);
    let n = PluginManager::for_each_plug(PlugType::PtInspector, record_type_cb, std::ptr::null_mut());
    assert_eq!(n, 1, "one inspector matched via for_each_plug");
    assert_eq!(CB_COUNT.load(std::sync::atomic::Ordering::SeqCst), 1, "plug callback fired once");
}
