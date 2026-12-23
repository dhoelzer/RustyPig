// Phase 2 unit 51 twin — Plugin pin-lifetime (impl Drop, mirrors ground ~Plugin).
// Ground: src/managers/plugin_manager.cc (1015 L) + plugin.h (56 L).
// The pin legs of ground Plugin::~Plugin (plugin_manager.cc:153-175):
//   if ( pin ) pin->global_term();   // :168-170
//   delete pin;                      // :172 — polymorphic via PlugInterface vtable
//   delete luapi;                    // :173
// The Rust twin lands the pin FREE leg: each registration site stores a
// concrete-type pin_deleter (Box::from_raw for that wrapper type), and
// `impl Drop for Plugin` runs it. This closes the per-plugin pin leak that
// existed since U39 (11 Box::into_raw allocators, no production free path).
// CITED-DEV: the global_term / mod_dtor / luapi legs are NOT ported (no-op
// stub + Module/Lua runtime WALLED; ActionClass/Output do not embed
// PlugInterface first, so a thin-pin global_term cast would be type-unsafe).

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
use snort3::framework::base_api::{BaseApi, PlugType, BASE_API_VERSION};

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
fn ground_plugin_h_identity() {
    let s = ground("plugin.h");
    let lines = s.lines().count();
    let h = md5_hex(s.as_bytes());
    assert_eq!(lines, 56, "plugin.h line count");
    assert_eq!(h, "4c2ea065852120a2144c06d5382c272b", "plugin.h md5");
}

#[test]
fn ground_destructor_pins_delete_pin() {
    // The pin legs of ground Plugin::~Plugin (plugin_manager.cc:153-175).
    let s = ground("plugin_manager.cc");
    let body: String = s.lines().skip(152).take(23).collect();
    assert!(body.contains("if ( pin )"), "ground ~Plugin checks pin");
    assert!(body.contains("pin->global_term()"), "ground ~Plugin global_terms the pin");
    assert!(body.contains("delete pin"), "ground ~Plugin deletes the pin (:172)");
    assert!(body.contains("delete luapi"), "ground ~Plugin deletes luapi (:173)");
}

// ---- pin_deleter seat is wired ----

#[test]
fn register_sets_pin_deleter_for_action() {
    PluginManager::init();
    let api = Box::new(BaseApi {
        plugin_type: PlugType::PtIpsAction,
        size: 0,
        api_version: BASE_API_VERSION << 16,
        version: 1,
        features: 0,
        options: None,
        name: Some("u51_action"),
        help: None,
    });
    PluginManager::load_plugin(&*api, std::ptr::null_mut(), std::ptr::null());

    let plug = PluginManager::get_plugin("u51_action");
    assert!(!plug.is_null(), "plugin should be registered");
    // The pin must be non-null AND carry a deleter (the U51 fix).
    let pin = unsafe { (*plug).pin };
    let del = unsafe { (*plug).pin_deleter };
    assert!(!pin.is_null(), "action pin should be boxed");
    assert!(del.is_some(), "action pin_deleter must be set (U51)");
}

#[test]
fn register_sets_pin_deleter_for_trace() {
    PluginManager::init();
    let api = Box::new(BaseApi {
        plugin_type: PlugType::PtTrace,
        size: 0,
        api_version: BASE_API_VERSION << 16,
        version: 1,
        features: 0,
        options: None,
        name: Some("u51_trace"),
        help: None,
    });
    PluginManager::load_plugin(&*api, std::ptr::null_mut(), std::ptr::null());

    let plug = PluginManager::get_plugin("u51_trace");
    assert!(!plug.is_null(), "plugin should be registered");
    let pin = unsafe { (*plug).pin };
    let del = unsafe { (*plug).pin_deleter };
    assert!(!pin.is_null(), "trace pin should be boxed");
    assert!(del.is_some(), "trace pin_deleter must be set (U51)");
}

#[test]
fn unload_plugins_runs_without_double_free() {
    // The Drop path must run cleanly over a registered pin (no double-free,
    // no abort). This is the runtime proof the pin-lifetime fix is sound.
    PluginManager::init();
    let api = Box::new(BaseApi {
        plugin_type: PlugType::PtConnector,
        size: 0,
        api_version: BASE_API_VERSION << 16,
        version: 1,
        features: 0,
        options: None,
        name: Some("u51_connector"),
        help: None,
    });
    PluginManager::load_plugin(&*api, std::ptr::null_mut(), std::ptr::null());

    // unload_plugins drops the PlugSet -> drops each Plugin -> runs pin_deleter.
    PluginManager::unload_plugins();
    // If we reach here, Drop ran without aborting.
}

#[test]
fn plugin_struct_carries_pin_deleter_field() {
    // Structural pin: the Plugin struct now has a pin_deleter seat.
    // (Ground Plugin has no such field — this is the Rust stand-in for the
    // polymorphic `delete pin`, recorded as CITED-DEV.)
    let api = Box::new(BaseApi {
        plugin_type: PlugType::PtSoRule,
        size: 0,
        api_version: BASE_API_VERSION << 16,
        version: 1,
        features: 0,
        options: None,
        name: Some("u51_so"),
        help: None,
    });
    PluginManager::init();
    PluginManager::load_plugin(&*api, std::ptr::null_mut(), std::ptr::null());
    let plug = PluginManager::get_plugin("u51_so");
    assert!(!plug.is_null(), "so plugin registered");
    // Reading the deleter field compiles => the seat exists.
    let _ = unsafe { (*plug).pin_deleter };
    PluginManager::unload_plugins();
}
