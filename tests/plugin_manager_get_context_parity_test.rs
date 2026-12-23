// Phase 2 unit 54 twin — PluginManager::get_context + the user_map seat.
// Ground: src/managers/plugin_manager.cc (1015 L) + plugin_manager.h (116 L).
// get_context (plugin_manager.cc:896-902, decl plugin_manager.h:98):
//   PlugContext* PluginManager::get_context(const char* name)
//   { ps = get_plug_set(); it = ps->user_map.find(name);
//     return (it == end) ? nullptr : it->second->context; }
// user_map (plugin_manager.cc:121) is a ContextMap (std::map<const char*,
//   PlugContextPtr, CompStr>); PlugContextPtr = shared_ptr<PlugContextWrapper>
//   holding PlugContext* context (:105-113). The ONLY writer is instantiate
//   (:483-485 user_map.emplace), which is WALLED — so the Rust user_map is
//   always empty and get_context returns null (faithful to current runtime).
// U54: Rust models user_map as HashMap<String, *mut c_void> and lands the read
//   path; get_interfaces_into was already implemented (cc:910-924).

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
fn ground_get_context_reads_user_map() {
    // get_context (cc:896-902) reads ps->user_map.find(name), returns context or null.
    let s = ground("plugin_manager.cc");
    let body: String = s.lines().skip(895).take(7).collect();
    assert!(body.contains("PlugContext* PluginManager::get_context(const char* name)"), "decl");
    assert!(body.contains("ps->user_map.find(name)"), "reads user_map");
    assert!(body.contains("it == ps->user_map.end()"), "end guard");
    assert!(body.contains("it->second->context"), "returns context");
}

#[test]
fn ground_user_map_seat_exists() {
    // PlugSet has a user_map member (cc:121); PlugContextWrapper holds context.
    let s = ground("plugin_manager.cc");
    assert!(s.contains("ContextMap user_map;"), "user_map member");
    assert!(s.contains("struct PlugContextWrapper"), "PlugContextWrapper");
    assert!(s.contains("PlugContext* context;"), "wrapper holds context");
    // The only writer is instantiate (user_map.emplace).
    assert!(s.contains("user_map.emplace"), "instantiate emplaces into user_map");
}

#[test]
fn ground_get_interfaces_shape() {
    // get_interfaces (cc:910-924): iterate plug_map, skip null api, match type, push pin.
    let s = ground("plugin_manager.cc");
    let body: String = s.lines().skip(909).take(15).collect();
    assert!(body.contains("std::vector<PlugInterface*> PluginManager::get_interfaces(PlugType pt)"), "decl");
    assert!(body.contains("if ( !it.second->api )"), "null-api guard");
    assert!(body.contains("it.second->api->type == pt"), "type match");
    assert!(body.contains("piv.push_back(it.second->pin)"), "pushes pin");
}

// ---- Rust functional ----

#[test]
fn get_context_null_name_returns_null() {
    PluginManager::init();
    let r = PluginManager::get_context(std::ptr::null());
    assert!(r.is_null(), "null name -> null (sound guard)");
}

#[test]
fn get_context_unknown_name_returns_null() {
    // user_map is empty (instantiate WALLED), so any name -> null.
    PluginManager::init();
    let name = b"u54_no_such_plugin\0";
    let r = PluginManager::get_context(name.as_ptr() as *const i8);
    assert!(r.is_null(), "empty user_map -> null");
}

#[test]
fn get_context_before_init_returns_null() {
    // No init() => load_set null => get_context must not crash, returns null.
    let name = b"u54_any\0";
    let r = PluginManager::get_context(name.as_ptr() as *const i8);
    assert!(r.is_null(), "null load_set -> null");
}

#[test]
fn get_interfaces_into_empty_returns_zero() {
    PluginManager::init();
    let mut out: [*mut c_void; 4] = [std::ptr::null_mut(); 4];
    let n = PluginManager::get_interfaces_into(PlugType::PtInspector as u32, out.as_mut_ptr(), 4);
    assert_eq!(n, 0, "empty map -> 0");
}

#[test]
fn get_interfaces_into_matches_registered_type() {
    PluginManager::init();
    let insp_api = Box::new(BaseApi {
        plugin_type: PlugType::PtInspector,
        size: 0,
        api_version: (29 << 16) | 1,
        version: 1,
        features: 0,
        options: None,
        name: Some("u54_inspector"),
        help: None,
    });
    PluginManager::load_plugin(&*insp_api, std::ptr::null_mut(), std::ptr::null());
    let mut out: [*mut c_void; 4] = [std::ptr::null_mut(); 4];
    let n = PluginManager::get_interfaces_into(PlugType::PtInspector as u32, out.as_mut_ptr(), 4);
    assert_eq!(n, 1, "one inspector matched");
    // Unregistered type -> 0.
    let n2 = PluginManager::get_interfaces_into(PlugType::PtCodec as u32, out.as_mut_ptr(), 4);
    assert_eq!(n2, 0, "no codec -> 0");
}
