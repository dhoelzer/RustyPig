//! Unit 39 parity test: PluginManager pin-dispatch (plugin_manager.cc:328-393).
//!
//! The ground `add_plugin` sets `p->pin` via a type-dispatch switch that calls
//! each manager's `get_interface(api)`. The Rust port now mirrors this in
//! `register_plugin`. This test verifies that `pin` is set for each plugin type.
//!
//! Ground identity pins:
//! - `plugin.h` 56 L, md5 `4c2ea065852120a2144c06d5382c272b`
//! - `plug_interface.h` 59 L, md5 `059152a00201e8ebb88dcdb37e8aeedb`
//! - `plugin_manager.cc` 1015 L, md5 `4efd8bbac506736690e7a755c2d08141`

#![allow(non_camel_case_types)]

use std::os::raw::c_void;
use snort3::framework::base_api::{BaseApi, PlugType, BASE_API_VERSION};
use snort3::managers::plugin_manager::PluginManager;

// House MD5 block (std-only, copied from tests/data_bus_parity_test.rs)
fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}

fn ground_lit_1() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/managers/plugin.h", ground_base())).as_str()
}
fn ground_lit_2() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/managers/plug_interface.h", ground_base())).as_str()
}
fn ground_lit_3() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/managers/plugin_manager.cc", ground_base())).as_str()
}
const K: [u32; 64] = [
    0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
    0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
    0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
    0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
    0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
    0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
    0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
    0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
];
const S: [u32; 64] = [
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9,
    14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10, 15, 21,
    6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
];

fn md5_hex(input: &[u8]) -> String {
    let mut msg = input.to_vec();
    let bit_len = (msg.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());

    let mut state = [0x67452301u32, 0xefcdab89, 0x98badcfe, 0x10325476];
    for chunk in msg.chunks(64) {
        let mut m = [0u32; 16];
        for i in 0..16 {
            m[i] = u32::from_le_bytes([chunk[i * 4], chunk[i * 4 + 1], chunk[i * 4 + 2], chunk[i * 4 + 3]]);
        }
        let [mut a, mut b, mut c, mut d] = state;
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
            let sum = a
                .wrapping_add(f)
                .wrapping_add(K[i])
                .wrapping_add(m[g]);
            b = b.wrapping_add(sum.rotate_left(S[i]));
            a = tmp;
        }
        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
    }
    state
        .iter()
        .flat_map(|w| w.to_le_bytes())
        .map(|b| format!("{:02x}", b))
        .collect()
}

fn read_bytes(path: &str) -> Vec<u8> {
    std::fs::read(path).unwrap_or_else(|e| panic!("read {path}: {e}"))
}


// ---------------------------------------------------------------------------
// 1. GROUND IDENTITY (md5 pinned)
// ---------------------------------------------------------------------------

#[test]
fn ground_plugin_h_identity() {
    let path = ground_lit_1();
    let bytes = read_bytes(path);
    assert_eq!(bytes.len(), 1692, "plugin.h drifted — re-read before continuing");
    assert_eq!(md5_hex(&bytes), "4c2ea065852120a2144c06d5382c272b", "plugin.h drifted — re-read before continuing");
}

#[test]
fn ground_plug_interface_h_identity() {
    let path = ground_lit_2();
    let bytes = read_bytes(path);
    assert_eq!(bytes.len(), 1764, "plug_interface.h drifted — re-read before continuing");
    assert_eq!(md5_hex(&bytes), "059152a00201e8ebb88dcdb37e8aeedb", "plug_interface.h drifted — re-read before continuing");
}

#[test]
fn ground_plugin_manager_cc_identity() {
    let path = ground_lit_3();
    let bytes = read_bytes(path);
    assert_eq!(bytes.len(), 24629, "plugin_manager.cc drifted — re-read before continuing");
    assert_eq!(md5_hex(&bytes), "4efd8bbac506736690e7a755c2d08141", "plugin_manager.cc drifted — re-read before continuing");
}

// ---------------------------------------------------------------------------
// 2. PIN-DISPATCH TESTS (verify register_plugin sets pin for each type)
// ---------------------------------------------------------------------------

#[test]
fn pin_dispatch_sets_pin_for_action_plugin() {
    // Initialize the load set
    PluginManager::init();

    // Create a BaseApi with PT_IPS_ACTION = 2
    let action_api = Box::new(BaseApi {
        plugin_type: PlugType::PtIpsAction,
        size: 0,
        api_version: BASE_API_VERSION << 16,
        version: 1,
        features: 0,
        options: None,
        name: Some("test_action"),
        help: None,
    });

    // Register it
    PluginManager::load_plugin(&*action_api, std::ptr::null_mut(), std::ptr::null());

    // Verify pin was set (get_interfaces should return it)
    let mut out: [*mut c_void; 4] = [std::ptr::null_mut(); 4];
    let count = PluginManager::get_interfaces_into(PlugType::PtIpsAction as u32, out.as_mut_ptr(), 4);
    assert!(count > 0, "at least one action plugin should be registered");
    assert!(!out[0].is_null(), "pin should be set for the action plugin");
}

#[test]
fn pin_dispatch_sets_pin_for_connector_plugin() {
    PluginManager::init();

    // Create a BaseApi with PT_CONNECTOR = 7
    let connector_api = Box::new(BaseApi {
        plugin_type: PlugType::PtConnector,
        size: 0,
        api_version: BASE_API_VERSION << 16,
        version: 1,
        features: 0,
        options: None,
        name: Some("test_connector"),
        help: None,
    });

    PluginManager::load_plugin(&*connector_api, std::ptr::null_mut(), std::ptr::null());

    let mut out: [*mut c_void; 4] = [std::ptr::null_mut(); 4];
    let count = PluginManager::get_interfaces_into(PlugType::PtConnector as u32, out.as_mut_ptr(), 4);
    assert!(count > 0, "at least one connector plugin should be registered");
    assert!(!out[0].is_null(), "pin should be set for the connector plugin");
}

#[test]
fn pin_dispatch_sets_pin_for_logger_plugin() {
    PluginManager::init();

    // Create a BaseApi with PT_LOGGER = 6
    let logger_api = Box::new(BaseApi {
        plugin_type: PlugType::PtLogger,
        size: 0,
        api_version: BASE_API_VERSION << 16,
        version: 1,
        features: 0,
        options: None,
        name: Some("test_logger"),
        help: None,
    });

    PluginManager::load_plugin(&*logger_api, std::ptr::null_mut(), std::ptr::null());

    let mut out: [*mut c_void; 4] = [std::ptr::null_mut(); 4];
    let count = PluginManager::get_interfaces_into(PlugType::PtLogger as u32, out.as_mut_ptr(), 4);
    assert!(count > 0, "at least one logger plugin should be registered");
    assert!(!out[0].is_null(), "pin should be set for the logger plugin");
}