//! connector_manager parity test — the typed `ConnectorCommonElem` wrapper +
//! the five `ConnectorManager` retrieval faces (Unit 40).
//!
//! Ground: snort3 src/managers/connector_manager.cc (216 L / 6525 B, md5
//! 0e2b095858364f2764570af2aee29a1d) + src/managers/connector_manager.h (53 L /
//! 1860 B, md5 29178817c311d2f719b52f9755bf7f8c).
//! Author: Ed Borgoyn <eborgoyn@cisco.com>
//!
//! Covers: ground identity (md5 + byte/line pins), the `ConnectorCommonElem`
//! ctor shape, `get_interface` producing a non-null typed pin, and the
//! `is_instantiated` / `get_connector` walk over registered connector plugins
//! (null connector_common → skip, per cc:207-208).
//!
//! House pattern: std-only md5 block (data_bus_parity_test.rs).

#![allow(non_camel_case_types)]

use snort3::framework::base_api::{BaseApi, PlugType, BASE_API_VERSION};
use snort3::framework::connector::{ConnectorCommon, ConnectorConfig, Direction};
use snort3::managers::connector_manager::{ConnectorCommonElem, ConnectorElem, ConnectorManager};
use snort3::managers::plugin_manager::PluginManager;

// ---------------------------------------------------------------------------
// helpers — std-only md5 (house pattern from data_bus_parity_test)
// ---------------------------------------------------------------------------

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}

fn ground_lit_1() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/managers/connector_manager.cc", ground_base())).as_str()
}
fn ground_lit_2() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/managers/connector_manager.h", ground_base())).as_str()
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

// ---------------------------------------------------------------------------
// 1. GROUND IDENTITY (md5 + byte/line pins)
// ---------------------------------------------------------------------------

#[test]
fn ground_cc_identity() {
    let path = ground_lit_1();
    let bytes = std::fs::read(path).unwrap_or_else(|e| panic!("read {path}: {e}"));
    assert_eq!(
        md5_hex(&bytes),
        "0e2b095858364f2764570af2aee29a1d",
        "connector_manager.cc drifted — re-read before continuing"
    );
    assert_eq!(bytes.len(), 6525, "connector_manager.cc byte count drifted");
    assert_eq!(bytes.iter().filter(|&&b| b == b'\n').count(), 216, "connector_manager.cc line count drifted");
}

#[test]
fn ground_h_identity() {
    let path = ground_lit_2();
    let bytes = std::fs::read(path).unwrap_or_else(|e| panic!("read {path}: {e}"));
    assert_eq!(
        md5_hex(&bytes),
        "29178817c311d2f719b52f9755bf7f8c",
        "connector_manager.h drifted — re-read before continuing"
    );
    assert_eq!(bytes.len(), 1860, "connector_manager.h byte count drifted");
    assert_eq!(bytes.iter().filter(|&&b| b == b'\n').count(), 53, "connector_manager.h line count drifted");
}

// ---------------------------------------------------------------------------
// 2. ConnectorElem shape (cc:44-52)
// ---------------------------------------------------------------------------

#[test]
fn connector_elem_ctor_sizes_thread_connectors() {
    let cfg = ConnectorConfig::new(Direction::ConnDuplex, "test_conn");
    let elem = ConnectorElem::new(cfg);
    // Ground: thread_connectors(ThreadConfig::get_instance_max(), nullptr).
    // Default instance_max is 1, so the vector is size 1 and null-filled.
    assert_eq!(elem.thread_connectors.len(), 1, "thread_connectors not sized to instance_max");
    assert!(elem.thread_connectors[0].is_null(), "thread_connectors[0] not null");
    assert_eq!(elem.config.connector_name, "test_conn");
    assert_eq!(elem.config.direction, Direction::ConnDuplex);
}

// ---------------------------------------------------------------------------
// 3. ConnectorCommonElem shape (cc:55-132)
// ---------------------------------------------------------------------------

#[test]
fn connector_common_elem_ctor_shape() {
    // api seat is null in this unit test (the record is never dereferenced by
    // the ctor — ground cc:62-63 only stores the pointer).
    let elem = ConnectorCommonElem::new(std::ptr::null());
    assert!(elem.connector_common.is_none(), "connector_common should start None");
    assert!(elem.connectors.is_empty(), "connectors should start empty");
    assert_eq!(elem.plug.instantiated, 0, "plug.instantiated should start 0");
}

#[test]
fn connector_common_elem_instantiate_populates_connectors() {
    let mut elem = ConnectorCommonElem::new(std::ptr::null());
    let cfg_a = ConnectorConfig::new(Direction::ConnReceive, "recv_conn");
    let cfg_b = ConnectorConfig::new(Direction::ConnTransmit, "xmit_conn");
    let con_com = ConnectorCommon::new(vec![cfg_a, cfg_b]);
    // Ground cc:113-131: for each cfg, skip redefinitions, else emplace.
    elem.instantiate(con_com, std::ptr::NonNull::dangling().as_ptr());
    assert_eq!(elem.connectors.len(), 2, "instantiate did not populate both connectors");
    assert!(elem.connector_common.is_some(), "connector_common should be set after instantiate");
    let recv = elem.connectors.get("recv_conn").expect("recv_conn missing");
    assert_eq!(recv.config.direction, Direction::ConnReceive);
    let xmit = elem.connectors.get("xmit_conn").expect("xmit_conn missing");
    assert_eq!(xmit.config.direction, Direction::ConnTransmit);
}

// ---------------------------------------------------------------------------
// 4. get_interface (cc:136-137) — produces a typed non-null pin
// ---------------------------------------------------------------------------

#[test]
fn get_interface_returns_non_null_typed_pin() {
    // A dummy api seat (never dereferenced by the ctor).
    let dummy: u32 = 0;
    let api_ptr = &dummy as *const u32 as *const std::os::raw::c_void;
    let pin = ConnectorManager::get_interface(api_ptr);
    assert!(!pin.is_null(), "get_interface returned null for a non-null api");
    // The pin must be a ConnectorCommonElem (field 0 = PlugInterface with instantiated=0).
    let elem = unsafe { &*(pin as *const ConnectorCommonElem) };
    assert_eq!(elem.plug.instantiated, 0);
    // Null api → null pin (house null posture).
    assert!(ConnectorManager::get_interface(std::ptr::null()).is_null());
}

// ---------------------------------------------------------------------------
// 5. The retrieval faces over registered connector plugins
// ---------------------------------------------------------------------------

fn register_connector_plugin(name: &'static str) {
    let api = BaseApi {
        plugin_type: PlugType::PtConnector,
        size: 0,
        api_version: BASE_API_VERSION << 16,
        version: 1,
        features: 0,
        options: None,
        name: Some(name),
        help: None,
    };
    PluginManager::load_plugin(&api, std::ptr::null_mut(), std::ptr::null());
}

#[test]
fn is_instantiated_skips_null_connector_common() {
    register_connector_plugin("u40_skip_plugin");
    // The registered plugin's pin is a ConnectorCommonElem with connector_common
    // == None (never instantiated). is_instantiated must skip it (cc:207-208)
    // and return ConnUndefined.
    assert_eq!(
        ConnectorManager::is_instantiated("u40_skip_plugin"),
        Direction::ConnUndefined,
        "is_instantiated should skip a pin with null connector_common"
    );
}

#[test]
fn get_connector_returns_null_without_thread_connectors() {
    register_connector_plugin("u40_null_conn_plugin");
    // No thread_init ran, so every thread_connectors slot is null → get_connector
    // returns null (cc:151-154).
    assert!(
        ConnectorManager::get_connector("u40_null_conn_plugin").is_null(),
        "get_connector should return null when no thread connector is set"
    );
}

#[test]
fn is_instantiated_unknown_name_is_undefined() {
    assert_eq!(
        ConnectorManager::is_instantiated("u40_does_not_exist"),
        Direction::ConnUndefined
    );
}

#[test]
fn update_thread_connector_and_reinit_no_crash() {
    register_connector_plugin("u40_update_plugin");
    // These walk the pins and no-op on null slots / missing connectors.
    ConnectorManager::update_thread_connector("u40_update_plugin", 0, std::ptr::null_mut());
    ConnectorManager::thread_reinit();
    // release_plugins is a ground-declared, never-defined face (CITED-DEV no-op).
    ConnectorManager::release_plugins();
}