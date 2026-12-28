//! P3d twin test — the service inspector registration chain, HTTP2 leg.
//!
//! Proves:
//!   (a) the `http2_api` seat (service_inspectors/http2_inspect/http2_api.rs
//!       HTTP2_API) exists with PT_INSPECTOR + the ground http2_api.cc:51-:77
//!       field values (name "http2_inspect", help "the HTTP/2 inspector",
//!       service "http2", IT_SERVICE, PROTO_BIT__PDU, pterm=true);
//!   (b) `sin_http2()` (http2_api.rs) resolves to the http2 BaseApi head;
//!   (c) `load_service_inspectors()` registers the http2 plug into the
//!       PluginManager WITHOUT PANIC (the plug is present, api/pin wired);
//!   (d) double-walk no-panic + no-init no-panic.
//!
//! GROUND: /opt/data/snort3-src/src/service_inspectors/http2_inspect/
//!         http2_api.cc:51-:77 (the record), :88-:98 (sin_http2[] head),
//!         :79-:83 (the ips_http2_frame_header/frame_data + REG_TEST
//!         decoded_header externs — a LATER unit; NOT exercised here),
//!         http2_module.h:31-:32 (HTTP2_NAME/HTTP2_HELP),
//!         service_inspectors.cc:92 (the load_plugins(sin_http2) leg).

use snort3::file_api::file_inspect::{
    API_OPTIONS, INSAPI_VERSION, PT_INSPECTOR, PROBE_SIZEOF_INSPECT_API,
};
use snort3::framework::base_api::{BaseApi, PlugType, PLUGIN_SO_RELOAD};
use snort3::framework::decode_data::PROTO_BIT__PDU;
use snort3::framework::inspector::InspectorType;
use snort3::managers::plugin_manager::PluginManager;
use snort3::service_inspectors::http2_inspect::http2_api::{
    HTTP2_API, HTTP2_SERVICE_HELP, sin_http2,
};
use snort3::service_inspectors::http2_inspect::http2_module::{HTTP2_HELP, HTTP2_NAME};
use snort3::service_inspectors::service_inspectors::load_service_inspectors;

// ---------------------------------------------------------------------------
// (a) the http2_api seat pins the ground http2_api.cc:51-:77 field values.
// ---------------------------------------------------------------------------

/// http2_api.cc:54 `PT_INSPECTOR,` + :55-:63 base-head slots. NOTE the help
/// seat rides the SERVICE help literal "the HTTP/2 inspector" (http2_api.cc
/// :32) — DISTINCT from HTTP2_HELP ("HTTP/2 inspector", http2_module.h:32 —
/// the Module help; no leading "the ").
#[test]
fn http2_api_base_head_pins_ground() {
    assert_eq!(HTTP2_API.ptype, PT_INSPECTOR); // http2_api.cc:54
    assert_eq!(HTTP2_API.size, PROBE_SIZEOF_INSPECT_API); // http2_api.cc:55 sizeof(InspectApi) — probe pin 152
    assert_eq!(HTTP2_API.size, 152); // the ground probe-pin value itself
    assert_eq!(HTTP2_API.api_version, INSAPI_VERSION); // http2_api.cc:56 ((29 << 16) | 5)
    assert_eq!(HTTP2_API.api_version, (29 << 16) | 5);
    assert_eq!(HTTP2_API.version, 0); // http2_api.cc:57
    assert_eq!(HTTP2_API.features, PLUGIN_SO_RELOAD); // http2_api.cc:58
    assert_eq!(HTTP2_API.features, 0x1); // PLUGIN_SO_RELOAD's ground value (base_api.h:39)
    assert_eq!(HTTP2_API.options, API_OPTIONS); // http2_api.cc:59 — 0
    assert_eq!(HTTP2_API.name, "http2_inspect"); // http2_api.cc:60 http2_my_name = HTTP2_NAME (:31) — http2_module.h:31
    assert_eq!(HTTP2_API.name, HTTP2_NAME);
    assert_eq!(HTTP2_API.help, "the HTTP/2 inspector"); // http2_api.cc:61 http2_help (:32) — the SERVICE help
    assert_eq!(HTTP2_API.help, HTTP2_SERVICE_HELP);
    assert_ne!(HTTP2_API.help, HTTP2_HELP); // must NOT ride the Module help "HTTP/2 inspector"
}

/// http2_api.cc:65-:76 — the InspectApi-specific slots.
#[test]
fn http2_api_inspect_slots_pin_ground() {
    assert_eq!(HTTP2_API.itype, InspectorType::Service as u32); // http2_api.cc:65 IT_SERVICE = 4
    assert_eq!(HTTP2_API.itype, 4);
    assert_eq!(HTTP2_API.proto_bits, PROTO_BIT__PDU); // http2_api.cc:66 PROTO_BIT__PDU (decode_data.h — 0x000040)
    assert_eq!(HTTP2_API.proto_bits, 0x000040);
    assert!(HTTP2_API.buffers.is_none()); // http2_api.cc:67 classic_buffer_names (:40-:49) folded None (no Rust consumer)
    assert_eq!(HTTP2_API.service, "http2"); // http2_api.cc:68 "http2"
    // http2_api.cc:69-:76 — fn-pointer presence: http2_init/http2_term/
    // http2_ctor/http2_dtor ground-live; tinit/tterm/ssn/reset ground-null.
    // NOTE pterm IS live (:70 http2_term) — like the HTTP seat
    // (http_api.cc:75) and unlike DNS (dns.cc:1402 nullptr).
    assert!(HTTP2_API.pinit); // http2_api.cc:69 http2_init
    assert!(HTTP2_API.pterm); // http2_api.cc:70 http2_term (UNLIKE dns.cc:1402)
    assert!(!HTTP2_API.tinit); // http2_api.cc:71 nullptr
    assert!(!HTTP2_API.tterm); // http2_api.cc:72 nullptr
    assert!(HTTP2_API.ctor); // http2_api.cc:73 http2_ctor
    assert!(HTTP2_API.dtor); // http2_api.cc:74 http2_dtor
    assert!(!HTTP2_API.ssn); // http2_api.cc:75 nullptr
    assert!(!HTTP2_API.reset); // http2_api.cc:76 nullptr
}

/// http2_module.h:31-:32 — the Module name/help consts.
#[test]
fn http2_module_name_help_consts_pin_ground() {
    assert_eq!(HTTP2_NAME, "http2_inspect"); // http2_module.h:31
    assert_eq!(HTTP2_HELP, "HTTP/2 inspector"); // http2_module.h:32
}

// ---------------------------------------------------------------------------
// (b) sin_http2() resolves to the http2 BaseApi head.
// ---------------------------------------------------------------------------

/// http2_api.cc:88-:98 `sin_http2[] = { &Http2Api::http2_api.base,
/// ips_http2_frame_header, ips_http2_frame_data, ... };` — the MAIN head is
/// this unit's ONE entry (the ips_http2_* keyword faces are a later unit; the
/// :97 nullptr terminator rides the slice length — 19p posture).
#[test]
fn sin_http2_resolves_to_http2_base_api() {
    let faces = sin_http2();
    assert_eq!(faces.len(), 1); // P3d: the ONE &http2_api.base head (http2_api.cc:91)
    let head: &BaseApi = faces[0];
    assert_eq!(head.plugin_type, PlugType::PtInspector); // http2_api.cc:54
    assert_eq!(head.size, PROBE_SIZEOF_INSPECT_API as u32); // http2_api.cc:55
    assert_eq!(head.api_version, INSAPI_VERSION); // http2_api.cc:56
    assert_eq!(head.version, 0); // http2_api.cc:57
    assert_eq!(head.features, PLUGIN_SO_RELOAD); // http2_api.cc:58
    assert_eq!(head.options, None); // http2_api.cc:59 API_OPTIONS=0 -> None (the bridge posture)
    assert_eq!(head.name, Some("http2_inspect")); // http2_api.cc:60 HTTP2_NAME
    assert_eq!(head.help, Some("the HTTP/2 inspector")); // http2_api.cc:61 the service help (:32)
}

// ---------------------------------------------------------------------------
// (c) load_service_inspectors() registers the http2 plug without panic.
// ---------------------------------------------------------------------------

/// The ground leg: service_inspectors.cc:92
/// `PluginManager::load_plugins(sin_http2);` must land the http2 plug in the
/// plug map with its api + pin wired, and NOTHING may panic (the hard gate:
/// no boot panic).
#[test]
fn load_service_inspectors_registers_http2_plug() {
    PluginManager::init(); // ground plugin_manager.cc:596 — load_set = new PlugSet

    // The registration itself must not panic (the hard gate: no boot panic).
    load_service_inspectors();

    // The http2 plug is present in the load set (register_plugin keys the map
    // on api.name = "http2_inspect", plugin_manager.rs:937-:954).
    let plug = PluginManager::get_plugin("http2_inspect");
    assert!(
        !plug.is_null(),
        "http2 plug must be registered after load_service_inspectors()"
    );

    // The stored api pointer is the sin_http2[] 'static head (plugin_manager.rs
    // :962 stores `api as *const BaseApi as *const c_void`).
    let api_ptr = unsafe { (*plug).api };
    assert!(!api_ptr.is_null());
    assert_eq!(
        api_ptr,
        sin_http2()[0] as *const BaseApi as *const std::os::raw::c_void,
        "the registered api must be the sin_http2[] 'static head"
    );

    // The PtInspector pin was boxed (the U51/U52 arm, plugin_manager.rs
    // :1061-:1070 — InspectorManager::get_interface boxes a PlugInspect).
    let pin = unsafe { (*plug).pin };
    assert!(!pin.is_null(), "the inspector pin must be boxed by register_plugin");
    assert!(unsafe { (*plug).pin_deleter }.is_some(), "the pin deleter must be set");
}

/// Idempotency of the ground walk: register_plugin uses
/// `entry(name).or_insert_with` (plugin_manager.rs:945) — a second
/// load_service_inspectors() call must NOT panic (it re-inserts/re-setup's
/// the same key). This mirrors the ground's tolerance of double walks.
#[test]
fn load_service_inspectors_double_walk_no_panic() {
    PluginManager::init();
    load_service_inspectors();
    load_service_inspectors(); // must not panic
    assert!(!PluginManager::get_plugin("http2_inspect").is_null());
}

/// Harmless before init: with NO PlugSet, the load walk must not panic —
/// register_plugin's null plug-map guard (plugin_manager.rs:932-:935) returns
/// false. (Ground would UB on a null load_set in register_plugin, but the Rust
/// port guards; the test pins the Rust posture: never panics.)
#[test]
fn load_service_inspectors_without_init_no_panic() {
    // Fresh test thread => LOAD_SET thread-local is unset.
    load_service_inspectors(); // must not panic
    assert!(PluginManager::get_plugin("http2_inspect").is_null()); // nothing registered
}