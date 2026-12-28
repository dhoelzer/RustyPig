//! P3b twin test — the service inspector registration chain, HTTP leg.
//!
//! Proves:
//!   (a) the `http_api` seat (service_inspectors/http_inspect/http_api.rs
//!       HTTP_API) exists with PT_INSPECTOR + the ground http_api.cc:56-:82
//!       field values (name "http_inspect", service "http", IT_SERVICE,
//!       PROTO_BIT__PDU);
//!   (b) `sin_http()` (http_api.rs) resolves to the http BaseApi head;
//!   (c) `load_service_inspectors()` registers the http plug into the
//!       PluginManager WITHOUT PANIC (the plug is present, api/pin wired);
//!   (d) double-walk no-panic + no-init no-panic.
//!
//! GROUND: /opt/data/snort3-src/src/service_inspectors/http_inspect/
//!         http_api.cc:56-:82 (the record), :32-:33 (http_my_name/http_help),
//!         :115- (sin_http[] head), :84-:113 (the ~28 ips_http_* externs —
//!         a LATER unit; NOT exercised here).

use snort3::file_api::file_inspect::{
    API_OPTIONS, INSAPI_VERSION, PT_INSPECTOR, PROBE_SIZEOF_INSPECT_API,
};
use snort3::framework::base_api::{BaseApi, PlugType, PLUGIN_SO_RELOAD};
use snort3::framework::decode_data::PROTO_BIT__PDU;
use snort3::framework::inspector::InspectorType;
use snort3::managers::plugin_manager::PluginManager;
use snort3::service_inspectors::http_inspect::http_api::{
    HTTP_API, HTTP_SERVICE_HELP, sin_http,
};
use snort3::service_inspectors::http_inspect::http_module::HTTP_NAME;
use snort3::service_inspectors::service_inspectors::load_service_inspectors;

// ---------------------------------------------------------------------------
// (a) the http_api seat pins the ground http_api.cc:56-:82 field values.
// ---------------------------------------------------------------------------

/// http_api.cc:58 `PT_INSPECTOR,` + http_api.cc:59-:65 base-head slots.
#[test]
fn http_api_base_head_pins_ground() {
    assert_eq!(HTTP_API.ptype, PT_INSPECTOR); // http_api.cc:58
    assert_eq!(HTTP_API.size, PROBE_SIZEOF_INSPECT_API); // http_api.cc:59 sizeof(InspectApi) — probe pin 152
    assert_eq!(HTTP_API.size, 152); // the ground probe-pin value itself
    assert_eq!(HTTP_API.api_version, INSAPI_VERSION); // http_api.cc:60 ((29 << 16) | 5)
    assert_eq!(HTTP_API.api_version, (29 << 16) | 5);
    assert_eq!(HTTP_API.version, 0); // http_api.cc:61
    assert_eq!(HTTP_API.features, PLUGIN_SO_RELOAD); // http_api.cc:62
    assert_eq!(HTTP_API.options, API_OPTIONS); // http_api.cc:63 — 0
    assert_eq!(HTTP_API.name, "http_inspect"); // http_api.cc:64 http_my_name = HTTP_NAME (:32; http_module.h:38)
    assert_eq!(HTTP_API.name, HTTP_NAME);
    // http_api.cc:65 http_help (:33) — the SERVICE help string, DISTINCT from
    // HTTP_HELP ("HTTP inspector", http_module.h:39 — the Module help).
    assert_eq!(HTTP_API.help, "the new HTTP inspector!");
    assert_eq!(HTTP_API.help, HTTP_SERVICE_HELP);
    assert_ne!(HTTP_API.help, "HTTP inspector"); // must NOT be HTTP_HELP
}

/// http_api.cc:70-:81 — the InspectApi-specific slots.
#[test]
fn http_api_inspect_slots_pin_ground() {
    assert_eq!(HTTP_API.itype, InspectorType::Service as u32); // http_api.cc:70 IT_SERVICE = 4
    assert_eq!(HTTP_API.itype, 4);
    assert_eq!(HTTP_API.proto_bits, PROTO_BIT__PDU); // http_api.cc:71 (decode_data.h — 0x000040)
    assert_eq!(HTTP_API.proto_bits, 0x000040);
    assert!(HTTP_API.buffers.is_none()); // http_api.cc:72 classic_buffer_names folded None (no Rust consumer)
    assert_eq!(HTTP_API.service, "http"); // http_api.cc:73 "http"
    // http_api.cc:74-:81 — fn-pointer presence: http_init/http_term/http_ctor/
    // http_dtor ground-live; tinit/tterm/ssn/reset ground-null. NOTE: pterm
    // is TRUE here — unlike dns.cc:1402 (dns pterm = nullptr), the HTTP seat's
    // pterm slot is http_term (http_api.cc:75).
    assert!(HTTP_API.pinit); // http_api.cc:74 http_init
    assert!(HTTP_API.pterm); // http_api.cc:75 http_term
    assert!(!HTTP_API.tinit); // http_api.cc:76 nullptr
    assert!(!HTTP_API.tterm); // http_api.cc:77 nullptr
    assert!(HTTP_API.ctor); // http_api.cc:78 http_ctor
    assert!(HTTP_API.dtor); // http_api.cc:79 http_dtor
    assert!(!HTTP_API.ssn); // http_api.cc:80 nullptr
    assert!(!HTTP_API.reset); // http_api.cc:81 nullptr
}

// ---------------------------------------------------------------------------
// (b) sin_http() resolves to the http BaseApi head.
// ---------------------------------------------------------------------------

/// http_api.cc:115- `sin_http[] = { &HttpApi::http_api.base, ... };` — the
/// MAIN head is this unit's ONE entry (the ~28 ips_http_* keyword faces are a
/// later unit; the nullptr terminator rides the slice length — 19p posture).
#[test]
fn sin_http_resolves_to_http_base_api() {
    let faces = sin_http();
    assert_eq!(faces.len(), 1); // P3b: the ONE &HttpApi::http_api.base head (http_api.cc:118)
    let head: &BaseApi = faces[0];
    assert_eq!(head.plugin_type, PlugType::PtInspector); // http_api.cc:58
    assert_eq!(head.size, PROBE_SIZEOF_INSPECT_API as u32); // http_api.cc:59
    assert_eq!(head.api_version, INSAPI_VERSION); // http_api.cc:60
    assert_eq!(head.version, 0); // http_api.cc:61
    assert_eq!(head.features, PLUGIN_SO_RELOAD); // http_api.cc:62
    assert_eq!(head.options, None); // http_api.cc:63 API_OPTIONS=0 -> None (the bridge posture)
    assert_eq!(head.name, Some("http_inspect")); // http_api.cc:64 http_my_name = HTTP_NAME
    assert_eq!(head.help, Some("the new HTTP inspector!")); // http_api.cc:65 http_help (:33)
}

// ---------------------------------------------------------------------------
// (c) load_service_inspectors() registers the http plug without panic.
// ---------------------------------------------------------------------------

/// The ground leg: PluginManager::init() creates the PlugSet (ground
/// plugin_manager.cc:595-:600), then load_service_inspectors() (cc :621)
/// walks the arrays and registers — service_inspectors.cc:90
/// `PluginManager::load_plugins(sin_http);` must land the http plug in the
/// plug map with its api + pin wired, and NOTHING may panic.
#[test]
fn load_service_inspectors_registers_http_plug() {
    PluginManager::init(); // ground plugin_manager.cc:596 — load_set = new PlugSet

    // The registration itself must not panic (the hard gate: no boot panic).
    load_service_inspectors();

    // The http plug is present in the load set (register_plugin keys the map
    // on api.name, plugin_manager.rs:937-:954).
    let plug = PluginManager::get_plugin("http_inspect");
    assert!(
        !plug.is_null(),
        "http plug must be registered after load_service_inspectors()"
    );

    // The stored api pointer is the sin_http[] 'static head (plugin_manager.rs
    // :962 stores `api as *const BaseApi as *const c_void`).
    let api_ptr = unsafe { (*plug).api };
    assert!(!api_ptr.is_null());
    assert_eq!(
        api_ptr,
        sin_http()[0] as *const BaseApi as *const std::os::raw::c_void,
        "the registered api must be the sin_http[] 'static head"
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
    assert!(!PluginManager::get_plugin("http_inspect").is_null());
}

/// Harmless before init: with NO PlugSet, the load walk must not panic —
/// register_plugin's null plug-map guard (plugin_manager.rs:932-:935) returns
/// false. (Ground would UB on a null load_set in register_plugin, but the Rust
/// port guards; the test pins the Rust posture: never panics.)
#[test]
fn load_service_inspectors_without_init_no_panic() {
    // Fresh test thread => LOAD_SET thread-local is unset.
    load_service_inspectors(); // must not panic
    assert!(PluginManager::get_plugin("http_inspect").is_null()); // nothing registered
}