//! P3e twin test — the service inspector registration chain, sin_file leg
//! (the FINAL service-inspector seat).
//!
//! Proves:
//!   (a) the two EXISTING records (file_log.rs FL_API + file_inspect.rs
//!       SIN_FILE_FLOW) carry the ground file_log.cc:294-:320 /
//!       file_inspect.cc:147-:175 field values (names "file_log" /
//!       "file_inspect", IT_PASSIVE, PROTO_BIT__NONE);
//!   (b) `sin_file()` (file_log.rs) resolves to the 2-entry
//!       [&fl_api.base, sin_file_flow] BaseApi face (file_log.cc:324-:329,
//!       sin_file_flow = &file_inspect_api.base, file_inspect.cc:175);
//!   (c) `load_service_inspectors()` registers BOTH file plugs into the
//!       PluginManager WITHOUT PANIC (the plug is present, api/pin wired);
//!   (d) double-walk no-panic + no-init no-panic.
//!
//! GROUND: /opt/data/snort3-src/src/file_api/file_log.cc:294-:320 (the
//!         fl_api record), :322-:329 (sin_file_flow extern + sin_file[]
//!         face), file_inspect.cc:147-:175 (the file_inspect_api record +
//!         sin_file_flow), service_inspectors.cc:90 (the load_plugins(
//!         sin_file) leg — AFTER sin_dns cc :89, BEFORE sin_http cc :91).

use snort3::file_api::file_config::{FILE_ID_HELP, FILE_ID_NAME};
use snort3::file_api::file_inspect::{INSAPI_VERSION, PT_INSPECTOR, PROBE_SIZEOF_INSPECT_API, SIN_FILE_FLOW};
use snort3::file_api::file_log::{sin_file, FL_API, MODULE_HELP, MODULE_NAME};
use snort3::framework::base_api::{BaseApi, PlugType};
use snort3::managers::plugin_manager::PluginManager;
use snort3::service_inspectors::service_inspectors::load_service_inspectors;

// ---------------------------------------------------------------------------
// (a) the two records pin the ground field values.
// ---------------------------------------------------------------------------

/// file_log.cc:294-:320 `static const InspectApi fl_api` — the Base-head +
/// InspectApi-specific slots. IT_PASSIVE (itype 0, cc:309), PROTO_BIT__NONE
/// (cc:310), service "" standing in for the cc:312 nullptr.
#[test]
fn fl_api_record_pins_ground() {
    assert_eq!(FL_API.ptype, PT_INSPECTOR); // cc:297
    assert_eq!(FL_API.size, PROBE_SIZEOF_INSPECT_API); // cc:298 sizeof(InspectApi) — probe pin 152
    assert_eq!(FL_API.size, 152);
    assert_eq!(FL_API.api_version, INSAPI_VERSION); // cc:299 ((29 << 16) | 5)
    assert_eq!(FL_API.api_version, (29 << 16) | 5);
    assert_eq!(FL_API.version, 0); // cc:300
    assert_eq!(FL_API.name, "file_log"); // cc:304 s_name = MODULE_NAME
    assert_eq!(FL_API.name, MODULE_NAME);
    assert_eq!(FL_API.help, "log file event to file.log"); // cc:305 s_help = MODULE_HELP
    assert_eq!(FL_API.help, MODULE_HELP);
    assert_eq!(FL_API.itype, 0); // cc:309 IT_PASSIVE = 0 (inspector.h InspectorType)
    assert_eq!(FL_API.proto_bits, 0); // cc:310 PROTO_BIT__NONE = 0
    assert!(FL_API.buffers.is_none()); // cc:311 nullptr buffers
    assert_eq!(FL_API.service, ""); // cc:312 nullptr service — "" stand-in (deviation row 17z)
    // cc:313-:320 fn-pointer presence: pinit/ptern null, dl_tinit/dl_tterm/
    // fl_ctor/fl_dtor live, ssn/reset null.
    assert!(!FL_API.pinit); // cc:313 nullptr pinit
    assert!(!FL_API.pterm); // cc:314 nullptr pterm
    assert!(FL_API.tinit); // cc:315 dl_tinit
    assert!(FL_API.tterm); // cc:316 dl_tterm
    assert!(FL_API.ctor); // cc:317 fl_ctor
    assert!(FL_API.dtor); // cc:318 fl_dtor
    assert!(!FL_API.ssn); // cc:319 nullptr ssn
    assert!(!FL_API.reset); // cc:320 nullptr reset
}

/// file_inspect.cc:147-:175 `static const InspectApi file_inspect_api` — the
/// second seat. IT_PASSIVE (itype 0, cc:161), PROTO_BIT__NONE (cc:162),
/// service "file" (cc:164).
#[test]
fn sin_file_flow_record_pins_ground() {
    assert_eq!(SIN_FILE_FLOW.ptype, PT_INSPECTOR); // cc:150
    assert_eq!(SIN_FILE_FLOW.size, PROBE_SIZEOF_INSPECT_API); // cc:151 sizeof(InspectApi) — probe pin 152
    assert_eq!(SIN_FILE_FLOW.size, 152);
    assert_eq!(SIN_FILE_FLOW.api_version, INSAPI_VERSION); // cc:152 ((29 << 16) | 5)
    assert_eq!(SIN_FILE_FLOW.api_version, (29 << 16) | 5);
    assert_eq!(SIN_FILE_FLOW.version, 0); // cc:153
    assert_eq!(SIN_FILE_FLOW.name, "file_inspect"); // cc:154 s_name = FILE_ID_NAME
    assert_eq!(SIN_FILE_FLOW.name, FILE_ID_NAME);
    assert_eq!(SIN_FILE_FLOW.help, "configure file inspection"); // cc:155 s_help = FILE_ID_HELP
    assert_eq!(SIN_FILE_FLOW.help, FILE_ID_HELP);
    assert_eq!(SIN_FILE_FLOW.itype, 0); // cc:161 IT_PASSIVE = 0
    assert_eq!(SIN_FILE_FLOW.proto_bits, 0); // cc:162 PROTO_BIT__NONE = 0
    assert!(SIN_FILE_FLOW.buffers.is_none()); // cc:163 nullptr buffers
    assert_eq!(SIN_FILE_FLOW.service, "file"); // cc:164 "file"
    // cc:165-:174 fn-pointer presence: file_init live, file_ctor/file_dtor
    // live, everything else null.
    assert!(SIN_FILE_FLOW.pinit); // cc:165 file_init
    assert!(!SIN_FILE_FLOW.pterm); // cc:166 nullptr pterm
    assert!(!SIN_FILE_FLOW.tinit); // cc:167 nullptr tinit
    assert!(!SIN_FILE_FLOW.tterm); // cc:168 nullptr tterm
    assert!(SIN_FILE_FLOW.ctor); // cc:169 file_ctor
    assert!(SIN_FILE_FLOW.dtor); // cc:170 file_dtor
    assert!(!SIN_FILE_FLOW.ssn); // cc:171 nullptr ssn
    assert!(!SIN_FILE_FLOW.reset); // cc:172 nullptr reset
}

// ---------------------------------------------------------------------------
// (b) sin_file() resolves to the 2-entry [FL_API, SIN_FILE_FLOW] face.
// ---------------------------------------------------------------------------

/// file_log.cc:324-:329 `const BaseApi* sin_file[] = { &fl_api.base,
/// sin_file_flow, nullptr };` — TWO real entries; the :328 nullptr terminator
/// rides the slice length (19p posture). The head names must be
/// [file_log, file_inspect] in that order (V1 readback, vectors.txt:2).
#[test]
fn sin_file_resolves_to_two_entry_face() {
    let faces = sin_file();
    assert_eq!(faces.len(), 2); // cc:326-:327 the two real heads

    // [0] = &fl_api.base (cc:326) — the file_log record's BaseApi head.
    let head0: &BaseApi = faces[0];
    assert_eq!(head0.plugin_type, PlugType::PtInspector); // cc:297
    assert_eq!(head0.size, PROBE_SIZEOF_INSPECT_API as u32); // cc:298
    assert_eq!(head0.api_version, INSAPI_VERSION); // cc:299
    assert_eq!(head0.version, 0); // cc:300
    assert_eq!(head0.options, None); // cc:302 API_OPTIONS=0 -> None (the bridge posture)
    assert_eq!(head0.name, Some("file_log")); // cc:304 MODULE_NAME

    // [1] = sin_file_flow (cc:327) = &file_inspect_api.base
    // (file_inspect.cc:175) — the file_inspect record's BaseApi head.
    let head1: &BaseApi = faces[1];
    assert_eq!(head1.plugin_type, PlugType::PtInspector); // cc:150
    assert_eq!(head1.size, PROBE_SIZEOF_INSPECT_API as u32); // cc:151
    assert_eq!(head1.api_version, INSAPI_VERSION); // cc:152
    assert_eq!(head1.version, 0); // cc:153
    assert_eq!(head1.options, None); // cc:156 API_OPTIONS=0 -> None
    assert_eq!(head1.name, Some("file_inspect")); // cc:154 FILE_ID_NAME
    assert_eq!(head1.help, Some("configure file inspection")); // cc:155 FILE_ID_HELP
}

// ---------------------------------------------------------------------------
// (c) load_service_inspectors() registers both file plugs without panic.
// ---------------------------------------------------------------------------

/// The ground leg: service_inspectors.cc:90
/// `PluginManager::load_plugins(sin_file);` must land BOTH file plugs in the
/// plug map with their api + pin wired, and NOTHING may panic (the hard gate:
/// no boot panic).
#[test]
fn load_service_inspectors_registers_file_plugs() {
    PluginManager::init(); // ground plugin_manager.cc:596 — load_set = new PlugSet

    // The registration itself must not panic (the hard gate: no boot panic).
    load_service_inspectors();

    // Both plugs are present in the load set (register_plugin keys the map
    // on api.name, plugin_manager.rs:937-:954).
    for name in ["file_log", "file_inspect"] {
        let plug = PluginManager::get_plugin(name);
        assert!(
            !plug.is_null(),
            "plug '{}' must be registered after load_service_inspectors()",
            name
        );

        // The stored api pointer is the sin_file[] 'static head (plugin_manager.rs
        // :962 stores `api as *const BaseApi as *const c_void`).
        // SAFETY: `plug` is a non-null Plugin* returned by get_plugin; the
        // struct fields are the landed Plugin layout (plugin_manager.rs);
        // reading `.api` is the same read register_plugin's consumer does.
        let api_ptr = unsafe { (*plug).api };
        assert!(!api_ptr.is_null());
        let expected = match name {
            "file_log" => sin_file()[0],
            _ => sin_file()[1],
        };
        assert_eq!(
            api_ptr,
            expected as *const BaseApi as *const std::os::raw::c_void,
            "the registered api for '{}' must be the sin_file[] 'static head",
            name
        );

        // The PtInspector pin was boxed (the U51/U52 arm, plugin_manager.rs
        // :1061-:1070 — InspectorManager::get_interface boxes a PlugInspect).
        // SAFETY: same as above — non-null Plugin* from get_plugin; `.pin` /
        // `.pin_deleter` are the landed Plugin fields register_plugin wrote.
        let pin = unsafe { (*plug).pin };
        assert!(!pin.is_null(), "the inspector pin for '{}' must be boxed", name);
        assert!(
            unsafe { (*plug).pin_deleter }.is_some(),
            "the pin deleter for '{}' must be set",
            name
        );
    }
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
    assert!(!PluginManager::get_plugin("file_log").is_null());
    assert!(!PluginManager::get_plugin("file_inspect").is_null());
}

/// Harmless before init: with NO PlugSet, the load walk must not panic —
/// register_plugin's null plug-map guard (plugin_manager.rs:932-:935) returns
/// false. (Ground would UB on a null load_set in register_plugin, but the Rust
/// port guards; the test pins the Rust posture: never panics.)
#[test]
fn load_service_inspectors_without_init_no_panic() {
    // Fresh test thread => LOAD_SET thread-local is unset.
    load_service_inspectors(); // must not panic
    assert!(PluginManager::get_plugin("file_log").is_null()); // nothing registered
    assert!(PluginManager::get_plugin("file_inspect").is_null());
}