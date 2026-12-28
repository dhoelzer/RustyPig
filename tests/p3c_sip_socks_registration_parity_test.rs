//! P3c twin test — the service inspector registration chain, SIP + SOCKS legs.
//!
//! Proves:
//!   (a) the `sip_api` + `socks_api` seats (service_inspectors/sip/sip_api.rs
//!       SIP_API, service_inspectors/socks/socks_api.rs SOCKS_API) exist with
//!       PT_INSPECTOR + the ground sip.cc:325-:352 / socks.cc:1668-:1695 field
//!       values (names "sip"/"socks", services, IT_SERVICE,
//!       PROTO_BIT__UDP|PROTO_BIT__PDU / PROTO_BIT__ANY_PDU, socks
//!       API_RESERVED features);
//!   (b) `sin_sip()` / `sin_socks()` (sip_api.rs / socks_api.rs) resolve to
//!       the sip/socks BaseApi heads;
//!   (c) `load_service_inspectors()` registers BOTH plugs into the
//!       PluginManager WITHOUT PANIC (the plugs are present, api/pin wired);
//!   (d) double-walk no-panic + no-init no-panic.
//!
//! GROUND: /opt/data/snort3-src/src/service_inspectors/sip/sip.cc:325-:352
//!         (the record), :361- (sin_sip[] head), :354-:357 (the 4 ips_sip_*
//!         externs — a LATER unit; NOT exercised here).
//!         /opt/data/snort3-src/src/service_inspectors/socks/socks.cc:1668-
//!         :1695 (the record), :1716- (sin_socks[] head), :1697-:1702 (the 6
//!         ips_socks_* externs — a LATER unit; NOT exercised here).

use snort3::file_api::file_inspect::{
    API_OPTIONS, API_RESERVED, INSAPI_VERSION, PT_INSPECTOR, PROBE_SIZEOF_INSPECT_API,
};
use snort3::framework::base_api::{BaseApi, PlugType, PLUGIN_SO_RELOAD};
use snort3::framework::decode_data::{PROTO_BIT__ANY_PDU, PROTO_BIT__PDU, PROTO_BIT__UDP};
use snort3::framework::inspector::InspectorType;
use snort3::managers::plugin_manager::PluginManager;
use snort3::service_inspectors::service_inspectors::load_service_inspectors;
use snort3::service_inspectors::sip::sip_api::{SIP_API, sin_sip};
use snort3::service_inspectors::sip::sip_module_impls::{SIP_HELP, SIP_NAME};
use snort3::service_inspectors::socks::socks_api::{SOCKS_API, SOCKS_HELP, SOCKS_NAME, sin_socks};

// ---------------------------------------------------------------------------
// (a1) the sip_api seat pins the ground sip.cc:325-:352 field values.
// ---------------------------------------------------------------------------

/// sip.cc:326 `PT_INSPECTOR,` + sip.cc:327-:335 base-head slots.
#[test]
fn sip_api_base_head_pins_ground() {
    assert_eq!(SIP_API.ptype, PT_INSPECTOR); // sip.cc:326
    assert_eq!(SIP_API.size, PROBE_SIZEOF_INSPECT_API); // sip.cc:327 sizeof(InspectApi) — probe pin 152
    assert_eq!(SIP_API.size, 152); // the ground probe-pin value itself
    assert_eq!(SIP_API.api_version, INSAPI_VERSION); // sip.cc:328 ((29 << 16) | 5)
    assert_eq!(SIP_API.api_version, (29 << 16) | 5);
    assert_eq!(SIP_API.version, 0); // sip.cc:329
    assert_eq!(SIP_API.features, PLUGIN_SO_RELOAD); // sip.cc:330
    assert_eq!(SIP_API.features, 0x1); // PLUGIN_SO_RELOAD's ground value (base_api.h:39)
    assert_eq!(SIP_API.options, API_OPTIONS); // sip.cc:333 — 0
    assert_eq!(SIP_API.name, "sip"); // sip.cc:334 SIP_NAME (sip_module.h:59)
    assert_eq!(SIP_API.name, SIP_NAME);
    assert_eq!(SIP_API.help, "sip inspection"); // sip.cc:335 SIP_HELP (sip_module.h:60)
    assert_eq!(SIP_API.help, SIP_HELP);
}

/// sip.cc:339-:350 — the InspectApi-specific slots.
#[test]
fn sip_api_inspect_slots_pin_ground() {
    assert_eq!(SIP_API.itype, InspectorType::Service as u32); // sip.cc:339 IT_SERVICE = 4
    assert_eq!(SIP_API.itype, 4);
    // sip.cc:340 PROTO_BIT__UDP | PROTO_BIT__PDU (0x000004 | 0x000040 = 0x44)
    assert_eq!(SIP_API.proto_bits, PROTO_BIT__UDP | PROTO_BIT__PDU);
    assert_eq!(SIP_API.proto_bits, 0x000044);
    assert!(SIP_API.buffers.is_none()); // sip.cc:341 sip_bufs folded None (no Rust consumer)
    assert_eq!(SIP_API.service, "sip"); // sip.cc:342 "sip"
    // sip.cc:343-:350 — fn-pointer presence: sip_init/sip_ctor/sip_dtor
    // ground-live; pterm/tinit/tterm/ssn/reset ground-null.
    assert!(SIP_API.pinit); // sip.cc:343 sip_init
    assert!(!SIP_API.pterm); // sip.cc:344 nullptr
    assert!(!SIP_API.tinit); // sip.cc:345 nullptr
    assert!(!SIP_API.tterm); // sip.cc:346 nullptr
    assert!(SIP_API.ctor); // sip.cc:347 sip_ctor
    assert!(SIP_API.dtor); // sip.cc:348 sip_dtor
    assert!(!SIP_API.ssn); // sip.cc:349 nullptr
    assert!(!SIP_API.reset); // sip.cc:350 nullptr
}

// ---------------------------------------------------------------------------
// (a2) the socks_api seat pins the ground socks.cc:1668-:1695 field values.
// ---------------------------------------------------------------------------

/// socks.cc:1669 `PT_INSPECTOR,` + socks.cc:1670-:1677 base-head slots. NOTE
/// the socks features seat rides API_RESERVED (socks.cc:1674 — 0), DISTINCT
/// from the sip/dns/http PLUGIN_SO_RELOAD seat.
#[test]
fn socks_api_base_head_pins_ground() {
    assert_eq!(SOCKS_API.ptype, PT_INSPECTOR); // socks.cc:1669
    assert_eq!(SOCKS_API.size, PROBE_SIZEOF_INSPECT_API); // socks.cc:1670 sizeof(InspectApi) — probe pin 152
    assert_eq!(SOCKS_API.size, 152); // the ground probe-pin value itself
    assert_eq!(SOCKS_API.api_version, INSAPI_VERSION); // socks.cc:1671 ((29 << 16) | 5)
    assert_eq!(SOCKS_API.api_version, (29 << 16) | 5);
    assert_eq!(SOCKS_API.version, 0); // socks.cc:1672
    assert_eq!(SOCKS_API.features, API_RESERVED); // socks.cc:1674 — 0
    assert_eq!(SOCKS_API.features, 0);
    assert_ne!(SOCKS_API.features, PLUGIN_SO_RELOAD as u64); // must NOT carry the SO-reload bit
    assert_eq!(SOCKS_API.options, API_OPTIONS); // socks.cc:1675 — 0
    assert_eq!(SOCKS_API.name, "socks"); // socks.cc:1676 SOCKS_NAME (socks_module.h:29)
    assert_eq!(SOCKS_API.name, SOCKS_NAME);
    assert_eq!(SOCKS_API.help, "SOCKS protocol inspector"); // socks.cc:1677 SOCKS_HELP (socks_module.h:30)
    assert_eq!(SOCKS_API.help, SOCKS_HELP);
}

/// socks.cc:1681-:1692 — the InspectApi-specific slots.
#[test]
fn socks_api_inspect_slots_pin_ground() {
    assert_eq!(SOCKS_API.itype, InspectorType::Service as u32); // socks.cc:1681 IT_SERVICE = 4
    assert_eq!(SOCKS_API.itype, 4);
    // socks.cc:1682 PROTO_BIT__ANY_PDU (decode_data.h:125 — TCP|UDP|PDU)
    assert_eq!(SOCKS_API.proto_bits, PROTO_BIT__ANY_PDU);
    assert!(SIP_API.proto_bits != SOCKS_API.proto_bits); // the two legs differ (UDP|PDU vs ANY_PDU)
    assert!(SOCKS_API.buffers.is_none()); // socks.cc:1683 nullptr
    assert_eq!(SOCKS_API.service, "socks"); // socks.cc:1684 "socks"
    // socks.cc:1685-:1692 — fn-pointer presence: socks_init/socks_ctor/
    // socks_dtor ground-live; pterm/tinit/tterm/ssn/reset ground-null.
    assert!(SOCKS_API.pinit); // socks.cc:1685 socks_init
    assert!(!SOCKS_API.pterm); // socks.cc:1686 nullptr
    assert!(!SOCKS_API.tinit); // socks.cc:1687 nullptr
    assert!(!SOCKS_API.tterm); // socks.cc:1688 nullptr
    assert!(SOCKS_API.ctor); // socks.cc:1689 socks_ctor
    assert!(SOCKS_API.dtor); // socks.cc:1690 socks_dtor
    assert!(!SOCKS_API.ssn); // socks.cc:1691 nullptr
    assert!(!SOCKS_API.reset); // socks.cc:1692 nullptr
}

// ---------------------------------------------------------------------------
// (b) sin_sip() / sin_socks() resolve to the sip/socks BaseApi heads.
// ---------------------------------------------------------------------------

/// sip.cc:361- `sin_sip[] = { &sip_api.base, ips_sip_header, ... };` — the
/// MAIN head is this unit's ONE entry (the 4 ips_sip_* keyword faces are a
/// later unit; the nullptr terminator rides the slice length — 19p posture).
#[test]
fn sin_sip_resolves_to_sip_base_api() {
    let faces = sin_sip();
    assert_eq!(faces.len(), 1); // P3c: the ONE &sip_api.base head (sip.cc:364)
    let head: &BaseApi = faces[0];
    assert_eq!(head.plugin_type, PlugType::PtInspector); // sip.cc:326
    assert_eq!(head.size, PROBE_SIZEOF_INSPECT_API as u32); // sip.cc:327
    assert_eq!(head.api_version, INSAPI_VERSION); // sip.cc:328
    assert_eq!(head.version, 0); // sip.cc:329
    assert_eq!(head.features, PLUGIN_SO_RELOAD); // sip.cc:330
    assert_eq!(head.options, None); // sip.cc:333 API_OPTIONS=0 -> None (the bridge posture)
    assert_eq!(head.name, Some("sip")); // sip.cc:334 SIP_NAME
    assert_eq!(head.help, Some("sip inspection")); // sip.cc:335 SIP_HELP
}

/// socks.cc:1716- `sin_socks[] = { &socks_api.base, ips_socks_version, ... };`
/// — the MAIN head is this unit's ONE entry (the 6 ips_socks_* keyword faces
/// are a later unit; the nullptr terminator rides the slice length).
#[test]
fn sin_socks_resolves_to_socks_base_api() {
    let faces = sin_socks();
    assert_eq!(faces.len(), 1); // P3c: the ONE &socks_api.base head (socks.cc:1719)
    let head: &BaseApi = faces[0];
    assert_eq!(head.plugin_type, PlugType::PtInspector); // socks.cc:1669
    assert_eq!(head.size, PROBE_SIZEOF_INSPECT_API as u32); // socks.cc:1670
    assert_eq!(head.api_version, INSAPI_VERSION); // socks.cc:1671
    assert_eq!(head.version, 0); // socks.cc:1672
    assert_eq!(head.features, API_RESERVED); // socks.cc:1674 — 0
    assert_eq!(head.features, 0);
    assert_eq!(head.options, None); // socks.cc:1675 API_OPTIONS=0 -> None (the bridge posture)
    assert_eq!(head.name, Some("socks")); // socks.cc:1676 SOCKS_NAME
    assert_eq!(head.help, Some("SOCKS protocol inspector")); // socks.cc:1677 SOCKS_HELP
}

// ---------------------------------------------------------------------------
// (c) load_service_inspectors() registers BOTH plugs without panic.
// ---------------------------------------------------------------------------

/// The ground legs: PluginManager::init() creates the PlugSet (ground
/// plugin_manager.cc:595-:600), then load_service_inspectors() (cc :621)
/// walks the arrays and registers — service_inspectors.cc:91
/// `PluginManager::load_plugins(sin_sip);` and :93
/// `PluginManager::load_plugins(sin_socks);` must land the sip/socks plugs in
/// the plug map with their api + pin wired, and NOTHING may panic.
#[test]
fn load_service_inspectors_registers_sip_and_socks_plugs() {
    PluginManager::init(); // ground plugin_manager.cc:596 — load_set = new PlugSet

    // The registration itself must not panic (the hard gate: no boot panic).
    load_service_inspectors();

    // The sip plug is present in the load set (register_plugin keys the map
    // on api.name, plugin_manager.rs:937-:954).
    let plug = PluginManager::get_plugin("sip");
    assert!(
        !plug.is_null(),
        "sip plug must be registered after load_service_inspectors()"
    );

    // The stored api pointer is the sin_sip[] 'static head (plugin_manager.rs
    // :962 stores `api as *const BaseApi as *const c_void`).
    let api_ptr = unsafe { (*plug).api };
    assert!(!api_ptr.is_null());
    assert_eq!(
        api_ptr,
        sin_sip()[0] as *const BaseApi as *const std::os::raw::c_void,
        "the registered api must be the sin_sip[] 'static head"
    );

    // The PtInspector pin was boxed (the U51/U52 arm, plugin_manager.rs
    // :1061-:1070 — InspectorManager::get_interface boxes a PlugInspect).
    let pin = unsafe { (*plug).pin };
    assert!(!pin.is_null(), "the inspector pin must be boxed by register_plugin");
    assert!(unsafe { (*plug).pin_deleter }.is_some(), "the pin deleter must be set");

    // The socks leg (cc :93).
    let splug = PluginManager::get_plugin("socks");
    assert!(
        !splug.is_null(),
        "socks plug must be registered after load_service_inspectors()"
    );
    let sapi_ptr = unsafe { (*splug).api };
    assert!(!sapi_ptr.is_null());
    assert_eq!(
        sapi_ptr,
        sin_socks()[0] as *const BaseApi as *const std::os::raw::c_void,
        "the registered api must be the sin_socks[] 'static head"
    );
    let spin = unsafe { (*splug).pin };
    assert!(!spin.is_null(), "the socks inspector pin must be boxed by register_plugin");
    assert!(unsafe { (*splug).pin_deleter }.is_some(), "the socks pin deleter must be set");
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
    assert!(!PluginManager::get_plugin("sip").is_null());
    assert!(!PluginManager::get_plugin("socks").is_null());
}

/// Harmless before init: with NO PlugSet, the load walk must not panic —
/// register_plugin's null plug-map guard (plugin_manager.rs:932-:935) returns
/// false. (Ground would UB on a null load_set in register_plugin, but the Rust
/// port guards; the test pins the Rust posture: never panics.)
#[test]
fn load_service_inspectors_without_init_no_panic() {
    // Fresh test thread => LOAD_SET thread-local is unset.
    load_service_inspectors(); // must not panic
    assert!(PluginManager::get_plugin("sip").is_null()); // nothing registered
    assert!(PluginManager::get_plugin("socks").is_null()); // nothing registered
}