//! P3a twin test — the service inspector registration chain, DNS leg.
//!
//! Proves:
//!   (a) the `dns_api` seat (service_inspectors/dns/dns_api.rs DNS_API) exists
//!       with PT_INSPECTOR + the ground dns.cc:1383-:1409 field values;
//!   (b) `sin_dns[]` (dns_api.rs sin_dns()) resolves to the dns BaseApi head;
//!   (c) `load_service_inspectors()` registers the dns plug into the
//!       PluginManager WITHOUT PANIC (the plug is present, api/pin wired), and
//!       is harmless before `PluginManager::init()` (the no-load-set walk
//!       returns false, never panics).
//!
//! GROUND: /opt/data/snort3-src/src/service_inspectors/dns/dns.cc:1383-:1422
//!         + service_inspectors/service_inspectors.cc:65-:109.

use snort3::file_api::file_inspect::{
    API_OPTIONS, INSAPI_VERSION, PT_INSPECTOR, PROBE_SIZEOF_INSPECT_API,
};
use snort3::framework::base_api::{BaseApi, PlugType, PLUGIN_SO_RELOAD};
use snort3::framework::decode_data::PROTO_BIT__ANY_PDU;
use snort3::framework::inspector::InspectorType;
use snort3::managers::plugin_manager::PluginManager;
use snort3::service_inspectors::dns::dns_api::{DNS_API, sin_dns};
use snort3::service_inspectors::dns::dns_module::{DNS_HELP, DNS_NAME};
use snort3::service_inspectors::service_inspectors::load_service_inspectors;

// ---------------------------------------------------------------------------
// (a) the dns_api seat pins the ground dns.cc:1383-:1409 field values.
// ---------------------------------------------------------------------------

/// dns.cc:1386 `PT_INSPECTOR,` + dns.cc:1387-:1393 base-head slots.
#[test]
fn dns_api_base_head_pins_ground() {
    assert_eq!(DNS_API.ptype, PT_INSPECTOR); // dns.cc:1386
    assert_eq!(DNS_API.size, PROBE_SIZEOF_INSPECT_API); // dns.cc:1387 sizeof(InspectApi) — probe pin 152
    assert_eq!(DNS_API.size, 152); // the ground probe-pin value itself
    assert_eq!(DNS_API.api_version, INSAPI_VERSION); // dns.cc:1388 ((29 << 16) | 5)
    assert_eq!(DNS_API.api_version, (29 << 16) | 5);
    assert_eq!(DNS_API.version, 0); // dns.cc:1389
    assert_eq!(DNS_API.features, PLUGIN_SO_RELOAD); // dns.cc:1390
    assert_eq!(DNS_API.options, API_OPTIONS); // dns.cc:1391 — 0
    assert_eq!(DNS_API.name, "dns"); // dns.cc:1392 DNS_NAME (dns_module.h:39)
    assert_eq!(DNS_API.name, DNS_NAME);
    assert_eq!(DNS_API.help, "dns inspection"); // dns.cc:1393 DNS_HELP (dns_module.h:40)
    assert_eq!(DNS_API.help, DNS_HELP);
}

/// dns.cc:1397-:1408 — the InspectApi-specific slots.
#[test]
fn dns_api_inspect_slots_pin_ground() {
    assert_eq!(DNS_API.itype, InspectorType::Service as u32); // dns.cc:1397 IT_SERVICE = 4
    assert_eq!(DNS_API.itype, 4);
    assert_eq!(DNS_API.proto_bits, PROTO_BIT__ANY_PDU); // dns.cc:1398 (TCP | UDP | PDU)
    assert_eq!(DNS_API.proto_bits, 0x02 | 0x04 | 0x40);
    assert!(DNS_API.buffers.is_none()); // dns.cc:1399 nullptr buffers
    assert_eq!(DNS_API.service, "dns"); // dns.cc:1400 "dns"
    // dns.cc:1401-:1408 — fn-pointer presence: dns_init/dns_ctor/dns_dtor
    // ground-live; pterm/tinit/tterm/ssn/reset ground-null.
    assert!(DNS_API.pinit); // dns.cc:1401 dns_init
    assert!(!DNS_API.pterm); // dns.cc:1402 nullptr
    assert!(!DNS_API.tinit); // dns.cc:1403 nullptr
    assert!(!DNS_API.tterm); // dns.cc:1404 nullptr
    assert!(DNS_API.ctor); // dns.cc:1405 dns_ctor
    assert!(DNS_API.dtor); // dns.cc:1406 dns_dtor
    assert!(!DNS_API.ssn); // dns.cc:1407 nullptr
    assert!(!DNS_API.reset); // dns.cc:1408 nullptr
}

// ---------------------------------------------------------------------------
// (b) sin_dns[] resolves to the dns BaseApi head.
// ---------------------------------------------------------------------------

/// dns.cc:1418-:1422 `sin_dns[] = { &dns_api.base, nullptr };` — ONE head;
/// the nullptr terminator rides the slice length (the 19p posture).
#[test]
fn sin_dns_resolves_to_dns_base_api() {
    let faces = sin_dns();
    assert_eq!(faces.len(), 1); // dns.cc:1420 the ONE &dns_api.base head
    let head: &BaseApi = faces[0];
    assert_eq!(head.plugin_type, PlugType::PtInspector); // dns.cc:1386
    assert_eq!(head.size, PROBE_SIZEOF_INSPECT_API as u32); // dns.cc:1387
    assert_eq!(head.api_version, INSAPI_VERSION); // dns.cc:1388
    assert_eq!(head.version, 0); // dns.cc:1389
    assert_eq!(head.features, PLUGIN_SO_RELOAD); // dns.cc:1390
    assert_eq!(head.options, None); // dns.cc:1391 API_OPTIONS=0 -> None (the bridge posture)
    assert_eq!(head.name, Some("dns")); // dns.cc:1392 DNS_NAME
    assert_eq!(head.help, Some("dns inspection")); // dns.cc:1393 DNS_HELP
}

// ---------------------------------------------------------------------------
// (c) load_service_inspectors() registers the dns plug without panic.
// ---------------------------------------------------------------------------

/// The ground leg: PluginManager::init() creates the PlugSet (ground
/// plugin_manager.cc:595-:600), then load_service_inspectors() (cc :621) walks
/// the arrays and registers — dns must land in the plug map with its api +
/// pin wired, and NOTHING may panic.
#[test]
fn load_service_inspectors_registers_dns_plug() {
    PluginManager::init(); // ground plugin_manager.cc:596 — load_set = new PlugSet

    // The registration itself must not panic (the hard gate: no boot panic).
    load_service_inspectors();

    // The dns plug is present in the load set (register_plugin keys the map
    // on api.name, plugin_manager.rs:937-:954).
    let plug = PluginManager::get_plugin("dns");
    assert!(!plug.is_null(), "dns plug must be registered after load_service_inspectors()");

    // The stored api pointer is the sin_dns[] 'static head (plugin_manager.rs
    // :962 stores `api as *const BaseApi as *const c_void`).
    let api_ptr = unsafe { (*plug).api };
    assert!(!api_ptr.is_null());
    assert_eq!(
        api_ptr, sin_dns()[0] as *const BaseApi as *const std::os::raw::c_void,
        "the registered api must be the sin_dns[] 'static head"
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
    assert!(!PluginManager::get_plugin("dns").is_null());
}

/// Harmless before init: with NO PlugSet, the load walk must not panic —
/// register_plugin's null plug-map guard (plugin_manager.rs:932-:935) returns
/// false. (Ground would UB on a null load_set in register_plugin, but the Rust
/// port guards; the test pins the Rust posture: never panics.)
#[test]
fn load_service_inspectors_without_init_no_panic() {
    // Fresh test thread => LOAD_SET thread-local is unset.
    load_service_inspectors(); // must not panic
    assert!(PluginManager::get_plugin("dns").is_null()); // nothing registered
}