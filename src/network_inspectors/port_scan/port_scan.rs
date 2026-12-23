//! network_inspectors/port_scan/port_scan.cc — the port_scan registration
//! face (port_scan campaign unit 45; ground:
//! /opt/data/snort3-src/src/network_inspectors/port_scan/port_scan.cc,
//! 520 L / 13917 B, md5 1f2badf1ab730b178103b4a17b8d0562).
//!
//! This unit lands the registration body ONLY (the "api stuff" block,
//! cc :459-:520): the seven free functions, the `sp_api` InspectApi
//! record and the `nin_port_scan[]` plugin array. House precedent:
//! file_log.rs FL_API (file_api/file_log.rs :716-:769) — the landed
//! InspectApiRecord const-record pin (the 17w precedent: fn-pointer
//! slots -> presence bools; `size` probe-pinned 152, never size_of)
//! plus a null-terminated-list readback module for the array.
//!
//! DEFERRED (walled, NOT this unit): the PortScan inspector class
//! itself (ps_inspect.h :39-:84 — ctor/tinit/tterm/show/eval, cc
//! :412-:455) needs Packet/PS_PKT/ps_detect/PortscanAlert seats; the
//! THREAD_LOCAL seats spstats/psPerfStats (cc :36-:37) ride the
//! detection unit. The record pins the registration FACTS (which fn
//! slots are live, which constants the api carries) without landing
//! the inspector runtime.

use crate::file_api::file_inspect::{
    API_OPTIONS, INSAPI_VERSION, PT_INSPECTOR, PROBE_SIZEOF_INSPECT_API,
    InspectApiRecord,
};
use crate::framework::base_api::{BaseApi, PlugType, PLUGIN_SO_RELOAD, BASE_API_VERSION};
use crate::framework::decode_data::PROTO_BIT__ANY_IP;
use crate::network_inspectors::port_scan::ps_module::{PS_HELP, PS_NAME};

/// cc :463-:464 `static void port_scan_tinit() { }` — empty body.
pub const PORT_SCAN_TINIT_LIVE: bool = true; // sp_api slot liveness (tinit seat non-null)

/// cc :466-:468 `static void port_scan_tterm() { ps_cleanup(); }` —
/// body rides the detection unit (ps_cleanup is DEFERRED); the record
/// pins the slot as live.
pub const PORT_SCAN_TTERM_LIVE: bool = true; // sp_api slot liveness (tterm seat non-null)

/// cc :469-:470 `static Module* mod_ctor() { return new PortScanModule; }`
/// — the Rust twin is ps_module::PortScanModule::new(). The record's
/// BaseApi module-ctor seat carries no Rust counterpart (the landed
/// InspectApiRecord has no mod_ctor/mod_dtor slots — file_inspect.rs
/// :486-:508; documented there as R3), so the liveness is pinned here.
pub const MOD_CTOR_LIVE: bool = true;

/// cc :472-:473 `static void mod_dtor(Module* m) { delete m; }` —
/// Rust drops implicitly (the house posture: ps_module.rs :464-:465).
pub const MOD_DTOR_LIVE: bool = true;

/// cc :475-:476 `static Inspector* sp_ctor(Module* m) { return new
/// PortScan(static_cast<PortScanModule*>(m)); }` — the PortScan
/// inspector class is DEFERRED (walled: Packet/PS_PKT seats); the
/// record pins the ctor slot as live.
pub const SP_CTOR_LIVE: bool = true;

/// cc :478-:479 `static void sp_dtor(Inspector* p) { delete p; }` —
/// Rust drops implicitly.
pub const SP_DTOR_LIVE: bool = true;

/// cc :481-:482 `static void sp_reset() { ps_reset(); }` — the ground
/// carries the FIXIT-L note "only inspector using this, eliminate?";
/// ps_reset rides the detection unit.
pub const SP_RESET_LIVE: bool = true;

/// cc :484-:509 `static const InspectApi sp_api` — the const-record
/// pin. Every field lands from the ground text:
/// - base: PT_INSPECTOR, sizeof(InspectApi) (probe pin 152),
///   INSAPI_VERSION ((29 << 16) | 5 == 1900549), version 0,
///   PLUGIN_SO_RELOAD (0x1 — the features seat; ground cc :490),
///   API_OPTIONS (0), PS_NAME, PS_HELP (ps_module.h :34-:35),
///   mod_ctor/mod_dtor (BaseApi module slots — no Rust counterpart,
///   R3; the liveness pins above record them).
/// - IT_PROBE (inspector.h :253 = 6 — the Rust InspectorType::Probe
///   seat, framework/inspector.rs :330).
/// - PROTO_BIT__ANY_IP (decode_data.h — IP|TCP|UDP|ICMP = 0xf).
/// - buffers/service/pinit/pterm: null slots (record: None/""/false).
/// - tinit/tterm/ctor/dtor/reset: live (the seven free fns above);
///   ssn: null (ground cc :507 `nullptr, // ssn`).
pub const SP_API: InspectApiRecord = InspectApiRecord {
    ptype: PT_INSPECTOR,                    // cc :487
    size: PROBE_SIZEOF_INSPECT_API,         // cc :488 sizeof(InspectApi)==152
    api_version: INSAPI_VERSION,            // cc :489 (29 << 16) | 5
    version: 0,                             // cc :490
    features: PLUGIN_SO_RELOAD,             // cc :491 (ground: PLUGIN_SO_RELOAD, NOT API_RESERVED)
    options: API_OPTIONS,                   // cc :492
    name: PS_NAME,                          // cc :493
    help: PS_HELP,                          // cc :494
    itype: crate::framework::inspector::InspectorType::Probe as u32, // cc :498 IT_PROBE == 6
    proto_bits: PROTO_BIT__ANY_IP,          // cc :499
    buffers: None,                          // cc :500 `nullptr, // buffers`
    service: "",                            // cc :501 `nullptr, // service` (empty-str stand-in, file_log.rs :737-:741 posture)
    pinit: false,                           // cc :502 `nullptr, // pinit`
    pterm: false,                           // cc :503 `nullptr, // pterm`
    tinit: PORT_SCAN_TINIT_LIVE,            // cc :504 `port_scan_tinit, // tinit`
    tterm: PORT_SCAN_TTERM_LIVE,            // cc :505 `port_scan_tterm, // tterm`
    ctor: SP_CTOR_LIVE,                     // cc :506 `sp_ctor,`
    dtor: SP_DTOR_LIVE,                     // cc :507 `sp_dtor,`
    ssn: false,                             // cc :508 `nullptr, // ssn`
    reset: SP_RESET_LIVE,                   // cc :509 `sp_reset // FIXIT-L only inspector using this, eliminate?`
};

/// cc :511-:519 — the plugin array. Under `#ifdef BUILDING_SO` the
/// ground exports `SO_PUBLIC const BaseApi* snort_plugins[]` (cc :513);
/// otherwise `const BaseApi* nin_port_scan[]` (cc :515) — same body
/// either way: `{ &sp_api.base, nullptr }`. The landed twin mirrors
/// the file_log.rs sin_file readback (file_log.rs :755-:769): the
/// count and the name walk, with the single real entry and the
/// null terminator.
pub mod nin_port_scan {
    use super::SP_API;

    /// the null-terminated list length the walk counts: 1 real entry +
    /// the nullptr terminator == 2.
    pub fn count() -> usize {
        2
    }

    /// the name walk: `[0]=port_scan [1]=nullptr`.
    pub fn names() -> [Option<&'static str>; 2] {
        [Some(SP_API.name), None]
    }
}

// ============================================================================
// record->BaseApi bridge + 'static nin storage + load face
// (Class A inspector campaign task 2; ground port_scan.cc:484-:520)
// ============================================================================

/// Bridge an InspectApiRecord to its BaseApi head (base_api.h:74-:86; the
/// record's base prefix by construction of the C struct — ground sp_api
/// base seat, cc:484-:497). Slot map: plugin_type=PT_INSPECTOR (cc:487),
/// size=the 152 probe pin (cc:488, never Rust size_of), api_version=
/// INSAPI_VERSION (cc:489), version (cc:490), features=PLUGIN_SO_RELOAD
/// (cc:491), name=PS_NAME (cc:493), help=PS_HELP (cc:494). options: the
/// ground seat `const char* options` (base_api.h:81) fed from
/// API_OPTIONS (cc:492, a 0 constant); the Rust record stores it as u32
/// (file_inspect.rs:492 `pub options: u32`), so the head face maps it to
/// None — the load walk never dereferences the C string (register_plugin
/// plugin_manager.rs:910-:963 reads name/type only).
pub const fn inspector_record_to_base_api(r: &InspectApiRecord) -> BaseApi {
    BaseApi {
        plugin_type: PlugType::PtInspector,
        size: r.size as u32,
        api_version: r.api_version,
        version: r.version,
        features: r.features,
        options: None, // cc:492 API_OPTIONS=0 -> None (see doc above)
        name: Some(r.name),
        help: Some(r.help),
    }
}

/// cc:515-:519 `const BaseApi* nin_port_scan[] = { &sp_api.base,
/// nullptr };` as 'static storage: PluginManager stores the api pointer
/// long-term (plugin_manager.rs:962 `api as *const BaseApi as *const c_void`
/// into the plug map), so the load face must point at 'static storage, not
/// a call-local Vec (a stack Vec would dangle in the map). ONE real entry;
/// the cc:518 nullptr rides the slice length (the 19p posture).
static NIN_PORT_SCAN_STORAGE: [BaseApi; 1] = [inspector_record_to_base_api(&SP_API)];

/// The load face: `&[&BaseApi]` — the single cc:518 `&sp_api.base,` head.
static NIN_PORT_SCAN_REFS: [&'static BaseApi; 1] = [&NIN_PORT_SCAN_STORAGE[0]];

/// cc:515-:519 nin_port_scan[] as the loader consumes it —
/// network_inspectors.cc:64 `PluginManager::load_plugins(nin_port_scan);`.
/// ONE real head; the cc:518 nullptr terminator is implicit in the slice
/// length (the 19p posture). The InspectApiRecord-shape walk above
/// (pub mod nin_port_scan) stays as the record-level twin.
pub fn nin_port_scan_api_refs() -> &'static [&'static BaseApi] {
    &NIN_PORT_SCAN_REFS
}

/// The version constants the record's base carries, re-pinned for the
/// tests (ground: base_api.h :34 `#define BASE_API_VERSION 29`;
/// inspector.h :52 `#define INSAPI_VERSION ((BASE_API_VERSION << 16) | 5)`).
pub const BASE_API_VERSION_REPIN: u32 = BASE_API_VERSION;
pub const INSAPI_VERSION_REPIN: u32 = INSAPI_VERSION;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sp_api_record_fields() {
        assert_eq!(SP_API.ptype, PT_INSPECTOR);
        assert_eq!(SP_API.size, 152);
        assert_eq!(SP_API.api_version, (29 << 16) | 5);
        assert_eq!(SP_API.api_version, 1900549);
        assert_eq!(SP_API.version, 0);
        assert_eq!(SP_API.features, PLUGIN_SO_RELOAD);
        assert_eq!(SP_API.features, 0x1);
        assert_eq!(SP_API.name, "port_scan");
        assert_eq!(SP_API.help, "detect various ip, icmp, tcp, and udp port or protocol scans");
        assert_eq!(SP_API.itype, 6); // IT_PROBE
        assert_eq!(SP_API.proto_bits, 0xf); // IP|TCP|UDP|ICMP
        assert!(SP_API.buffers.is_none());
        assert_eq!(SP_API.service, "");
        assert!(!SP_API.pinit);
        assert!(!SP_API.pterm);
        assert!(SP_API.tinit);
        assert!(SP_API.tterm);
        assert!(SP_API.ctor);
        assert!(SP_API.dtor);
        assert!(!SP_API.ssn);
        assert!(SP_API.reset);
    }

    #[test]
    fn nin_port_scan_walk() {
        assert_eq!(nin_port_scan::count(), 2);
        let n = nin_port_scan::names();
        assert_eq!(n[0], Some("port_scan"));
        assert_eq!(n[1], None);
    }

    #[test]
    fn version_repin() {
        assert_eq!(BASE_API_VERSION_REPIN, 29);
        assert_eq!(INSAPI_VERSION_REPIN, 1900549);
    }
}