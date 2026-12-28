//! `service_inspectors/dns/dns_api.rs` — the `dns_api` `InspectApi` plugin
//! record + the `sin_dns[]` registration face (unit P3a).
//!
//! GROUND: `/opt/data/snort3-src/src/service_inspectors/dns/dns.cc`
//!   (1423 L / 46958 B).
//!   - :1383-:1409 `const InspectApi dns_api` — the record: BaseApi head
//!     (`PT_INSPECTOR`, `sizeof(InspectApi)`, `INSAPI_VERSION`, `0`,
//!     `PLUGIN_SO_RELOAD`, `API_OPTIONS`, `DNS_NAME`, `DNS_HELP`, `mod_ctor`,
//!     `mod_dtor`), then `IT_SERVICE` (:1397), `PROTO_BIT__ANY_PDU` (:1398),
//!     `nullptr` buffers (:1399), `"dns"` service (:1400), `dns_init` (:1401),
//!     `nullptr` pterm/tinit/tterm (:1402-:1404), `dns_ctor`/`dns_dtor`
//!     (:1405-:1406), `nullptr` ssn/reset (:1407-:1408).
//!   - :1418-:1422 `const BaseApi* sin_dns[] = { &dns_api.base, nullptr };`
//!     (the `#else` non-SO arm; the `BUILDING_SO` arm :1411-:1416 exports the
//!     same head as `snort_plugins[]`).
//!   - constants: `DNS_NAME "dns"` / `DNS_HELP "dns inspection"`
//!     (dns_module.h:39-:40 — LANDED as `dns_module::DNS_NAME`/`DNS_HELP` at
//!     dns_module.rs:84-:85); `INSAPI_VERSION ((BASE_API_VERSION << 16) | 5)`
//!     (inspector.h:52 — LANDED as `file_inspect::INSAPI_VERSION`
//!     file_inspect.rs:91); `API_OPTIONS 0` (harness api_options.h — LANDED as
//!     `file_inspect::API_OPTIONS` file_inspect.rs:99); `PROTO_BIT__ANY_PDU`
//!     (decode_data.h:125 `(TCP | UDP | PDU)` — LANDED as
//!     `decode_data::PROTO_BIT__ANY_PDU` decode_data.rs:79);
//!     `PLUGIN_SO_RELOAD` (base_api.h:39 — LANDED as
//!     `base_api::PLUGIN_SO_RELOAD` base_api.rs:24); `IT_SERVICE` = 4
//!     (inspector.h:234 — LANDED as `InspectorType::Service` inspector.rs:326).
//!
//! HOUSE FOLDS (cited, never silently weakened):
//! - The loader-facing record rides `InspectApiRecord` (file_inspect.rs:486)
//!   + the `inspector_record_to_base_api` bridge — the ESTABLISHED
//!   registration pattern for every landed inspector (packet_capture.rs:784-
//!   :868 `PC_API`/`NIN_PACKET_CAPTURE_STORAGE`/`nin_packet_capture_api_refs`;
//!   appid_inspector.rs:88-:176; snort_ml_inspector.rs; reputation_inspect.rs).
//!   The framework `InspectApi` (inspector.rs:365, opaque `*const c_void` fn
//!   slots per DEV-029) has NO loader-side consumer: `PluginManager::
//!   load_plugins` (plugin_manager.rs:311) walks `&[&BaseApi]`, and the
//!   `PtInspector` register_plugin arm (plugin_manager.rs:1061-:1070) boxes
//!   `PlugInspect` over `*const InspectApiRecord` (inspector_manager.rs:317-
//!   :319). Measurement refuted the brief's `framework::inspector::InspectApi`
//!   premise for the SEAT; the ground field VALUES pin verbatim below.
//! - The eight C function-pointer slots (dns_init/dns_ctor/dns_dtor live;
//!   pterm/tinit/tterm/ssn/reset null — dns.cc:1401-:1408) ride the record's
//!   presence BOOLS (the file_inspect.rs:499-:507 posture). The ground liveness
//!   is pinned (pinit/ctor/dtor = true); the Rust faces are NOT landed
//!   (DEV-029 — no `dns_init`/`dns_ctor`/`dns_dtor` fn in the port dns module,
//!   grep-verified 0 hits), and NOTHING dispatches through these bools until
//!   the InspectorVector unit (PlugInspect::global_init inspector_manager.rs:65-
//!   :69 is a presence-read no-op; register_plugin skips the global_init leg,
//!   plugin_manager.rs:1097-:1098).
//! - `sizeof(InspectApi)` (dns.cc:1387) is the GROUND probe pin
//!   `PROBE_SIZEOF_INSPECT_API` = 152 (file_inspect.rs:110 — the packet_capture/
//!   appid/snort_ml/reputation probe-pin precedent), NEVER Rust `size_of`.
//! - The cc:1394-:1395 `mod_ctor`/`mod_dtor` BaseApi seats have NO `BaseApi`
//!   field (base_api.rs:61 TODO) — DOCUMENT-DEFERRED as record seats (the
//!   ac_full.rs:500-:503 cite); the record ctor/dtor bools pin their liveness.
//! - `API_OPTIONS` (dns.cc:1391) is the 0 constant; the bridge maps it to
//!   `None` on the BaseApi head (packet_capture.rs:843 — the load walk never
//!   dereferences the C string; register_plugin reads name/type only,
//!   plugin_manager.rs:937-:940).
//! - The `sin_dns[]` face (dns.cc:1418-:1422) folds to 'static storage + a
//!   `&[&BaseApi]` accessor (the ac_full.rs:532-:540 / packet_capture.rs:855-
//!   :868 precedent — PluginManager stores the api pointer long-term,
//!   plugin_manager.rs:962, so the face must point at 'static storage, not a
//!   call-local Vec); the dns.cc:1421 `nullptr` terminator rides the slice
//!   length (the 19p posture).
//!
//! LAWS RIDDEN (house):
//! - No new crate dependencies. No `unsafe` in this module (the bridge is a
//!   `const fn` over plain fields). Token-scan clean per the house laws
//!   (the debug-print / todo / unimplemented token classes are absent).

use crate::file_api::file_inspect::{
    API_OPTIONS, INSAPI_VERSION, PT_INSPECTOR, PROBE_SIZEOF_INSPECT_API, InspectApiRecord,
};
use crate::framework::base_api::{BaseApi, PlugType, PLUGIN_SO_RELOAD};
use crate::framework::decode_data::PROTO_BIT__ANY_PDU;
use crate::framework::inspector::InspectorType;
use crate::service_inspectors::dns::dns_module::{DNS_HELP, DNS_NAME};

// ============================================================================
// dns.cc:1383-:1409 `const InspectApi dns_api` — the const-record pin (the
// PC_API packet_capture.rs:784-:805 / APPID_INSPECTOR_API appid_inspector.rs
// :88-:109 precedent). Base-head slots: PT_INSPECTOR (dns.cc:1386),
// sizeof(InspectApi) probe pin 152 (dns.cc:1387, NEVER Rust size_of),
// INSAPI_VERSION (dns.cc:1388), version 0 (dns.cc:1389), PLUGIN_SO_RELOAD
// (dns.cc:1390 — the ground spells PLUGIN_SO_RELOAD at the features seat, as
// appid_inspector.rs:77-:78 notes for the inspector records), API_OPTIONS
// (dns.cc:1391), DNS_NAME (dns.cc:1392), DNS_HELP (dns.cc:1393), mod_ctor/
// mod_dtor (dns.cc:1394-:1395 — DOCUMENT-DEFERRED, no BaseApi field).
// InspectApi-specific slots: IT_SERVICE (dns.cc:1397), PROTO_BIT__ANY_PDU
// (dns.cc:1398), nullptr buffers (dns.cc:1399), "dns" service (dns.cc:1400),
// dns_init (dns.cc:1401), nullptr pterm/tinit/tterm (dns.cc:1402-:1404),
// dns_ctor/dns_dtor (dns.cc:1405-:1406), nullptr ssn/reset (dns.cc:1407-
// :1408).
// ============================================================================

pub const DNS_API: InspectApiRecord = InspectApiRecord {
    ptype: PT_INSPECTOR,                      // dns.cc:1386 `PT_INSPECTOR,`
    size: PROBE_SIZEOF_INSPECT_API,           // dns.cc:1387 `sizeof(InspectApi),` — probe pin 152
    api_version: INSAPI_VERSION,              // dns.cc:1388 `INSAPI_VERSION,` ((29 << 16) | 5)
    version: 0,                               // dns.cc:1389 `0,`
    features: PLUGIN_SO_RELOAD,               // dns.cc:1390 `PLUGIN_SO_RELOAD,`
    options: API_OPTIONS,                     // dns.cc:1391 `API_OPTIONS,` — 0
    name: DNS_NAME,                           // dns.cc:1392 `DNS_NAME,` — "dns" (dns_module.h:39)
    help: DNS_HELP,                           // dns.cc:1393 `DNS_HELP,` — "dns inspection" (dns_module.h:40)
    itype: InspectorType::Service as u32,     // dns.cc:1397 `IT_SERVICE,` = 4 (inspector.h:234)
    proto_bits: PROTO_BIT__ANY_PDU,           // dns.cc:1398 `PROTO_BIT__ANY_PDU,` (decode_data.h:125)
    buffers: None,                            // dns.cc:1399 `nullptr, // buffers`
    service: DNS_NAME,                        // dns.cc:1400 `"dns",`
    pinit: true,                              // dns.cc:1401 `dns_init,` — ground-live; Rust face NOT landed (DEV-029)
    pterm: false,                             // dns.cc:1402 `nullptr, // pterm`
    tinit: false,                             // dns.cc:1403 `nullptr, // tinit`
    tterm: false,                             // dns.cc:1404 `nullptr, // tterm`
    ctor: true,                               // dns.cc:1405 `dns_ctor,` — ground-live; Rust face NOT landed (DEV-029)
    dtor: true,                               // dns.cc:1406 `dns_dtor,` — ground-live; Rust face NOT landed (DEV-029)
    ssn: false,                               // dns.cc:1407 `nullptr, // ssn`
    reset: false,                             // dns.cc:1408 `nullptr  // reset`
};

// ============================================================================
// Record -> BaseApi bridge (the packet_capture.rs:836-:847 / appid
// appid_inspector.rs:135 precedent — BaseApi is the record's prefix by
// construction of the C struct, file_inspect.rs:510-:514). The bridge copies
// the base-prefix slots only (base_api.h:76-:83); the record-specific seats
// (itype/proto_bits/fn-presence bools) stay on the record. The 6th local copy
// of this const fn is the house posture (packet_capture / appid / snort_ml /
// snort_ml_engine / normalize each carry their own copy).
// ============================================================================

/// Bridge an InspectApiRecord to its BaseApi head (base_api.h:74-:86). Slot
/// map (the dns_api base head, dns.cc:1385-:1396): plugin_type=PT_INSPECTOR
/// (dns.cc:1386), size=the 152 probe pin (dns.cc:1387, never Rust size_of),
/// api_version=INSAPI_VERSION (dns.cc:1388), version (dns.cc:1389), features
/// (dns.cc:1390 PLUGIN_SO_RELOAD), options: API_OPTIONS=0 (dns.cc:1391) ->
/// None (the load walk never dereferences the C string; register_plugin
/// plugin_manager.rs:937-:940 reads name/type only), name=DNS_NAME
/// (dns.cc:1392), help=DNS_HELP (dns.cc:1393).
pub const fn inspector_record_to_base_api(r: &InspectApiRecord) -> BaseApi {
    BaseApi {
        plugin_type: PlugType::PtInspector,
        size: r.size as u32,
        api_version: r.api_version,
        version: r.version,
        features: r.features,
        options: None, // dns.cc:1391 API_OPTIONS=0 -> None (packet_capture.rs:843)
        name: Some(r.name),
        help: Some(r.help),
    }
}

/// dns.cc:1418-:1422 `const BaseApi* sin_dns[] = { &dns_api.base, nullptr };`
/// as 'static storage: PluginManager stores the api pointer long-term
/// (plugin_manager.rs:962), so the load face must point at 'static storage,
/// not a call-local Vec (the packet_capture.rs:855 precedent). ONE real entry;
/// the dns.cc:1421 `nullptr` terminator rides the slice length (the 19p
/// posture).
static SIN_DNS_STORAGE: [BaseApi; 1] = [inspector_record_to_base_api(&DNS_API)];

/// The load face storage: the single dns.cc:1420 `&dns_api.base,` head.
static SIN_DNS_REFS: [&'static BaseApi; 1] = [&SIN_DNS_STORAGE[0]];

/// dns.cc:1418-:1422 `sin_dns[]` as the loader consumes it —
/// service_inspectors.cc:89 `PluginManager::load_plugins(sin_dns);`. ONE real
/// head; the dns.cc:1421 `nullptr` terminator is implicit in the slice length
/// (the 19p posture; the nin_packet_capture_api_refs packet_capture.rs:866-
/// :868 precedent).
pub fn sin_dns() -> &'static [&'static BaseApi] {
    &SIN_DNS_REFS
}