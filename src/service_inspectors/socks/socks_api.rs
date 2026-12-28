//! `service_inspectors/socks/socks_api.rs` — the `socks_api` `InspectApi`
//! plugin record + the `sin_socks[]` registration face (unit P3c).
//!
//! GROUND: `/opt/data/snort3-src/src/service_inspectors/socks/socks.cc`
//!   - :1668-:1695 `const InspectApi socks_api` — the record: BaseApi head
//!     (`PT_INSPECTOR`, `sizeof(InspectApi)`, `INSAPI_VERSION`, `0`,
//!     `API_RESERVED`, `API_OPTIONS`, `SOCKS_NAME`, `SOCKS_HELP`, `mod_ctor`,
//!     `mod_dtor`), then `IT_SERVICE`, `PROTO_BIT__ANY_PDU`, `nullptr`
//!     buffers, `"socks"` service, `socks_init`, `nullptr` pterm/tinit/tterm,
//!     `socks_ctor`/`socks_dtor`, `nullptr` ssn/reset.
//!   - :1716- `const BaseApi* sin_socks[] = { &socks_api.base,
//!     ips_socks_version, ips_socks_state, ips_socks_command,
//!     ips_socks_address_type, ips_socks_remote_address, ips_socks_remote_port,
//!     nullptr };` — the main head PLUS 6 `ips_socks_*` keyword faces
//!     (externs declared :1697-:1702). THIS UNIT lands ONLY the main head (a
//!     1-entry slice); the keyword faces land with their own later unit (the
//!     P3b minimum-registered-inspector posture).
//!   - constants: `SOCKS_NAME "socks"` / `SOCKS_HELP "SOCKS protocol
//!     inspector"` (socks_module.h:29-:30 — LANDED below as
//!     `socks_api::SOCKS_NAME`/`SOCKS_HELP`); `INSAPI_VERSION
//!     ((BASE_API_VERSION << 16) | 5)` (inspector.h:52 — LANDED as
//!     `file_inspect::INSAPI_VERSION` file_inspect.rs:91); `API_OPTIONS 0`
//!     (harness api_options.h — LANDED as `file_inspect::API_OPTIONS`
//!     file_inspect.rs:99); `API_RESERVED 0` (base_api.h:48 — LANDED as
//!     `file_inspect::API_RESERVED` file_inspect.rs:95);
//!     `PROTO_BIT__ANY_PDU (TCP | UDP | PDU)` (decode_data.h:125 — LANDED as
//!     `decode_data::PROTO_BIT__ANY_PDU` decode_data.rs:79-:80); `IT_SERVICE`
//!     = 4 (inspector.h:234 — LANDED as `InspectorType::Service`
//!     inspector.rs:326).
//!
//! HOUSE FOLDS (cited, never silently weakened):
//! - The loader-facing record rides `InspectApiRecord` (file_inspect.rs:486)
//!   + the `inspector_record_to_base_api` bridge — the ESTABLISHED
//!   registration pattern for every landed inspector (the P3a DNS twin
//!   dns_api.rs:97-:169 and P3b HTTP twin http_api.rs:122-:195 are the exact
//!   templates; PC_API/appid/snort_ml/reputation precedents). The framework
//!   `InspectApi` (opaque `*const c_void` fn slots per DEV-029) has NO
//!   loader-side consumer: `PluginManager::load_plugins` (plugin_manager.rs:311)
//!   walks `&[&BaseApi]`, and the `PtInspector` register_plugin arm boxes
//!   `PlugInspect` over `*const InspectApiRecord`.
//! - The eight C function-pointer slots (socks_init/socks_ctor/socks_dtor
//!   live; pterm/tinit/tterm/ssn/reset null — socks.cc:1685-:1694) ride the
//!   record's presence BOOLS (the file_inspect.rs:499-:507 posture). The
//!   ground liveness is pinned (pinit/ctor/dtor = true); the Rust faces are
//!   NOT landed (DEV-029 — no `socks_init`/`socks_ctor`/`socks_dtor` fn in
//!   the port socks module, grep-verified), and NOTHING dispatches through
//!   these bools until the InspectorVector unit.
//! - `sizeof(InspectApi)` (socks.cc:1670) is the GROUND probe pin
//!   `PROBE_SIZEOF_INSPECT_API` = 152 (file_inspect.rs:110 — the
//!   packet_capture/appid/snort_ml/reputation probe-pin precedent), NEVER Rust
//!   `size_of`.
//! - The :1676-:1677 `mod_ctor`/`mod_dtor` BaseApi seats have NO `BaseApi`
//!   field (base_api.rs:61 TODO) — DOCUMENT-DEFERRED as record seats (the
//!   dns_api.rs:53-:55 cite); the record ctor/dtor bools pin their liveness.
//! - `API_RESERVED` (socks.cc:1674) is DISTINCT from the sip/dns/http
//!   `PLUGIN_SO_RELOAD` features seat — socks carries the 0 reserved value
//!   (base_api.h:48 `#define API_RESERVED 0` — the file_log.rs:721 /
//!   ftp_data.rs:122 precedent). Pinned as `features: API_RESERVED`.
//! - `API_OPTIONS` (socks.cc:1675) is the 0 constant; the bridge maps it to
//!   `None` on the BaseApi head (packet_capture.rs:843 — the load walk never
//!   dereferences the C string; register_plugin reads name/type only,
//!   plugin_manager.rs:937-:940).
//! - The `sin_socks[]` face (socks.cc:1716-) folds to 'static storage + a
//!   `&[&BaseApi]` accessor (the dns_api.rs:157-:169 / packet_capture.rs:855
//!   precedent — PluginManager stores the api pointer long-term,
//!   plugin_manager.rs:962, so the face must point at 'static storage, not a
//!   call-local Vec). ONE entry in this unit; the 6 `ips_socks_*` keyword
//!   faces (socks.cc:1697-:1702 externs, :1717-:1722 seats) are a LATER unit.
//!   The `nullptr` terminator rides the slice length (the 19p posture).
//!
//! LAWS RIDDEN (house):
//! - No new crate dependencies. No `unsafe` in this module (the bridge is a
//!   `const fn` over plain fields). Token-scan clean per the house laws
//!   (the debug-print / todo / unimplemented token classes are absent).

use crate::file_api::file_inspect::{
    API_OPTIONS, API_RESERVED, INSAPI_VERSION, PT_INSPECTOR, PROBE_SIZEOF_INSPECT_API,
    InspectApiRecord,
};
use crate::framework::base_api::{BaseApi, PlugType};
use crate::framework::decode_data::PROTO_BIT__ANY_PDU;
use crate::framework::inspector::InspectorType;

// ============================================================================
// Name/help constants — ground socks_module.h:29-:30. Landed here (the socks
// module had NO name constants prior to P3c; the P3a/P3b twins ride their
// module files because those already carried the consts — dns_module.rs:84-:85
// / http_module.rs:50-:51).
// ============================================================================

/// ground: socks_module.h:29 `#define SOCKS_NAME "socks"`.
pub const SOCKS_NAME: &str = "socks";
/// ground: socks_module.h:30 `#define SOCKS_HELP "SOCKS protocol inspector"`.
pub const SOCKS_HELP: &str = "SOCKS protocol inspector";

// ============================================================================
// socks.cc:1668-:1695 `const InspectApi socks_api` — the const-record pin
// (the dns_api.rs:97-:118 P3a template). Base-head slots: PT_INSPECTOR
// (socks.cc:1669), sizeof(InspectApi) probe pin 152 (socks.cc:1670, NEVER
// Rust size_of), INSAPI_VERSION (:1671), version 0 (:1672), API_RESERVED
// (:1674 — DISTINCT from the sip/dns/http PLUGIN_SO_RELOAD features seat),
// API_OPTIONS (:1675), SOCKS_NAME (:1676), SOCKS_HELP (:1677), mod_ctor/
// mod_dtor (:1678-:1679 — DOCUMENT-DEFERRED, no BaseApi field).
// InspectApi-specific slots: IT_SERVICE (:1681), PROTO_BIT__ANY_PDU (:1682),
// nullptr buffers (:1683), "socks" service (:1684), socks_init (:1685),
// nullptr pterm/tinit/tterm (:1686-:1688), socks_ctor/socks_dtor
// (:1689-:1690), nullptr ssn/reset (:1691-:1692).
// ============================================================================

pub const SOCKS_API: InspectApiRecord = InspectApiRecord {
    ptype: PT_INSPECTOR,                      // socks.cc:1669 `PT_INSPECTOR,`
    size: PROBE_SIZEOF_INSPECT_API,           // socks.cc:1670 `sizeof(InspectApi),` — probe pin 152
    api_version: INSAPI_VERSION,              // socks.cc:1671 `INSAPI_VERSION,` ((29 << 16) | 5)
    version: 0,                               // socks.cc:1672 `0,`
    features: API_RESERVED,                   // socks.cc:1674 `API_RESERVED,` — 0 (DISTINCT from PLUGIN_SO_RELOAD)
    options: API_OPTIONS,                     // socks.cc:1675 `API_OPTIONS,` — 0
    name: SOCKS_NAME,                         // socks.cc:1676 `SOCKS_NAME,` — "socks" (socks_module.h:29)
    help: SOCKS_HELP,                         // socks.cc:1677 `SOCKS_HELP,` — "SOCKS protocol inspector" (socks_module.h:30)
    itype: InspectorType::Service as u32,     // socks.cc:1681 `IT_SERVICE,` = 4 (inspector.h:234)
    proto_bits: PROTO_BIT__ANY_PDU,           // socks.cc:1682 `PROTO_BIT__ANY_PDU,` (decode_data.h:125 — TCP|UDP|PDU)
    buffers: None,                            // socks.cc:1683 `nullptr, // buffers`
    service: SOCKS_NAME,                      // socks.cc:1684 `"socks",`
    pinit: true,                              // socks.cc:1685 `socks_init,` — ground-live; Rust face NOT landed (DEV-029)
    pterm: false,                             // socks.cc:1686 `nullptr,`
    tinit: false,                             // socks.cc:1687 `nullptr,`
    tterm: false,                             // socks.cc:1688 `nullptr,`
    ctor: true,                               // socks.cc:1689 `socks_ctor,` — ground-live; Rust face NOT landed (DEV-029)
    dtor: true,                               // socks.cc:1690 `socks_dtor,` — ground-live; Rust face NOT landed (DEV-029)
    ssn: false,                               // socks.cc:1691 `nullptr,`
    reset: false,                             // socks.cc:1692 `nullptr`
};

// ============================================================================
// Record -> BaseApi bridge (the dns_api.rs:138-:149 / packet_capture /
// appid precedent — BaseApi is the record's prefix by construction of the C
// struct, file_inspect.rs:510-:514). The bridge copies the base-prefix slots
// only (base_api.h:76-:83); the record-specific seats (itype/proto_bits/
// fn-presence bools) stay on the record. The 9th local copy of this const fn
// is the house posture (packet_capture / appid / snort_ml / snort_ml_engine /
// normalize / dns / http / sip each carry their own copy).
// ============================================================================

/// Bridge an InspectApiRecord to its BaseApi head (base_api.h:74-:86). Slot
/// map (the socks_api base head, socks.cc:1668-:1680): plugin_type=
/// PT_INSPECTOR (socks.cc:1669), size=the 152 probe pin (:1670, never Rust
/// size_of), api_version=INSAPI_VERSION (:1671), version (:1672), features
/// (API_RESERVED=0 :1674 — NOT PLUGIN_SO_RELOAD), options: API_OPTIONS=0
/// (:1675) -> None (the load walk never dereferences the C string;
/// register_plugin plugin_manager.rs:937-:940 reads name/type only),
/// name=SOCKS_NAME (:1676), help=SOCKS_HELP (:1677).
pub const fn inspector_record_to_base_api(r: &InspectApiRecord) -> BaseApi {
    BaseApi {
        plugin_type: PlugType::PtInspector,
        size: r.size as u32,
        api_version: r.api_version,
        version: r.version,
        features: r.features,
        options: None, // socks.cc:1675 API_OPTIONS=0 -> None (packet_capture.rs:843)
        name: Some(r.name),
        help: Some(r.help),
    }
}

/// socks.cc:1716- `const BaseApi* sin_socks[] = { &socks_api.base,
/// ips_socks_version, ... };` as 'static storage: PluginManager stores the api
/// pointer long-term (plugin_manager.rs:962), so the load face must point at
/// 'static storage, not a call-local Vec (the dns_api.rs:157 precedent). ONE
/// real entry in this unit (P3c — the main head); the 6 `ips_socks_*` keyword
/// faces (socks.cc:1697-:1702 externs, :1717-:1722 seats) land with their own
/// later unit.
static SIN_SOCKS_STORAGE: [BaseApi; 1] = [inspector_record_to_base_api(&SOCKS_API)];

/// The load face storage: the single socks.cc:1719 `&socks_api.base,` head.
static SIN_SOCKS_REFS: [&'static BaseApi; 1] = [&SIN_SOCKS_STORAGE[0]];

/// socks.cc:1716- `sin_socks[]` as the loader consumes it —
/// service_inspectors.cc:93 `PluginManager::load_plugins(sin_socks);`. ONE
/// real head in this unit; the `nullptr` terminator is implicit in the slice
/// length (the 19p posture; the dns_api.rs:167 / http_api.rs:193 precedents).
pub fn sin_socks() -> &'static [&'static BaseApi] {
    &SIN_SOCKS_REFS
}