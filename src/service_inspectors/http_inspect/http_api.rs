//! `service_inspectors/http_inspect/http_api.rs` — the `http_api`
//! `InspectApi` plugin record + the `sin_http[]` registration face (unit
//! P3b).
//!
//! GROUND: `/opt/data/snort3-src/src/service_inspectors/http_inspect/http_api.cc`
//!   - :56-:82 `const InspectApi HttpApi::http_api` — the record: BaseApi head
//!     (`PT_INSPECTOR`, `sizeof(InspectApi)`, `INSAPI_VERSION`, `0`,
//!     `PLUGIN_SO_RELOAD`, `API_OPTIONS`, `HttpApi::http_my_name`,
//!     `HttpApi::http_help`, `http_mod_ctor`, `http_mod_dtor`), then
//!     `IT_SERVICE` (:70), `PROTO_BIT__PDU` (:71), `classic_buffer_names`
//!     (:72), `"http"` service (:73), `http_init` (:74), `http_term` (:75),
//!     `nullptr` tinit/tterm (:76-:77), `http_ctor`/`http_dtor`
//!     (:78-:79), `nullptr` ssn/reset (:80-:81).
//!   - :32-:33 `HttpApi::http_my_name = HTTP_NAME` ("http_inspect",
//!     http_module.h:38) / `HttpApi::http_help = "the new HTTP inspector!"` —
//!     NOTE: the service HELP string at the record's help seat is
//!     "the new HTTP inspector!" (:33), DISTINCT from `HTTP_HELP`
//!     ("HTTP inspector", http_module.h:39 — the Module help).
//!   - :115- `const BaseApi* sin_http[] = { &HttpApi::http_api.base,
//!     ips_http_client_body, ... }` — the main head PLUS ~28 `ips_http_*`
//!     keyword faces (externs declared :84-:113). THIS UNIT lands ONLY the
//!     main head (a 1-entry slice); the keyword faces land with their own
//!     later unit (the brief's minimum registered-inspector posture).
//!   - constants: `HTTP_NAME "http_inspect"` / `HTTP_HELP "HTTP inspector"`
//!     (http_module.h:38-:39 — LANDED as `http_module::HTTP_NAME`/`HTTP_HELP`
//!     http_module.rs:50-:51); `INSAPI_VERSION` (inspector.h:52 — LANDED as
//!     `file_inspect::INSAPI_VERSION` file_inspect.rs:91); `API_OPTIONS 0`
//!     (LANDED as `file_inspect::API_OPTIONS` file_inspect.rs:99);
//!     `PROTO_BIT__PDU 0x000040` (decode_data.h — LANDED as
//!     `decode_data::PROTO_BIT__PDU` decode_data.rs:49);
//!     `PLUGIN_SO_RELOAD` (base_api.h:39 — LANDED as
//!     `base_api::PLUGIN_SO_RELOAD` base_api.rs:24); `IT_SERVICE` = 4
//!     (inspector.h:234 — LANDED as `InspectorType::Service` inspector.rs:326).
//!
//! HOUSE FOLDS (cited, never silently weakened):
//! - The loader-facing record rides `InspectApiRecord` (file_inspect.rs:486)
//!   + the `inspector_record_to_base_api` bridge — the ESTABLISHED
//!   registration pattern for every landed inspector (the P3a DNS twin
//!   dns_api.rs:97-:169 is the exact template; PC_API/appid/snort_ml/
//!   reputation precedents). The framework `InspectApi` (opaque `*const
//!   c_void` fn slots per DEV-029) has NO loader-side consumer:
//!   `PluginManager::load_plugins` (plugin_manager.rs:311) walks
//!   `&[&BaseApi]`, and the `PtInspector` register_plugin arm boxes
//!   `PlugInspect` over `*const InspectApiRecord`.
//! - The eight C function-pointer slots (http_init/http_term/http_ctor/
//!   http_dtor live; tinit/tterm/ssn/reset null — http_api.cc:74-:81) ride
//!   the record's presence BOOLS (the file_inspect.rs:499-:507 posture).
//!   NOTE: unlike the DNS seat (dns.cc:1402 pterm=nullptr), the HTTP seat's
//!   pterm slot IS `http_term` (http_api.cc:75) — pinned true here. The Rust
//!   faces are NOT landed (DEV-029 — no `http_init`/`http_term`/`http_ctor`/
//!   `http_dtor` fn in the port), and NOTHING dispatches through these bools
//!   until the InspectorVector unit.
//! - `sizeof(InspectApi)` (http_api.cc:59) is the GROUND probe pin
//!   `PROBE_SIZEOF_INSPECT_API` = 152 (file_inspect.rs:110), NEVER Rust
//!   `size_of`.
//! - The :64-:65 `http_mod_ctor`/`http_mod_dtor` BaseApi seats have NO
//!   `BaseApi` field (base_api.rs:61 TODO) — DOCUMENT-DEFERRED as record
//!   seats (the dns_api.rs:53-:55 cite); the record ctor/dtor bools pin
//!   their liveness.
//! - The :72 `classic_buffer_names` buffers seat is NON-NULL in the ground
//!   (unlike dns.cc:1399's nullptr). The port's `buffers: Option<()>` fold
//!   (file_inspect.rs:497) has NO consumer of the name list yet — pass None
//!   per the P3a DNS posture, DOCUMENTED here as a ground deviation.
//! - `API_OPTIONS` (http_api.cc:63) is the 0 constant; the bridge maps it to
//!   `None` on the BaseApi head (packet_capture.rs:843 — the load walk never
//!   dereferences the C string; register_plugin reads name/type only,
//!   plugin_manager.rs:937-:940).
//! - The `sin_http[]` face (http_api.cc:115-) folds to 'static storage + a
//!   `&[&BaseApi]` accessor (the dns_api.rs:157-:169 / packet_capture.rs:855
//!   precedent — PluginManager stores the api pointer long-term,
//!   plugin_manager.rs:962, so the face must point at 'static storage, not a
//!   call-local Vec). ONE entry in this unit; the ~28 `ips_http_*` keyword
//!   faces (http_api.cc:116-:143 externs) are a LATER unit. The
//!   `nullptr` terminator rides the slice length (the 19p posture).
//!
//! LAWS RIDDEN (house):
//! - No new crate dependencies. No `unsafe` in this module (the bridge is a
//!   `const fn` over plain fields). Token-scan clean per the house laws
//!   (the debug-print / todo / unimplemented token classes are absent).

use crate::file_api::file_inspect::{
    API_OPTIONS, INSAPI_VERSION, PT_INSPECTOR, PROBE_SIZEOF_INSPECT_API, InspectApiRecord,
};
use crate::framework::base_api::{BaseApi, PlugType, PLUGIN_SO_RELOAD};
use crate::framework::decode_data::PROTO_BIT__PDU;
use crate::framework::inspector::InspectorType;
use crate::service_inspectors::http_inspect::http_module::HTTP_NAME;

/// Ground `class HttpApi` (http_api.h) — the statics ride the free const
/// faces below (the house record posture; the former stub body is replaced,
/// grep-verified zero callers).
pub struct HttpApi {
    // Stub: C integration point.
}

impl HttpApi {
    pub fn new() -> Self {
        Self {}
    }
}

/// http_api.cc:33 — the SERVICE help string at the record's help seat,
/// DISTINCT from `HTTP_HELP` ("HTTP inspector", http_module.h:39 — the
/// Module help at http_module.rs:453).
pub const HTTP_SERVICE_HELP: &str = "the new HTTP inspector!";

// ============================================================================
// http_api.cc:56-:82 `const InspectApi HttpApi::http_api` — the const-record
// pin (the dns_api.rs:97-:118 P3a template). Base-head slots: PT_INSPECTOR
// (http_api.cc:58), sizeof(InspectApi) probe pin 152 (http_api.cc:59, NEVER
// Rust size_of), INSAPI_VERSION (:60), version 0 (:61), PLUGIN_SO_RELOAD
// (:62 — the ground spells PLUGIN_SO_RELOAD at the features seat),
// API_OPTIONS (:63), http_my_name = HTTP_NAME (:32, :64), http_help
// (:33, :65), http_mod_ctor/http_mod_dtor (:66-:67 — DOCUMENT-DEFERRED, no
// BaseApi field). InspectApi-specific slots: IT_SERVICE (:70),
// PROTO_BIT__PDU (:71), classic_buffer_names (:72 — folded to None, see the
// header fold note), "http" service (:73), http_init (:74), http_term (:75),
// nullptr tinit/tterm (:76-:77), http_ctor/http_dtor (:78-:79), nullptr
// ssn/reset (:80-:81).
// ============================================================================

pub const HTTP_API: InspectApiRecord = InspectApiRecord {
    ptype: PT_INSPECTOR,                      // http_api.cc:58 `PT_INSPECTOR,`
    size: PROBE_SIZEOF_INSPECT_API,           // http_api.cc:59 `sizeof(InspectApi),` — probe pin 152
    api_version: INSAPI_VERSION,              // http_api.cc:60 `INSAPI_VERSION,` ((29 << 16) | 5)
    version: 0,                               // http_api.cc:61 `0,`
    features: PLUGIN_SO_RELOAD,               // http_api.cc:62 `PLUGIN_SO_RELOAD,`
    options: API_OPTIONS,                     // http_api.cc:63 `API_OPTIONS,` — 0
    name: HTTP_NAME,                          // http_api.cc:64 `http_my_name,` = HTTP_NAME (:32) — "http_inspect" (http_module.h:38)
    help: HTTP_SERVICE_HELP,                  // http_api.cc:65 `http_help,` (:33) — "the new HTTP inspector!" (NOT HTTP_HELP)
    itype: InspectorType::Service as u32,     // http_api.cc:70 `IT_SERVICE,` = 4 (inspector.h:234)
    proto_bits: PROTO_BIT__PDU,               // http_api.cc:71 `PROTO_BIT__PDU,` (decode_data.h — 0x000040)
    buffers: None,                            // http_api.cc:72 `classic_buffer_names,` — folded None (no Rust consumer; header fold note)
    service: "http",                          // http_api.cc:73 `"http",`
    pinit: true,                              // http_api.cc:74 `HttpApi::http_init,` — ground-live; Rust face NOT landed (DEV-029)
    pterm: true,                              // http_api.cc:75 `HttpApi::http_term,` — ground-live (UNLIKE dns.cc:1402); Rust face NOT landed (DEV-029)
    tinit: false,                             // http_api.cc:76 `nullptr, // tinit`
    tterm: false,                             // http_api.cc:77 `nullptr, // tterm`
    ctor: true,                               // http_api.cc:78 `HttpApi::http_ctor,` — ground-live; Rust face NOT landed (DEV-029)
    dtor: true,                               // http_api.cc:79 `HttpApi::http_dtor,` — ground-live; Rust face NOT landed (DEV-029)
    ssn: false,                               // http_api.cc:80 `nullptr, // ssn`
    reset: false,                             // http_api.cc:81 `nullptr  // reset`
};

// ============================================================================
// Record -> BaseApi bridge (the dns_api.rs:138-:149 / packet_capture /
// appid precedent — BaseApi is the record's prefix by construction of the C
// struct, file_inspect.rs:510-:514). The bridge copies the base-prefix slots
// only (base_api.h:76-:83); the record-specific seats (itype/proto_bits/
// fn-presence bools) stay on the record. The 7th local copy of this const fn
// is the house posture (packet_capture / appid / snort_ml / snort_ml_engine /
// normalize / dns each carry their own copy).
// ============================================================================

/// Bridge an InspectApiRecord to its BaseApi head (base_api.h:74-:86). Slot
/// map (the http_api base head, http_api.cc:57-:68): plugin_type=
/// PT_INSPECTOR (http_api.cc:58), size=the 152 probe pin (:59, never Rust
/// size_of), api_version=INSAPI_VERSION (:60), version (:61), features
/// (PLUGIN_SO_RELOAD :62), options: API_OPTIONS=0 (:63) -> None (the load
/// walk never dereferences the C string; register_plugin
/// plugin_manager.rs:937-:940 reads name/type only), name=HTTP_NAME (:64),
/// help=the service help (:65).
pub const fn inspector_record_to_base_api(r: &InspectApiRecord) -> BaseApi {
    BaseApi {
        plugin_type: PlugType::PtInspector,
        size: r.size as u32,
        api_version: r.api_version,
        version: r.version,
        features: r.features,
        options: None, // http_api.cc:63 API_OPTIONS=0 -> None (packet_capture.rs:843)
        name: Some(r.name),
        help: Some(r.help),
    }
}

/// http_api.cc:115- `const BaseApi* sin_http[] = { &HttpApi::http_api.base,
/// ips_http_client_body, ... };` as 'static storage: PluginManager stores the
/// api pointer long-term (plugin_manager.rs:962), so the load face must point
/// at 'static storage, not a call-local Vec (the dns_api.rs:157 precedent).
/// ONE real entry in this unit (P3b — the main head); the ~28 `ips_http_*`
/// keyword faces (http_api.cc:84-:113 externs, :116-:143 seats) land with
/// their own later unit.
static SIN_HTTP_STORAGE: [BaseApi; 1] = [inspector_record_to_base_api(&HTTP_API)];

/// The load face storage: the single http_api.cc:118 `&HttpApi::http_api.base,`
/// head.
static SIN_HTTP_REFS: [&'static BaseApi; 1] = [&SIN_HTTP_STORAGE[0]];

/// http_api.cc:115- `sin_http[]` as the loader consumes it —
/// service_inspectors.cc:90 `PluginManager::load_plugins(sin_http);`. ONE
/// real head in this unit; the `nullptr` terminator is implicit in the slice
/// length (the 19p posture; the dns_api.rs:167 precedent).
pub fn sin_http() -> &'static [&'static BaseApi] {
    &SIN_HTTP_REFS
}