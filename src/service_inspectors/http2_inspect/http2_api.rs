//! `service_inspectors/http2_inspect/http2_api.rs` — the `http2_api`
//! `InspectApi` plugin record + the `sin_http2[]` registration face (unit
//! P3d).
//!
//! GROUND: `/opt/data/snort3-src/src/service_inspectors/http2_inspect/http2_api.cc`
//!   (98 L / 2691 B).
//!   - :31-:32 `Http2Api::http2_my_name = HTTP2_NAME` /
//!     `Http2Api::http2_help = "the HTTP/2 inspector"` — NOTE: the record's
//!     help seat is the LITERAL "the HTTP/2 inspector" (:32), which COINCIDES
//!     with `HTTP2_HELP` ("HTTP/2 inspector", http2_module.h:32 — the Module
//!     help) except for the leading "the "; the two strings are DISTINCT
//!     ground faces (the http_api.rs:102-:105 P3b posture — the service help
//!     rides its own const, never the Module help const).
//!   - :51-:77 `const InspectApi Http2Api::http2_api` — the record: BaseApi
//!     head (`PT_INSPECTOR`, `sizeof(InspectApi)`, `INSAPI_VERSION`, `0`,
//!     `PLUGIN_SO_RELOAD`, `API_OPTIONS`, `http2_my_name`, `http2_help`,
//!     `http2_mod_ctor`, `http2_mod_dtor`), then `IT_SERVICE` (:65),
//!     `PROTO_BIT__PDU` (:66), `classic_buffer_names` (:67), `"http2"`
//!     service (:68), `http2_init` (:69), `http2_term` (:70), `nullptr`
//!     tinit/tterm (:71-:72), `http2_ctor`/`http2_dtor` (:73-:74), `nullptr`
//!     ssn/reset (:75-:76).
//!   - :40-:49 `Http2Api::classic_buffer_names[]` =
//!     {"http2_frame_header", "http2_frame_data", (REG_TEST)
//!     "http2_decoded_header", HTTP_CLASSIC_BUFFER_NAMES, nullptr} — folded
//!     to None (see the fold note below).
//!   - :79-:98 the load face: `extern const BaseApi* ips_http2_frame_header/
//!     frame_data` (+ REG_TEST `ips_http2_decoded_header`) and
//!     `sin_http2[] = { &Http2Api::http2_api.base, ips_http2_frame_header,
//!     ips_http2_frame_data, ... , nullptr }` (the `BUILDING_SO` arm :85-:86
//!     exports the same head as `snort_plugins[]`). THIS UNIT lands ONLY the
//!     main head (a 1-entry slice); the 2-3 `ips_http2_*` keyword faces are a
//!     LATER unit (the P3b/P3c minimum registered-inspector posture).
//!   - constants: `HTTP2_NAME "http2_inspect"` / `HTTP2_HELP "HTTP/2
//!     inspector"` (http2_module.h:31-:32 — LANDED as
//!     `http2_module::HTTP_NAME`/`HTTP2_HELP` in http2_module.rs);
//!     `INSAPI_VERSION` (inspector.h:52 — LANDED as
//!     `file_inspect::INSAPI_VERSION` file_inspect.rs:91); `API_OPTIONS 0`
//!     (LANDED as `file_inspect::API_OPTIONS` file_inspect.rs:99);
//!     `PROTO_BIT__PDU 0x000040` (decode_data.h — LANDED as
//!     `decode_data::PROTO_BIT__PDU` decode_data.rs:49); `PLUGIN_SO_RELOAD`
//!     (base_api.h:39 — LANDED as `base_api::PLUGIN_SO_RELOAD` base_api.rs:24);
//!     `IT_SERVICE` = 4 (inspector.h:234 — LANDED as
//!     `InspectorType::Service` inspector.rs:326).
//!
//! HOUSE FOLDS (cited, never silently weakened):
//! - The loader-facing record rides `InspectApiRecord` (file_inspect.rs:486)
//!   + the `inspector_record_to_base_api` bridge — the ESTABLISHED
//!   registration pattern for every landed inspector (the P3a DNS twin
//!   dns_api.rs:97-:169 / P3b HTTP twin http_api.rs:122-:195 are the exact
//!   templates; PC_API/appid/snort_ml/reputation precedents). The framework
//!   `InspectApi` (opaque `*const c_void` fn slots per DEV-029) has NO
//!   loader-side consumer: `PluginManager::load_plugins`
//!   (plugin_manager.rs:311) walks `&[&BaseApi]`, and the `PtInspector`
//!   register_plugin arm boxes `PlugInspect` over `*const InspectApiRecord`.
//! - The eight C function-pointer slots (http2_init/http2_term/http2_ctor/
//!   http2_dtor live; tinit/tterm/ssn/reset null — http2_api.cc:69-:76) ride
//!   the record's presence BOOLS (the file_inspect.rs:499-:507 posture).
//!   The HTTP/2 seat's pterm slot IS `http2_term` (:70) — pinned true here,
//!   like the HTTP seat (http_api.cc:75) and unlike DNS (dns.cc:1402). The
//!   Rust faces are NOT landed (DEV-029 — the ground init/term/ctor/dtor fn
//!   bodies ride the not-yet-ported Http2FlowData/Http2Inspect chain), and
//!   NOTHING dispatches through these bools until the InspectorVector unit.
//! - `sizeof(InspectApi)` (http2_api.cc:55) is the GROUND probe pin
//!   `PROBE_SIZEOF_INSPECT_API` = 152 (file_inspect.rs:110), NEVER Rust
//!   `size_of`.
//! - The :62-:63 `http2_mod_ctor`/`http2_mod_dtor` BaseApi seats have NO
//!   `BaseApi` field (base_api.rs:61 TODO) — DOCUMENT-DEFERRED as record
//!   seats (the dns_api.rs:53-:55 cite); the record ctor/dtor bools pin
//!   their liveness.
//! - The :67 `classic_buffer_names` buffers seat is NON-NULL in the ground
//!   (:40-:49). The port's `buffers: Option<()>` fold (file_inspect.rs:497)
//!   has NO consumer of the name list yet — pass None per the P3a DNS / P3b
//!   HTTP posture, DOCUMENTED here as a ground deviation.
//! - `API_OPTIONS` (http2_api.cc:59) is the 0 constant; the bridge maps it to
//!   `None` on the BaseApi head (packet_capture.rs:843 — the load walk never
//!   dereferences the C string; register_plugin reads name/type only,
//!   plugin_manager.rs:937-:940).
//! - The `sin_http2[]` face (http2_api.cc:88-:98) folds to 'static storage +
//!   a `&[&BaseApi]` accessor (the dns_api.rs:157-:169 / http_api.rs:183-
//!   :195 precedent — PluginManager stores the api pointer long-term,
//!   plugin_manager.rs:962, so the face must point at 'static storage, not a
//!   call-local Vec). ONE entry in this unit; the `ips_http2_frame_header`/
//!   `ips_http2_frame_data` (+ REG_TEST `ips_http2_decoded_header`) keyword
//!   faces (:79-:83 externs, :92-:95 seats) are a LATER unit. The `nullptr`
//!   terminator rides the slice length (the 19p posture).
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
use crate::service_inspectors::http2_inspect::http2_module::HTTP2_NAME;

/// Ground `class Http2Api` (http2_api.h:31-:48) — the former placeholder
/// struct body is replaced (the row-948 stub's static face rides the real
/// record const below; the legacy method placeholders are kept so the
/// pre-existing row-948 parity face http2_api_parity_test.rs stays green).
pub struct Http2Api {
    // C integration point: the record faces ride HTTP_API / sin_http2().
}

impl Http2Api {
    /// Get the HTTP/2 name (h :43; legacy stub face — the record seat rides
    /// `HTTP2_NAME` "http2_inspect", http2_module.h:31, via http2_my_name at
    /// http2_api.cc:31/:60).
    pub fn get_name() -> &'static str {
        "http2"
    }

    /// Get the HTTP/2 help text (h :44; legacy stub face — the record seat
    /// rides `HTTP2_SERVICE_HELP`, http2_api.cc:32).
    pub fn get_help() -> &'static str {
        "the HTTP/2 inspector"
    }

    /// Initialize the HTTP/2 flow data (legacy stub placeholder — the ground
    /// `http2_init` slot (http2_api.cc:69) rides the record's pinit bool; the
    /// Rust body lands with the DEV-029 InspectorVector unit).
    pub fn init() {
        // placeholder: the Http2FlowData is not yet ported
    }

    /// Terminate the HTTP/2 flow data (legacy stub placeholder — the ground
    /// `http2_term` slot (http2_api.cc:70) rides the record's pterm bool; the
    /// Rust body lands with the DEV-029 InspectorVector unit).
    pub fn term() {
        // placeholder: no cleanup needed
    }
}

/// http2_api.cc:32 — the SERVICE help string at the record's help seat,
/// DISTINCT from `HTTP2_HELP` ("HTTP/2 inspector", http2_module.h:32 — the
/// Module help; the ground help seat carries the leading "the ").
pub const HTTP2_SERVICE_HELP: &str = "the HTTP/2 inspector";

// ============================================================================
// http2_api.cc:51-:77 `const InspectApi Http2Api::http2_api` — the
// const-record pin (the dns_api.rs:97-:118 P3a / http_api.rs:122-:143 P3b
// template). Base-head slots: PT_INSPECTOR (http2_api.cc:54),
// sizeof(InspectApi) probe pin 152 (:55, NEVER Rust size_of), INSAPI_VERSION
// (:56), version 0 (:57), PLUGIN_SO_RELOAD (:58 — the ground spells
// PLUGIN_SO_RELOAD at the features seat), API_OPTIONS (:59), http2_my_name =
// HTTP2_NAME (:31, :60), http2_help (:32, :61), http2_mod_ctor/http2_mod_dtor
// (:62-:63 — DOCUMENT-DEFERRED, no BaseApi field). InspectApi-specific slots:
// IT_SERVICE (:65), PROTO_BIT__PDU (:66), classic_buffer_names (:67 — folded
// to None, see the header fold note), "http2" service (:68), http2_init (:69),
// http2_term (:70), nullptr tinit/tterm (:71-:72), http2_ctor/http2_dtor
// (:73-:74), nullptr ssn/reset (:75-:76).
// ============================================================================

pub const HTTP2_API: InspectApiRecord = InspectApiRecord {
    ptype: PT_INSPECTOR,                      // http2_api.cc:54 `PT_INSPECTOR,`
    size: PROBE_SIZEOF_INSPECT_API,           // http2_api.cc:55 `sizeof(InspectApi),` — probe pin 152
    api_version: INSAPI_VERSION,              // http2_api.cc:56 `INSAPI_VERSION,` ((29 << 16) | 5)
    version: 0,                               // http2_api.cc:57 `0,`
    features: PLUGIN_SO_RELOAD,               // http2_api.cc:58 `PLUGIN_SO_RELOAD,`
    options: API_OPTIONS,                     // http2_api.cc:59 `API_OPTIONS,` — 0
    name: HTTP2_NAME,                         // http2_api.cc:60 `Http2Api::http2_my_name,` = HTTP2_NAME (:31) — "http2_inspect" (http2_module.h:31)
    help: HTTP2_SERVICE_HELP,                 // http2_api.cc:61 `Http2Api::http2_help,` (:32) — "the HTTP/2 inspector" (NOT HTTP2_HELP)
    itype: InspectorType::Service as u32,     // http2_api.cc:65 `IT_SERVICE,` = 4 (inspector.h:234)
    proto_bits: PROTO_BIT__PDU,               // http2_api.cc:66 `PROTO_BIT__PDU,` (decode_data.h — 0x000040)
    buffers: None,                            // http2_api.cc:67 `classic_buffer_names,` — folded None (no Rust consumer; header fold note)
    service: "http2",                         // http2_api.cc:68 `"http2",`
    pinit: true,                              // http2_api.cc:69 `Http2Api::http2_init,` — ground-live; Rust face NOT landed (DEV-029)
    pterm: true,                              // http2_api.cc:70 `Http2Api::http2_term,` — ground-live (UNLIKE dns.cc:1402); Rust face NOT landed (DEV-029)
    tinit: false,                             // http2_api.cc:71 `nullptr, // tinit`
    tterm: false,                             // http2_api.cc:72 `nullptr, // tterm`
    ctor: true,                               // http2_api.cc:73 `Http2Api::http2_ctor,` — ground-live; Rust face NOT landed (DEV-029)
    dtor: true,                               // http2_api.cc:74 `Http2Api::http2_dtor,` — ground-live; Rust face NOT landed (DEV-029)
    ssn: false,                               // http2_api.cc:75 `nullptr, // ssn`
    reset: false,                             // http2_api.cc:76 `nullptr  // reset`
};

// ============================================================================
// Record -> BaseApi bridge (the dns_api.rs:138-:149 / http_api.rs:163-:174 /
// packet_capture / appid precedent — BaseApi is the record's prefix by
// construction of the C struct, file_inspect.rs:510-:514). The bridge copies
// the base-prefix slots only (base_api.h:76-:83); the record-specific seats
// (itype/proto_bits/fn-presence bools) stay on the record. The 8th local copy
// of this const fn is the house posture (packet_capture / appid / snort_ml /
// snort_ml_engine / normalize / dns / http each carry their own copy).
// ============================================================================

/// Bridge an InspectApiRecord to its BaseApi head (base_api.h:74-:86). Slot
/// map (the http2_api base head, http2_api.cc:53-:64): plugin_type=
/// PT_INSPECTOR (http2_api.cc:54), size=the 152 probe pin (:55, never Rust
/// size_of), api_version=INSAPI_VERSION (:56), version (:57), features
/// (PLUGIN_SO_RELOAD :58), options: API_OPTIONS=0 (:59) -> None (the load
/// walk never dereferences the C string; register_plugin
/// plugin_manager.rs:937-:940 reads name/type only), name=HTTP2_NAME (:60),
/// help=the service help (:61).
pub const fn inspector_record_to_base_api(r: &InspectApiRecord) -> BaseApi {
    BaseApi {
        plugin_type: PlugType::PtInspector,
        size: r.size as u32,
        api_version: r.api_version,
        version: r.version,
        features: r.features,
        options: None, // http2_api.cc:59 API_OPTIONS=0 -> None (packet_capture.rs:843)
        name: Some(r.name),
        help: Some(r.help),
    }
}

/// http2_api.cc:88-:98 `const BaseApi* sin_http2[] = { &Http2Api::http2_api.base,
/// ips_http2_frame_header, ips_http2_frame_data, ... };` as 'static storage:
/// PluginManager stores the api pointer long-term (plugin_manager.rs:962), so
/// the load face must point at 'static storage, not a call-local Vec (the
/// dns_api.rs:157 / http_api.rs:183 precedent). ONE real entry in this unit
/// (P3d — the main head); the `ips_http2_frame_header`/`ips_http2_frame_data`
/// (+ REG_TEST `ips_http2_decoded_header`) keyword faces (http2_api.cc:79-:83
/// externs, :92-:95 seats) land with their own later unit.
static SIN_HTTP2_STORAGE: [BaseApi; 1] = [inspector_record_to_base_api(&HTTP2_API)];

/// The load face storage: the single http2_api.cc:91
/// `&Http2Api::http2_api.base,` head.
static SIN_HTTP2_REFS: [&'static BaseApi; 1] = [&SIN_HTTP2_STORAGE[0]];

/// http2_api.cc:88-:98 `sin_http2[]` as the loader consumes it —
/// service_inspectors.cc:92 `PluginManager::load_plugins(sin_http2);`. ONE
/// real head in this unit; the `nullptr` terminator (http2_api.cc:97) is
/// implicit in the slice length (the 19p posture; the dns_api.rs:167 /
/// http_api.rs:193 precedent).
pub fn sin_http2() -> &'static [&'static BaseApi] {
    &SIN_HTTP2_REFS
}