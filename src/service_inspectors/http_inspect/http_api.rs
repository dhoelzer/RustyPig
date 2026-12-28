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
//!   pterm slot IS `http_term` (http_api.cc:75) — pinned true here. P3q
//!   UPDATE: the `http_ctor`/`http_dtor` typed fn-ptr faces ARE landed
//!   (http_ctor/http_dtor + HTTP_CTOR_SEAT/HTTP_DTOR_SEAT + the framework-
//!   `InspectApi` const HTTP_INSPECT_API carrying `ctor: Some(http_ctor)`/
//!   `dtor: Some(http_dtor)` — the FILE_INSPECT_API file_inspect.rs:636-:650
//!   precedent). The loader record's ctor/dtor presence bools stay UNCHANGED
//!   (the U52 two-carrier split, file_inspect.rs:631-:635). `http_init`/
//!   `http_term` stay unlanded (DEV-029), and NOTHING dispatches through the
//!   pinit/pterm bools until the InspectorVector unit.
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
//! - No new crate dependencies. The record bridge stays `unsafe`-free (a
//!   `const fn` over plain fields); the P3q ctor/dtor faces are `unsafe extern
//!   "C"` fn-ptr seats whose bodies are safe (the file_ctor/file_dtor
//!   file_inspect.rs:566-:601 precedent) — every `unsafe` block carries a
//!   SAFETY comment. Token-scan clean per the house laws (the debug-print /
//!   todo / unimplemented token classes are absent).

use crate::file_api::file_inspect::{
    API_OPTIONS, INSAPI_VERSION, PT_INSPECTOR, PROBE_SIZEOF_INSPECT_API, InspectApiRecord,
};
use crate::framework::base_api::{BaseApi, PlugType, PLUGIN_SO_RELOAD};
use crate::framework::decode_data::PROTO_BIT__PDU;
use crate::framework::inspector::{InspectApi, InspectDelFunc, InspectNew, Inspector, InspectorType};
use crate::service_inspectors::http_inspect::http_inspect::HttpInspect;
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
    ctor: true,                               // http_api.cc:78 `HttpApi::http_ctor,` — ground-live; typed face LANDED (P3q, http_ctor below)
    dtor: true,                               // http_api.cc:79 `HttpApi::http_dtor,` — ground-live; typed face LANDED (P3q, http_dtor below)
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
// ============================================================================
// P3q — the typed ctor fn-ptr seat producer (the http service inspector).
// ============================================================================

/// http_api.cc:37-:41 `Inspector* HttpApi::http_ctor(Module* mod) { HttpModule* const http_mod = static_cast<HttpModule*>(mod); return new HttpInspect(http_mod->get_once_params()); }` — the typed `InspectNew` twin (h :258 `typedef Inspector*
/// (* InspectNew)(Module*);`).
///
/// CITED-DEV (Module seam): the ground parameter `Module*` folds as the
/// opaque `*mut c_void` handle (the unported Module row; the
/// inspector.rs:488-:493 `InspectNew` precedent). The body performs NO
/// unsafe operations — the `unsafe extern "C"` surface matches the seat
/// type (InspectNew, h :258) and the house fn-ptr precedent; the unsafety
/// is the C-boundary call convention, not this body.
///
/// CITED-DEV (subtype seam): the ground returns `new HttpInspect(...)` where HttpInspect IS-A Inspector; the port's `HttpInspect` (http_inspect.rs:3, `HttpInspect::new()`) is NOT a subtype of the landed `Inspector` base (framework/inspector.rs:137) — there is no subtype/Deref seat. The twin allocates the landed
/// base (the object the PHInstance shape drives through set_api/
/// add_global_ref/set_service/set_alias_name, inspector_manager.cc:748-:755);
/// binding the port payload into the returned base IS landed (P3r):
/// http_ctor allocates the `HttpInspect` payload and binds it into the
/// base's `payload` seat (framework/inspector.rs set_payload — CITED-DEV
/// subtype seam); actual payload READS stay the DEV-029 dispatch sub-unit.
pub unsafe extern "C" fn http_ctor(_module: *mut std::os::raw::c_void) -> *mut Inspector {
    // http_api.cc:78 `HttpApi::http_ctor,` — `new …(mod)`: allocate the inspector instance.
    // P3r: bind the `HttpInspect` payload (http_inspect.rs:3,
    // `HttpInspect::new()`) into the base's payload seat: the ground's C++
    // inheritance does this binding for free.
    let mut insp = Box::new(Inspector::new());
    insp.set_payload(Box::into_raw(Box::new(HttpInspect::new())) as *mut std::os::raw::c_void);
    Box::into_raw(insp)
}

/// The typed seat value itself (h :258 `InspectNew`) — an explicit pin that
/// the http producer IS an `InspectNew` fn-ptr (the FILE_CTOR_SEAT
/// file_inspect.rs:571-:574 pattern, P3h).
pub const HTTP_CTOR_SEAT: InspectNew = http_ctor;

/// http_api.h:85 `static void http_dtor(snort::Inspector* p) { delete p; }` — the typed `InspectDelFunc` twin (h :259), the symmetric
/// counterpart of http_ctor (the file_dtor file_inspect.rs:576-:601 precedent,
/// P3k). The ground `delete p` == Rust `Box::from_raw` drop (the object the
/// http_ctor producer allocated with `Box::into_raw`).
///
/// CITED-DEV (ownership seam): the ground `delete p` is a plain delete of
/// the ctor's `new`d object; the port recovers the Box exactly once and
/// drops it. The `unsafe extern "C"` surface matches the seat type
/// (InspectDelFunc, h :259); the unsafety is the C-boundary call convention
/// plus the caller's obligation that `p` is a live, uniquely-owned heap
/// Inspector produced by http_ctor.
pub unsafe extern "C" fn http_dtor(p: *mut Inspector) { unsafe {
    // http_api.cc:79 `HttpApi::http_dtor,` — `delete p`. SAFETY: `p` is the live heap Inspector
    // http_ctor allocated via Box::into_raw; recovered exactly once here (the
    // Trash faces call the dtor seat exactly once per Trash row and then
    // `delete t`, inspector_manager.cc:826-827/:847-848 — the pin is NOT
    // reachable after this call).
    // P3r: the ground `delete p` runs the subtype dtor (~HttpInspect) then
    // the base dtor (~Inspector); the port mirrors that — free the bound
    // payload exactly once (take_payload nulls the seat, so a second pass
    // can never double-free), then drop the base.
    let mut insp = Box::from_raw(p);
    let payload = insp.take_payload();
    if !payload.is_null() {
        drop(Box::from_raw(payload as *mut HttpInspect));
    }
    drop(insp);
}}

/// The typed dtor seat value (h :259 `InspectDelFunc`) — the explicit pin
/// that the http producer IS an `InspectDelFunc` fn-ptr (the FILE_DTOR_SEAT
/// file_inspect.rs:598-:601 pattern, P3k).
pub const HTTP_DTOR_SEAT: InspectDelFunc = http_dtor;

/// The http_api.cc:73 `"http",` `service` seat as a NUL-terminated C string (the
/// FILE_SERVICE_BYTES file_inspect.rs:603-:610 precedent).
static HTTP_SERVICE_BYTES: [std::os::raw::c_char; 5] = [
    b'h' as std::os::raw::c_char,
    b't' as std::os::raw::c_char,
    b't' as std::os::raw::c_char,
    b'p' as std::os::raw::c_char,
    0,
];

/// The BaseApi head of the HTTP_API record, through the module's existing
/// record bridge (the FILE_BASE_API file_inspect.rs:612-:618 precedent — a
/// `static` BaseApi is Sync: all owned/'static-ref slots).
pub static HTTP_BASE_API: crate::framework::base_api::BaseApi =
    inspector_record_to_base_api(&HTTP_API);

/// The framework-`InspectApi` face of the http record (h :263-:282) — the
/// typed ctor seat's HOME (the FILE_INSPECT_API file_inspect.rs:620-:650
/// precedent). U52: the loader face (`InspectApiRecord`, presence bools,
/// HTTP_API above) and this typed face are the SAME ground object split across
/// the port's two carrier types; the presence-bool record is UNCHANGED (the
/// registration pin rides it), this face carries the typed dispatch seat.
/// The PHInstance shape reads the ctor off THIS face (inspector_manager.cc:743
/// `icon->api->ctor(mod)`; cc:748 `pi->set_api(icon->api)`). Slot values
/// mirror the http_api.cc:57-:68 ground record verbatim.
pub const HTTP_INSPECT_API: InspectApi = InspectApi {
    base: &HTTP_BASE_API,                    // the record's base prefix (http_api.cc:57-:68 base head)
    inspector_type: InspectorType::Service, // http_api.cc:70 `IT_SERVICE,` = 4 (inspector.h:234)
    proto_bits: PROTO_BIT__PDU,               // http_api.cc:71 `PROTO_BIT__PDU,` (decode_data.h)
    buffers: std::ptr::null(),              // the record's buffers seat (nullptr / folded None on the loader record)
    service: std::ptr::addr_of!(HTTP_SERVICE_BYTES[0]) as *const std::os::raw::c_char, // http_api.cc:73 `"http",`
    pinit: std::ptr::null(),                // pinit — opaque KD slot; the record pins presence, the Rust face is DEV-029
    pterm: std::ptr::null(),                // nullptr / unlanded face seat (the record pins presence)
    tinit: std::ptr::null(),                // nullptr
    tterm: std::ptr::null(),                // nullptr
    ctor: Some(http_ctor),                     // http_api.cc:78 `HttpApi::http_ctor,` — the TYPED seat (P3q)
    dtor: Some(http_dtor),                     // http_api.cc:79 `HttpApi::http_dtor,` — the TYPED seat (P3q)
    ssn: std::ptr::null(),                  // nullptr
    reset: std::ptr::null(),                // nullptr
};
