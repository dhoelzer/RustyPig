//! `service_inspectors/sip/sip_api.rs` — the `sip_api` `InspectApi` plugin
//! record + the `sin_sip[]` registration face (unit P3c).
//!
//! GROUND: `/opt/data/snort3-src/src/service_inspectors/sip/sip.cc`
//!   - :325-:352 `const InspectApi sip_api` — the record: BaseApi head
//!     (`PT_INSPECTOR`, `sizeof(InspectApi)`, `INSAPI_VERSION`, `0`,
//!     `PLUGIN_SO_RELOAD`, `API_OPTIONS`, `SIP_NAME`, `SIP_HELP`, `mod_ctor`,
//!     `mod_dtor`), then `IT_SERVICE`, `PROTO_BIT__UDP | PROTO_BIT__PDU`,
//!     `sip_bufs`, `"sip"` service, `sip_init`, `nullptr` pterm/tinit/tterm,
//!     `sip_ctor`/`sip_dtor`, `nullptr` ssn/reset.
//!   - :361- `const BaseApi* sin_sip[] = { &sip_api.base, ips_sip_header,
//!     ips_sip_body, ips_sip_method, ips_sip_stat_code, nullptr };` — the main
//!     head PLUS 4 `ips_sip_*` keyword faces (externs declared :354-:357).
//!     THIS UNIT lands ONLY the main head (a 1-entry slice); the keyword faces
//!     land with their own later unit (the P3b minimum-registered-inspector
//!     posture).
//!   - constants: `SIP_NAME "sip"` / `SIP_HELP "sip inspection"`
//!     (sip_module.h:59-:60 — LANDED as `sip_module_impls::SIP_NAME`/`SIP_HELP`
//!     sip_module_impls.rs:46-:48); `INSAPI_VERSION ((BASE_API_VERSION << 16)
//!     | 5)` (inspector.h:52 — LANDED as `file_inspect::INSAPI_VERSION`
//!     file_inspect.rs:91); `API_OPTIONS 0` (harness api_options.h — LANDED as
//!     `file_inspect::API_OPTIONS` file_inspect.rs:99);
//!     `PROTO_BIT__UDP 0x000004` / `PROTO_BIT__PDU 0x000040` (decode_data.h —
//!     LANDED as `decode_data::PROTO_BIT__UDP` decode_data.rs:45 /
//!     `PROTO_BIT__PDU` decode_data.rs:49); `PLUGIN_SO_RELOAD`
//!     (base_api.h:39 — LANDED as `base_api::PLUGIN_SO_RELOAD`
//!     base_api.rs:24); `IT_SERVICE` = 4 (inspector.h:234 — LANDED as
//!     `InspectorType::Service` inspector.rs:326).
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
//! - The eight C function-pointer slots (sip_init/sip_ctor/sip_dtor live;
//!   pterm/tinit/tterm/ssn/reset null — sip.cc:339-:352) ride the record's
//!   presence BOOLS (the file_inspect.rs:499-:507 posture). The ground
//!   liveness is pinned (pinit/ctor/dtor = true). P3q UPDATE: the
//!   `sip_ctor`/`sip_dtor` typed fn-ptr faces ARE landed (sip_ctor/sip_dtor +
//!   SIP_CTOR_SEAT/SIP_DTOR_SEAT + the framework-`InspectApi` const
//!   SIP_INSPECT_API carrying `ctor: Some(sip_ctor)`/`dtor: Some(sip_dtor)` —
//!   the FILE_INSPECT_API file_inspect.rs:636-:650 precedent). The loader
//!   record's ctor/dtor presence bools stay UNCHANGED (the U52 two-carrier
//!   split, file_inspect.rs:631-:635). `sip_init` stays unlanded (DEV-029 —
//!   no `sip_init` fn in the port sip module, grep-verified), and NOTHING
//!   dispatches through the pinit bool until the InspectorVector unit.
//! - `sizeof(InspectApi)` (sip.cc:327) is the GROUND probe pin
//!   `PROBE_SIZEOF_INSPECT_API` = 152 (file_inspect.rs:110 — the
//!   packet_capture/appid/snort_ml/reputation probe-pin precedent), NEVER Rust
//!   `size_of`.
//! - The :334-:335 `mod_ctor`/`mod_dtor` BaseApi seats have NO `BaseApi` field
//!   (base_api.rs:61 TODO) — DOCUMENT-DEFERRED as record seats (the
//!   dns_api.rs:53-:55 cite); the record ctor/dtor bools pin their liveness.
//! - The :339 `sip_bufs` buffers seat is NON-NULL in the ground (unlike
//!   dns.cc:1399's nullptr). The port's `buffers: Option<()>` fold
//!   (file_inspect.rs:497) has NO consumer of the buffer list yet — fold to
//!   None per the P3a DNS posture, DOCUMENTED here as a ground deviation.
//! - `API_OPTIONS` (sip.cc:333) is the 0 constant; the bridge maps it to
//!   `None` on the BaseApi head (packet_capture.rs:843 — the load walk never
//!   dereferences the C string; register_plugin reads name/type only,
//!   plugin_manager.rs:937-:940).
//! - The `sin_sip[]` face (sip.cc:361-) folds to 'static storage + a
//!   `&[&BaseApi]` accessor (the dns_api.rs:157-:169 / packet_capture.rs:855
//!   precedent — PluginManager stores the api pointer long-term,
//!   plugin_manager.rs:962, so the face must point at 'static storage, not a
//!   call-local Vec). ONE entry in this unit; the 4 `ips_sip_*` keyword faces
//!   (sip.cc:354-:357 externs) are a LATER unit. The `nullptr` terminator
//!   rides the slice length (the 19p posture).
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
use crate::framework::decode_data::{PROTO_BIT__PDU, PROTO_BIT__UDP};
use crate::framework::inspector::{InspectApi, InspectDelFunc, InspectNew, Inspector, InspectorType};
use crate::service_inspectors::sip::sip_module_impls::{SIP_HELP, SIP_NAME};

// ============================================================================
// sip.cc:325-:352 `const InspectApi sip_api` — the const-record pin (the
// dns_api.rs:97-:118 P3a template). Base-head slots: PT_INSPECTOR (sip.cc:326),
// sizeof(InspectApi) probe pin 152 (sip.cc:327, NEVER Rust size_of),
// INSAPI_VERSION (:328), version 0 (:329), PLUGIN_SO_RELOAD (:330 — the ground
// spells PLUGIN_SO_RELOAD at the features seat, as appid_inspector.rs:77-:78
// notes for the inspector records), API_OPTIONS (:333), SIP_NAME (:334),
// SIP_HELP (:335), mod_ctor/mod_dtor (:336-:337 — DOCUMENT-DEFERRED, no
// BaseApi field). InspectApi-specific slots: IT_SERVICE (:339),
// PROTO_BIT__UDP | PROTO_BIT__PDU (:340), sip_bufs (:341 — folded to None,
// see the header fold note), "sip" service (:342), sip_init (:343), nullptr
// pterm/tinit/tterm (:344-:346), sip_ctor/sip_dtor (:347-:348), nullptr
// ssn/reset (:349-:350).
// ============================================================================

pub const SIP_API: InspectApiRecord = InspectApiRecord {
    ptype: PT_INSPECTOR,                      // sip.cc:326 `PT_INSPECTOR,`
    size: PROBE_SIZEOF_INSPECT_API,           // sip.cc:327 `sizeof(InspectApi),` — probe pin 152
    api_version: INSAPI_VERSION,              // sip.cc:328 `INSAPI_VERSION,` ((29 << 16) | 5)
    version: 0,                               // sip.cc:329 `0,`
    features: PLUGIN_SO_RELOAD,               // sip.cc:330 `PLUGIN_SO_RELOAD,`
    options: API_OPTIONS,                     // sip.cc:333 `API_OPTIONS,` — 0
    name: SIP_NAME,                           // sip.cc:334 `SIP_NAME,` — "sip" (sip_module.h:59)
    help: SIP_HELP,                           // sip.cc:335 `SIP_HELP,` — "sip inspection" (sip_module.h:60)
    itype: InspectorType::Service as u32,     // sip.cc:339 `IT_SERVICE,` = 4 (inspector.h:234)
    proto_bits: PROTO_BIT__UDP | PROTO_BIT__PDU, // sip.cc:340 `PROTO_BIT__UDP | PROTO_BIT__PDU,`
    buffers: None,                            // sip.cc:341 `sip_bufs,` — folded None (no Rust consumer; header fold note)
    service: SIP_NAME,                        // sip.cc:342 `"sip",`
    pinit: true,                              // sip.cc:343 `sip_init,` — ground-live; Rust face NOT landed (DEV-029)
    pterm: false,                             // sip.cc:344 `nullptr, // pterm`
    tinit: false,                             // sip.cc:345 `nullptr, // tinit`
    tterm: false,                             // sip.cc:346 `nullptr, // tterm`
    ctor: true,                               // sip.cc:347 `sip_ctor,` — ground-live; typed face LANDED (P3q, sip_ctor below)
    dtor: true,                               // sip.cc:348 `sip_dtor,` — ground-live; typed face LANDED (P3q, sip_dtor below)
    ssn: false,                               // sip.cc:349 `nullptr, // ssn`
    reset: false,                             // sip.cc:350 `nullptr  // reset`
};

// ============================================================================
// Record -> BaseApi bridge (the dns_api.rs:138-:149 / packet_capture /
// appid precedent — BaseApi is the record's prefix by construction of the C
// struct, file_inspect.rs:510-:514). The bridge copies the base-prefix slots
// only (base_api.h:76-:83); the record-specific seats (itype/proto_bits/
// fn-presence bools) stay on the record. The 8th local copy of this const fn
// is the house posture (packet_capture / appid / snort_ml / snort_ml_engine /
// normalize / dns / http each carry their own copy).
// ============================================================================

/// Bridge an InspectApiRecord to its BaseApi head (base_api.h:74-:86). Slot
/// map (the sip_api base head, sip.cc:325-:338): plugin_type=PT_INSPECTOR
/// (sip.cc:326), size=the 152 probe pin (:327, never Rust size_of),
/// api_version=INSAPI_VERSION (:328), version (:329), features
/// (PLUGIN_SO_RELOAD :330), options: API_OPTIONS=0 (:333) -> None (the load
/// walk never dereferences the C string; register_plugin
/// plugin_manager.rs:937-:940 reads name/type only), name=SIP_NAME (:334),
/// help=SIP_HELP (:335).
pub const fn inspector_record_to_base_api(r: &InspectApiRecord) -> BaseApi {
    BaseApi {
        plugin_type: PlugType::PtInspector,
        size: r.size as u32,
        api_version: r.api_version,
        version: r.version,
        features: r.features,
        options: None, // sip.cc:333 API_OPTIONS=0 -> None (packet_capture.rs:843)
        name: Some(r.name),
        help: Some(r.help),
    }
}

/// sip.cc:361- `const BaseApi* sin_sip[] = { &sip_api.base, ips_sip_header,
/// ips_sip_body, ips_sip_method, ips_sip_stat_code, nullptr };` as 'static
/// storage: PluginManager stores the api pointer long-term
/// (plugin_manager.rs:962), so the load face must point at 'static storage,
/// not a call-local Vec (the dns_api.rs:157 precedent). ONE real entry in this
/// unit (P3c — the main head); the 4 `ips_sip_*` keyword faces
/// (sip.cc:354-:357 externs, :362-:365 seats) land with their own later unit.
static SIN_SIP_STORAGE: [BaseApi; 1] = [inspector_record_to_base_api(&SIP_API)];

/// The load face storage: the single sip.cc:364 `&sip_api.base,` head.
static SIN_SIP_REFS: [&'static BaseApi; 1] = [&SIN_SIP_STORAGE[0]];

/// sip.cc:361- `sin_sip[]` as the loader consumes it —
/// service_inspectors.cc:91 `PluginManager::load_plugins(sin_sip);`. ONE real
/// head in this unit; the `nullptr` terminator is implicit in the slice length
/// (the 19p posture; the dns_api.rs:167 / http_api.rs:193 precedents).
pub fn sin_sip() -> &'static [&'static BaseApi] {
    &SIN_SIP_REFS
}
// ============================================================================
// P3q — the typed ctor fn-ptr seat producer (the sip service inspector).
// ============================================================================

/// sip.cc:307-:311 `static Inspector* sip_ctor(Module* m) { SipModule* mod = static_cast<SipModule*>(m); return new Sip(mod->get_data()); }` — the typed `InspectNew` twin (h :258 `typedef Inspector*
/// (* InspectNew)(Module*);`).
///
/// CITED-DEV (Module seam): the ground parameter `Module*` folds as the
/// opaque `*mut c_void` handle (the unported Module row; the
/// inspector.rs:488-:493 `InspectNew` precedent). The body performs NO
/// unsafe operations — the `unsafe extern "C"` surface matches the seat
/// type (InspectNew, h :258) and the house fn-ptr precedent; the unsafety
/// is the C-boundary call convention, not this body.
///
/// CITED-DEV (subtype seam): the ground returns `new Sip(mod->get_data())` where Sip IS-A Inspector; the port's sip module has NO landed `Sip` inspector struct (grep-verified: only SIPData/SipFlowData/SipCommon data shapes) — the subtype seam is doubly open, the twin allocates the landed base. The twin allocates the landed
/// base (the object the PHInstance shape drives through set_api/
/// add_global_ref/set_service/set_alias_name, inspector_manager.cc:748-:755);
/// binding the port payload into the returned base is the later DEV-029
/// subtype/dispatch sub-unit — P3r RE-VERIFIED: the sip module still has
/// NO landed `Sip` inspector struct (only SIPData/SipFlowData/SipCommon
/// data shapes), so the P3r payload seat stays NULL for sip; the seat
/// exists on the base and this ctor leaves it null by design.
pub unsafe extern "C" fn sip_ctor(_module: *mut std::os::raw::c_void) -> *mut Inspector {
    // sip.cc:347 `sip_ctor,` — `new …(mod)`: allocate the inspector instance.
    // P3r: payload seat stays null (no landed `Sip` inspector struct to bind).
    Box::into_raw(Box::new(Inspector::new()))
}

/// The typed seat value itself (h :258 `InspectNew`) — an explicit pin that
/// the sip producer IS an `InspectNew` fn-ptr (the FILE_CTOR_SEAT
/// file_inspect.rs:571-:574 pattern, P3h).
pub const SIP_CTOR_SEAT: InspectNew = sip_ctor;

/// sip.cc:313-:316 `static void sip_dtor(Inspector* p) { delete p; }` — the typed `InspectDelFunc` twin (h :259), the symmetric
/// counterpart of sip_ctor (the file_dtor file_inspect.rs:576-:601 precedent,
/// P3k). The ground `delete p` == Rust `Box::from_raw` drop (the object the
/// sip_ctor producer allocated with `Box::into_raw`).
///
/// CITED-DEV (ownership seam): the ground `delete p` is a plain delete of
/// the ctor's `new`d object; the port recovers the Box exactly once and
/// drops it. The `unsafe extern "C"` surface matches the seat type
/// (InspectDelFunc, h :259); the unsafety is the C-boundary call convention
/// plus the caller's obligation that `p` is a live, uniquely-owned heap
/// Inspector produced by sip_ctor.
pub unsafe extern "C" fn sip_dtor(p: *mut Inspector) { unsafe {
    // sip.cc:348 `sip_dtor,` — `delete p`. SAFETY: `p` is the live heap Inspector
    // sip_ctor allocated via Box::into_raw; recovered exactly once here (the
    // Trash faces call the dtor seat exactly once per Trash row and then
    // `delete t`, inspector_manager.cc:826-827/:847-848 — the pin is NOT
    // reachable after this call).
    // P3r: the ground `delete p` runs the subtype dtor then the base dtor;
    // the sip payload seat is structurally NULL (no landed `Sip` inspector
    // struct — this file's CITED-DEV pin), so the take arm is vacuous:
    // there is no payload type to recover, and the seat discipline
    // (take nulls) keeps a hypothetical second pass from double-freeing.
    let mut insp = Box::from_raw(p);
    let _null_seat = insp.take_payload();
    drop(insp);
}}

/// The typed dtor seat value (h :259 `InspectDelFunc`) — the explicit pin
/// that the sip producer IS an `InspectDelFunc` fn-ptr (the FILE_DTOR_SEAT
/// file_inspect.rs:598-:601 pattern, P3k).
pub const SIP_DTOR_SEAT: InspectDelFunc = sip_dtor;

/// The sip.cc:342 `"sip",` `service` seat as a NUL-terminated C string (the
/// FILE_SERVICE_BYTES file_inspect.rs:603-:610 precedent).
static SIP_SERVICE_BYTES: [std::os::raw::c_char; 4] = [
    b's' as std::os::raw::c_char,
    b'i' as std::os::raw::c_char,
    b'p' as std::os::raw::c_char,
    0,
];

/// The BaseApi head of the SIP_API record, through the module's existing
/// record bridge (the FILE_BASE_API file_inspect.rs:612-:618 precedent — a
/// `static` BaseApi is Sync: all owned/'static-ref slots).
pub static SIP_BASE_API: crate::framework::base_api::BaseApi =
    inspector_record_to_base_api(&SIP_API);

/// The framework-`InspectApi` face of the sip record (h :263-:282) — the
/// typed ctor seat's HOME (the FILE_INSPECT_API file_inspect.rs:620-:650
/// precedent). U52: the loader face (`InspectApiRecord`, presence bools,
/// SIP_API above) and this typed face are the SAME ground object split across
/// the port's two carrier types; the presence-bool record is UNCHANGED (the
/// registration pin rides it), this face carries the typed dispatch seat.
/// The PHInstance shape reads the ctor off THIS face (inspector_manager.cc:743
/// `icon->api->ctor(mod)`; cc:748 `pi->set_api(icon->api)`). Slot values
/// mirror the sip.cc:325-:338 ground record verbatim.
pub const SIP_INSPECT_API: InspectApi = InspectApi {
    base: &SIP_BASE_API,                    // the record's base prefix (sip.cc:325-:338 base head)
    inspector_type: InspectorType::Service, // sip.cc:339 `IT_SERVICE,` = 4 (inspector.h:234)
    proto_bits: PROTO_BIT__UDP | PROTO_BIT__PDU,               // sip.cc:340 `PROTO_BIT__UDP | PROTO_BIT__PDU,` (decode_data.h)
    buffers: std::ptr::null(),              // the record's buffers seat (nullptr / folded None on the loader record)
    service: std::ptr::addr_of!(SIP_SERVICE_BYTES[0]) as *const std::os::raw::c_char, // sip.cc:342 `"sip",`
    pinit: std::ptr::null(),                // pinit — opaque KD slot; the record pins presence, the Rust face is DEV-029
    pterm: std::ptr::null(),                // nullptr / unlanded face seat (the record pins presence)
    tinit: std::ptr::null(),                // nullptr
    tterm: std::ptr::null(),                // nullptr
    ctor: Some(sip_ctor),                     // sip.cc:347 `sip_ctor,` — the TYPED seat (P3q)
    dtor: Some(sip_dtor),                     // sip.cc:348 `sip_dtor,` — the TYPED seat (P3q)
    ssn: std::ptr::null(),                  // nullptr
    reset: std::ptr::null(),                // nullptr
};
