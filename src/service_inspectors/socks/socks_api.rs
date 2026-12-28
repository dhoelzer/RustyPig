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
//!   ground liveness is pinned (pinit/ctor/dtor = true). P3q UPDATE: the
//!   `socks_ctor`/`socks_dtor` typed fn-ptr faces ARE landed (socks_ctor/
//!   socks_dtor + SOCKS_CTOR_SEAT/SOCKS_DTOR_SEAT + the framework-`InspectApi`
//!   const SOCKS_INSPECT_API carrying `ctor: Some(socks_ctor)`/`dtor:
//!   Some(socks_dtor)` — the FILE_INSPECT_API file_inspect.rs:636-:650
//!   precedent). The loader record's ctor/dtor presence bools stay UNCHANGED
//!   (the U52 two-carrier split, file_inspect.rs:631-:635). `socks_init`
//!   stays unlanded (DEV-029 — no `socks_init` fn in the port socks module,
//!   grep-verified), and NOTHING dispatches through the pinit bool until the
//!   InspectorVector unit.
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
//! - No new crate dependencies. The record bridge stays `unsafe`-free (a
//!   `const fn` over plain fields); the P3q ctor/dtor faces are `unsafe extern
//!   "C"` fn-ptr seats whose bodies are safe (the file_ctor/file_dtor
//!   file_inspect.rs:566-:601 precedent) — every `unsafe` block carries a
//!   SAFETY comment. Token-scan clean per the house laws (the debug-print /
//!   todo / unimplemented token classes are absent).

use crate::file_api::file_inspect::{
    API_OPTIONS, API_RESERVED, INSAPI_VERSION, PT_INSPECTOR, PROBE_SIZEOF_INSPECT_API,
    InspectApiRecord,
};
use crate::framework::base_api::{BaseApi, PlugType};
use crate::framework::decode_data::PROTO_BIT__ANY_PDU;
use crate::framework::inspector::{InspectApi, InspectDelFunc, InspectNew, Inspector, InspectorType};
use crate::service_inspectors::socks::socks::Socks;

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
    ctor: true,                               // socks.cc:1689 `socks_ctor,` — ground-live; typed face LANDED (P3q, socks_ctor below)
    dtor: true,                               // socks.cc:1690 `socks_dtor,` — ground-live; typed face LANDED (P3q, socks_dtor below)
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
// ============================================================================
// P3q — the typed ctor fn-ptr seat producer (the socks service inspector).
// ============================================================================

/// socks.cc:1665 `static Inspector* socks_ctor(Module* m) { return new SocksInspector(static_cast<SocksModule*>(m)); }` — the typed `InspectNew` twin (h :258 `typedef Inspector*
/// (* InspectNew)(Module*);`).
///
/// CITED-DEV (Module seam): the ground parameter `Module*` folds as the
/// opaque `*mut c_void` handle (the unported Module row; the
/// inspector.rs:488-:493 `InspectNew` precedent). The body performs NO
/// unsafe operations — the `unsafe extern "C"` surface matches the seat
/// type (InspectNew, h :258) and the house fn-ptr precedent; the unsafety
/// is the C-boundary call convention, not this body.
///
/// CITED-DEV (subtype seam): the ground returns `new SocksInspector(...)` where SocksInspector IS-A Inspector; the port's `Socks` (socks.rs:3, `Socks::new()`) is NOT a subtype of the landed `Inspector` base (framework/inspector.rs:137) — there is no subtype/Deref seat. The twin allocates the landed
/// base (the object the PHInstance shape drives through set_api/
/// add_global_ref/set_service/set_alias_name, inspector_manager.cc:748-:755);
/// binding the port payload into the returned base IS landed (P3r):
/// socks_ctor allocates the `Socks` payload and binds it into the base's
/// `payload` seat (framework/inspector.rs set_payload — CITED-DEV subtype
/// seam); actual payload READS stay the DEV-029 dispatch sub-unit. NOTE:
/// the brief's `SocksCurse` (socks_curse.rs:3) premise is REFUTED — no
/// such struct exists (0 grep hits); `Socks` (socks.rs:3) is the landed
/// payload (this file's P3q CITED-DEV pin already said so).
pub unsafe extern "C" fn socks_ctor(_module: *mut std::os::raw::c_void) -> *mut Inspector {
    // socks.cc:1689 `socks_ctor,` — `new …(mod)`: allocate the inspector instance.
    // P3r: bind the `Socks` payload (socks.rs:3, `Socks::new()`) into the
    // base's payload seat: the ground's C++ inheritance does this binding
    // for free.
    let mut insp = Box::new(Inspector::new());
    insp.set_payload(Box::into_raw(Box::new(Socks::new())) as *mut std::os::raw::c_void);
    Box::into_raw(insp)
}

/// The typed seat value itself (h :258 `InspectNew`) — an explicit pin that
/// the socks producer IS an `InspectNew` fn-ptr (the FILE_CTOR_SEAT
/// file_inspect.rs:571-:574 pattern, P3h).
pub const SOCKS_CTOR_SEAT: InspectNew = socks_ctor;

/// socks.cc:1666 `static void socks_dtor(Inspector* p) { delete p; }` — the typed `InspectDelFunc` twin (h :259), the symmetric
/// counterpart of socks_ctor (the file_dtor file_inspect.rs:576-:601 precedent,
/// P3k). The ground `delete p` == Rust `Box::from_raw` drop (the object the
/// socks_ctor producer allocated with `Box::into_raw`).
///
/// CITED-DEV (ownership seam): the ground `delete p` is a plain delete of
/// the ctor's `new`d object; the port recovers the Box exactly once and
/// drops it. The `unsafe extern "C"` surface matches the seat type
/// (InspectDelFunc, h :259); the unsafety is the C-boundary call convention
/// plus the caller's obligation that `p` is a live, uniquely-owned heap
/// Inspector produced by socks_ctor.
pub unsafe extern "C" fn socks_dtor(p: *mut Inspector) { unsafe {
    // socks.cc:1690 `socks_dtor,` — `delete p`. SAFETY: `p` is the live heap Inspector
    // socks_ctor allocated via Box::into_raw; recovered exactly once here (the
    // Trash faces call the dtor seat exactly once per Trash row and then
    // `delete t`, inspector_manager.cc:826-827/:847-848 — the pin is NOT
    // reachable after this call).
    // P3r: the ground `delete p` runs the subtype dtor (~Socks) then the
    // base dtor (~Inspector); the port mirrors that — free the bound
    // payload exactly once (take_payload nulls the seat, so a second pass
    // can never double-free), then drop the base.
    let mut insp = Box::from_raw(p);
    let payload = insp.take_payload();
    if !payload.is_null() {
        drop(Box::from_raw(payload as *mut Socks));
    }
    drop(insp);
}}

/// The typed dtor seat value (h :259 `InspectDelFunc`) — the explicit pin
/// that the socks producer IS an `InspectDelFunc` fn-ptr (the FILE_DTOR_SEAT
/// file_inspect.rs:598-:601 pattern, P3k).
pub const SOCKS_DTOR_SEAT: InspectDelFunc = socks_dtor;

/// The socks.cc:1684 `"socks",` `service` seat as a NUL-terminated C string (the
/// FILE_SERVICE_BYTES file_inspect.rs:603-:610 precedent).
static SOCKS_SERVICE_BYTES: [std::os::raw::c_char; 6] = [
    b's' as std::os::raw::c_char,
    b'o' as std::os::raw::c_char,
    b'c' as std::os::raw::c_char,
    b'k' as std::os::raw::c_char,
    b's' as std::os::raw::c_char,
    0,
];

/// The BaseApi head of the SOCKS_API record, through the module's existing
/// record bridge (the FILE_BASE_API file_inspect.rs:612-:618 precedent — a
/// `static` BaseApi is Sync: all owned/'static-ref slots).
pub static SOCKS_BASE_API: crate::framework::base_api::BaseApi =
    inspector_record_to_base_api(&SOCKS_API);

/// The framework-`InspectApi` face of the socks record (h :263-:282) — the
/// typed ctor seat's HOME (the FILE_INSPECT_API file_inspect.rs:620-:650
/// precedent). U52: the loader face (`InspectApiRecord`, presence bools,
/// SOCKS_API above) and this typed face are the SAME ground object split across
/// the port's two carrier types; the presence-bool record is UNCHANGED (the
/// registration pin rides it), this face carries the typed dispatch seat.
/// The PHInstance shape reads the ctor off THIS face (inspector_manager.cc:743
/// `icon->api->ctor(mod)`; cc:748 `pi->set_api(icon->api)`). Slot values
/// mirror the socks.cc:1668-:1680 ground record verbatim.
pub const SOCKS_INSPECT_API: InspectApi = InspectApi {
    base: &SOCKS_BASE_API,                    // the record's base prefix (socks.cc:1668-:1680 base head)
    inspector_type: InspectorType::Service, // socks.cc:1681 `IT_SERVICE,` = 4 (inspector.h:234)
    proto_bits: PROTO_BIT__ANY_PDU,               // socks.cc:1682 `PROTO_BIT__ANY_PDU,` (decode_data.h:125)
    buffers: std::ptr::null(),              // the record's buffers seat (nullptr / folded None on the loader record)
    service: std::ptr::addr_of!(SOCKS_SERVICE_BYTES[0]) as *const std::os::raw::c_char, // socks.cc:1684 `"socks",`
    pinit: std::ptr::null(),                // pinit — opaque KD slot; the record pins presence, the Rust face is DEV-029
    pterm: std::ptr::null(),                // nullptr / unlanded face seat (the record pins presence)
    tinit: std::ptr::null(),                // nullptr
    tterm: std::ptr::null(),                // nullptr
    ctor: Some(socks_ctor),                     // socks.cc:1689 `socks_ctor,` — the TYPED seat (P3q)
    dtor: Some(socks_dtor),                     // socks.cc:1690 `socks_dtor,` — the TYPED seat (P3q)
    ssn: std::ptr::null(),                  // nullptr
    reset: std::ptr::null(),                // nullptr
};
