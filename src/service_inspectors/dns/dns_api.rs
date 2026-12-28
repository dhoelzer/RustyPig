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
//!   presence BOOLS (the file_inspect.rs:499-:507 posture). The ground
//!   liveness is pinned (pinit/ctor/dtor = true). P3q UPDATE: the
//!   `dns_ctor`/`dns_dtor` typed fn-ptr faces ARE landed (dns_ctor/dns_dtor +
//!   DNS_CTOR_SEAT/DNS_DTOR_SEAT + the framework-`InspectApi` const
//!   DNS_INSPECT_API carrying `ctor: Some(dns_ctor)`/`dtor: Some(dns_dtor)` —
//!   the FILE_INSPECT_API file_inspect.rs:636-:650 precedent). The loader
//!   record's ctor/dtor presence bools stay UNCHANGED (the U52 two-carrier
//!   split, file_inspect.rs:631-:635). `dns_init` stays unlanded (DEV-029 —
//!   no `dns_init` fn in the port dns module, grep-verified 0 hits), and
//!   NOTHING dispatches through the pinit bool until the InspectorVector unit
//!   (PlugInspect::global_init inspector_manager.rs:65-:69 is a presence-read
//!   no-op; register_plugin skips the global_init leg, plugin_manager.rs:1097-:1098).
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
use crate::framework::decode_data::PROTO_BIT__ANY_PDU;
use crate::framework::inspector::{InspectApi, InspectDelFunc, InspectNew, Inspector, InspectorType};
use crate::service_inspectors::dns::dns::Dns;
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
    ctor: true,                               // dns.cc:1405 `dns_ctor,` — ground-live; typed face LANDED (P3q, dns_ctor below)
    dtor: true,                               // dns.cc:1406 `dns_dtor,` — ground-live; typed face LANDED (P3q, dns_dtor below)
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
// ============================================================================
// P3q — the typed ctor fn-ptr seat producer (the dns service inspector).
// ============================================================================

/// dns.cc:1372-:1376 `static Inspector* dns_ctor(Module* m) { DnsModule* mod = static_cast<DnsModule*>(m); return new Dns(mod); }` — the typed `InspectNew` twin (h :258 `typedef Inspector*
/// (* InspectNew)(Module*);`).
///
/// CITED-DEV (Module seam): the ground parameter `Module*` folds as the
/// opaque `*mut c_void` handle (the unported Module row; the
/// inspector.rs:488-:493 `InspectNew` precedent). The body performs NO
/// unsafe operations — the `unsafe extern "C"` surface matches the seat
/// type (InspectNew, h :258) and the house fn-ptr precedent; the unsafety
/// is the C-boundary call convention, not this body.
///
/// CITED-DEV (subtype seam): the ground returns `new Dns(mod)` where Dns IS-A Inspector; the port's `Dns` (dns.rs:301, `Dns::new(&mut DnsModule)`) is NOT a subtype of the landed `Inspector` base (framework/inspector.rs:137) — there is no subtype/Deref seat. The twin allocates the landed
/// base (the object the PHInstance shape drives through set_api/
/// add_global_ref/set_service/set_alias_name, inspector_manager.cc:748-:755);
/// binding the port payload into the returned base IS landed (P3r):
/// dns_ctor allocates the `Dns` payload and binds it into the base's
/// `payload` seat (framework/inspector.rs set_payload — CITED-DEV subtype
/// seam); actual payload READS stay the DEV-029 dispatch sub-unit.
pub unsafe extern "C" fn dns_ctor(_module: *mut std::os::raw::c_void) -> *mut Inspector {
    // dns.cc:1405 `dns_ctor,` — `new …(mod)`: allocate the inspector instance.
    // P3r: bind the `Dns` payload (dns.rs:301 — `Dns { config: null }` is
    // exactly what Dns::new produces, dns.rs:307-:311, whose DnsModule
    // parameter is unused) into the base's payload seat: the ground's C++
    // inheritance (dns.h:300) does this binding for free.
    let mut insp = Box::new(Inspector::new());
    let payload = Dns {
        config: std::ptr::null(),
    };
    insp.set_payload(Box::into_raw(Box::new(payload)) as *mut std::os::raw::c_void);
    Box::into_raw(insp)
}

/// The typed seat value itself (h :258 `InspectNew`) — an explicit pin that
/// the dns producer IS an `InspectNew` fn-ptr (the FILE_CTOR_SEAT
/// file_inspect.rs:571-:574 pattern, P3h).
pub const DNS_CTOR_SEAT: InspectNew = dns_ctor;

/// dns.cc:1378-:1381 `static void dns_dtor(Inspector* p) { delete p; }` — the typed `InspectDelFunc` twin (h :259), the symmetric
/// counterpart of dns_ctor (the file_dtor file_inspect.rs:576-:601 precedent,
/// P3k). The ground `delete p` == Rust `Box::from_raw` drop (the object the
/// dns_ctor producer allocated with `Box::into_raw`).
///
/// CITED-DEV (ownership seam): the ground `delete p` is a plain delete of
/// the ctor's `new`d object; the port recovers the Box exactly once and
/// drops it. The `unsafe extern "C"` surface matches the seat type
/// (InspectDelFunc, h :259); the unsafety is the C-boundary call convention
/// plus the caller's obligation that `p` is a live, uniquely-owned heap
/// Inspector produced by dns_ctor.
pub unsafe extern "C" fn dns_dtor(p: *mut Inspector) { unsafe {
    // dns.cc:1406 `dns_dtor,` — `delete p`. SAFETY: `p` is the live heap Inspector
    // dns_ctor allocated via Box::into_raw; recovered exactly once here (the
    // Trash faces call the dtor seat exactly once per Trash row and then
    // `delete t`, inspector_manager.cc:826-827/:847-848 — the pin is NOT
    // reachable after this call).
    // P3r: the ground `delete p` runs the subtype dtor (~Dns) then the
    // base dtor (~Inspector); the port mirrors that — free the bound
    // payload exactly once (take_payload nulls the seat, so a second pass
    // can never double-free), then drop the base.
    let mut insp = Box::from_raw(p);
    let payload = insp.take_payload();
    if !payload.is_null() {
        drop(Box::from_raw(payload as *mut Dns));
    }
    drop(insp);
}}

/// The typed dtor seat value (h :259 `InspectDelFunc`) — the explicit pin
/// that the dns producer IS an `InspectDelFunc` fn-ptr (the FILE_DTOR_SEAT
/// file_inspect.rs:598-:601 pattern, P3k).
pub const DNS_DTOR_SEAT: InspectDelFunc = dns_dtor;

/// The dns.cc:1400 `"dns",` `service` seat as a NUL-terminated C string (the
/// FILE_SERVICE_BYTES file_inspect.rs:603-:610 precedent).
static DNS_SERVICE_BYTES: [std::os::raw::c_char; 4] = [
    b'd' as std::os::raw::c_char,
    b'n' as std::os::raw::c_char,
    b's' as std::os::raw::c_char,
    0,
];

/// The BaseApi head of the DNS_API record, through the module's existing
/// record bridge (the FILE_BASE_API file_inspect.rs:612-:618 precedent — a
/// `static` BaseApi is Sync: all owned/'static-ref slots).
pub static DNS_BASE_API: crate::framework::base_api::BaseApi =
    inspector_record_to_base_api(&DNS_API);

/// The framework-`InspectApi` face of the dns record (h :263-:282) — the
/// typed ctor seat's HOME (the FILE_INSPECT_API file_inspect.rs:620-:650
/// precedent). U52: the loader face (`InspectApiRecord`, presence bools,
/// DNS_API above) and this typed face are the SAME ground object split across
/// the port's two carrier types; the presence-bool record is UNCHANGED (the
/// registration pin rides it), this face carries the typed dispatch seat.
/// The PHInstance shape reads the ctor off THIS face (inspector_manager.cc:743
/// `icon->api->ctor(mod)`; cc:748 `pi->set_api(icon->api)`). Slot values
/// mirror the dns.cc:1385-:1396 ground record verbatim.
pub const DNS_INSPECT_API: InspectApi = InspectApi {
    base: &DNS_BASE_API,                    // the record's base prefix (dns.cc:1385-:1396 base head)
    inspector_type: InspectorType::Service, // dns.cc:1397 `IT_SERVICE,` = 4 (inspector.h:234)
    proto_bits: PROTO_BIT__ANY_PDU,               // dns.cc:1398 `PROTO_BIT__ANY_PDU,` (decode_data.h:125)
    buffers: std::ptr::null(),              // the record's buffers seat (nullptr / folded None on the loader record)
    service: std::ptr::addr_of!(DNS_SERVICE_BYTES[0]) as *const std::os::raw::c_char, // dns.cc:1400 `"dns",`
    pinit: std::ptr::null(),                // pinit — opaque KD slot; the record pins presence, the Rust face is DEV-029
    pterm: std::ptr::null(),                // nullptr / unlanded face seat (the record pins presence)
    tinit: std::ptr::null(),                // nullptr
    tterm: std::ptr::null(),                // nullptr
    ctor: Some(dns_ctor),                     // dns.cc:1405 `dns_ctor,` — the TYPED seat (P3q)
    dtor: Some(dns_dtor),                     // dns.cc:1406 `dns_dtor,` — the TYPED seat (P3q)
    ssn: std::ptr::null(),                  // nullptr
    reset: std::ptr::null(),                // nullptr
};
