// rna — registration face ported from
// network_inspectors/rna/rna_inspector.cc
// (385 L / 12560 B, md5 798d58270586a65a5221e2c65a34cf30, read-only re-measured)
//
// FACES LANDED (task 11 — registration face ONLY):
//   - cc:318-:344 `static const InspectApi rna_inspector_api = {...};` as
//     the RNA_INSPECTOR_API record: fn-pointer slots become presence
//     bools, `sizeof(InspectApi)` stays the 152 probe pin, the null faces
//     ride None/""/false (the registration-only law). NOTE the ground
//     record DOES carry `const` (unlike extractor's non-const record).
//   - cc:292-:315 the six cc-side fn pointers (rna_mod_ctor, rna_mod_dtor,
//     rna_inspector_pinit, rna_inspector_pterm, rna_inspector_ctor,
//     rna_inspector_dtor) — their seats ride as presence bools / absent
//     module slots (R3). NOTE rna is the ONE inspector whose pinit/pterm
//     seats are NON-NULL (cc:336-:337) — it registers global init/cleanup
//     (RNAFlow::init(), the HostCacheMac alloc) where every other
//     inspector leaves them nullptr.
//   - cc:346-:355 `const BaseApi* nin_rna[] = { &rna_inspector_api.base,
//     nullptr };` (the non-BUILDING_SO arm) as 'static storage
//     (NIN_RNA_STORAGE) + the load face (nin_rna_api_refs()) — a
//     2-element array WITH the nullptr terminator, unlike reputation's
//     bare pointer.
//   - rna_name.h:24-:25 the RNA_NAME/RNA_HELP macros — landed HERE because
//     no rna module file carries them yet (rna_module.rs is a stub); the
//     ground macro names are RNA_NAME/RNA_HELP, kept per house convention.
//
// WRINKLE vs the other inspectors (distinct from every wired nin so far):
//   - cc:332 `IT_CONTROL` — NOT IT_PASSIVE (the ground inspector-type
//     ordinal 5; InspectorType::Control in the port).
//   - cc:333 `PROTO_BIT__ETH` — NOT ANY_IP / ANY_TYPE (0x000800; the
//     link-layer bit).
//
// DEFERRED (task 11 law): the rna BODY (the fingerprints, RNAFlow, the
// logger stack) is NOT ported here; this file is the registration face
// only.

// Imports for the registration record (the extractor.rs template).
use crate::file_api::file_inspect::{
    API_OPTIONS, INSAPI_VERSION, PROBE_SIZEOF_INSPECT_API, PT_INSPECTOR, InspectApiRecord,
};
use crate::framework::base_api::{BaseApi, PlugType, PLUGIN_SO_RELOAD};
use crate::framework::decode_data::PROTO_BIT__ETH;
use crate::framework::inspector::InspectorType;

// ============================================================================
// Name/help constants — ground rna_name.h:24-:25 (no rna module file
// carries them yet, so the registration face file owns them)
// ============================================================================

/// rna_name.h:24 `#define RNA_NAME "rna"`.
pub const RNA_NAME: &str = "rna";
/// rna_name.h:25 `#define RNA_HELP "Real-time network awareness and OS fingerprinting (experimental)"`.
pub const RNA_HELP: &str = "Real-time network awareness and OS fingerprinting (experimental)";

// ============================================================================
// Task 11 — the rna_inspector_api registration record + record->BaseApi
// bridge + 'static nin storage + load face (ground rna_inspector.cc:318-:355;
// the extractor.rs template)
// ============================================================================

/// cc:318-:344 — `static const InspectApi rna_inspector_api = { ... };` as
/// the landed 20-field data record: fn-pointer slots become presence bools,
/// `sizeof(InspectApi)` stays the 152 probe pin, the null faces ride
/// None/""/false (the registration-only law). NOTE the ground record DOES
/// carry `const` (cc:318) — unlike extractor's non-const record. NOTE
/// features rides PLUGIN_SO_RELOAD (cc:325, 0x1). NOTE proto_bits rides
/// PROTO_BIT__ETH (cc:333) — ETH (0x000800), NOT ANY_IP. NOTE itype rides
/// IT_CONTROL (cc:332, InspectorType::Control ordinal 5) — NOT IT_PASSIVE.
/// NOTE pinit/pterm ARE non-null (cc:336 rna_inspector_pinit + cc:337
/// rna_inspector_pterm) — rna is the ONE inspector that registers global
/// init/cleanup. The ctor/dtor seats ride true (cc:340 rna_inspector_ctor +
/// cc:341 rna_inspector_dtor NON-NULL); the remaining fn-pointer seats
/// (cc:334 buffers, cc:335 service, cc:338-:339 tinit/tterm, cc:342-:343
/// ssn/reset) are nullptr -> false. The `mod_ctor`/`mod_dtor` module slots
/// (cc:329-:330; fns at cc:292-:296) carry no Rust counterpart (R3) —
/// documented, absent (the file_inspect.rs:484 law).
pub const RNA_INSPECTOR_API: InspectApiRecord = InspectApiRecord {
    ptype: PT_INSPECTOR, // cc:321
    size: PROBE_SIZEOF_INSPECT_API, // cc:322 sizeof(InspectApi) -> 152 probe pin
    api_version: INSAPI_VERSION, // cc:323
    version: 0, // cc:324
    features: PLUGIN_SO_RELOAD, // cc:325 (PLUGIN_SO_RELOAD = 0x1; NOT API_RESERVED)
    options: API_OPTIONS, // cc:326
    name: RNA_NAME, // cc:327 ("rna", rna_name.h:24)
    help: RNA_HELP, // cc:328 (rna_name.h:25 — "Real-time network awareness and OS fingerprinting (experimental)")
    itype: InspectorType::Control as u32, // cc:332 IT_CONTROL (ordinal 5 — NOT IT_PASSIVE)
    proto_bits: PROTO_BIT__ETH, // cc:333 (decode_data.rs:54; ETH 0x000800 — NOT ANY_IP)
    buffers: None, // cc:334 nullptr
    service: "", // cc:335 nullptr -> ""
    pinit: true, // cc:336 rna_inspector_pinit (NON-NULL — global init; unique to rna)
    pterm: true, // cc:337 rna_inspector_pterm (NON-NULL — global cleanup; unique to rna)
    tinit: false, // cc:338 nullptr (pre-config tinit)
    tterm: false, // cc:339 nullptr (pre-config tterm)
    ctor: true, // cc:340 rna_inspector_ctor (NON-NULL fn pointer)
    dtor: true, // cc:341 rna_inspector_dtor (NON-NULL fn pointer)
    ssn: false, // cc:342 nullptr
    reset: false, // cc:343 nullptr
};

/// Bridge an InspectApiRecord to its BaseApi head (base_api.h:74-:86; the
/// record's base prefix by construction of the C struct — ground
/// rna_inspector_api base seat, cc:320-:331). Slot map: plugin_type=PT_INSPECTOR
/// (cc:321), size=the 152 probe pin (cc:322, never Rust size_of),
/// api_version=INSAPI_VERSION (cc:323), version (cc:324),
/// features=PLUGIN_SO_RELOAD (cc:325), name=RNA_NAME (cc:327),
/// help=RNA_HELP (cc:328). options: the ground seat
/// `const char* options` (base_api.h:81) fed from API_OPTIONS (cc:326, a
/// 0 constant); the Rust record stores it as u32 (file_inspect.rs:492
/// `pub options: u32`), so the head face maps it to None — the load walk
/// never dereferences the C string (register_plugin plugin_manager.rs
/// reads name/type only).
pub const fn inspector_record_to_base_api(r: &InspectApiRecord) -> BaseApi {
    BaseApi {
        plugin_type: PlugType::PtInspector,
        size: r.size as u32,
        api_version: r.api_version,
        version: r.version,
        features: r.features,
        options: None, // cc:326 API_OPTIONS=0 -> None (see doc above)
        name: Some(r.name),
        help: Some(r.help),
    }
}

/// cc:346-:355 `const BaseApi* nin_rna[] = { &rna_inspector_api.base, nullptr };`
/// as 'static storage: PluginManager stores the api pointer long-term
/// (plugin_manager.rs:962 `api as *const BaseApi as *const c_void` into
/// the plug map), so the load face must point at 'static storage, not a
/// call-local Vec (a stack Vec would dangle in the map). ONE real entry
/// (the cc:352 head); the cc:353 nullptr terminator rides the slice length.
static NIN_RNA_STORAGE: [BaseApi; 1] = [inspector_record_to_base_api(&RNA_INSPECTOR_API)];

/// The load face: `&[&BaseApi]` — the single cc:352 `&rna_inspector_api.base`
/// head. The ground nin_rna is a 2-element array WITH a nullptr
/// terminator (cc:353), but the port's load_plugins takes a slice, so the
/// terminator rides the slice length (the 19p posture).
static NIN_RNA_REFS: [&'static BaseApi; 1] = [&NIN_RNA_STORAGE[0]];

/// cc:346-:355 nin_rna as the loader consumes it —
/// network_inspectors.cc:65 the `PluginManager::load_plugins(nin_rna);`
/// leg. ONE real head; the cc:353 nullptr terminator rides the slice length
/// (the 19p posture).
pub fn nin_rna_api_refs() -> &'static [&'static BaseApi] {
    &NIN_RNA_REFS
}