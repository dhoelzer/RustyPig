// extractor — registration face ported from
// network_inspectors/extractor/extractor.cc
// (406 L / 11075 B, md5 ba156010d6027e2a3b44c920fa196010, read-only re-measured)
//
// FACES LANDED (task 10 — registration face ONLY):
//   - cc:338-:364 `static InspectApi extractor_api = {...};` as the
//     EXTRACTOR_API record: fn-pointer slots become presence bools,
//     `sizeof(InspectApi)` stays the 152 probe pin, the null faces ride
//     None/""/false (the registration-only law). DEVIATION (cosmetic):
//     the ground record is `static InspectApi` WITHOUT `const` (cc:338) —
//     a wrinkle vs the other inspectors' `static const` records; the port
//     record is a const struct literal regardless.
//   - cc:326-:335 the four cc-side fn pointers (mod_ctor, mod_dtor,
//     extractor_ctor, extractor_dtor) — their seats ride as presence
//     bools / absent module slots (R3).
//   - cc:369-:374 `const BaseApi* nin_extractor[] = { &extractor_api.base, nullptr };`
//     (the non-BUILDING_SO arm) as 'static storage (NIN_EXTRACTOR_STORAGE)
//     + the load face (nin_extractor_api_refs()) — a 2-element array WITH
//     the nullptr terminator, unlike reputation's bare pointer.
//   - extractor.h:36-:37 the S_NAME/s_help macros as EXTRACTOR_NAME/
//     EXTRACTOR_HELP (house naming convention; the ground macro names are
//     the odd-cased S_NAME/s_help) — landed HERE because there is no
//     sibling module file (unlike snort_ml's snort_ml_module.rs).
//
// DEFERRED (task 10 law): the extractor BODY (the per-protocol extractors
// — dns, ssl, ftp, ssh, file, ...) is NOT ported here; this file is the
// registration face only.

// Imports for the registration record (the snort_ml_inspector.rs template).
use crate::file_api::file_inspect::{
    API_OPTIONS, INSAPI_VERSION, PROBE_SIZEOF_INSPECT_API, PT_INSPECTOR, InspectApiRecord,
};
use crate::framework::base_api::{BaseApi, PlugType, PLUGIN_SO_RELOAD};
use crate::framework::decode_data::PROTO_BIT__ANY_TYPE;
use crate::framework::inspector::InspectorType;

// ============================================================================
// Name/help constants — ground extractor.h:36-:37 (no sibling module file
// exists, so the registration face file owns them)
// ============================================================================

/// h:36 `#define S_NAME "extractor"` (extractor.h; ground macro S_NAME).
pub const EXTRACTOR_NAME: &str = "extractor";
/// h:37 `#define s_help "extracts protocol specific data"` (extractor.h; ground macro s_help).
pub const EXTRACTOR_HELP: &str = "extracts protocol specific data";

// ============================================================================
// Task 10 — the extractor_api registration record + record->BaseApi bridge +
// 'static nin storage + load face (ground extractor.cc:338-:374; the
// snort_ml_inspector.rs template)
// ============================================================================

/// cc:338-:364 — `static InspectApi extractor_api = { ... };` as the
/// landed 20-field data record: fn-pointer slots become presence bools,
/// `sizeof(InspectApi)` stays the 152 probe pin, the null faces ride
/// None/""/false (the registration-only law). NOTE the ground record is
/// `static InspectApi` WITHOUT `const` (cc:338) — cosmetic deviation from
/// the other inspectors' `static const`; the port record is a const struct
/// literal regardless. NOTE features rides PLUGIN_SO_RELOAD (cc:345, 0x1).
/// NOTE proto_bits rides PROTO_BIT__ANY_TYPE (cc:353) — ANY_TYPE, NOT
/// ANY_IP. The ctor/dtor seats ride true (cc:360 extractor_ctor + cc:361
/// extractor_dtor NON-NULL); every other fn-pointer seat (cc:354-:359
/// buffers/service/pinit/pterm/tinit/tterm, cc:362-:363 ssn/reset) is
/// nullptr -> false. The `mod_ctor`/`mod_dtor` module slots (cc:349-:350;
/// fns at cc:326-:330) carry no Rust counterpart (R3) — documented,
/// absent (the file_inspect.rs:484 law).
pub const EXTRACTOR_API: InspectApiRecord = InspectApiRecord {
    ptype: PT_INSPECTOR, // cc:341
    size: PROBE_SIZEOF_INSPECT_API, // cc:342 sizeof(InspectApi) -> 152 probe pin
    api_version: INSAPI_VERSION, // cc:343
    version: 0, // cc:344
    features: PLUGIN_SO_RELOAD, // cc:345 (PLUGIN_SO_RELOAD = 0x1; NOT API_RESERVED)
    options: API_OPTIONS, // cc:346
    name: EXTRACTOR_NAME, // cc:347 ("extractor", extractor.h:36 S_NAME)
    help: EXTRACTOR_HELP, // cc:348 ("extracts protocol specific data", extractor.h:37 s_help)
    itype: InspectorType::Passive as u32, // cc:352 IT_PASSIVE
    proto_bits: PROTO_BIT__ANY_TYPE, // cc:353 (decode_data.rs:85; ANY_TYPE — NOT ANY_IP)
    buffers: None, // cc:354 nullptr
    service: "", // cc:355 nullptr -> ""
    pinit: false, // cc:356 nullptr
    pterm: false, // cc:357 nullptr
    tinit: false, // cc:358 nullptr
    tterm: false, // cc:359 nullptr
    ctor: true, // cc:360 extractor_ctor (NON-NULL fn pointer)
    dtor: true, // cc:361 extractor_dtor (NON-NULL fn pointer)
    ssn: false, // cc:362 nullptr
    reset: false, // cc:363 nullptr
};

/// Bridge an InspectApiRecord to its BaseApi head (base_api.h:74-:86; the
/// record's base prefix by construction of the C struct — ground
/// extractor_api base seat, cc:340-:351). Slot map: plugin_type=PT_INSPECTOR
/// (cc:341), size=the 152 probe pin (cc:342, never Rust size_of),
/// api_version=INSAPI_VERSION (cc:343), version (cc:344),
/// features=PLUGIN_SO_RELOAD (cc:345), name=EXTRACTOR_NAME (cc:347),
/// help=EXTRACTOR_HELP (cc:348). options: the ground seat
/// `const char* options` (base_api.h:81) fed from API_OPTIONS (cc:346, a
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
        options: None, // cc:346 API_OPTIONS=0 -> None (see doc above)
        name: Some(r.name),
        help: Some(r.help),
    }
}

/// cc:369-:374 `const BaseApi* nin_extractor[] = { &extractor_api.base, nullptr };`
/// as 'static storage: PluginManager stores the api pointer long-term
/// (plugin_manager.rs:962 `api as *const BaseApi as *const c_void` into
/// the plug map), so the load face must point at 'static storage, not a
/// call-local Vec (a stack Vec would dangle in the map). ONE real entry
/// (the cc:372 head); the cc:373 nullptr terminator rides the slice length.
static NIN_EXTRACTOR_STORAGE: [BaseApi; 1] = [inspector_record_to_base_api(&EXTRACTOR_API)];

/// The load face: `&[&BaseApi]` — the single cc:372 `&extractor_api.base`
/// head. The ground nin_extractor is a 2-element array WITH a nullptr
/// terminator (cc:373), but the port's load_plugins takes a slice, so the
/// terminator rides the slice length (the 19p posture).
static NIN_EXTRACTOR_REFS: [&'static BaseApi; 1] = [&NIN_EXTRACTOR_STORAGE[0]];

/// cc:369-:374 nin_extractor as the loader consumes it —
/// network_inspectors.cc:62 the `PluginManager::load_plugins(nin_extractor);`
/// leg. ONE real head; the cc:373 nullptr terminator rides the slice length
/// (the 19p posture).
pub fn nin_extractor_api_refs() -> &'static [&'static BaseApi] {
    &NIN_EXTRACTOR_REFS
}
