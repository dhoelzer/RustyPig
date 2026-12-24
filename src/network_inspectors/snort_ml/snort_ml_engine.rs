// snort_ml_engine — registration face ported from
// network_inspectors/snort_ml/snort_ml_engine.cc
// (428 L / 10978 B, md5 0d19d04961eb456c8a7f203c09ff478f, read-only re-measured)
//
// FACES LANDED (task 9 — registration face ONLY):
//   - cc:375-:401 `static const InspectApi snort_ml_engine_api = {...};` as
//     the SNORT_ML_ENGINE_API record: fn-pointer slots become presence
//     bools, `sizeof(InspectApi)` stays the 152 probe pin, the null faces
//     ride None/""/false (the registration-only law).
//   - cc:357-:373 the four cc-side fn pointers (mod_ctor, mod_dtor,
//     snort_ml_engine_ctor, snort_ml_engine_dtor) — their seats ride as
//     presence bools / absent module slots (R3).
//   - cc:406-:411 `const BaseApi* nin_snort_ml_engine[] = { &snort_ml_engine_api.base, nullptr };`
//     (the non-BUILDING_SO arm) as 'static storage (NIN_SNORT_ML_ENGINE_STORAGE)
//     + the load face (nin_snort_ml_engine_api_refs()) — a 2-element array
//     WITH the nullptr terminator, unlike reputation's bare pointer.
//
// DEFERRED (task 9 law): the libml::BinaryClassifierSet engine BODY is NOT
// ported here — it rides the HAVE_LIBML/USE_LIBML_MOCK gate
// (network_inspectors.cc:67-:70) and lands in a later unit. This file is the
// registration face only.
//
// DEVIATIONS:
//   (a) The features seat is PLUGIN_SO_RELOAD (cc:382, 0x1) — the wrinkle
//       vs the binder/normalize/file records whose features ride
//       API_RESERVED (0). Same wrinkle as the reputation record.
//   (b) proto_bits rides PROTO_BIT__NONE (cc:390) — NOT PROTO_BIT__ANY_IP:
//       the engine is config-only (it never inspects packets).
//   (c) ctor/dtor ride true (cc:397 snort_ml_engine_ctor + cc:398
//       snort_ml_engine_dtor are NON-NULL); the remaining fn-pointer slots —
//       buffers (cc:391), service (cc:392), pinit (cc:393), pterm
//       (cc:394), tinit (cc:395), tterm (cc:396), ssn (cc:399), reset
//       (cc:400) — are nullptr -> None/""/false.
//   (d) The mod_ctor/mod_dtor module slots (cc:386-:387) carry no Rust
//       counterpart (R3) — documented, absent (the file_inspect.rs:484 law).

// Imports for the registration record (the reputation_inspect.rs precedent).
use crate::file_api::file_inspect::{
    API_OPTIONS, INSAPI_VERSION, PROBE_SIZEOF_INSPECT_API, PT_INSPECTOR, InspectApiRecord,
};
use crate::framework::base_api::{BaseApi, PlugType, PLUGIN_SO_RELOAD};
use crate::framework::decode_data::PROTO_BIT__NONE;
use crate::framework::inspector::InspectorType;
// SNORT_ML_ENGINE_NAME/SNORT_ML_ENGINE_HELP ride the sibling
// snort_ml_module.rs (snort_ml_engine.h:37-:38) — imported, never redefined.
use super::snort_ml_module::{SNORT_ML_ENGINE_HELP, SNORT_ML_ENGINE_NAME};

// ============================================================================
// Task 9 — the snort_ml_engine_api registration record + record->BaseApi
// bridge + 'static nin storage + load face
// (ground snort_ml_engine.cc:375-:411; the reputation_inspect.rs template)
// ============================================================================

/// cc:375-:401 — `static const InspectApi snort_ml_engine_api = { ... };` as
/// the landed 20-field data record: fn-pointer slots become presence bools,
/// `sizeof(InspectApi)` stays the 152 probe pin, the null faces ride
/// None/""/false (the registration-only law). NOTE the features seat is
/// PLUGIN_SO_RELOAD (cc:382, 0x1) — the wrinkle vs the binder/normalize
/// records whose features ride API_RESERVED (0). NOTE proto_bits rides
/// PROTO_BIT__NONE (cc:390) — the engine is config-only. The ctor/dtor seats
/// ride true (cc:397-:398 snort_ml_engine_ctor/snort_ml_engine_dtor NON-NULL);
/// every other fn-pointer seat (cc:391-:396, cc:399-:400) is nullptr ->
/// false. The `mod_ctor`/`mod_dtor` module slots (cc:386-:387) carry no
/// Rust counterpart (R3) — documented, absent (the file_inspect.rs:484 law).
pub const SNORT_ML_ENGINE_API: InspectApiRecord = InspectApiRecord {
    ptype: PT_INSPECTOR, // cc:378
    size: PROBE_SIZEOF_INSPECT_API, // cc:379 sizeof(InspectApi) -> 152 probe pin
    api_version: INSAPI_VERSION, // cc:380
    version: 0, // cc:381
    features: PLUGIN_SO_RELOAD, // cc:382 (PLUGIN_SO_RELOAD = 0x1; NOT API_RESERVED)
    options: API_OPTIONS, // cc:383
    name: SNORT_ML_ENGINE_NAME, // cc:384 ("snort_ml_engine", snort_ml_engine.h:37)
    help: SNORT_ML_ENGINE_HELP, // cc:385 ("configure machine learning engine settings", snort_ml_engine.h:38)
    itype: InspectorType::Passive as u32, // cc:389 IT_PASSIVE
    proto_bits: PROTO_BIT__NONE, // cc:390 (decode_data.rs:42; NONE — the engine is config-only)
    buffers: None, // cc:391 nullptr
    service: "", // cc:392 nullptr -> ""
    pinit: false, // cc:393 nullptr
    pterm: false, // cc:394 nullptr
    tinit: false, // cc:395 nullptr
    tterm: false, // cc:396 nullptr
    ctor: true, // cc:397 snort_ml_engine_ctor (NON-NULL fn pointer)
    dtor: true, // cc:398 snort_ml_engine_dtor (NON-NULL fn pointer)
    ssn: false, // cc:399 nullptr
    reset: false, // cc:400 nullptr
};

/// Bridge an InspectApiRecord to its BaseApi head (base_api.h:74-:86; the
/// record's base prefix by construction of the C struct — ground
/// snort_ml_engine_api base seat, cc:377-:388). Slot map:
/// plugin_type=PT_INSPECTOR (cc:378), size=the 152 probe pin (cc:379, never
/// Rust size_of), api_version=INSAPI_VERSION (cc:380), version (cc:381),
/// features=PLUGIN_SO_RELOAD (cc:382), name=SNORT_ML_ENGINE_NAME (cc:384),
/// help=SNORT_ML_ENGINE_HELP (cc:385). options: the ground seat
/// `const char* options` (base_api.h:81) fed from API_OPTIONS (cc:383, a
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
        options: None, // cc:383 API_OPTIONS=0 -> None (see doc above)
        name: Some(r.name),
        help: Some(r.help),
    }
}

/// cc:406-:411 `const BaseApi* nin_snort_ml_engine[] = { &snort_ml_engine_api.base, nullptr };`
/// as 'static storage: PluginManager stores the api pointer long-term
/// (plugin_manager.rs:962 `api as *const BaseApi as *const c_void` into
/// the plug map), so the load face must point at 'static storage, not a
/// call-local Vec (a stack Vec would dangle in the map). ONE real entry
/// (the cc:409 head); the cc:410 nullptr terminator rides the slice length.
static NIN_SNORT_ML_ENGINE_STORAGE: [BaseApi; 1] = [inspector_record_to_base_api(&SNORT_ML_ENGINE_API)];

/// The load face: `&[&BaseApi]` — the single cc:409
/// `&snort_ml_engine_api.base` head. The ground nin_snort_ml_engine is a
/// 2-element array WITH a nullptr terminator (cc:410), but the port's
/// load_plugins takes a slice, so the terminator rides the slice length
/// (the 19p posture).
static NIN_SNORT_ML_ENGINE_REFS: [&'static BaseApi; 1] = [&NIN_SNORT_ML_ENGINE_STORAGE[0]];

/// cc:406-:411 nin_snort_ml_engine as the loader consumes it —
/// network_inspectors.cc:68 the `PluginManager::load_plugins(nin_snort_ml_engine);`
/// leg under the cc:67 `#if defined(HAVE_LIBML) || defined(USE_LIBML_MOCK)`
/// gate. ONE real head; the cc:410 nullptr terminator rides the slice
/// length (the 19p posture).
pub fn nin_snort_ml_engine_api_refs() -> &'static [&'static BaseApi] {
    &NIN_SNORT_ML_ENGINE_REFS
}
