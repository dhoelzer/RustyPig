// snort_ml_inspector — registration face ported from
// network_inspectors/snort_ml/snort_ml_inspector.cc
// (306 L / 8708 B, md5 30e1fa7adc6b68f151b7c7a4ceac6101, read-only re-measured)
//
// FACES LANDED (task 9 — registration face ONLY):
//   - cc:270-:296 `static const InspectApi snort_ml_api = {...};` as the
//     SNORT_ML_API record: fn-pointer slots become presence bools,
//     `sizeof(InspectApi)` stays the 152 probe pin, the null faces ride
//     None/""/false (the registration-only law).
//   - cc:251-:268 the four cc-side fn pointers (mod_ctor, mod_dtor,
//     snort_ml_ctor, snort_ml_dtor) — their seats ride as presence bools /
//     absent module slots (R3).
//   - cc:301-:306 `const BaseApi* nin_snort_ml[] = { &snort_ml_api.base, nullptr };`
//     (the non-BUILDING_SO arm) as 'static storage (NIN_SNORT_ML_STORAGE)
//     + the load face (nin_snort_ml_api_refs()) — a 2-element array WITH
//     the nullptr terminator, unlike reputation's bare pointer.
//
// DEFERRED (task 9 law): the ML detector BODY is NOT ported here — the
// leg rides the HAVE_LIBML/USE_LIBML_MOCK gate (network_inspectors.cc:67-:70)
// and the classifier logic lands in a later unit. This file is the
// registration face only.
//
// DEVIATIONS:
//   (a) The features seat is PLUGIN_SO_RELOAD (cc:277, 0x1) — the wrinkle
//       vs the binder/normalize/file records whose features ride
//       API_RESERVED (0). Same wrinkle as the reputation record.
//   (b) proto_bits rides PROTO_BIT__ANY_IP (cc:285) — unlike the engine
//       record (PROTO_BIT__NONE): the inspector inspects packets.
//   (c) ctor/dtor ride true (cc:292 snort_ml_ctor + cc:293 snort_ml_dtor
//       are NON-NULL); the remaining fn-pointer slots — buffers
//       (cc:286), service (cc:287), pinit (cc:288), pterm (cc:289),
//       tinit (cc:290), tterm (cc:291), ssn (cc:294), reset (cc:295) —
//       are nullptr -> None/""/false.
//   (d) The mod_ctor/mod_dtor module slots (cc:281-:282) carry no Rust
//       counterpart (R3) — documented, absent (the file_inspect.rs:484 law).

// Imports for the registration record (the reputation_inspect.rs precedent).
use crate::file_api::file_inspect::{
    API_OPTIONS, INSAPI_VERSION, PROBE_SIZEOF_INSPECT_API, PT_INSPECTOR, InspectApiRecord,
};
use crate::framework::base_api::{BaseApi, PlugType, PLUGIN_SO_RELOAD};
use crate::framework::decode_data::PROTO_BIT__ANY_IP;
use crate::framework::inspector::InspectorType;
// SNORT_ML_NAME/SNORT_ML_HELP ride the sibling snort_ml_module.rs:45/:47
// (snort_ml_module.h:31-:32) — imported, never redefined.
use super::snort_ml_module::{SNORT_ML_HELP, SNORT_ML_NAME};

// ============================================================================
// Task 9 — the snort_ml_api registration record + record->BaseApi bridge +
// 'static nin storage + load face (ground snort_ml_inspector.cc:270-:306;
// the reputation_inspect.rs template)
// ============================================================================

/// cc:270-:296 — `static const InspectApi snort_ml_api = { ... };` as the
/// landed 20-field data record: fn-pointer slots become presence bools,
/// `sizeof(InspectApi)` stays the 152 probe pin, the null faces ride
/// None/""/false (the registration-only law). NOTE the features seat is
/// PLUGIN_SO_RELOAD (cc:277, 0x1) — the wrinkle vs the binder/normalize
/// records whose features ride API_RESERVED (0). NOTE proto_bits rides
/// PROTO_BIT__ANY_IP (cc:285) — the inspector inspects packets. The
/// ctor/dtor seats ride true (cc:292-:293 snort_ml_ctor/snort_ml_dtor
/// NON-NULL); every other fn-pointer seat (cc:286-:291, cc:294-:295) is
/// nullptr -> false. The `mod_ctor`/`mod_dtor` module slots (cc:281-:282)
/// carry no Rust counterpart (R3) — documented, absent (the
/// file_inspect.rs:484 law).
pub const SNORT_ML_API: InspectApiRecord = InspectApiRecord {
    ptype: PT_INSPECTOR, // cc:273
    size: PROBE_SIZEOF_INSPECT_API, // cc:274 sizeof(InspectApi) -> 152 probe pin
    api_version: INSAPI_VERSION, // cc:275
    version: 0, // cc:276
    features: PLUGIN_SO_RELOAD, // cc:277 (PLUGIN_SO_RELOAD = 0x1; NOT API_RESERVED)
    options: API_OPTIONS, // cc:278
    name: SNORT_ML_NAME, // cc:279 ("snort_ml", snort_ml_module.h:31)
    help: SNORT_ML_HELP, // cc:280 ("machine learning based exploit detector", snort_ml_module.h:32)
    itype: InspectorType::Passive as u32, // cc:284 IT_PASSIVE
    proto_bits: PROTO_BIT__ANY_IP, // cc:285 (decode_data.rs:76; ANY_IP — the inspector inspects)
    buffers: None, // cc:286 nullptr
    service: "", // cc:287 nullptr -> ""
    pinit: false, // cc:288 nullptr
    pterm: false, // cc:289 nullptr
    tinit: false, // cc:290 nullptr
    tterm: false, // cc:291 nullptr
    ctor: true, // cc:292 snort_ml_ctor (NON-NULL fn pointer)
    dtor: true, // cc:293 snort_ml_dtor (NON-NULL fn pointer)
    ssn: false, // cc:294 nullptr
    reset: false, // cc:295 nullptr
};

/// Bridge an InspectApiRecord to its BaseApi head (base_api.h:74-:86; the
/// record's base prefix by construction of the C struct — ground snort_ml_api
/// base seat, cc:272-:283). Slot map: plugin_type=PT_INSPECTOR (cc:273),
/// size=the 152 probe pin (cc:274, never Rust size_of),
/// api_version=INSAPI_VERSION (cc:275), version (cc:276),
/// features=PLUGIN_SO_RELOAD (cc:277), name=SNORT_ML_NAME (cc:279),
/// help=SNORT_ML_HELP (cc:280). options: the ground seat
/// `const char* options` (base_api.h:81) fed from API_OPTIONS (cc:278, a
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
        options: None, // cc:278 API_OPTIONS=0 -> None (see doc above)
        name: Some(r.name),
        help: Some(r.help),
    }
}

/// cc:301-:306 `const BaseApi* nin_snort_ml[] = { &snort_ml_api.base, nullptr };`
/// as 'static storage: PluginManager stores the api pointer long-term
/// (plugin_manager.rs:962 `api as *const BaseApi as *const c_void` into
/// the plug map), so the load face must point at 'static storage, not a
/// call-local Vec (a stack Vec would dangle in the map). ONE real entry
/// (the cc:304 head); the cc:305 nullptr terminator rides the slice length.
static NIN_SNORT_ML_STORAGE: [BaseApi; 1] = [inspector_record_to_base_api(&SNORT_ML_API)];

/// The load face: `&[&BaseApi]` — the single cc:304 `&snort_ml_api.base`
/// head. The ground nin_snort_ml is a 2-element array WITH a nullptr
/// terminator (cc:305), but the port's load_plugins takes a slice, so the
/// terminator rides the slice length (the 19p posture).
static NIN_SNORT_ML_REFS: [&'static BaseApi; 1] = [&NIN_SNORT_ML_STORAGE[0]];

/// cc:301-:306 nin_snort_ml as the loader consumes it —
/// network_inspectors.cc:69 the `PluginManager::load_plugins(nin_snort_ml);`
/// leg under the cc:67 `#if defined(HAVE_LIBML) || defined(USE_LIBML_MOCK)`
/// gate (engine first at cc:68, then this inspector at cc:69). ONE real
/// head; the cc:305 nullptr terminator rides the slice length (the 19p
/// posture).
pub fn nin_snort_ml_api_refs() -> &'static [&'static BaseApi] {
    &NIN_SNORT_ML_REFS
}
