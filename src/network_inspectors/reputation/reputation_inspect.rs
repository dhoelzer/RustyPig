// reputation_inspect — registration faces ported from
// network_inspectors/reputation/reputation_inspect.cc
// (704 L / 22432 B, md5 badfad9e6c67abb5cef44e1f9470083f, read-only re-measured)
//
// FACES LANDED (task 7c — registration face ONLY):
//   - cc:668-:694 `const InspectApi reputation_api = {...};` as the
//     REPUTATION_API record: fn-pointer slots become presence bools,
//     `sizeof(InspectApi)` stays the 152 probe pin, the null faces ride
//     None/""/false (the registration-only law).
//   - cc:649-:666 the four cc-side fn pointers (mod_ctor, mod_dtor,
//     reputation_ctor, reputation_dtor) — their seats ride as presence
//     bools / absent module slots (R3).
//   - cc:703 `const BaseApi* nin_reputation = &reputation_api.base;` as
//     'static storage (NIN_REPUTATION_STORAGE) + the load face
//     (nin_reputation_api_refs()), the normalize_impls.rs:352-:447 shape.
//
// DEVIATIONS:
//   (a) The features seat is PLUGIN_SO_RELOAD (cc:675, 0x1) — the wrinkle
//       vs the binder/normalize/file records whose features ride
//       API_RESERVED (0). Reputation carries the SO-reload feature bit.
//   (b) ctor/dtor ride true (cc:690 reputation_ctor + cc:691
//       reputation_dtor are NON-NULL); the remaining fn-pointer slots —
//       buffers (cc:684), service (cc:685), pinit (cc:686), pterm
//       (cc:687), tinit (cc:688), tterm (cc:689), ssn (cc:692), reset
//       (cc:693) — are nullptr -> None/""/false.
//   (c) The mod_ctor/mod_dtor module slots (cc:679-:680) carry no Rust
//       counterpart (R3) — documented, absent (the file_inspect.rs:484 law).
//   (d) NO inspect body logic is ported here (task 7c law): the
//       Reputation inspector class, get_data/load_data,
//       install_reload_handler (cc:642-:643) and the peg tables are all
//       deferred to later units. This file is the registration face only.

// Imports for the registration record (normalize_impls.rs:358-:368 precedent).
use crate::file_api::file_inspect::{
    API_OPTIONS, INSAPI_VERSION, PROBE_SIZEOF_INSPECT_API, PT_INSPECTOR, InspectApiRecord,
};
use crate::framework::base_api::{BaseApi, PlugType, PLUGIN_SO_RELOAD};
use crate::framework::decode_data::PROTO_BIT__ANY_IP;
use crate::framework::inspector::InspectorType;
// REPUTATION_NAME/REPUTATION_HELP ride the sibling reputation_module.rs:50/:52
// (reputation_module.h:32-:33) — imported, never redefined.
use super::reputation_module::{REPUTATION_HELP, REPUTATION_NAME};

// ============================================================================
// Task 7c — the reputation_api registration record + record->BaseApi bridge
// + 'static nin storage + load face (ground reputation_inspect.cc:668-:703;
// the normalize_impls.rs:352-:447 template)
// ============================================================================

/// cc:668-:694 — `const InspectApi reputation_api = { ... };` as the
/// landed 20-field data record: fn-pointer slots become presence bools,
/// `sizeof(InspectApi)` stays the 152 probe pin, the null faces ride
/// None/""/false (the registration-only law). NOTE the features seat is
/// PLUGIN_SO_RELOAD (cc:675, 0x1) — the wrinkle vs the binder/normalize
/// records whose features ride API_RESERVED (0). The ctor/dtor seats ride
/// true (cc:690-:691 reputation_ctor/reputation_dtor NON-NULL); every
/// other fn-pointer seat (cc:684-:689, cc:692-:693) is nullptr ->
/// false. The `mod_ctor`/`mod_dtor` module slots (cc:679-:680) carry no
/// Rust counterpart (R3) — documented, absent (the file_inspect.rs:484 law).
pub const REPUTATION_API: InspectApiRecord = InspectApiRecord {
    ptype: PT_INSPECTOR, // cc:671
    size: PROBE_SIZEOF_INSPECT_API, // cc:672 sizeof(InspectApi) -> 152 probe pin
    api_version: INSAPI_VERSION, // cc:673
    version: 0, // cc:674
    features: PLUGIN_SO_RELOAD, // cc:675 (PLUGIN_SO_RELOAD = 0x1; NOT API_RESERVED)
    options: API_OPTIONS, // cc:676
    name: REPUTATION_NAME, // cc:677 ("reputation", reputation_module.h:32)
    help: REPUTATION_HELP, // cc:678 ("reputation inspection", reputation_module.h:33)
    itype: InspectorType::Passive as u32, // cc:682 IT_PASSIVE (inspector.h:247)
    proto_bits: PROTO_BIT__ANY_IP, // cc:683 (decode_data.rs:76)
    buffers: None, // cc:684 nullptr
    service: "", // cc:685 nullptr -> ""
    pinit: false, // cc:686 nullptr
    pterm: false, // cc:687 nullptr
    tinit: false, // cc:688 nullptr
    tterm: false, // cc:689 nullptr
    ctor: true, // cc:690 reputation_ctor (NON-NULL fn pointer)
    dtor: true, // cc:691 reputation_dtor (NON-NULL fn pointer)
    ssn: false, // cc:692 nullptr
    reset: false, // cc:693 nullptr
};

/// Bridge an InspectApiRecord to its BaseApi head (base_api.h:74-:86; the
/// record's base prefix by construction of the C struct — ground
/// reputation_api base seat, cc:670-:681). Slot map: plugin_type=PT_INSPECTOR
/// (cc:671), size=the 152 probe pin (cc:672, never Rust size_of),
/// api_version=INSAPI_VERSION (cc:673), version (cc:674),
/// features=PLUGIN_SO_RELOAD (cc:675), name=REPUTATION_NAME (cc:677),
/// help=REPUTATION_HELP (cc:678). options: the ground seat
/// `const char* options` (base_api.h:81) fed from API_OPTIONS (cc:676, a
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
        options: None, // cc:676 API_OPTIONS=0 -> None (see doc above)
        name: Some(r.name),
        help: Some(r.help),
    }
}

/// cc:703 `const BaseApi* nin_reputation = &reputation_api.base;` as
/// 'static storage: PluginManager stores the api pointer long-term
/// (plugin_manager.rs:962 `api as *const BaseApi as *const c_void` into
/// the plug map), so the load face must point at 'static storage, not a
/// call-local Vec (a stack Vec would dangle in the map). ONE real entry;
/// the ground bare pointer carries no terminator (the 19p posture).
static NIN_REPUTATION_STORAGE: [BaseApi; 1] = [inspector_record_to_base_api(&REPUTATION_API)];

/// The load face: `&[&BaseApi]` — the single cc:703 `&reputation_api.base`
/// head. The ground nin_reputation is a BARE POINTER (cc:703), but the
/// port's load_plugins takes a slice, so this rides a 1-element slice.
static NIN_REPUTATION_REFS: [&'static BaseApi; 1] = [&NIN_REPUTATION_STORAGE[0]];

/// cc:703 nin_reputation as the loader consumes it —
/// network_inspectors.cc:49-:55 the network_inspectors[] array's third
/// head (cc:53 `nin_reputation,`), fed by cc:59
/// `PluginManager::load_plugins(network_inspectors);`. ONE real head; the
/// cc:54 nullptr terminator rides the slice length (the 19p posture).
pub fn nin_reputation_api_refs() -> &'static [&'static BaseApi] {
    &NIN_REPUTATION_REFS
}
