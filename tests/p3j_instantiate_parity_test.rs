// P3j twin test — the config-side instantiate() free fn (cc:1300-:1361)
// + already_instantiated (cc:1294-:1298) + the three ParseError guards
// ("unknown inspector", "Only one %s inspector", "can't instantiate").
//
// Ground identity pins (inspector_manager.cc already_instantiated cc:1294-:1298,
// instantiate cc:1300-:1361) are quoted verbatim in the landing's doc comments;
// NOT duplicated here.
//
// Proves, per the P3j deliverable:
//   (a) unknown inspector -> ParseError fires (cc:1307-:1311) + returns None.
//   (b) already_instantiated guard fires (cc:1327-:1330): a SECOND GLOBAL
//       instantiate of the same module name trips the "Only one %s inspector"
//       ParseError and returns None; ilist stays at 1.
//   (c) successful instantiate -> PHInstance lands in pig->ilist (cc:1359),
//       handler non-null (cc:1353), and icon->in_play = true (cc:1316).
//   (d) null handler / ctor-can't-build -> ParseError "can't instantiate"
//       (cc:1353-:1357) + returns None (the port folds the ground's null-
//       handler case into ph_instance_construct returning None).
//   (e) already_instantiated unit: any_of over ilist matching pi->is(s)
//       (cc:1295-:1297) true for a stored key, false otherwise.
//   (f) name-alias override (cc:1313-:1314): a non-null `name` becomes the
//       PHInstance key (cc:754-:755) instead of the api base name.
//   (g) the two assert legs (cc:1302 assert(mod), cc:1350 assert(pig)) mirror
//       as defensive None bails with NO ParseError (house posture for the
//       ground's crash-on-assert; CITED-DEV in the landing).
//
// Each test runs on its own thread (default harness), so the thread-local
// curr_iv seat (cc:494), the LOAD_SET seat (plugin_manager.cc:127) and the
// P3j GROUPS seat are per-test and cannot cross-contaminate.

use snort3::codecs::codec_module::{C_USAGE_CONTEXT, C_USAGE_GLOBAL};
use snort3::file_api::file_inspect::FILE_INSPECT_API;
use snort3::framework::inspector::{InspectApi, Inspector};
use snort3::log::log_errors::{get_parse_errors, reset_parse_errors};
use snort3::managers::inspector_manager::{
    InspectorContext, InspectorManager, InspectorVector, PHInstance, PolicyInspectorGroup,
    already_instantiated, install_test_group, instantiate,
};
use snort3::managers::plugin_manager::{PlugSet, PluginManager};

/// Build a file-ctor carrier api with a null service seat (the P3i
/// `carrier_api` idiom — keeps the legs under test orthogonal to the
/// service id). The typed ctor seat is the P3h file producer (cc:743).
fn carrier_api() -> InspectApi {
    let mut api = FILE_INSPECT_API;
    api.service = std::ptr::null();
    assert!(api.ctor.is_some());
    api
}

/// A carrier api whose ctor seat is None — ph_instance_construct bails at
/// the ctor-None check (inspector_manager.rs:239-:242) BEFORE reading the
/// curr_iv seat, so this is the clean twin of the ground's "ctor produced a
/// null handler" case (cc:745-:746 `if ( !pi ) return;`).
fn carrier_api_no_ctor() -> InspectApi {
    let mut api = carrier_api();
    api.ctor = None;
    api
}

/// Park a fresh InspectorVector in the curr_iv seat; returns the raw
/// pointer so the test can inspect iv state (the P3i `seat_iv` idiom).
fn seat_iv() -> *mut InspectorVector {
    assert!(
        InspectorManager::curr_iv().is_null(),
        "fresh test thread starts with a null curr_iv seat"
    );
    // SAFETY: fresh heap InspectorVector, ownership parked in the thread
    // seat (same shape as tests/p3i_phinstance_phvector_parity_test.rs:45-:55).
    let iv = Box::into_raw(Box::new(InspectorVector::new()));
    InspectorManager::set_curr_iv(iv);
    iv
}

/// A live, opaque, non-null Module* handle for the ground's `Module* mod`
/// seam (cc:1300). The port's `Module` has no `get_usage` face (see the
/// landing's module-level CITED-DEV), so `usage` is an explicit parameter
/// and `mod` is folded as an opaque `*mut c_void`. The producer (file_ctor)
/// IGNORES the handle (ph_instance_construct SAFETY block), and the port's
/// cc:1302 `assert(mod)` only checks non-null — so a live aligned allocation
/// (never dereferenced as a Module) is sound. Leaked: ground-faithful (the
/// ground never frees the Module in the landed faces; Trash/purge_trash is
/// a later unit).
fn dummy_module() -> *mut std::os::raw::c_void {
    // SAFETY: a live heap allocation reinterpreted as the opaque Module* seam;
    // never dereferenced as a Module (the producer ignores it), only non-null-
    // checked by the cc:1302 assert leg.
    Box::into_raw(Box::new(0u32)) as *mut std::os::raw::c_void
}

/// Seed a PlugSet whose user_map carries a live InspectorContext under the
/// key "file_inspect" (the ground's `PluginManager::instantiate` writer,
/// plugin_manager.cc:483-485 `user_map.emplace(...)`, which is WALLED in the
/// port — U54 note, plugin_manager.rs:61-:78). Returns the raw InspectorContext
/// pointer so the test can read `in_play` back after instantiate sets it
/// (cc:1316). The PlugSet + InspectorContext are leaked (ground-faithful;
/// the ground never frees them in the landed faces).
fn seed_context() -> *mut InspectorContext {
    // SAFETY: fresh heap InspectorContext (InspectorContext::new stores the
    // api pointer; `in_play`/`once` default false, cc:85-86). Owned by the
    // user_map below for the thread's lifetime.
    let ctx = Box::into_raw(Box::new(InspectorContext::new(std::ptr::null())));
    let mut ps = Box::new(PlugSet::new());
    // SAFETY: `ctx` is a live heap InspectorContext; the user_map stores the
    // thin `PlugContext*` twin (U54 seat, HashMap<String, *mut c_void>); no
    // ownership transfer — the seat owns the pointer for the thread's life.
    ps.user_map.insert("file_inspect".to_string(), ctx as *mut std::os::raw::c_void);
    let ps_ptr = Box::into_raw(ps);
    // SAFETY: `ps_ptr` is a live heap PlugSet; set_plugins parks it in the
    // thread-local LOAD_SET seat (plugin_manager.rs:469-:477). Single setter,
    // single reader (get_context), no aliasing.
    PluginManager::set_plugins(ps_ptr);
    ctx
}

/// Lift a PHInstance onto the heap so the test holds `*mut PHInstance` exactly
/// like the ground `vector<PHInstance*>` / `new PHInstance` faces (cc:763,
/// cc:1351). The ground never frees these in the landed faces either (Trash/
/// purge_trash cc:793+, later unit), so the leak is ground-faithful.
fn lift(ph: PHInstance) -> *mut PHInstance {
    Box::leak(Box::new(ph))
}

/// Tear down the curr_iv seat (the P3i teardown idiom). Leaked seats (PlugSet,
/// InspectorContext, dummy Module) are intentionally NOT freed — ground-faithful.
fn teardown_iv() {
    unsafe { drop(Box::from_raw(InspectorManager::curr_iv())) };
    InspectorManager::set_curr_iv(std::ptr::null_mut());
}

// ---------------------------------------------------------------------------
// (a) unknown inspector -> ParseError (cc:1307-:1311)
// ---------------------------------------------------------------------------
#[test]
fn unknown_inspector_fires_parse_error() {
    reset_parse_errors();
    // No context seeded -> get_context returns null -> the cc:1307 guard fires.
    let api = carrier_api();
    let modh = dummy_module();
    let r = instantiate(&api, modh, C_USAGE_GLOBAL, "file_inspect", None, None);
    assert!(r.is_none(), "(a) unknown inspector -> None");
    assert_eq!(get_parse_errors(), 1, "(a) cc:1309 ParseError fired once");
}

// ---------------------------------------------------------------------------
// (b) already_instantiated guard fires (cc:1327-:1330)
// ---------------------------------------------------------------------------
#[test]
fn second_global_instantiate_trips_only_one_guard() {
    reset_parse_errors();
    let _ctx = seed_context();
    let _iv = seat_iv();
    let pig: &'static mut PolicyInspectorGroup = install_test_group();

    // First GLOBAL instantiate succeeds (fresh pig, no key stored yet).
    let api = carrier_api();
    let modh = dummy_module();
    let r1 = instantiate(
        &api, modh, C_USAGE_GLOBAL, "file_inspect", None, Some(&mut *pig),
    );
    assert!(r1.is_some(), "(b) first GLOBAL instantiate succeeds");
    assert_eq!(pig.ilist.len(), 1, "(b) first instantiate stored 1 PHInstance");

    // Second GLOBAL instantiate with the SAME module name -> already_instantiated
    // (cc:1327) true -> "Only one %s inspector" ParseError (cc:1329) + None.
    let modh2 = dummy_module();
    let r2 = instantiate(
        &api, modh2, C_USAGE_GLOBAL, "file_inspect", None, Some(&mut *pig),
    );
    assert!(r2.is_none(), "(b) second GLOBAL instantiate -> None (guard fired)");
    assert_eq!(get_parse_errors(), 1, "(b) cc:1329 ParseError fired once");
    assert_eq!(pig.ilist.len(), 1, "(b) guard prevented a second emplace_back");

    teardown_iv();
}

// ---------------------------------------------------------------------------
// (c) successful instantiate -> PHInstance in ilist + in_play set
// ---------------------------------------------------------------------------
#[test]
fn successful_instantiate_stores_phinstance_and_sets_in_play() {
    reset_parse_errors();
    let ctx = seed_context();
    let _iv = seat_iv();
    let pig: &'static mut PolicyInspectorGroup = install_test_group();

    let api = carrier_api();
    let modh = dummy_module();
    let r = instantiate(
        &api, modh, C_USAGE_GLOBAL, "file_inspect", None, Some(&mut *pig),
    );
    assert!(r.is_some(), "(c) instantiate succeeded");
    assert_eq!(get_parse_errors(), 0, "(c) no ParseError on the success path");

    // cc:1359 — the PHInstance landed in pig->ilist.
    assert_eq!(pig.ilist.len(), 1, "(c) cc:1359 emplace_back stored 1");
    let ppi = pig.ilist[0];
    // SAFETY: `ppi` is a live Box::leak'd PHInstance (pushed at cc:1359); the
    // get_handler/get_key readers read the seated curr_iv (still live here);
    // no ownership transfer.
    assert!(
        !unsafe { (*ppi).get_handler() }.is_null(),
        "(c) cc:1353 handler is non-null"
    );
    assert_eq!(
        unsafe { (*ppi).get_key() },
        "file_inspect",
        "(c) key == api base name (name=None, cc:1303)"
    );

    // cc:1316 — icon->in_play = true (read back from the seeded context).
    // SAFETY: `ctx` is a live heap InspectorContext seeded into user_map; the
    // deref reads the `in_play` field (inspector_manager.rs:101) that instantiate
    // set at cc:1316; no ownership transfer.
    assert!(unsafe { (*ctx).in_play }, "(c) cc:1316 in_play set true");

    teardown_iv();
}

// ---------------------------------------------------------------------------
// (d) null handler / ctor-can't-build -> ParseError "can't instantiate"
// ---------------------------------------------------------------------------
#[test]
fn ctor_cannot_build_fires_cant_instantiate_guard() {
    reset_parse_errors();
    let _ctx = seed_context();
    // NOTE: no curr_iv seated — the ctor-None bail (ph_instance_construct
    // inspector_manager.rs:239-:242) precedes the iv-seat read, so the guard
    // fires cleanly without touching the seat.
    let pig: &'static mut PolicyInspectorGroup = install_test_group();

    let api = carrier_api_no_ctor(); // ctor = None
    let modh = dummy_module();
    let r = instantiate(
        &api, modh, C_USAGE_CONTEXT, "file_inspect", None, Some(&mut *pig),
    );
    assert!(r.is_none(), "(d) ctor-can't-build -> None");
    assert_eq!(get_parse_errors(), 1, "(d) cc:1356 ParseError fired once");
    assert_eq!(pig.ilist.len(), 0, "(d) no PHInstance stored");
}

// ---------------------------------------------------------------------------
// (e) already_instantiated unit (cc:1294-:1298)
// ---------------------------------------------------------------------------
#[test]
fn already_instantiated_matches_stored_keys() {
    let _iv = seat_iv();
    // Build two PHInstances with distinct aliases and lift them into a pig.
    let api = carrier_api();
    let modh = dummy_module();
    let ph_file = snort3::managers::inspector_manager::ph_instance_construct(
        &api, modh, Some("file"), 0, std::ptr::null(), std::ptr::null(),
    );
    let ph_appid = snort3::managers::inspector_manager::ph_instance_construct(
        &api, dummy_module(), Some("appid"), 0, std::ptr::null(), std::ptr::null(),
    );
    assert!(ph_file.is_some() && ph_appid.is_some(), "(e) ctor legs live");

    let mut pig = PolicyInspectorGroup::new();
    // SAFETY: both PHInstances are live (just constructed); Box::leak lifts them
    // onto the heap exactly like the ground `new PHInstance` + `vector<PHInstance*>`
    // (cc:763, cc:1351); no ownership transfer.
    pig.ilist.push(lift(ph_file.unwrap()));
    pig.ilist.push(lift(ph_appid.unwrap()));

    assert!(
        already_instantiated(&pig, "file"),
        "(e) cc:1296 is(s) true for a stored key"
    );
    assert!(
        already_instantiated(&pig, "appid"),
        "(e) cc:1296 is(s) true for the second stored key"
    );
    assert!(
        !already_instantiated(&pig, "http"),
        "(e) cc:1296 is(s) false for an unstored key"
    );
    assert!(
        !already_instantiated(&pig, "File"),
        "(e) cc:1296 is() is strcmp, not ci"
    );

    teardown_iv();
}

// ---------------------------------------------------------------------------
// (f) name-alias override (cc:1313-:1314)
// ---------------------------------------------------------------------------
#[test]
fn name_alias_overrides_the_api_base_name() {
    reset_parse_errors();
    let _ctx = seed_context();
    let _iv = seat_iv();
    let pig: &'static mut PolicyInspectorGroup = install_test_group();

    let api = carrier_api();
    let modh = dummy_module();
    // name=Some("file_alias") -> keyword becomes "file_alias" (cc:1313-1314),
    // so the PHInstance key (cc:754-755) is "file_alias", NOT "file_inspect".
    let r = instantiate(
        &api, modh, C_USAGE_CONTEXT, "file_inspect", Some("file_alias"),
        Some(&mut *pig),
    );
    assert!(r.is_some(), "(f) alias instantiate succeeded");
    assert_eq!(get_parse_errors(), 0, "(f) no ParseError");
    assert_eq!(pig.ilist.len(), 1, "(f) stored 1 PHInstance");
    let ppi = pig.ilist[0];
    // SAFETY: `ppi` is a live Box::leak'd PHInstance; get_key reads the seated
    // curr_iv (still live); no ownership transfer.
    assert_eq!(
        unsafe { (*ppi).get_key() },
        "file_alias",
        "(f) cc:1313-1314 alias became the key"
    );

    teardown_iv();
}

// ---------------------------------------------------------------------------
// (g) assert legs mirror as silent None bails (no ParseError)
// ---------------------------------------------------------------------------
#[test]
fn null_module_and_null_pig_bail_without_parse_error() {
    reset_parse_errors();
    let _ctx = seed_context();
    let api = carrier_api();

    // cc:1302 assert(mod) — null module -> defensive None, NO ParseError.
    let r_mod = instantiate(
        &api, std::ptr::null_mut(), C_USAGE_GLOBAL, "file_inspect", None, None,
    );
    assert!(r_mod.is_none(), "(g) null mod -> None");

    // cc:1350 assert(pig) — null pig -> defensive None, NO ParseError.
    // (Pass a non-null mod so the cc:1302 leg doesn't fire first.)
    let modh = dummy_module();
    let r_pig = instantiate(
        &api, modh, C_USAGE_CONTEXT, "file_inspect", None, None,
    );
    assert!(r_pig.is_none(), "(g) null pig -> None");

    // Both bails are silent (the ground's asserts crash; the port's defensive
    // posture is a no-op return — CITED-DEV in the landing). The only ParseError
    // path here would be guard 1, but get_context returns non-null (ctx seeded),
    // so guard 1 does NOT fire either. Net: 0 ParseErrors.
    assert_eq!(get_parse_errors(), 0, "(g) assert bails fire no ParseError");
}

// Keep the Inspector type in scope for the carrier_api ctor-seat assertion.
const _: Option<Inspector> = None;