//! P3f twin test — the `InspectorContext` twin, the first bounded sub-unit
//! of the DEV-029 InspectorVector dispatch effort.
//!
//! Proves:
//!   (a) `InspectorContext::new(api)` stores the api pointer and leaves
//!       `in_play`/`once` at the ground's `= false` defaults
//!       (inspector_manager.cc:84-86 field pins);
//!   (b) the ctor is the ground `: api(api)` shape (cc:81) — a null api
//!       stays null, a real record pointer is carried verbatim;
//!   (c) the wired `PlugInspect::get_context()` (ground cc:123-124 ->
//!       `new InspectorContext(api)`) returns a context carrying the
//!       plug's own `api` pointer.
//!
//! GROUND: /opt/data/snort3-src/src/managers/inspector_manager.cc:78-87
//!         (the InspectorContext class), :123-124 (PlugInspect::get_context),
//!         :738-743 (the PHInstance reader face — cited, not exercised:
//!         the static-cast seat is the later DEV-029 dispatch sub-unit).

use snort3::file_api::file_inspect::SIN_FILE_FLOW;
use snort3::managers::inspector_manager::{InspectorContext, PlugInspect};

// ---------------------------------------------------------------------------
// (a)+(b) the ctor is the ground `: api(api) { }` shape with false defaults.
// ---------------------------------------------------------------------------

/// inspector_manager.cc:81 `InspectorContext(const InspectApi* api) :
/// api(api) { }` + :85-86 `bool in_play = false; bool once = false;` —
/// a constructed context carries the api and nothing else is armed.
#[test]
fn inspector_context_ctor_pins_ground_fields() {
    let api_ptr: *const snort3::file_api::file_inspect::InspectApiRecord = &SIN_FILE_FLOW;
    let icon = InspectorContext::new(api_ptr);

    assert_eq!(icon.api, api_ptr); // cc:84 stores the ctor arg verbatim
    assert!(!icon.in_play); // cc:85 `= false`
    assert!(!icon.once); // cc:86 `= false`
}

/// cc:84 `const InspectApi* api = nullptr;` — the field DEFAULT is null;
/// the ctor mirrors the ground `: api(api)` init, so a null argument stays
/// null (the `= nullptr` default face).
#[test]
fn inspector_context_null_api_stays_null() {
    let icon = InspectorContext::new(std::ptr::null());
    assert!(icon.api.is_null());
    assert!(!icon.in_play);
    assert!(!icon.once);
}

/// The `once` seat is MUTATED by the PHInstance reader (cc:742
/// `icon->once = (mod->get_usage() == Module::INSPECT);`) — prove the field
/// is a plain writable seat (the DEV-029 dispatch unit will write it).
#[test]
fn inspector_context_once_and_in_play_are_writable_seats() {
    let mut icon = InspectorContext::new(&SIN_FILE_FLOW);
    icon.once = true;
    icon.in_play = true;
    assert!(icon.once);
    assert!(icon.in_play);
    // the api pointer is untouched by the bool writes
    assert_eq!(icon.api, &SIN_FILE_FLOW as *const _);
}

// ---------------------------------------------------------------------------
// (c) the wired get_context carries the plug's api.
// ---------------------------------------------------------------------------

/// inspector_manager.cc:123-124 `PlugContext* get_context() override {
/// return new InspectorContext(api); }` — the port twin returns the
/// context by value (CITED-DEV in inspector_manager.rs); the carried api
/// is the plug's own record pointer.
#[test]
fn plug_inspect_get_context_carries_the_plugs_api() {
    let api_ptr: *const snort3::file_api::file_inspect::InspectApiRecord = &SIN_FILE_FLOW;
    let plug = PlugInspect::new(api_ptr);
    let icon = plug.get_context();

    assert_eq!(icon.api, api_ptr); // the ground `: api(api)` leg (cc:81)
    assert_eq!(icon.api, plug.api); // same seat the plug stores (cc:126-127)
    assert!(!icon.in_play);
    assert!(!icon.once);
}

/// The null-plug face: a PlugInspect built on a null api still yields a
/// context whose api is null (the ground would `new InspectorContext(nullptr)`;
/// the ctor stores whatever it is given, cc:81).
#[test]
fn plug_inspect_get_context_null_api() {
    let plug = PlugInspect::new(std::ptr::null());
    let icon = plug.get_context();
    assert!(icon.api.is_null());
    assert!(!icon.in_play);
    assert!(!icon.once);
}