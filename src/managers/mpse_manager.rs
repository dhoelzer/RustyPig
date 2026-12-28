//! `managers/mpse_manager.h` (62 L, md5 `44c61b668854149a48efe1711136b772`).
//!
//! Factory for Mpse. The same Mpse type is used for rule matching as well
//! as searching by inspectors with a SearchTool. Runtime use of the Mpse
//! is by the fast pattern detection module.
//! Ground: `/opt/data/snort3-src/src/managers/mpse_manager.h`.
//!
//! Deviations:
//! - The C `MpseManager` class — the Rust landing integrates this into this module.
//! - `Mpse`, `MpseApi`, `Module`, `SnortConfig`, `MpseAgent` — folded as raw pointers per the KD sections.
//! - `PlugInterface` — folded as raw pointer per the KD sections.
//!
//! U34: landed the MPSE CAPABILITY CLUSTER — the four capability faces
//! (`is_async_capable` cc:109-113, `is_regex_capable` cc:115-119,
//! `is_poll_capable` cc:121-125, `parallel_compiles` cc:127-131) read the
//! real `MpseApi` flag/poll seats, and `get_search_api` (cc:46-54) resolves
//! through the landed `PluginManager::get_api`. The null-ptr faces ride the
//! house `is_null()` guard posture (action_manager.rs:116 /
//! connector_manager.rs:32) instead of the C `assert(api)` — the release
//! build would panic otherwise; the ground `assert` is cited per face.
//!
//! P2o: landed the ground-shaped call-throughs — `get_search_api`'s
//! `api->init()` leg (cc:50-51), `get_search_engine`'s
//! `get_module`/`ctor`/`set_api` leg (cc:56-63), and the guarded
//! `activate`/`setup`/`start`/`stop` call-throughs (cc:81-107).
//! `delete_search_engine` stays a cited stub (the `eng->get_api()` leg
//! needs the api back from an erased `*mut c_void` seat — see its cite).

use std::os::raw::c_void;
use crate::framework::module::Module;
use crate::framework::mpse::{MpseApi, MPSE_ASYNC, MPSE_REGEX, MPSE_MTBLD};
use crate::managers::plug_interface::PlugInterface;
use crate::managers::plugin_manager::PluginManager;
use crate::main::snort_configp::SnortConfig;
use crate::search_engines::search_common::MpseAgent;

/// `MpseManager` (mpse_manager.h:36-59).
/// Factory for Mpse.
pub struct MpseManager {
    // Stub: C integration point.
}

impl MpseManager {
    /// `get_interface` (mpse_manager.h:39).
    /// Ground: mpse_manager.cc:43-44
    ///
    /// ```text
    /// PlugInterface* MpseManager::get_interface(const MpseApi*)
    /// { return new PlugInterface; }
    /// ```
    ///
    /// U46: returns a non-null BARE `PlugInterface` pin (the ground has NO
    /// typed wrapper class here — unlike U40/U41/U42/U43/U44, the MPSE arm
    /// just boxes a fresh default `PlugInterface`). The `_api` parameter is
    /// intentionally UNUSED, matching the ground signature `get_interface(
    /// const MpseApi*)` which ignores its argument entirely. No null guard,
    /// no ParseError guard — the ground has neither (faithful, no CITED-DEV).
    pub fn get_interface(_api: *const c_void) -> *mut c_void {
        // Ground: return new PlugInterface;
        // The _api arg is unused in the ground (the signature ignores it).
        let plug = PlugInterface::new();
        Box::into_raw(Box::new(plug)) as *mut c_void
    }

    /// `get_search_api` (mpse_manager.h:41).
    /// Ground: mpse_manager.cc:46-54
    /// Looks up MpseApi by name, calls init if available.
    ///
    /// The C `PluginManager::get_api(name)` returns a `BaseApi*`; the
    /// `reinterpret_cast<const MpseApi*>` rides the raw-pointer cast (the
    /// landed `PluginManager::get_api` is the ground seat). The `api->init`
    /// call-through rides the `init` presence bool (the fn-pointer slot is
    /// un-landed — nothing calls through a null slot, the 17w/17z posture).
    pub fn get_search_api(name: &str) -> *const MpseApi {
        let base = PluginManager::get_api(name);
        if base.is_null() {
            return std::ptr::null();
        }
        // SAFETY: `base` is non-null; the C `reinterpret_cast<const
        // MpseApi*>` rides the raw-pointer cast (the MpseApi prefix IS the
        // BaseApi — mpse.h:138 `BaseApi base;`). The `init` seat is an
        // `Option<MpseExeFunc>` — `.is_some()` is the ground null-check.
        let api = base as *const MpseApi;
        unsafe {
            // Ground: mpse_manager.cc:50-51 — `if (api and api->init)
            // api->init();` — the init call-through (P2o).
            if (*api).init.is_some() {
                let init_fn = (*api).init.unwrap();
                init_fn();
            }
        }
        api
    }

    /// `delete_search_engine` (mpse_manager.h:42).
    /// Ground: mpse_manager.cc:65-69
    /// Calls api->dtor(eng).
    ///
    /// P2o: stays a CITED STUB. The ground leg is
    /// `const MpseApi* api = eng->get_api(); api->dtor(eng);` — but the
    /// engine arrives here as an erased `*mut c_void` seat (the U9a fold),
    /// and the generic `MpseBase` trait (framework/mpse.rs:222) is not
    /// object-dispatchable through a raw seat: calling `get_api()` would
    /// require a concrete downcast (AcBnfaMpse etc.), which would make the
    /// manager depend on the concrete engines — the wrong direction and a
    /// fabricated type law. The dtor leg lands with the engine-vtable unit.
    pub fn delete_search_engine(_mpse: *mut c_void) {
        // Ground: const MpseApi* api = eng->get_api(); api->dtor(eng);
        // CITED STUB (P2o): the eng->get_api() leg is unreachable from an
        // erased seat without fabricating a downcast (see the cite above).
    }

    /// `get_search_engine` (mpse_manager.h:44-45).
    /// Ground: mpse_manager.cc:56-63
    /// Creates a new search engine via api->ctor.
    ///
    /// P2o: the `get_module(api->base.name)` and `api->ctor(sc, mod, agent)`
    /// legs land (plugin_manager.rs:604 `get_module`; the ctor seat is the
    /// `MpseNewFunc` typedef, framework/mpse.rs:145). The `eng->set_api(api)`
    /// leg stays a CITED NO-OP: the engine returns as an erased
    /// `*mut c_void`, and `MpseBase::set_api` (framework/mpse.rs:314) is
    /// generic-trait dispatch — reaching it would require a concrete
    /// downcast in the manager (a fabricated type law; the manager must
    /// not depend on the concrete engines). The ctor leg is load-bearing;
    /// the engine is never driven end-to-end yet, so the seat law stands.
    ///
    /// The ground has no null-guards here (it derefs `api` and calls the
    /// ctor unconditionally, cc:59-:61); the Rust face rides the house
    /// `is_null()` guard posture (the release-build guard, cited per the
    /// U34 header block) — null api / null name / null ctor seat all fold
    /// to a null engine, the ground's own null-arm result.
    pub fn get_search_engine(
        sc: *const c_void,
        api: *const c_void,
        agent: *const c_void,
    ) -> *mut c_void {
        if api.is_null() {
            return std::ptr::null_mut();
        }
        // SAFETY: `api` is non-null and is a valid `&MpseApi` (the seat
        // law: the caller — e.g. mpse_batch.rs:245 — vends the seat from
        // a registered plugin record, the same type the ground passes).
        unsafe {
            // Ground cc:59: Module* mod = PluginManager::get_module(api->base.name);
            let api_ref = &*(api as *const MpseApi);
            let name = match api_ref.base.name {
                Some(n) => n,
                None => return std::ptr::null_mut(),
            };
            let module = PluginManager::get_module(name);
            // Ground cc:60: Mpse* eng = api->ctor(sc, mod, agent);
            let ctor = match api_ref.ctor {
                Some(c) => c,
                None => return std::ptr::null_mut(),
            };
            let eng = ctor(
                sc as *const SnortConfig,
                module as *const Module,
                agent as *const MpseAgent,
            );
            if eng.is_null() {
                return std::ptr::null_mut();
            }
            // Ground cc:61: eng->set_api(api); — CITED NO-OP (P2o): the
            // engine seat is erased `*mut c_void`; `MpseBase::set_api`
            // (framework/mpse.rs:314, implemented on AcBnfaMpse at
            // ac_bnfa.rs:451) needs concrete downcast dispatch, which the
            // manager cannot do without fabricating a type law. The ctor
            // leg is the load-bearing one; the engine is never driven
            // end-to-end yet.
            eng
        }
    }

    /// `activate_search_engine` (mpse_manager.h:47).
    /// Ground: mpse_manager.cc:81-86
    /// Calls api->activate(sc) if available.
    ///
    /// P2o: the guarded call-through lands (`if (api->activate)
    /// api->activate(sc);` — the `Option` seat IS the ground null-check,
    /// framework/mpse.rs:126-129). The ground `assert(api)` rides the
    /// house `is_null()` guard (the U34 header-block posture).
    pub fn activate_search_engine(api: *const c_void, sc: *mut c_void) {
        // Ground: mpse_manager.cc:81-86 — if (api->activate) api->activate(sc);
        if api.is_null() {
            return;
        }
        // SAFETY: `api` is non-null and is a valid `&MpseApi` (the seat
        // law: the caller vends the seat from a registered plugin record).
        unsafe {
            let api_ref = &*(api as *const MpseApi);
            if let Some(activate) = api_ref.activate {
                activate(sc as *mut SnortConfig);
            }
        }
    }

    /// `setup_search_engine` (mpse_manager.h:48).
    /// Ground: mpse_manager.cc:88-93
    /// Calls api->setup(sc) if available.
    ///
    /// P2o: the guarded call-through lands (`if (api->setup)
    /// api->setup(sc);` — the `Option` seat IS the ground null-check). The
    /// ground `assert(api)` rides the house `is_null()` guard.
    pub fn setup_search_engine(api: *const c_void, sc: *mut c_void) {
        // Ground: mpse_manager.cc:88-93 — if (api->setup) api->setup(sc);
        if api.is_null() {
            return;
        }
        // SAFETY: `api` is non-null and is a valid `&MpseApi` (the seat
        // law: the caller vends the seat from a registered plugin record).
        unsafe {
            let api_ref = &*(api as *const MpseApi);
            if let Some(setup) = api_ref.setup {
                setup(sc as *mut SnortConfig);
            }
        }
    }

    /// `start_search_engine` (mpse_manager.h:49).
    /// Ground: mpse_manager.cc:95-100
    /// Calls api->start() if available.
    ///
    /// P2o: the guarded call-through lands (`if (api->start) api->start();`
    /// — the `Option` seat IS the ground null-check). The ground
    /// `assert(api)` rides the house `is_null()` guard.
    pub fn start_search_engine(api: *const c_void) {
        // Ground: mpse_manager.cc:95-100 — if (api->start) api->start();
        if api.is_null() {
            return;
        }
        // SAFETY: `api` is non-null and is a valid `&MpseApi` (the seat
        // law: the caller vends the seat from a registered plugin record).
        unsafe {
            let api_ref = &*(api as *const MpseApi);
            if let Some(start) = api_ref.start {
                start();
            }
        }
    }

    /// `stop_search_engine` (mpse_manager.h:50).
    /// Ground: mpse_manager.cc:102-107
    /// Calls api->stop() if available.
    ///
    /// P2o: the guarded call-through lands (`if (api->stop) api->stop();`
    /// — the `Option` seat IS the ground null-check). The ground
    /// `assert(api)` rides the house `is_null()` guard.
    pub fn stop_search_engine(api: *const c_void) {
        // Ground: mpse_manager.cc:102-107 — if (api->stop) api->stop();
        if api.is_null() {
            return;
        }
        // SAFETY: `api` is non-null and is a valid `&MpseApi` (the seat
        // law: the caller vends the seat from a registered plugin record).
        unsafe {
            let api_ref = &*(api as *const MpseApi);
            if let Some(stop) = api_ref.stop {
                stop();
            }
        }
    }

    /// `is_async_capable` (mpse_manager.h:51).
    /// Ground: mpse_manager.cc:109-113
    /// Returns `(api->flags & MPSE_ASYNC) != 0`.
    ///
    /// Ground: `assert(api);` — the Rust face rides the house `is_null()`
    /// guard (returns false for a null api; the release build would panic
    /// on `assert!`).
    pub fn is_async_capable(api: *const MpseApi) -> bool {
        if api.is_null() {
            return false;
        }
        unsafe { ((*api).flags & MPSE_ASYNC) != 0 }
    }

    /// `is_regex_capable` (mpse_manager.h:52).
    /// Ground: mpse_manager.cc:115-119
    /// Returns `(api->flags & MPSE_REGEX) != 0`.
    ///
    /// Ground: `assert(api);` — the Rust face rides the house `is_null()`
    /// guard.
    pub fn is_regex_capable(api: *const MpseApi) -> bool {
        if api.is_null() {
            return false;
        }
        unsafe { ((*api).flags & MPSE_REGEX) != 0 }
    }

    /// `parallel_compiles` (mpse_manager.h:53).
    /// Ground: mpse_manager.cc:127-131
    /// Returns `(api->flags & MPSE_MTBLD) != 0`.
    ///
    /// Ground: `assert(api);` — the Rust face rides the house `is_null()`
    /// guard.
    pub fn parallel_compiles(api: *const MpseApi) -> bool {
        if api.is_null() {
            return false;
        }
        unsafe { ((*api).flags & MPSE_MTBLD) != 0 }
    }

    /// `is_poll_capable` (mpse_manager.h:54).
    /// Ground: mpse_manager.cc:121-125
    /// Returns `(api->poll) != 0`.
    ///
    /// Ground: `assert(api);` — the Rust face rides the house `is_null()`
    /// guard. The C `return (api->poll)` rides the `poll` Option seat
    /// (`.is_some()` — the None arm IS the ground null arm).
    pub fn is_poll_capable(api: *const MpseApi) -> bool {
        if api.is_null() {
            return false;
        }
        unsafe { (*api).poll.is_some() }
    }

    /// `print_mpse_summary` (mpse_manager.h:55).
    /// Ground: mpse_manager.cc:74-79
    /// Calls api->print() if available.
    pub fn print_mpse_summary(_api: *const c_void) {
        // Stub: pending PluginManager integration
    }

    /// `print_search_engine_stats` (mpse_manager.h:56).
    pub fn print_search_engine_stats() {
        // Stub: C integration point.
    }
}