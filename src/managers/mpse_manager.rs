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
//! `get_module`/`ctor` legs (cc:56-63), and the guarded
//! `activate`/`setup`/`start`/`stop` call-throughs (cc:81-107).
//!
//! P2p: the engine-vtable unit — the engine seat is the FAT
//! `Option<*mut dyn MpseBase>` (the Rust mirror of the C++ vtable) instead
//! of the erased `*mut c_void`, so `MpseBase::set_api`/`get_api`
//! (mpse.h:111-:112, the non-virtual inline accessors over the private
//! `api` member h:120) are object-dispatchable with NO concrete downcast
//! and NO new dependency direction (the manager only ever sees the
//! `MpseBase` trait). `get_search_engine`'s `eng->set_api(api)` leg (cc:61)
//! and `delete_search_engine`'s `eng->get_api()`/`api->dtor(eng)` leg
//! (cc:65-:69) now LAND.

use std::os::raw::c_void;
use crate::framework::module::Module;
use crate::framework::mpse::{MpseApi, MpseBase, MPSE_ASYNC, MPSE_REGEX, MPSE_MTBLD};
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
    /// P2p: the dtor leg LANDS. The engine seat is the FAT
    /// `Option<*mut dyn MpseBase>` (the Rust mirror of the C++ vtable), so
    /// `MpseBase::get_api()` (mpse.h:112) is object-dispatchable through
    /// the trait vtable with no concrete downcast — the manager never
    /// depends on the concrete engines. Ground:
    /// `const MpseApi* api = eng->get_api(); api->dtor(eng);` (cc:66-:67).
    /// The ground has no null-guards here; the Rust face rides the house
    /// `is_null()` guard posture (the U34 header block) — a null seat, a
    /// null api, or a null dtor seat all fold to a no-op (the ground would
    /// deref null).
    pub fn delete_search_engine(eng: Option<*mut dyn MpseBase>) {
        if let Some(e) = eng {
            // SAFETY: `e` is the live engine seat. `get_api()` reads the
            // private `api` member the ctor/`set_api` stored (mpse.h:112/
            // :120); the dtor leg rides the api's `dtor` seat, which frees
            // the boxed engine (the `acf_dtor`/`bnfa_dtor` pair).
            unsafe {
                let api = (*e).get_api();
                if !api.is_null() {
                    if let Some(dtor) = (*api).dtor {
                        dtor(Some(e));
                    }
                }
            }
        }
    }

    /// `get_search_engine` (mpse_manager.h:44-45).
    /// Ground: mpse_manager.cc:56-63
    /// Creates a new search engine via api->ctor.
    ///
    /// P2p: the `get_module(api->base.name)` (plugin_manager.rs:604),
    /// `api->ctor(sc, mod, agent)` (the `MpseNewFunc` seat, framework/
    /// mpse.rs:153) AND `eng->set_api(api)` (cc:61) legs ALL land. The
    /// ctor returns the FAT engine seat `Option<*mut dyn MpseBase>`, so
    /// `MpseBase::set_api` (framework/mpse.rs:332) is object-dispatchable
    /// through the trait vtable — no concrete downcast, and the manager
    /// never depends on the concrete engines.
    ///
    /// The ground has no null-guards here (it derefs `api` and calls the
    /// ctor unconditionally, cc:59-:61); the Rust face rides the house
    /// `is_null()` guard posture (the release-build guard, cited per the
    /// U34 header block) — null api / null name / null ctor seat / a null
    /// ctor result all fold to `None`, the ground's own null-arm result.
    pub fn get_search_engine(
        sc: *const c_void,
        api: *const c_void,
        agent: *const c_void,
    ) -> Option<*mut dyn MpseBase> {
        if api.is_null() {
            return None;
        }
        // SAFETY: `api` is non-null and is a valid `&MpseApi` (the seat
        // law: the caller — e.g. mpse_batch.rs:245 — vends the seat from
        // a registered plugin record, the same type the ground passes).
        unsafe {
            // Ground cc:59: Module* mod = PluginManager::get_module(api->base.name);
            let api_ref = &*(api as *const MpseApi);
            let name = match api_ref.base.name {
                Some(n) => n,
                None => return None,
            };
            let module = PluginManager::get_module(name);
            // Ground cc:60: Mpse* eng = api->ctor(sc, mod, agent);
            let ctor = match api_ref.ctor {
                Some(c) => c,
                None => return None,
            };
            let eng = ctor(
                sc as *const SnortConfig,
                module as *const Module,
                agent as *const MpseAgent,
            );
            // Ground cc:61: eng->set_api(api); — P2p: the FAT seat makes
            // this object-dispatchable (no concrete downcast). `api` is the
            // non-null MpseApi the caller vends; set_api stores it on the
            // engine (mpse.h:111-:112).
            if let Some(e) = eng {
                (*e).set_api(api as *const MpseApi);
                Some(e)
            } else {
                None
            }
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

    /// P2t: the search-api BRIDGE face — the safe read of a raw
    /// `*const MpseApi` seat into the `MpseApiFace` carrier the rule-group
    /// ladder reads. Ground: the C ladder reads `sc->fast_pattern_config->
    /// get_search_api()` (a raw `Mpse*`) and hands it straight to
    /// `MpseManager::is_regex_capable` / `parallel_compiles` / the engine
    /// ctor (fp_create.cc:504-511) — NO carrier conversion, because C++
    /// passes the pointer. The Rust ladder reads an `Option<Rc<MpseApiFace>>`
    /// off `FP_FP_CONFIG` (fp_create.rs:1237/:3166), so the boot must
    /// convert the raw seat once. This face rides the SAME `is_null()`
    /// guard posture as the capability faces above (the None arm == the
    /// ground null arm): a null `api` yields `None` (the ladder's
    /// `has_api == false` face), a non-null seat yields the name + the two
    /// capability bits the ladder reads. The `unsafe` read of the raw
    /// `MpseApi` seat lives HERE (this module already rides `unsafe` over
    /// the raw seats at :333 etc.) — the `fp_create.rs` landing carries a
    /// ZERO-`unsafe` parity pin (fpcs_parity_test.rs:216), so the conversion
    /// is hosted here, cited ONCE (the one-home law).
    pub fn api_face_from_raw(api: *const MpseApi) -> Option<crate::detection::fp_create::MpseApiFace> {
        if api.is_null() {
            return None;
        }
        // SAFETY: `api` is a live `MpseApi` seat vended by `get_search_api`
        // (the PluginManager-registered engine) or a test-built static; the
        // null arm above carries the ground `assert(api)` null case.
        let face = unsafe {
            let base = &(*api).base;
            crate::detection::fp_create::MpseApiFace {
                name: base.name.unwrap_or("").to_string(),
                regex_capable: ((*api).flags & MPSE_REGEX) != 0,
                parallel_compiles: ((*api).flags & MPSE_MTBLD) != 0,
            }
        };
        Some(face)
    }
}