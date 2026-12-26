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

use std::os::raw::c_void;
use crate::framework::mpse::{MpseApi, MPSE_ASYNC, MPSE_REGEX, MPSE_MTBLD};
use crate::managers::plug_interface::PlugInterface;
use crate::managers::plugin_manager::PluginManager;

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
        // `Option<MpseExeFunc>` — `.is_some()` is the ground null-check
        // (the call-through itself is un-landed; the plugin-registration
        // leg U9b installs the fn seat).
        let api = base as *const MpseApi;
        unsafe {
            if (*api).init.is_some() {
                // C: api->init(); — the fn-pointer call-through is un-landed
                // (the Option seat rides as a cited no-op).
            }
        }
        api
    }

    /// `delete_search_engine` (mpse_manager.h:42).
    /// Ground: mpse_manager.cc:65-69
    /// Calls api->dtor(eng).
    pub fn delete_search_engine(_mpse: *mut c_void) {
        // Ground: const MpseApi* api = eng->get_api(); api->dtor(eng);
        // Stub: pending PluginManager integration
    }

    /// `get_search_engine` (mpse_manager.h:44-45).
    /// Ground: mpse_manager.cc:56-63
    /// Creates a new search engine via api->ctor.
    pub fn get_search_engine(
        _sc: *const c_void,
        _api: *const c_void,
        _agent: *const c_void,
    ) -> *mut c_void {
        // Ground: Module* mod = PluginManager::get_module(api->base.name);
        //         Mpse* eng = api->ctor(sc, mod, agent);
        //         eng->set_api(api);
        //         return eng;
        // Stub: pending PluginManager integration
        std::ptr::null_mut()
    }

    /// `activate_search_engine` (mpse_manager.h:47).
    /// Ground: mpse_manager.cc:81-86
    /// Calls api->activate(sc) if available.
    pub fn activate_search_engine(_api: *const c_void, _sc: *mut c_void) {
        // Stub: pending PluginManager integration
    }

    /// `setup_search_engine` (mpse_manager.h:48).
    /// Ground: mpse_manager.cc:88-93
    /// Calls api->setup(sc) if available.
    pub fn setup_search_engine(_api: *const c_void, _sc: *mut c_void) {
        // Stub: pending PluginManager integration
    }

    /// `start_search_engine` (mpse_manager.h:49).
    /// Ground: mpse_manager.cc:95-100
    /// Calls api->start() if available.
    pub fn start_search_engine(_api: *const c_void) {
        // Stub: pending PluginManager integration
    }

    /// `stop_search_engine` (mpse_manager.h:50).
    /// Ground: mpse_manager.cc:102-107
    /// Calls api->stop() if available.
    pub fn stop_search_engine(_api: *const c_void) {
        // Stub: pending PluginManager integration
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