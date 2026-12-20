//! `managers/plugin.h` (56 L, md5 `4c2ea065852120a2144c06d5382c272b`).
//!
//! Encapsulates lib, API, and module.
//! Ground: `/opt/data/snort3-src/src/managers/plugin.h`.
//!
//! Deviations:
//! - The C `Plugin` struct — the Rust landing integrates this into this module.
//! - `BaseApi`, `Module`, `LuaApi`, `PlugInterface` — folded as raw pointers per the KD sections.

use std::os::raw::c_void;

/// `Plugin` (plugin.h:33-45).
/// Encapsulates lib, API, and module.
pub struct Plugin {
    /// `source` (plugin.h:35).
    pub source: String,
    /// `type` (plugin.h:36).
    pub type_: *const i8,
    /// `handle` (plugin.h:38).
    pub handle: *mut c_void,
    /// `api` (plugin.h:39).
    pub api: *const c_void,
    /// `mod` (plugin.h:40).
    pub mod_: *mut c_void,
    /// `luapi` (plugin.h:41).
    pub luapi: *mut c_void,
    /// `pin` (plugin.h:42).
    pub pin: *mut c_void,
    /// U51: the concrete-type deleter for `pin` (ground `delete pin` at
    /// plugin_manager.cc:172 is polymorphic via the `PlugInterface` vtable;
    /// the Rust pin is a thin `*mut c_void`, so each registration site stores
    /// a `Box::from_raw`-based deleter for its concrete wrapper type). Set to
    /// `None` when no pin is boxed. `~Plugin` (plugin_manager.cc:153-175) calls
    /// `pin->global_term()` then `delete pin`; this mirrors that.
    pub pin_deleter: Option<unsafe fn(*mut c_void)>,
}

impl Plugin {
    /// `setup` (plugin.h:46).
    /// Ground: plugin.cc:145-151
    pub fn setup(
        &mut self,
        type_: *const i8,
        src: *const i8,
        handle: *mut c_void,
        api: *const c_void,
    ) {
        self.type_ = type_;
        self.source = if src.is_null() {
            String::new()
        } else {
            unsafe { std::ffi::CStr::from_ptr(src) }.to_string_lossy().to_string()
        };
        self.handle = handle;
        self.api = api;
    }

    /// `get_name` (plugin.h:48).
    /// Ground: plugin_manager.cc:153-156
    pub fn get_name(&self) -> *const i8 {
        // Ground: return mod ? mod->get_name() : api->name;
        // Phase 1: stub — Module::get_name and BaseApi::name not yet ported
        std::ptr::null()
    }

    /// `get_help` (plugin.h:49).
    /// Ground: plugin_manager.cc:158-161
    pub fn get_help(&self) -> *const i8 {
        // Ground: return mod ? mod->get_help() : api->help;
        // Phase 1: stub — Module::get_help and BaseApi::help not yet ported
        std::ptr::null()
    }
}

/// U51: `Plugin::~Plugin` (plugin_manager.cc:153-175).
///
/// Ground (verbatim, abridged to the pin/luapi legs):
/// ```text
/// Plugin::~Plugin()
/// {
///     if ( !api ) delete mod;
///     else { if ( api->mod_dtor ) api->mod_dtor(mod); }
///     {
///         if ( pin ) pin->global_term();
///     }
///     delete pin;      // :172 — polymorphic via PlugInterface vtable
///     delete luapi;
///     ...
/// }
/// ```
///
/// The `mod`/`mod_dtor`, `global_term`, and `luapi` legs are NOT ported
/// (CITED-DEV):
/// - `global_term` is a no-op stub on `PlugInterface` today (plug_interface.rs:38),
///   so calling it is unobservable; AND two of the eleven pin types (`ActionClass`,
///   `Output`) do NOT embed `PlugInterface` first, so casting the thin pin to
///   `*mut PlugInterface` and writing through it would be type-unsafe. The leg is
///   deferred until `PlugInterface` becomes a real trait with safe downcast.
/// - `mod`/`mod_dtor` and `luapi` drive the Module/Lua runtime (WALLED).
///
/// The pin FREE leg IS landed: each registration site stores a concrete-type
/// `pin_deleter` (a `Box::from_raw` for its wrapper type), and `Drop` runs it —
/// the Rust stand-in for the ground's polymorphic `delete pin` (:172). This closes
/// the per-plugin pin leak that existed since U39.
impl Drop for Plugin {
    fn drop(&mut self) {
        // ground :172 — delete pin (polymorphic; Rust: concrete deleter)
        if let Some(del) = self.pin_deleter {
            if !self.pin.is_null() {
                unsafe { del(self.pin); }
            }
        }
        // ground :168-170 — if ( pin ) pin->global_term();  (no-op stub + type-unsafe for
        //   ActionClass/Output; deferred — see doc)
        // ground :173 — delete luapi (WALLED: luapi is always null today)
        // ground :155-160 — delete mod / mod_dtor (WALLED: Module runtime)
    }
}
