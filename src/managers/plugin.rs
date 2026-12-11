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
