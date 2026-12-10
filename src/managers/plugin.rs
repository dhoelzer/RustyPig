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
    pub fn setup(
        &mut self,
        _type: *const i8,
        _src: *const i8,
        _handle: *mut c_void,
        _api: *const c_void,
    ) {
        // Stub: C integration point.
    }

    /// `get_name` (plugin.h:48).
    pub fn get_name(&self) -> *const i8 {
        // Stub: C integration point.
        std::ptr::null()
    }

    /// `get_help` (plugin.h:49).
    pub fn get_help(&self) -> *const i8 {
        // Stub: C integration point.
        std::ptr::null()
    }
}
