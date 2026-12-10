//! `managers/so_manager.h` (47 L, md5 `99232462f717ecbb367df0831e54e171`).
//!
//! Factory for shared object rules. Runtime is same as for text rules.
//! Ground: `/opt/data/snort3-src/src/managers/so_manager.h`.
//!
//! Deviations:
//! - The C `SoManager` class — the Rust landing integrates this into this module.
//! - `SoApi`, `PluginPtr`, `SoEvalFunc` — folded as raw pointers per the KD sections.
//! - `PlugInterface` — folded as raw pointer per the KD sections.

use std::os::raw::c_void;

/// `SoManager` (so_manager.h:26-38).
/// Factory for shared object rules.
pub struct SoManager {
    // Stub: C integration point.
}

impl SoManager {
    /// `get_interface` (so_manager.h:29).
    pub fn get_interface(_api: *const c_void) -> *mut c_void {
        // Stub: C integration point.
        std::ptr::null_mut()
    }

    /// `dump_rule_stubs` (so_manager.h:31).
    pub fn dump_rule_stubs() {
        // Stub: C integration point.
    }

    /// `get_so_rule` (so_manager.h:34).
    pub fn get_so_rule(_soid: *const i8) -> *const i8 {
        // Stub: C integration point.
        std::ptr::null()
    }

    /// `get_so_eval` (so_manager.h:35).
    pub fn get_so_eval(_soid: *const i8, _so: *const i8, _data: *mut *mut c_void) -> *mut c_void {
        // Stub: C integration point.
        std::ptr::null_mut()
    }

    /// `delete_so_data` (so_manager.h:36).
    pub fn delete_so_data(_plugin_ptr: *mut c_void, _data: *mut c_void) {
        // Stub: C integration point.
    }

    /// `rule_to_hex` (so_manager.h:38).
    pub fn rule_to_hex(_file: *const i8) {
        // Stub: C integration point.
    }

    /// `rule_to_text` (so_manager.h:39).
    pub fn rule_to_text(_file: *const i8) {
        // Stub: C integration point.
    }
}
