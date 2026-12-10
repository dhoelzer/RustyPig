//! `managers/script_manager.h` (42 L, md5 `1a5c059c8b3bd49cec14def3fec98107`).
//!
//! Factory for Lua script plugins used for IpsOptions and Loggers implemented in Lua.
//! Runtime use is via the actual plugin type manager.
//! Ground: `/opt/data/snort3-src/src/managers/script_manager.h`.
//!
//! Deviations:
//! - The C `ScriptManager` class — the Rust landing integrates this into this module.
//! - `BaseApi` — folded as raw pointer per the KD sections.

use std::os::raw::c_void;

/// `ScriptManager` (script_manager.h:28-33).
/// Factory for Lua script plugins.
pub struct ScriptManager {
    // Stub: C integration point.
}

impl ScriptManager {
    /// `load_scripts` (script_manager.h:31).
    pub fn load_scripts(_paths: *const c_void) {
        // Stub: C integration point.
    }

    /// `get_chunk` (script_manager.h:33).
    pub fn get_chunk(_key: *const i8) -> *mut c_void {
        // Stub: C integration point.
        std::ptr::null_mut()
    }
}
