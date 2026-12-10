//! `managers/action_manager.h` (64 L, md5 `f7c47bd660ff4bbdd9ab03a894d08670`).
//!
//! Factory for IpsActions. Also manages their associated action queue,
//! which is just a single response deferred until end of current packet processing.
//! Ground: `/opt/data/snort3-src/src/managers/action_manager.h`.
//!
//! Deviations:
//! - The C `ActionManager` class — the Rust landing integrates this into this module.
//! - `SnortConfig`, `Packet`, `IpsAction`, `ActionApi`, `Module`, `IpsPolicy` — folded as raw pointers per the KD sections.
//! - `PlugInterface` — folded as raw pointer per the KD sections.

use std::os::raw::c_void;

/// `ActionManager` (action_manager.h:40-58).
/// Factory for IpsActions.
pub struct ActionManager {
    // Stub: C integration point.
}

impl ActionManager {
    /// `get_interface` (action_manager.h:43).
    pub fn get_interface(_api: *const c_void) -> *mut c_void {
        // Stub: C integration point.
        std::ptr::null_mut()
    }

    /// `new_config` (action_manager.h:45).
    pub fn new_config(_config: *mut c_void) {
        // Stub: C integration point.
    }

    /// `delete_config` (action_manager.h:46).
    pub fn delete_config(_config: *mut c_void) {
        // Stub: C integration point.
    }

    /// `initialize_policies` (action_manager.h:48).
    pub fn initialize_policies(_config: *mut c_void) {
        // Stub: C integration point.
    }

    /// `instantiate_action_with_param` (action_manager.h:50-51).
    pub fn instantiate_action_with_param(
        _action_name: *const i8,
        _param: *const i8,
        _value: *const i8,
        _config: *mut c_void,
    ) -> *mut c_void {
        // Stub: C integration point.
        std::ptr::null_mut()
    }

    /// `get_action_string` (action_manager.h:53).
    pub fn get_action_string(_type: u32) -> *const i8 {
        // Stub: C integration point.
        std::ptr::null()
    }

    /// `get_action_type` (action_manager.h:54).
    pub fn get_action_type(_name: *const i8) -> u32 {
        // Stub: C integration point.
        0
    }

    /// `get_max_action_types` (action_manager.h:55).
    pub fn get_max_action_types() -> u32 {
        // Stub: C integration point.
        0
    }

    /// `get_action_priorities` (action_manager.h:56).
    pub fn get_action_priorities(_verbose: bool) -> *const i8 {
        // Stub: C integration point.
        std::ptr::null()
    }
}
