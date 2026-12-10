//! `managers/ips_manager.h` (64 L, md5 `63a397e21625af797852093202d2cc95`).
//!
//! Factory for IpsOptions. Runtime use of IpsOptions is via detection option tree.
//! Ground: `/opt/data/snort3-src/src/managers/ips_manager.h`.
//!
//! Deviations:
//! - The C `IpsManager` class — the Rust landing integrates this into this module.
//! - `IpsOption`, `IpsApi`, `Module`, `SnortConfig`, `OptTreeNode`, `RuleOptType` — folded as raw pointers per the KD sections.
//! - `PlugInterface` — folded as raw pointer per the KD sections.
//! - `SnortProtocolId` — folded as u32 per the KD sections.

use std::os::raw::c_void;

/// `IpsManager` (ips_manager.h:34-58).
/// Factory for IpsOptions.
pub struct IpsManager {
    // Stub: C integration point.
}

impl IpsManager {
    /// `get_interface` (ips_manager.h:37).
    pub fn get_interface(_api: *const c_void) -> *mut c_void {
        // Stub: C integration point.
        std::ptr::null_mut()
    }

    /// `release_plugins` (ips_manager.h:38).
    pub fn release_plugins() {
        // Stub: C integration point.
    }

    /// `instantiate` (ips_manager.h:39).
    pub fn instantiate(_api: *const c_void, _module: *mut c_void, _config: *mut c_void) {
        // Stub: C integration point.
    }

    /// `option_begin` (ips_manager.h:41).
    pub fn option_begin(_config: *mut c_void, _key: *const i8, _proto_id: u32, _rule_id: u64) -> bool {
        // Stub: C integration point.
        true
    }

    /// `option_set` (ips_manager.h:43).
    pub fn option_set(_config: *mut c_void, _key: *const i8, _opt: *const i8, _val: *const i8) -> bool {
        // Stub: C integration point.
        true
    }

    /// `option_end` (ips_manager.h:45-46).
    pub fn option_end(
        _config: *mut c_void,
        _otn: *mut c_void,
        _proto_id: u32,
        _key: *const i8,
        _rule_opt_type: *mut u32,
    ) -> *mut c_void {
        // Stub: C integration point.
        std::ptr::null_mut()
    }

    /// `delete_option` (ips_manager.h:48).
    pub fn delete_option(_option: *mut c_void) {
        // Stub: C integration point.
    }

    /// `get_option_keyword` (ips_manager.h:49).
    pub fn get_option_keyword() -> *const i8 {
        // Stub: C integration point.
        std::ptr::null()
    }

    /// `get_option_api` (ips_manager.h:51).
    pub fn get_option_api(_keyword: *const i8) -> *const c_void {
        // Stub: C integration point.
        std::ptr::null()
    }

    /// `global_init` (ips_manager.h:53).
    pub fn global_init(_config: *const c_void) {
        // Stub: C integration point.
    }

    /// `global_term` (ips_manager.h:54).
    pub fn global_term(_config: *const c_void) {
        // Stub: C integration point.
    }

    /// `verify` (ips_manager.h:56).
    pub fn verify(_config: *mut c_void) -> bool {
        // Stub: C integration point.
        true
    }
}
