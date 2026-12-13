#![allow(dead_code)]  // Phase 8: structural port — ground-faithful fields/methods not all wired yet
//! `managers/plug_interface.h` (59 L, md5 `059152a00201e8ebb88dcdb37e8aeedb`).
//!
//! Plugin manager control point.
//! Ground: `/opt/data/snort3-src/src/managers/plug_interface.h`.
//!
//! Deviations:
//! - The C `PlugContext` and `PlugInterface` classes — the Rust landing integrates these into this module.
//! - `Module`, `SnortConfig` — folded as raw pointers per the KD sections.

use std::os::raw::c_void;

/// `PlugContext` (plug_interface.h:27-29).
/// Plugin context base class.
pub struct PlugContext {
    // Stub: C integration point.
}

/// `PlugInterface` (plug_interface.h:31-49).
/// Plugin manager control point.
pub struct PlugInterface {
    /// `instantiated` (plug_interface.h:47).
    pub instantiated: u32,
}

impl PlugInterface {
    /// Constructor (plug_interface.h:33).
    pub fn new() -> Self {
        PlugInterface { instantiated: 0 }
    }

    /// `global_init` (plug_interface.h:35).
    pub fn global_init(&mut self) {
        // Stub: C integration point.
    }

    /// `global_term` (plug_interface.h:36).
    pub fn global_term(&mut self) {
        // Stub: C integration point.
    }

    /// `thread_init` (plug_interface.h:38).
    pub fn thread_init(&mut self) {
        // Stub: C integration point.
    }

    /// `thread_term` (plug_interface.h:39).
    pub fn thread_term(&mut self) {
        // Stub: C integration point.
    }

    /// `instantiate` (plug_interface.h:41).
    pub fn instantiate(&mut self, _module: *mut c_void, _config: *mut c_void, _alias: *const i8) {
        // Stub: C integration point.
    }

    /// `get_context` (plug_interface.h:43).
    pub fn get_context(&mut self) -> *mut PlugContext {
        // Stub: C integration point.
        std::ptr::null_mut()
    }
}
