//! `framework/so_rule.h` (75 L, md5 `6c34d91615a29bf00acbd86448435978`).
//!
//! The SO rule interfaces for Snort.
//!
//! Deviations:
//! - The C SO rule interfaces — the Rust landing integrates these into this module.
//! - `SnortConfig`, `Packet` — folded as raw pointers or omitted per the KD sections.
//! - `BaseApi`, `IpsOption`, `Cursor` — folded as raw pointers per the KD sections.

use std::os::raw::c_void;

/// `SOAPI_VERSION` (so_rule.h:41).
pub const SOAPI_VERSION: u32 = (1 << 16) | 2;

/// `SoApi` (so_rule.h:55-72).
/// API structure for SO (shared object) rules.
#[derive(Default)]
pub struct SoApi {
    pub base: *mut c_void,  // BaseApi
    pub rule: *const u8,
    pub length: u32,
    pub pinit: Option<unsafe extern "C" fn()>,
    pub pterm: Option<unsafe extern "C" fn()>,
    pub tinit: Option<unsafe extern "C" fn()>,
    pub tterm: Option<unsafe extern "C" fn()>,
    pub ctor: Option<unsafe extern "C" fn(*const i8, *mut *mut c_void) -> Option<unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void) -> i32>>,
    pub dtor: Option<unsafe extern "C" fn(*mut c_void)>,
}

/// `SoRule` (the header's rule face).
/// SO rule = shared object rule; allows implementing arbitrary C++ for
/// detection below and beyond the text rule options.
pub struct SoRule {
    // Stub: C integration point.
}

impl SoRule {
    pub fn new() -> Self {
        Self {}
    }
}
