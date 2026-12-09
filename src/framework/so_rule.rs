//! `framework/so_rule.h` (75 L, md5 `6c34d91615a29bf00acbd86448435978`).
//!
//! The SO rule interfaces for Snort.
//!
//! Deviations:
//! - The C SO rule interfaces — the Rust landing integrates these into this module.
//! - `SnortConfig`, `Packet` — folded as raw pointers or omitted per the KD sections.

use std::os::raw::c_void;

/// `SoRule` (the header's rule face).
pub struct SoRule {
    // Stub: C integration point.
}

impl SoRule {
    pub fn new() -> Self {
        Self {}
    }
}
