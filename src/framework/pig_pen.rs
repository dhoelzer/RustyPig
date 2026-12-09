//! `framework/pig_pen.h` (84 L, md5 `cee0f3d84418c991b48c8cbc71ae13c4`).
//!
//! The pigpen utility interfaces for Snort.
//! Ground: `/opt/data/snort3-src/src/framework/pig_pen.h`.
//!
//! Deviations:
//! - The C `PigPen` class and related interfaces — the Rust landing integrates these into this module.
//! - `SnortConfig`, `Packet` — folded as raw pointers or omitted per the KD sections.

use std::os::raw::c_void;

/// `PigPen` (pig_pen.h:...).
pub struct PigPen {
    // Stub: C integration point.
}

impl PigPen {
    pub fn new() -> Self {
        Self {}
    }
}
