//! `framework/plugins.h` (50 L, md5 `3fd8ef63b4a2bf100fab57f64067975a`).
//!
//! The plugin registration interfaces for Snort.
//! Ground: `/opt/data/snort3-src/src/framework/plugins.h`.
//!
//! Deviations:
//! - The C plugin interfaces — the Rust landing integrates these into this module.
//! - `SnortConfig`, `Packet` — folded as raw pointers or omitted per the KD sections.

use std::os::raw::c_void;

/// `plugins` (plugins.h:...).
pub struct Plugins {
    // Stub: C integration point.
}

impl Plugins {
    pub fn new() -> Self {
        Self {}
    }
}
