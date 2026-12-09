//! `framework/mp_data_bus.h` (224 L, md5 `924b57040b11b89cd8d874d3a1ec9dee`).
//!
//! The multiprocessing data bus interfaces for Snort.
//! Ground: `/opt/data/snort3-src/src/framework/mp_data_bus.h`.
//!
//! Deviations:
//! - The C `MpDataBus` class and related interfaces — the Rust landing integrates these into this module.
//! - `SnortConfig`, `Packet`, `Pipe` — folded as raw pointers or omitted per the KD sections.

use std::os::raw::c_void;

/// `MpDataBus` (mp_data_bus.h:...).
pub struct MpDataBus {
    // Stub: C integration point.
}

impl MpDataBus {
    pub fn new() -> Self {
        Self {}
    }
}
