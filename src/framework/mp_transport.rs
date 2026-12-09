//! `framework/mp_transport.h` (111 L, md5 `39774776c97587f0a594e9155d951e4d`).
//!
//! The multiprocessing transport interfaces for Snort.
//! Ground: `/opt/data/snort3-src/src/framework/mp_transport.h`.
//!
//! Deviations:
//! - The C `MPTransport` class and related interfaces — the Rust landing integrates these into this module.
//! - `SnortConfig`, `Packet`, `Pipe` — folded as raw pointers or omitted per the KD sections.

use std::os::raw::c_void;

/// `MPTransport` (mp_transport.h:...).
pub struct MPTransport {
    // Stub: C integration point.
}

impl MPTransport {
    pub fn new() -> Self {
        Self {}
    }
}
