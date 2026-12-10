//! `pub_sub/rna_events.h` (56 L, md5 `27cf1787992bf94f3e01257d6182e2b7`).
//!
//! RNA events.
//! Ground: `/opt/data/snort3-src/src/pub_sub/rna_events.h`.
//!
//! Deviations:
//! - The C `RnaEvent` class inherits from `DataEvent` — folded as raw pointer per the KD sections.
//! - `Packet` — folded as raw pointer per the KD sections.

use std::os::raw::c_void;

/// `RnaEvent` (rna_events.h:24-51).
/// RNA event.
pub struct RnaEvent {
    // Stub: C integration point.
}

impl RnaEvent {
    // Stub: C integration point.
}
