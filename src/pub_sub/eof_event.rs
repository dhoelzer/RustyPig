//! `pub_sub/eof_event.h` (42 L, md5 `860ce7b8bb9c5492d1ca5d7536113170`).
//!
//! EOF event.
//! Ground: `/opt/data/snort3-src/src/pub_sub/eof_event.h`.
//!
//! Deviations:
//! - The C `EofEvent` class inherits from `DataEvent` — folded as raw pointer per the KD sections.
//! - `Packet` — folded as raw pointer per the KD sections.

use std::os::raw::c_void;

/// `EofEvent` (eof_event.h:24-38).
/// EOF event.
pub struct EofEvent {
    // Stub: C integration point.
}

impl EofEvent {
    // Stub: C integration point.
}
