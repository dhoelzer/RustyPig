//! `pub_sub/finalize_packet_event.h` (54 L, md5 `d579bf9055a1aa20761c1b121cf1ba38`).
//!
//! Finalize packet event.
//! Ground: `/opt/data/snort3-src/src/pub_sub/finalize_packet_event.h`.
//!
//! Deviations:
//! - The C `FinalizePacketEvent` class inherits from `DataEvent` — folded as raw pointer per the KD sections.
//! - `Packet` — folded as raw pointer per the KD sections.

use std::os::raw::c_void;

/// `FinalizePacketEvent` (finalize_packet_event.h:24-50).
/// Finalize packet event.
pub struct FinalizePacketEvent {
    // Stub: C integration point.
}

impl FinalizePacketEvent {
    // Stub: C integration point.
}
