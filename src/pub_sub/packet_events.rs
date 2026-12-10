//! `pub_sub/packet_events.h` (53 L, md5 `16f0a0060f10db8ba946d12a0df93c49`).
//!
//! Packet events.
//! Ground: `/opt/data/snort3-src/src/pub_sub/packet_events.h`.
//!
//! Deviations:
//! - The C `PacketEvent` class inherits from `DataEvent` — folded as raw pointer per the KD sections.
//! - `Packet` — folded as raw pointer per the KD sections.

use std::os::raw::c_void;

/// `PacketEvent` (packet_events.h:24-49).
/// Packet event.
pub struct PacketEvent {
    // Stub: C integration point.
}

impl PacketEvent {
    // Stub: C integration point.
}
