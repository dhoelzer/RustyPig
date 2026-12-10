//! `pub_sub/quic_events.h` (68 L, md5 `63f9e77510567fa066e80836f9512e46`).
//!
//! QUIC events.
//! Ground: `/opt/data/snort3-src/src/pub_sub/quic_events.h`.
//!
//! Deviations:
//! - The C `QuicEvent` class inherits from `DataEvent` — folded as raw pointer per the KD sections.
//! - `Packet` — folded as raw pointer per the KD sections.

use std::os::raw::c_void;

/// `QuicEvent` (quic_events.h:25-63).
/// QUIC event.
pub struct QuicEvent {
    // Stub: C integration point.
}

impl QuicEvent {
    // Stub: C integration point.
}
