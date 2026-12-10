//! `pub_sub/opportunistic_tls_event.h` (52 L, md5 `4de51768d1523107791cebfb250c71c2`).
//!
//! Opportunistic TLS event.
//! Ground: `/opt/data/snort3-src/src/pub_sub/opportunistic_tls_event.h`.
//!
//! Deviations:
//! - The C `OpportunisticTlsEvent` class inherits from `DataEvent` — folded as raw pointer per the KD sections.
//! - `Packet` — folded as raw pointer per the KD sections.

use std::os::raw::c_void;

/// `OpportunisticTlsEvent` (opportunistic_tls_event.h:24-48).
/// Opportunistic TLS event.
pub struct OpportunisticTlsEvent {
    // Stub: C integration point.
}

impl OpportunisticTlsEvent {
    // Stub: C integration point.
}
