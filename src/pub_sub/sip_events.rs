//! `pub_sub/sip_events.h` (137 L, md5 `0e423556e79af3c43dbaf66f67fd104c`).
//!
//! SIP events.
//! Ground: `/opt/data/snort3-src/src/pub_sub/sip_events.h`.
//!
//! Deviations:
//! - The C `SipEvent` class inherits from `DataEvent` — folded as raw pointer per the KD sections.
//! - `Packet` — folded as raw pointer per the KD sections.

use std::os::raw::c_void;

/// `SipEvent` (sip_events.h:25-132).
/// SIP event.
pub struct SipEvent {
    // Stub: C integration point.
}

impl SipEvent {
    // Stub: C integration point.
}
