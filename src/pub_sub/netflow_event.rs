//! `pub_sub/netflow_event.h` (70 L, md5 `962bbd64eb752005c6b1db95f61359b9`).
//!
//! Netflow event.
//! Ground: `/opt/data/snort3-src/src/pub_sub/netflow_event.h`.
//!
//! Deviations:
//! - The C `NetflowEvent` class inherits from `DataEvent` — folded as raw pointer per the KD sections.
//! - `Packet` — folded as raw pointer per the KD sections.

use std::os::raw::c_void;

/// `NetflowEvent` (netflow_event.h:25-65).
/// Netflow event.
pub struct NetflowEvent {
    // Stub: C integration point.
}

impl NetflowEvent {
    // Stub: C integration point.
}
