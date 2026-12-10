//! `pub_sub/reputation_events.h` (69 L, md5 `db782418180d65434b9f36dcd13ba49a`).
//!
//! Reputation events.
//! Ground: `/opt/data/snort3-src/src/pub_sub/reputation_events.h`.
//!
//! Deviations:
//! - The C `ReputationEvent` class inherits from `DataEvent` — folded as raw pointer per the KD sections.
//! - `Packet` — folded as raw pointer per the KD sections.

use std::os::raw::c_void;

/// `ReputationEvent` (reputation_events.h:25-64).
/// Reputation event.
pub struct ReputationEvent {
    // Stub: C integration point.
}

impl ReputationEvent {
    // Stub: C integration point.
}
