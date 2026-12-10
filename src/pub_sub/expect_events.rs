//! `pub_sub/expect_events.h` (85 L, md5 `bbfc30d06c608b80610909a682c8539f`).
//!
//! Expect events.
//! Ground: `/opt/data/snort3-src/src/pub_sub/expect_events.h`.
//!
//! Deviations:
//! - The C `ExpectEvent` class inherits from `DataEvent` — folded as raw pointer per the KD sections.
//! - `Packet` — folded as raw pointer per the KD sections.

use std::os::raw::c_void;

/// `ExpectEvent` (expect_events.h:25-80).
/// Expect event.
pub struct ExpectEvent {
    // Stub: C integration point.
}

impl ExpectEvent {
    // Stub: C integration point.
}
