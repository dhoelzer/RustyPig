//! `pub_sub/detection_events.h` (76 L, md5 `252df5e36c3ea2da9278546792392e0e`).
//!
//! Detection events.
//! Ground: `/opt/data/snort3-src/src/pub_sub/detection_events.h`.
//!
//! Deviations:
//! - The C `IpsRuleEvent` class inherits from `DataEvent` and `Event` — folded as raw pointer per the KD sections.
//! - `Event` — folded as raw pointer per the KD sections.

use std::os::raw::c_void;

/// `DetectionEventIds` (detection_events.h:26-34).
/// Detection event IDs.
pub struct DetectionEventIds {
    // Stub: C integration point.
}

/// `IpsRuleEvent` (detection_events.h:38-50).
/// IPS rule event.
pub struct IpsRuleEvent {
    // Stub: C integration point.
}

impl IpsRuleEvent {
    // Stub: C integration point.
}
