//! `pub_sub/shadowtraffic_aggregator.h` (86 L, md5 `660a4e51c504cc1afcb3d270c7937bb2`).
//!
//! Shadow traffic aggregator.
//! Ground: `/opt/data/snort3-src/src/pub_sub/shadowtraffic_aggregator.h`.
//!
//! Deviations:
//! - The C `ShadowTrafficAggregator` class inherits from `DataEvent` — folded as raw pointer per the KD sections.
//! - `Packet` — folded as raw pointer per the KD sections.

use std::os::raw::c_void;

/// `ShadowTrafficAggregator` (shadowtraffic_aggregator.h:25-80).
/// Shadow traffic aggregator.
pub struct ShadowTrafficAggregator {
    // Stub: C integration point.
}

impl ShadowTrafficAggregator {
    // Stub: C integration point.
}
