//! `pub_sub/ssl_events.h` (95 L, md5 `8be83bd1d3c68c3ec45f5c9ea0377317`).
//!
//! SSL events.
//! Ground: `/opt/data/snort3-src/src/pub_sub/ssl_events.h`.
//!
//! Deviations:
//! - The C `SslEvent` class inherits from `DataEvent` — folded as raw pointer per the KD sections.
//! - `Packet` — folded as raw pointer per the KD sections.

use std::os::raw::c_void;

/// `SslEvent` (ssl_events.h:25-90).
/// SSL event.
pub struct SslEvent {
    // Stub: C integration point.
}

impl SslEvent {
    // Stub: C integration point.
}
