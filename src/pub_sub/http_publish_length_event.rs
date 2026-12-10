//! `pub_sub/http_publish_length_event.h` (80 L, md5 `17d7ef8c3cd69201ffbf031c5be2a1ff`).
//!
//! HTTP publish length event.
//! Ground: `/opt/data/snort3-src/src/pub_sub/http_publish_length_event.h`.
//!
//! Deviations:
//! - The C `HttpPublishLengthEvent` class inherits from `DataEvent` — folded as raw pointer per the KD sections.
//! - `Packet` — folded as raw pointer per the KD sections.

use std::os::raw::c_void;

/// `HttpPublishLengthEvent` (http_publish_length_event.h:25-75).
/// HTTP publish length event.
pub struct HttpPublishLengthEvent {
    // Stub: C integration point.
}

impl HttpPublishLengthEvent {
    // Stub: C integration point.
}
