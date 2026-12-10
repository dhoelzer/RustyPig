//! `pub_sub/http_events.h` (75 L, md5 `298a8916ca3ff34b686d4e3a2db1946a`).
//!
//! HTTP events.
//! Ground: `/opt/data/snort3-src/src/pub_sub/http_events.h`.
//!
//! Deviations:
//! - The C `HttpEvent` class inherits from `DataEvent` — folded as raw pointer per the KD sections.
//! - `Packet` — folded as raw pointer per the KD sections.

use std::os::raw::c_void;

/// `HttpEvent` (http_events.h:25-70).
/// HTTP event.
pub struct HttpEvent {
    // Stub: C integration point.
}

impl HttpEvent {
    // Stub: C integration point.
}
