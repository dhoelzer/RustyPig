//! `pub_sub/http_request_body_event.h` (61 L, md5 `42ce27b8848a10fa2e6d3b32ea0c9db5`).
//!
//! HTTP request body event.
//! Ground: `/opt/data/snort3-src/src/pub_sub/http_request_body_event.h`.
//!
//! Deviations:
//! - The C `HttpRequestBodyEvent` class inherits from `DataEvent` — folded as raw pointer per the KD sections.
//! - `Packet` — folded as raw pointer per the KD sections.

use std::os::raw::c_void;

/// `HttpRequestBodyEvent` (http_request_body_event.h:25-55).
/// HTTP request body event.
pub struct HttpRequestBodyEvent {
    // Stub: C integration point.
}

impl HttpRequestBodyEvent {
    // Stub: C integration point.
}
