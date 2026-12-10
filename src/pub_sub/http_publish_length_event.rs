//! `pub_sub/http_publish_length_event.h` (80 L, md5 `17d7ef8c3cd69201ffbf031c5be2a1ff`).
//!
//! HTTP publish length event.
//! Ground: `/opt/data/snort3-src/src/pub_sub/http_publish_length_event.h`.
//!
//! Deviations:
//! - `snort::DataEvent` base class (ground :33) — NOT landed (framework/data_bus.h not ported); folded as raw pointer.

use std::os::raw::c_void;

/// `HttpPublishLengthEvent` (http_publish_length_event.h:33-78).
/// Inherits from `snort::DataEvent` — base NOT landed.
/// All faces are implemented (no C dependencies).
pub struct HttpPublishLengthEvent {
    is_data_originates_from_client: bool, // (ground :70)
    publish_length: i32, // (ground :71)
    publish_body: bool, // (ground :72)
    publish_on_sse_event_boundary: bool, // (ground :73)
}

impl HttpPublishLengthEvent {
    /// Constructor (http_publish_length_event.h:35-38).
    pub fn new(is_data_originates_from_client: bool, publish_length: i32) -> Self {
        Self {
            is_data_originates_from_client,
            publish_length,
            publish_body: false,
            publish_on_sse_event_boundary: false,
        }
    }

    /// `is_data_from_client` (http_publish_length_event.h:40-41).
    pub fn is_data_from_client(&self) -> bool {
        self.is_data_originates_from_client
    }

    /// `get_publish_length` (http_publish_length_event.h:43).
    pub fn get_publish_length(&self) -> i32 {
        self.publish_length
    }

    /// `set_publish_length` (http_publish_length_event.h:45-57).
    pub fn set_publish_length(&mut self, new_length: i32) {
        if new_length <= 0 {
            return;
        }

        self.publish_body = true;

        if new_length > self.publish_length {
            self.publish_length = new_length;
        }
    }

    /// `should_publish_body` (http_publish_length_event.h:59).
    pub fn should_publish_body(&self) -> bool {
        self.publish_body
    }

    /// `set_publish_on_sse_event_boundary` (http_publish_length_event.h:61-62).
    pub fn set_publish_on_sse_event_boundary(&mut self) {
        self.publish_on_sse_event_boundary = true;
    }

    /// `should_publish_on_sse_event_boundary` (http_publish_length_event.h:64).
    pub fn should_publish_on_sse_event_boundary(&self) -> bool {
        self.publish_on_sse_event_boundary
    }
}