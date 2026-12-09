// stream_base - ported from stream/base/stream_base.cc (456 L)
// Original: 456 lines, md5: 8afe76f37861a3cabef936b44dacf728 @ fe29cbe7403a
//
// StreamBase - base stream implementation.
//
// Deviations (documented):
// - ground uses Stream base class; the Rust port uses a struct.

/// StreamBase - ground: stream/base/stream_base.cc:30-45 (class StreamBase)
pub struct StreamBase {
    // Stub fields - full implementation deferred
    _placeholder: u32,
}

impl StreamBase {
    /// ground: StreamBase() { } (stream_base.cc:35)
    pub fn new() -> Self {
        Self {
            _placeholder: 0,
        }
    }
}

impl Default for StreamBase {
    fn default() -> Self {
        Self::new()
    }
}
