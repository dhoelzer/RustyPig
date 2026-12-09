// stream_ha - ported from stream/base/stream_ha.h (78 L)
// Original: 78 lines, md5: 96fec294288173db857e817caf2b20a7 @ fe29cbe7403a
//
// StreamHA - high availability stream support.
//
// Deviations (documented):
// - ground uses HA base class; the Rust port uses a struct.

/// StreamHA - ground: stream/base/stream_ha.h:30-45 (class StreamHA)
pub struct StreamHA {
    // Stub fields - full implementation deferred
    _placeholder: u32,
}

impl StreamHA {
    /// ground: StreamHA() { } (stream_ha.h:35)
    pub fn new() -> Self {
        Self {
            _placeholder: 0,
        }
    }
}

impl Default for StreamHA {
    fn default() -> Self {
        Self::new()
    }
}
