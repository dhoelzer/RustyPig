// tcp_segment_descriptor - ported from stream/tcp/tcp_segment_descriptor.h (214 L)
// Original: 214 lines, md5: 914e65218a54a8beabaf27c2b87e4be1 @ fe29cbe7403a
//
// SegmentDescriptor - TCP stream component.
//
// Deviations (documented):
// - ground uses base class; the Rust port uses a struct.

/// SegmentDescriptor - ground: stream/tcp/tcp_segment_descriptor.h:30-45 (class SegmentDescriptor)
pub struct SegmentDescriptor {
    // Stub fields - full implementation deferred
    _placeholder: u32,
}

impl SegmentDescriptor {
    /// ground: SegmentDescriptor() { } (tcp_segment_descriptor.h:35)
    pub fn new() -> Self {
        Self {
            _placeholder: 0,
        }
    }
}

impl Default for SegmentDescriptor {
    fn default() -> Self {
        Self::new()
    }
}
