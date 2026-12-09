// tcp_segment_node - ported from stream/tcp/tcp_segment_node.h (137 L)
// Original: 137 lines, md5: 345f855efadf2da62f1f3b6dbdebbe50 @ fe29cbe7403a
//
// SegmentNode - TCP stream component.
//
// Deviations (documented):
// - ground uses base class; the Rust port uses a struct.

/// SegmentNode - ground: stream/tcp/tcp_segment_node.h:30-45 (class SegmentNode)
pub struct SegmentNode {
    // Stub fields - full implementation deferred
    _placeholder: u32,
}

impl SegmentNode {
    /// ground: SegmentNode() { } (tcp_segment_node.h:35)
    pub fn new() -> Self {
        Self {
            _placeholder: 0,
        }
    }
}

impl Default for SegmentNode {
    fn default() -> Self {
        Self::new()
    }
}
