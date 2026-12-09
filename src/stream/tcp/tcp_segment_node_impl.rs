// tcp_segment_node - ported from stream/tcp/tcp_segment_node.cc (156 L)
// Original: 156 lines, md5: 1afa6c4bbb97710ed0946a580815afeb @ fe29cbe7403a
//
// SegmentNode implementation.
//
// Deviations (documented):
// - ground uses base class; the Rust port uses a struct.
// - ground SegmentNode (tcp_segment_node.h) ported separately.

use crate::stream::tcp::tcp_segment_node::SegmentNode;

/// SegmentNode::process - ground: tcp_segment_node.cc:35-50
pub fn tcp_segment_node_process(_obj: &mut SegmentNode) {
    // ground :35-50: process logic
    // Rust: deferred to world shim
}
