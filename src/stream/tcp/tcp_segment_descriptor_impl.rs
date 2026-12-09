// tcp_segment_descriptor - ported from stream/tcp/tcp_segment_descriptor.cc (195 L)
// Original: 195 lines, md5: a9cdbf82841f8468fff045f0b4e91a42 @ fe29cbe7403a
//
// SegmentDescriptor implementation.
//
// Deviations (documented):
// - ground uses base class; the Rust port uses a struct.
// - ground SegmentDescriptor (tcp_segment_descriptor.h) ported separately.

use crate::stream::tcp::tcp_segment_descriptor::SegmentDescriptor;

/// SegmentDescriptor::process - ground: tcp_segment_descriptor.cc:35-50
pub fn tcp_segment_descriptor_process(_obj: &mut SegmentDescriptor) {
    // ground :35-50: process logic
    // Rust: deferred to world shim
}
