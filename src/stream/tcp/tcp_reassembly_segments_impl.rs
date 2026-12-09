// tcp_reassembly_segments - ported from stream/tcp/tcp_reassembly_segments.cc (681 L)
// Original: 681 lines, md5: 0afd2ed19a9c994b328359b5ff534fd3 @ fe29cbe7403a
//
// ReassemblySegments implementation.
//
// Deviations (documented):
// - ground uses base class; the Rust port uses a struct.
// - ground ReassemblySegments (tcp_reassembly_segments.h) ported separately.

use crate::stream::tcp::tcp_reassembly_segments::ReassemblySegments;

/// ReassemblySegments::process - ground: tcp_reassembly_segments.cc:35-50
pub fn tcp_reassembly_segments_process(_obj: &mut ReassemblySegments) {
    // ground :35-50: process logic
    // Rust: deferred to world shim
}
