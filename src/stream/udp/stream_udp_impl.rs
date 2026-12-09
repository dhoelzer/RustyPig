// stream_udp - ported from stream/udp/stream_udp.cc (155 L)
// Original: 155 lines, md5: c50ca3224b38bb52d9f1397a01753ca6 @ fe29cbe7403a
//
// StreamUdp implementation.
//
// Deviations (documented):
// - ground uses Stream base class; the Rust port uses a struct.
// - ground StreamUdp (stream_udp.h) ported separately.

use crate::stream::udp::stream_udp::StreamUdp;

/// StreamUdp::process - ground: stream_udp.cc:35-50
pub fn stream_udp_process(_udp: &mut StreamUdp) {
    // ground :35-50: process logic
    // Rust: deferred to world shim
}
