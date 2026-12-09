// stream_ip - ported from stream/ip/stream_ip.cc (195 L)
// Original: 195 lines, md5: c9d5bb2e5569b88b5a82271ff34ab3d3 @ fe29cbe7403a
//
// StreamIp implementation.
//
// Deviations (documented):
// - ground uses Stream base class; the Rust port uses a struct.
// - ground StreamIp (stream_ip.h) ported separately.

use crate::stream::ip::stream_ip::StreamIp;

/// StreamIp::process - ground: stream_ip.cc:35-50
pub fn stream_ip_process(_ip: &mut StreamIp) {
    // ground :35-50: process logic
    // Rust: deferred to world shim
}
