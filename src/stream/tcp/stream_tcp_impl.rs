// stream_tcp - ported from stream/tcp/stream_tcp.cc (184 L)
// Original: 184 lines, md5: cce77c9b88f7eeb5b9866a8d9961758f @ fe29cbe7403a
//
// StreamTcp implementation.
//
// Deviations (documented):
// - ground uses Stream base class; the Rust port uses a struct.
// - ground StreamTcp (stream_tcp.h) ported separately.

use crate::stream::tcp::stream_tcp::StreamTcp;

/// StreamTcp::process - ground: stream_tcp.cc:35-50
pub fn stream_tcp_process(_tcp: &mut StreamTcp) {
    // ground :35-50: process logic
    // Rust: deferred to world shim
}
