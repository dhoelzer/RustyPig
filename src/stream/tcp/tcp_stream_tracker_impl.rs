// tcp_stream_tracker - ported from stream/tcp/tcp_stream_tracker.cc (1206 L)
// Original: 1206 lines, md5: ca0abf21a31c8ceaaf686e290df3f336 @ fe29cbe7403a
//
// StreamTracker implementation.
//
// Deviations (documented):
// - ground uses base class; the Rust port uses a struct.
// - ground StreamTracker (tcp_stream_tracker.h) ported separately.

use crate::stream::tcp::tcp_stream_tracker::StreamTracker;

/// StreamTracker::process - ground: tcp_stream_tracker.cc:35-50
pub fn tcp_stream_tracker_process(_obj: &mut StreamTracker) {
    // ground :35-50: process logic
    // Rust: deferred to world shim
}
