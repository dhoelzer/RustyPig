// tcp_trace - ported from stream/tcp/tcp_trace.cc (188 L)
// Original: 188 lines, md5: d1ca241d8089ae6bf02340e0253ebc2e @ fe29cbe7403a
//
// Trace implementation.
//
// Deviations (documented):
// - ground uses base class; the Rust port uses a struct.
// - ground Trace (tcp_trace.h) ported separately.

use crate::stream::tcp::tcp_trace::Trace;

/// Trace::process - ground: tcp_trace.cc:35-50
pub fn tcp_trace_process(_obj: &mut Trace) {
    // ground :35-50: process logic
    // Rust: deferred to world shim
}
