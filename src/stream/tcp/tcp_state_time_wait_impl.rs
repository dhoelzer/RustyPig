// tcp_state_time_wait - ported from stream/tcp/tcp_state_time_wait.cc (134 L)
// Original: 134 lines, md5: e450d3368c51536c0940b42bbf7989a2 @ fe29cbe7403a
//
// TIME_WAIT state handler implementation.
//
// Deviations (documented):
// - ground uses TcpStateHandler base class; the Rust port uses a struct.
// - ground TIME_WAIT (tcp_state_time_wait.h) ported separately.

use crate::stream::tcp::tcp_state_time_wait::TimeWait;

/// TIME_WAIT::process - ground: tcp_state_time_wait.cc:35-50
pub fn tcp_state_time_wait_process(_state: &mut TimeWait) {
    // ground :35-50: process logic
    // Rust: deferred to world shim
}
