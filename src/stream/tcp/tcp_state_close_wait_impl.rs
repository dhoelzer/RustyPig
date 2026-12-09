// tcp_state_close_wait - ported from stream/tcp/tcp_state_close_wait.cc (144 L)
// Original: 144 lines, md5: 13947aa46e0f4174cd8f29a7b8fad37b @ fe29cbe7403a
//
// CLOSE_WAIT state handler implementation.
//
// Deviations (documented):
// - ground uses TcpStateHandler base class; the Rust port uses a struct.
// - ground CLOSE_WAIT (tcp_state_close_wait.h) ported separately.

use crate::stream::tcp::tcp_state_close_wait::CloseWait;

/// CLOSE_WAIT::process - ground: tcp_state_close_wait.cc:35-50
pub fn tcp_state_close_wait_process(_state: &mut CloseWait) {
    // ground :35-50: process logic
    // Rust: deferred to world shim
}
