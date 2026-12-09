// tcp_state_handler - ported from stream/tcp/tcp_state_handler.cc (95 L)
// Original: 95 lines, md5: b89339190362df56121875f0154a5255 @ fe29cbe7403a
//
// StateHandler implementation.
//
// Deviations (documented):
// - ground uses base class; the Rust port uses a struct.
// - ground StateHandler (tcp_state_handler.h) ported separately.

use crate::stream::tcp::tcp_state_handler::StateHandler;

/// StateHandler::process - ground: tcp_state_handler.cc:35-50
pub fn tcp_state_handler_process(_obj: &mut StateHandler) {
    // ground :35-50: process logic
    // Rust: deferred to world shim
}
