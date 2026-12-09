// tcp_state_closing - ported from stream/tcp/tcp_state_closing.cc (155 L)
// Original: 155 lines, md5: e528c82166add5a556bd13e1a0b3bd6e @ fe29cbe7403a
//
// CLOSING state handler implementation.
//
// Deviations (documented):
// - ground uses TcpStateHandler base class; the Rust port uses a struct.
// - ground CLOSING (tcp_state_closing.h) ported separately.

use crate::stream::tcp::tcp_state_closing::Closing;

/// CLOSING::process - ground: tcp_state_closing.cc:35-50
pub fn tcp_state_closing_process(_state: &mut Closing) {
    // ground :35-50: process logic
    // Rust: deferred to world shim
}
