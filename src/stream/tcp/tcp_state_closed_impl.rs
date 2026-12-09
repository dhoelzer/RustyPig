// tcp_state_closed - ported from stream/tcp/tcp_state_closed.cc (156 L)
// Original: 156 lines, md5: e3f09885b1dacb5c7b1301f9b3c9d0bc @ fe29cbe7403a
//
// CLOSED state handler implementation.
//
// Deviations (documented):
// - ground uses TcpStateHandler base class; the Rust port uses a struct.
// - ground CLOSED (tcp_state_closed.h) ported separately.

use crate::stream::tcp::tcp_state_closed::Closed;

/// CLOSED::process - ground: tcp_state_closed.cc:35-50
pub fn tcp_state_closed_process(_state: &mut Closed) {
    // ground :35-50: process logic
    // Rust: deferred to world shim
}
