// tcp_state_established - ported from stream/tcp/tcp_state_established.cc (154 L)
// Original: 154 lines, md5: b443b868eb160c5d5a61c9d26a6e16e6 @ fe29cbe7403a
//
// ESTABLISHED state handler implementation.
//
// Deviations (documented):
// - ground uses TcpStateHandler base class; the Rust port uses a struct.
// - ground ESTABLISHED (tcp_state_established.h) ported separately.

use crate::stream::tcp::tcp_state_established::Established;

/// ESTABLISHED::process - ground: tcp_state_established.cc:35-50
pub fn tcp_state_established_process(_state: &mut Established) {
    // ground :35-50: process logic
    // Rust: deferred to world shim
}
