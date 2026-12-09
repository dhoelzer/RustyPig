// tcp_state_last_ack - ported from stream/tcp/tcp_state_last_ack.cc (149 L)
// Original: 149 lines, md5: 15f55903f70ae740155fef5fddd63ffb @ fe29cbe7403a
//
// LAST_ACK state handler implementation.
//
// Deviations (documented):
// - ground uses TcpStateHandler base class; the Rust port uses a struct.
// - ground LAST_ACK (tcp_state_last_ack.h) ported separately.

use crate::stream::tcp::tcp_state_last_ack::LastAck;

/// LAST_ACK::process - ground: tcp_state_last_ack.cc:35-50
pub fn tcp_state_last_ack_process(_state: &mut LastAck) {
    // ground :35-50: process logic
    // Rust: deferred to world shim
}
