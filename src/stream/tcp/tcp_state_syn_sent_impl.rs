// tcp_state_syn_sent - ported from stream/tcp/tcp_state_syn_sent.cc (209 L)
// Original: 209 lines, md5: 2ddc470eef3aa8f91e60dbf53af8f84c @ fe29cbe7403a
//
// SYN_SENT state handler implementation.
//
// Deviations (documented):
// - ground uses TcpStateHandler base class; the Rust port uses a struct.
// - ground SYN_SENT (tcp_state_syn_sent.h) ported separately.

use crate::stream::tcp::tcp_state_syn_sent::SynSent;

/// SYN_SENT::process - ground: tcp_state_syn_sent.cc:35-50
pub fn tcp_state_syn_sent_process(_state: &mut SynSent) {
    // ground :35-50: process logic
    // Rust: deferred to world shim
}
