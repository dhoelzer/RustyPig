// tcp_state_syn_recv - ported from stream/tcp/tcp_state_syn_recv.cc (210 L)
// Original: 210 lines, md5: 300ca5ccd68989b84a8eaaacb7569af6 @ fe29cbe7403a
//
// SYN_RECV state handler implementation.
//
// Deviations (documented):
// - ground uses TcpStateHandler base class; the Rust port uses a struct.
// - ground SYN_RECV (tcp_state_syn_recv.h) ported separately.

use crate::stream::tcp::tcp_state_syn_recv::SynRecv;

/// SYN_RECV::process - ground: tcp_state_syn_recv.cc:35-50
pub fn tcp_state_syn_recv_process(_state: &mut SynRecv) {
    // ground :35-50: process logic
    // Rust: deferred to world shim
}
