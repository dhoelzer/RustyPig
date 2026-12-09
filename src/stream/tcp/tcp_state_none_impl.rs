// tcp_state_none - ported from stream/tcp/tcp_state_none.cc (93 L)
// Original: 93 lines, md5: 845b88cf75d7f86d9e78c607b80b405f @ fe29cbe7403a
//
// TcpStateNone implementation.
//
// Deviations (documented):
// - ground uses TcpStateHandler base class; the Rust port uses a struct.
// - ground TcpStateNone (tcp_state_none.h) ported separately.

use crate::stream::tcp::tcp_state_none::TcpStateNone;

/// TcpStateNone::process - ground: tcp_state_none.cc:35-50
pub fn tcp_state_none_process(_state: &mut TcpStateNone) {
    // ground :35-50: process logic
    // Rust: deferred to world shim
}
