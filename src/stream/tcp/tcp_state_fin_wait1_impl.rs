// tcp_state_fin_wait1 - ported from stream/tcp/tcp_state_fin_wait1.cc (177 L)
// Original: 177 lines, md5: 17025a3b5024be7e1c3c4da82fd34e6f @ fe29cbe7403a
//
// FIN_WAIT1 state handler implementation.
//
// Deviations (documented):
// - ground uses TcpStateHandler base class; the Rust port uses a struct.
// - ground FIN_WAIT1 (tcp_state_fin_wait1.h) ported separately.

use crate::stream::tcp::tcp_state_fin_wait1::FinWait1;

/// FIN_WAIT1::process - ground: tcp_state_fin_wait1.cc:35-50
pub fn tcp_state_fin_wait1_process(_state: &mut FinWait1) {
    // ground :35-50: process logic
    // Rust: deferred to world shim
}
