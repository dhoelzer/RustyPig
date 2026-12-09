// tcp_state_fin_wait2 - ported from stream/tcp/tcp_state_fin_wait2.cc (157 L)
// Original: 157 lines, md5: f5e9cf3cc3c3fb8c9fc9faad5ba0c4d3 @ fe29cbe7403a
//
// FIN_WAIT2 state handler implementation.
//
// Deviations (documented):
// - ground uses TcpStateHandler base class; the Rust port uses a struct.
// - ground FIN_WAIT2 (tcp_state_fin_wait2.h) ported separately.

use crate::stream::tcp::tcp_state_fin_wait2::FinWait2;

/// FIN_WAIT2::process - ground: tcp_state_fin_wait2.cc:35-50
pub fn tcp_state_fin_wait2_process(_state: &mut FinWait2) {
    // ground :35-50: process logic
    // Rust: deferred to world shim
}
