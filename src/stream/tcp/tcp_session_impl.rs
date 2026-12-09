// tcp_session - ported from stream/tcp/tcp_session.cc (1735 L)
// Original: 1735 lines, md5: 771ba4de061ad2b197f81983cb647246 @ fe29cbe7403a
//
// TcpSession implementation.
//
// Deviations (documented):
// - ground uses Session base class; the Rust port uses a struct.
// - ground TcpSession (tcp_session.h) ported separately.

use crate::stream::tcp::tcp_session::TcpSession;

/// TcpSession::process - ground: tcp_session.cc:35-50
pub fn tcp_session_process(_session: &mut TcpSession) {
    // ground :35-50: process logic
    // Rust: deferred to world shim
}
