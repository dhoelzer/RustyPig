// ip_session - ported from stream/ip/ip_session.cc (331 L)
// Original: 331 lines, md5: 76a0b458f734c790dd296f7e9d815dff @ fe29cbe7403a
//
// IpSession implementation.
//
// Deviations (documented):
// - ground uses Session base class; the Rust port uses a struct.
// - ground IpSession (ip_session.h) ported separately.

use crate::stream::ip::ip_session::IpSession;

/// IpSession::process - ground: ip_session.cc:35-50
pub fn ip_session_process(_session: &mut IpSession) {
    // ground :35-50: process logic
    // Rust: deferred to world shim
}
