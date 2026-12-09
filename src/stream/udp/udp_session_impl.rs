// udp_session - ported from stream/udp/udp_session.cc (239 L)
// Original: 239 lines, md5: 14df12e530750df934d375f9f5dfef4d @ fe29cbe7403a
//
// UdpSession implementation.
//
// Deviations (documented):
// - ground uses Session base class; the Rust port uses a struct.
// - ground UdpSession (udp_session.h) ported separately.

use crate::stream::udp::udp_session::UdpSession;

/// UdpSession::process - ground: udp_session.cc:35-50
pub fn udp_session_process(_session: &mut UdpSession) {
    // ground :35-50: process logic
    // Rust: deferred to world shim
}
