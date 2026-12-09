// udp_session - ported from stream/udp/udp_session.h (52 L)
// Original: 52 lines, md5: 60df09eaaf8c79101458db43ba18b64c @ fe29cbe7403a
//
// UdpSession - session for UDP stream processing.
//
// Deviations (documented):
// - ground uses Session base class; the Rust port uses a struct.

/// UdpSession - ground: stream/udp/udp_session.h:30-45 (class UdpSession)
pub struct UdpSession {
    // Stub fields - full implementation deferred
    _placeholder: u32,
}

impl UdpSession {
    /// ground: UdpSession() { } (udp_session.h:35)
    pub fn new() -> Self {
        Self {
            _placeholder: 0,
        }
    }
}

impl Default for UdpSession {
    fn default() -> Self {
        Self::new()
    }
}
