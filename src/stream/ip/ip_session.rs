// ip_session - ported from stream/ip/ip_session.h (115 L)
// Original: 115 lines, md5: cf996191eefa49b476dd06bd9fa57ab7 @ fe29cbe7403a
//
// IpSession - session for IP stream processing.
//
// Deviations (documented):
// - ground uses Session base class; the Rust port uses a struct.

/// IpSession - ground: stream/ip/ip_session.h:30-45 (class IpSession)
pub struct IpSession {
    // Stub fields - full implementation deferred
    _placeholder: u32,
}

impl IpSession {
    /// ground: IpSession() { } (ip_session.h:35)
    pub fn new() -> Self {
        Self {
            _placeholder: 0,
        }
    }
}

impl Default for IpSession {
    fn default() -> Self {
        Self::new()
    }
}
