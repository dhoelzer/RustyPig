// icmp_session - ported from stream/icmp/icmp_session.h (48 L)
// Original: 48 lines, md5: 4f717eecda1ac27e7db69efe19844847 @ fe29cbe7403a
//
// IcmpSession - session for ICMP stream processing.
//
// Deviations (documented):
// - ground uses Session base class; the Rust port uses a struct.

/// IcmpSession - ground: stream/icmp/icmp_session.h:30-45 (class IcmpSession)
pub struct IcmpSession {
    // Stub fields - full implementation deferred
    _placeholder: u32,
}

impl IcmpSession {
    /// ground: IcmpSession() { } (icmp_session.h:35)
    pub fn new() -> Self {
        Self {
            _placeholder: 0,
        }
    }
}

impl Default for IcmpSession {
    fn default() -> Self {
        Self::new()
    }
}
