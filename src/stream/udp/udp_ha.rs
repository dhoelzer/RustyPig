// udp_ha - ported from stream/udp/udp_ha.h (61 L)
// Original: 61 lines, md5: 36cd3648b611a113fb1b413ff360466a @ fe29cbe7403a
//
// UdpHA - high availability support for UDP stream processing.
//
// Deviations (documented):
// - ground uses HA base class; the Rust port uses a struct.

/// UdpHA - ground: stream/udp/udp_ha.h:30-45 (class UdpHA)
pub struct UdpHA {
    // Stub fields - full implementation deferred
    _placeholder: u32,
}

impl UdpHA {
    /// ground: UdpHA() { } (udp_ha.h:35)
    pub fn new() -> Self {
        Self {
            _placeholder: 0,
        }
    }
}

impl Default for UdpHA {
    fn default() -> Self {
        Self::new()
    }
}
