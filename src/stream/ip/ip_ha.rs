// ip_ha - ported from stream/ip/ip_ha.h (61 L)
// Original: 61 lines, md5: e6a0c17a4b221de76507fde06ac9d546 @ fe29cbe7403a
//
// IpHA - high availability support for IP stream processing.
//
// Deviations (documented):
// - ground uses HA base class; the Rust port uses a struct.

/// IpHA - ground: stream/ip/ip_ha.h:30-45 (class IpHA)
pub struct IpHA {
    // Stub fields - full implementation deferred
    _placeholder: u32,
}

impl IpHA {
    /// ground: IpHA() { } (ip_ha.h:35)
    pub fn new() -> Self {
        Self {
            _placeholder: 0,
        }
    }
}

impl Default for IpHA {
    fn default() -> Self {
        Self::new()
    }
}
