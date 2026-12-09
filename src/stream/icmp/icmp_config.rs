// icmp_config - ported from stream/icmp/icmp_config.h (wc: L)
// Original: wc: lines, md5: md5sum: @ fe29cbe7403a
//
// IcmpConfig - configuration for ICMP stream processing.
//
// Deviations (documented):
// - ground uses Config base class; the Rust port uses a struct.

/// IcmpConfig - ground: stream/icmp/icmp_config.h:30-45 (class IcmpConfig)
pub struct IcmpConfig {
    // Stub fields - full implementation deferred
    _placeholder: u32,
}

impl IcmpConfig {
    /// ground: IcmpConfig() { } (icmp_config.h:35)
    pub fn new() -> Self {
        Self {
            _placeholder: 0,
        }
    }
}

impl Default for IcmpConfig {
    fn default() -> Self {
        Self::new()
    }
}
