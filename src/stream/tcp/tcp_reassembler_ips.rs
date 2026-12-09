// tcp_reassembler_ips - ported from stream/tcp/tcp_reassembler_ips.h (61 L)
// Original: 61 lines, md5: 1604e0a6745ded1f73af829dc6e01ef6 @ fe29cbe7403a
//
// ReassemblerIps - TCP stream component.
//
// Deviations (documented):
// - ground uses base class; the Rust port uses a struct.

/// ReassemblerIps - ground: stream/tcp/tcp_reassembler_ips.h:30-45 (class ReassemblerIps)
pub struct ReassemblerIps {
    // Stub fields - full implementation deferred
    _placeholder: u32,
}

impl ReassemblerIps {
    /// ground: ReassemblerIps() { } (tcp_reassembler_ips.h:35)
    pub fn new() -> Self {
        Self {
            _placeholder: 0,
        }
    }
}

impl Default for ReassemblerIps {
    fn default() -> Self {
        Self::new()
    }
}
