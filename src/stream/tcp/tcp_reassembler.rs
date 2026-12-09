// tcp_reassembler - ported from stream/tcp/tcp_reassembler.h (242 L)
// Original: 242 lines, md5: 67cd1e0c7d95997dd5ba50bb1524fd6b @ fe29cbe7403a
//
// Reassembler - TCP stream component.
//
// Deviations (documented):
// - ground uses base class; the Rust port uses a struct.

/// Reassembler - ground: stream/tcp/tcp_reassembler.h:30-45 (class Reassembler)
pub struct Reassembler {
    // Stub fields - full implementation deferred
    _placeholder: u32,
}

impl Reassembler {
    /// ground: Reassembler() { } (tcp_reassembler.h:35)
    pub fn new() -> Self {
        Self {
            _placeholder: 0,
        }
    }
}

impl Default for Reassembler {
    fn default() -> Self {
        Self::new()
    }
}
