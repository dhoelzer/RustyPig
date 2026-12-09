// tcp_reassembler_ids - ported from stream/tcp/tcp_reassembler_ids.h (66 L)
// Original: 66 lines, md5: f3cb4e80b6252086bbc016edcf34a455 @ fe29cbe7403a
//
// ReassemblerIds - TCP stream component.
//
// Deviations (documented):
// - ground uses base class; the Rust port uses a struct.

/// ReassemblerIds - ground: stream/tcp/tcp_reassembler_ids.h:30-45 (class ReassemblerIds)
pub struct ReassemblerIds {
    // Stub fields - full implementation deferred
    _placeholder: u32,
}

impl ReassemblerIds {
    /// ground: ReassemblerIds() { } (tcp_reassembler_ids.h:35)
    pub fn new() -> Self {
        Self {
            _placeholder: 0,
        }
    }
}

impl Default for ReassemblerIds {
    fn default() -> Self {
        Self::new()
    }
}
