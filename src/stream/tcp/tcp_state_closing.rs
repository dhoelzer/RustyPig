// tcp_state_closing - ported from stream/tcp/tcp_state_closing.h (47 L)
// Original: 47 lines, md5: d35a2d30754efcbe6d79c2a0508fd832 @ fe29cbe7403a
//
// CLOSING state handler.
//
// Deviations (documented):
// - ground uses TcpStateHandler base class; the Rust port uses a struct.

/// CLOSING - ground: stream/tcp/tcp_state_closing.h:30-45 (class CLOSING)
pub struct Closing {
    // Stub fields - full implementation deferred
    _placeholder: u32,
}

impl Closing {
    /// ground: CLOSING() { } (tcp_state_closing.h:35)
    pub fn new() -> Self {
        Self {
            _placeholder: 0,
        }
    }
}

impl Default for Closing {
    fn default() -> Self {
        Self::new()
    }
}
