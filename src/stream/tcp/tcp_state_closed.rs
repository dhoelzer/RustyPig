// tcp_state_closed - ported from stream/tcp/tcp_state_closed.h (47 L)
// Original: 47 lines, md5: 7629cafc1787453454412acd9260c8d8 @ fe29cbe7403a
//
// CLOSED state handler.
//
// Deviations (documented):
// - ground uses TcpStateHandler base class; the Rust port uses a struct.

/// CLOSED - ground: stream/tcp/tcp_state_closed.h:30-45 (class CLOSED)
pub struct Closed {
    // Stub fields - full implementation deferred
    _placeholder: u32,
}

impl Closed {
    /// ground: CLOSED() { } (tcp_state_closed.h:35)
    pub fn new() -> Self {
        Self {
            _placeholder: 0,
        }
    }
}

impl Default for Closed {
    fn default() -> Self {
        Self::new()
    }
}
