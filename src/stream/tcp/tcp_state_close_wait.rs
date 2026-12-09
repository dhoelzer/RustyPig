// tcp_state_close_wait - ported from stream/tcp/tcp_state_close_wait.h (46 L)
// Original: 46 lines, md5: b9c1fdf283e2855e80b681ecb5d59ce1 @ fe29cbe7403a
//
// CLOSE_WAIT state handler.
//
// Deviations (documented):
// - ground uses TcpStateHandler base class; the Rust port uses a struct.

/// CLOSE_WAIT - ground: stream/tcp/tcp_state_close_wait.h:30-45 (class CLOSE_WAIT)
pub struct CloseWait {
    // Stub fields - full implementation deferred
    _placeholder: u32,
}

impl CloseWait {
    /// ground: CLOSE_WAIT() { } (tcp_state_close_wait.h:35)
    pub fn new() -> Self {
        Self {
            _placeholder: 0,
        }
    }
}

impl Default for CloseWait {
    fn default() -> Self {
        Self::new()
    }
}
