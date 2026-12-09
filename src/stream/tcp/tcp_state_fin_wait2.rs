// tcp_state_fin_wait2 - ported from stream/tcp/tcp_state_fin_wait2.h (47 L)
// Original: 47 lines, md5: 9f6e2cbfff4bcb12db9bf15aba038c6c @ fe29cbe7403a
//
// FIN_WAIT2 state handler.
//
// Deviations (documented):
// - ground uses TcpStateHandler base class; the Rust port uses a struct.

/// FIN_WAIT2 - ground: stream/tcp/tcp_state_fin_wait2.h:30-45 (class FIN_WAIT2)
pub struct FinWait2 {
    // Stub fields - full implementation deferred
    _placeholder: u32,
}

impl FinWait2 {
    /// ground: FIN_WAIT2() { } (tcp_state_fin_wait2.h:35)
    pub fn new() -> Self {
        Self {
            _placeholder: 0,
        }
    }
}

impl Default for FinWait2 {
    fn default() -> Self {
        Self::new()
    }
}
