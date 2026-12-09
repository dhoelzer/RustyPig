// tcp_state_fin_wait1 - ported from stream/tcp/tcp_state_fin_wait1.h (52 L)
// Original: 52 lines, md5: adbb77857308b553790c842786bc0c23 @ fe29cbe7403a
//
// FIN_WAIT1 state handler.
//
// Deviations (documented):
// - ground uses TcpStateHandler base class; the Rust port uses a struct.

/// FIN_WAIT1 - ground: stream/tcp/tcp_state_fin_wait1.h:30-45 (class FIN_WAIT1)
pub struct FinWait1 {
    // Stub fields - full implementation deferred
    _placeholder: u32,
}

impl FinWait1 {
    /// ground: FIN_WAIT1() { } (tcp_state_fin_wait1.h:35)
    pub fn new() -> Self {
        Self {
            _placeholder: 0,
        }
    }
}

impl Default for FinWait1 {
    fn default() -> Self {
        Self::new()
    }
}
