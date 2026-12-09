// tcp_state_none - ported from stream/tcp/tcp_state_none.h (42 L)
// Original: 42 lines, md5: 398842549758bc79794caaaea1703421 @ fe29cbe7403a
//
// TcpStateNone - TCP NONE state.
//
// Deviations (documented):
// - ground uses TcpStateHandler base class; the Rust port uses a struct.

/// TcpStateNone - ground: stream/tcp/tcp_state_none.h:30-45 (class TcpStateNone)
pub struct TcpStateNone {
    // Stub fields - full implementation deferred
    _placeholder: u32,
}

impl TcpStateNone {
    /// ground: TcpStateNone() { } (tcp_state_none.h:35)
    pub fn new() -> Self {
        Self {
            _placeholder: 0,
        }
    }
}

impl Default for TcpStateNone {
    fn default() -> Self {
        Self::new()
    }
}
