// tcp_state_syn_recv - ported from stream/tcp/tcp_state_syn_recv.h (47 L)
// Original: 47 lines, md5: 699cfa59f2da2420571f35362bf0d46f @ fe29cbe7403a
//
// SYN_RECV state handler.
//
// Deviations (documented):
// - ground uses TcpStateHandler base class; the Rust port uses a struct.

/// SYN_RECV - ground: stream/tcp/tcp_state_syn_recv.h:30-45 (class SYN_RECV)
pub struct SynRecv {
    // Stub fields - full implementation deferred
    _placeholder: u32,
}

impl SynRecv {
    /// ground: SYN_RECV() { } (tcp_state_syn_recv.h:35)
    pub fn new() -> Self {
        Self {
            _placeholder: 0,
        }
    }
}

impl Default for SynRecv {
    fn default() -> Self {
        Self::new()
    }
}
