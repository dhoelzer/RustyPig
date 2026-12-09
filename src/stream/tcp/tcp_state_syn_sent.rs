// tcp_state_syn_sent - ported from stream/tcp/tcp_state_syn_sent.h (48 L)
// Original: 48 lines, md5: c8c3695553179973553350d525b33030 @ fe29cbe7403a
//
// SYN_SENT state handler.
//
// Deviations (documented):
// - ground uses TcpStateHandler base class; the Rust port uses a struct.

/// SYN_SENT - ground: stream/tcp/tcp_state_syn_sent.h:30-45 (class SYN_SENT)
pub struct SynSent {
    // Stub fields - full implementation deferred
    _placeholder: u32,
}

impl SynSent {
    /// ground: SYN_SENT() { } (tcp_state_syn_sent.h:35)
    pub fn new() -> Self {
        Self {
            _placeholder: 0,
        }
    }
}

impl Default for SynSent {
    fn default() -> Self {
        Self::new()
    }
}
