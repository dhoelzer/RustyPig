// tcp_session - ported from stream/tcp/tcp_session.h (186 L)
// Original: 186 lines, md5: b6b6b8c774e751cfe1969a46d5b14cee @ fe29cbe7403a
//
// TcpSession - session for TCP stream processing.
//
// Deviations (documented):
// - ground uses Session base class; the Rust port uses a struct.

/// TcpSession - ground: stream/tcp/tcp_session.h:30-45 (class TcpSession)
pub struct TcpSession {
    // Stub fields - full implementation deferred
    _placeholder: u32,
}

impl TcpSession {
    /// ground: TcpSession() { } (tcp_session.h:35)
    pub fn new() -> Self {
        Self {
            _placeholder: 0,
        }
    }
}

impl Default for TcpSession {
    fn default() -> Self {
        Self::new()
    }
}
