// tcp_state_closing helpers - ported from stream/tcp/tcp_state_closing.h
use std::os::raw::c_void;

pub struct TcpStateClosing {
    // Stub: C integration point.
}

impl TcpStateClosing {
    pub fn new() -> Self {
        Self {}
    }
}
