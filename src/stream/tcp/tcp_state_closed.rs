// tcp_state_closed helpers - ported from stream/tcp/tcp_state_closed.h
use std::os::raw::c_void;

pub struct TcpStateClosed {
    // Stub: C integration point.
}

impl TcpStateClosed {
    pub fn new() -> Self {
        Self {}
    }
}
