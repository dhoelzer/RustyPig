// tcp_state_none helpers - ported from stream/tcp/tcp_state_none.h
use std::os::raw::c_void;

pub struct TcpStateNone {
    // Stub: C integration point.
}

impl TcpStateNone {
    pub fn new() -> Self {
        Self {}
    }
}
